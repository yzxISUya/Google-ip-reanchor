"""Read-only, privacy-safe dashboard data aggregator and localhost HTTP server.

Security invariants:
  - Strictly read-only (only GET/HEAD; never reads cookies or raw logs).
  - Strict field allowlist + automatic IP masking by default.
  - Refuses non-loopback bind addresses unless explicitly overridden.
  - Zero third-party dependencies (Python stdlib http.server only).
"""

from __future__ import annotations

import ipaddress
import json
import urllib.parse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__
from .config import PACKAGE_DIR, get_state_dir
from .scheduler import (
    MAINTAIN_MIN_OK_RECORDS,
    MAINTAIN_OK_DAYS,
    CaptchaCircuitBreaker,
    _read_json,
    _scope_key,
    load_probe_history,
    ok_streak,
)
from .transport import ConfigError

WEB_DIR = PACKAGE_DIR / "web"

ALLOWED_VERDICTS = (
    "OK",
    "PARTIAL",
    "CN_LOCKED",
    "DRIFT",
    "CAPTCHA_BACKOFF",
    "PROBE_FAIL",
)


def mask_ip(raw_ip: str | None) -> str:
    """Mask middle segments of IPv4/IPv6 addresses for safe frontend display."""
    if not raw_ip or raw_ip == "unknown":
        return "-"
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return "-"
    if addr.version == 4:
        parts = str(addr).split(".")
        return f"{parts[0]}.{parts[1]}.*.{parts[3]}"
    # IPv6: keep first two hextets and last hextet
    exploded = addr.exploded.split(":")
    p0 = exploded[0].lstrip("0") or "0"
    p1 = exploded[1].lstrip("0") or "0"
    plast = exploded[-1].lstrip("0") or "0"
    return f"{p0}:{p1}:…:{plast}"


def _parse_ts(ts_raw: str | None) -> datetime | None:
    if not ts_raw:
        return None
    try:
        dt = datetime.fromisoformat(ts_raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _sanitize_record(rec: dict, *, mask: bool = True) -> dict:
    """Project one probe record onto a strict safe allowlist."""
    vc = str(rec.get("verdict_code") or "").strip()
    if not vc:
        raw_v = str(rec.get("verdict") or "")
        vc = raw_v.split("（", 1)[0].split("(", 1)[0].strip()
    if vc not in ALLOWED_VERDICTS:
        vc = "PROBE_FAIL"

    raw_ip = str(rec.get("egress_ip") or "")
    ip_display = mask_ip(raw_ip) if mask else (raw_ip or "-")

    return {
        "ts": str(rec.get("ts") or ""),
        "region": str(rec.get("region") or ""),
        "target": str(rec.get("target") or ""),
        "ip_version": str(rec.get("ip_version") or "any"),
        "ip": ip_display,
        "verdict_code": vc,
        "jump": str(rec.get("jump") or ""),
        "terms": str(rec.get("terms") or ""),
        "yt_premium": str(rec.get("yt_premium") or ""),
        "yt_music": str(rec.get("yt_music") or ""),
        "notebooklm": str(rec.get("notebooklm") or ""),
        "gemini_country": str(rec.get("gemini_country") or ""),
        "gemini_tz": rec.get("gemini_tz") if isinstance(rec.get("gemini_tz"), (int, float)) else None,
        "gemini_eligible": rec.get("gemini_eligible") if isinstance(rec.get("gemini_eligible"), bool) else None,
    }


def _dominant_verdict(counts: dict[str, int]) -> str:
    # Priority order when summarizing a day's dominant status
    for code in ("OK", "PARTIAL", "DRIFT", "CN_LOCKED", "CAPTCHA_BACKOFF", "PROBE_FAIL"):
        if counts.get(code, 0) > 0:
            # Prefer majority if clear; break ties toward recovery visibility
            pass
    if not counts:
        return "PROBE_FAIL"
    return max(counts.items(), key=lambda kv: (kv[1], kv[0] == "OK"))[0]


def build_dashboard_payload(
    *,
    state_dir: Path | None = None,
    region: str | None = None,
    ip_version: str | None = None,
    days: int = 30,
    mask: bool = True,
    now: datetime | None = None,
) -> dict:
    """Build sanitized, read-only JSON payload for the dashboard UI."""
    sdir = state_dir or get_state_dir()
    now = now or datetime.now(timezone.utc)
    days = max(1, min(int(days), 90))

    all_recs = load_probe_history(region_code=None, ip_version=None, state_dir=sdir)

    # Discover distinct scopes in chronological order (latest first)
    scope_seen: dict[tuple[str, str], str] = {}
    for r in all_recs:
        sc = (str(r.get("region") or ""), str(r.get("ip_version") or "any"))
        if sc[0]:
            scope_seen[sc] = str(r.get("ts") or "")
    scopes = [
        {"region": reg, "ip_version": ipv, "last_ts": ts}
        for (reg, ipv), ts in sorted(scope_seen.items(), key=lambda kv: kv[1], reverse=True)
    ]

    # Pick active scope
    active_region = region
    active_ipv = ip_version
    if not active_region and scopes:
        active_region = scopes[0]["region"]
        if not active_ipv:
            active_ipv = scopes[0]["ip_version"]

    scoped_raw = [
        r
        for r in all_recs
        if (not active_region or r.get("region") == active_region)
        and (not active_ipv or active_ipv == "any" or str(r.get("ip_version") or "any") == active_ipv)
    ]
    scoped = [_sanitize_record(r, mask=mask) for r in scoped_raw]

    cutoff = now - timedelta(days=days)
    cutoff_24h = now - timedelta(hours=24)
    cutoff_7d = now - timedelta(days=7)

    window_recs: list[dict] = []
    counts_all: dict[str, int] = {k: 0 for k in ALLOWED_VERDICTS}
    ok_24h = tot_24h = 0
    ok_7d = tot_7d = 0
    by_day: dict[str, dict[str, int]] = defaultdict(lambda: {k: 0 for k in ALLOWED_VERDICTS})

    for rec in scoped:
        dt = _parse_ts(rec["ts"])
        vc = rec["verdict_code"]
        counts_all[vc] = counts_all.get(vc, 0) + 1
        if dt is not None:
            if dt >= cutoff_24h:
                tot_24h += 1
                if vc == "OK":
                    ok_24h += 1
            if dt >= cutoff_7d:
                tot_7d += 1
                if vc == "OK":
                    ok_7d += 1
            if dt >= cutoff:
                window_recs.append(rec)
                day_key = dt.strftime("%Y-%m-%d")
                by_day[day_key][vc] = by_day[day_key].get(vc, 0) + 1
        else:
            window_recs.append(rec)

    daily_series = []
    for day_key in sorted(by_day.keys()):
        day_counts = by_day[day_key]
        total_day = sum(day_counts.values())
        daily_series.append(
            {
                "date": day_key,
                "total": total_day,
                "counts": day_counts,
                "dominant": _dominant_verdict(day_counts),
                "ok_rate": round(day_counts["OK"] / total_day * 100, 1) if total_day else 0.0,
            }
        )

    latest = scoped[-1] if scoped else None
    ipv_arg = None if (not active_ipv or active_ipv == "any") else active_ipv

    streak_cnt = 0
    streak_days = 0.0
    cooldown_info = {"active": False, "remaining_seconds": 0, "strikes": 0, "cooldown_until": None}
    maintain_info = {"active": False, "last_light": None, "last_full": None}
    phase = "IDLE"

    if active_region:
        streak_cnt, streak_start = ok_streak(active_region, ipv_arg, state_dir=sdir)
        if streak_cnt > 0 and streak_start is not None:
            streak_days = max(0.0, (now - streak_start).total_seconds() / 86400.0)

        cb = CaptchaCircuitBreaker(sdir)
        in_cd, rem_s, strikes = cb.check(active_region, ipv_arg, now=now)
        cd_raw = _read_json(sdir / "cooldown_state.json").get(_scope_key(active_region, ipv_arg), {})
        cooldown_info = {
            "active": in_cd,
            "remaining_seconds": int(rem_s) if in_cd else 0,
            "strikes": strikes,
            "cooldown_until": cd_raw.get("cooldown_until") if in_cd else None,
        }

        m_raw = _read_json(sdir / "maintain_state.json").get(_scope_key(active_region, ipv_arg), {})
        in_maintain = streak_cnt >= MAINTAIN_MIN_OK_RECORDS and streak_days >= MAINTAIN_OK_DAYS
        maintain_info = {
            "active": in_maintain,
            "last_light": m_raw.get("last_light"),
            "last_full": m_raw.get("last_full"),
        }

        if in_cd:
            phase = "COOLDOWN"
        elif in_maintain:
            phase = "MAINTENANCE"
        elif latest is not None:
            phase = "TREATMENT"

    return {
        "generated_at": now.isoformat(),
        "version": __version__,
        "read_only": True,
        "ip_masked": mask,
        "scopes": scopes,
        "active_scope": {"region": active_region or "", "ip_version": active_ipv or "any", "days": days},
        "summary": {
            "phase": phase,
            "latest": latest,
            "ok_streak_count": streak_cnt,
            "ok_streak_days": round(streak_days, 2),
            "maintain_target_days": MAINTAIN_OK_DAYS,
            "maintain_target_records": MAINTAIN_MIN_OK_RECORDS,
            "maintain": maintain_info,
            "cooldown": cooldown_info,
            "stats": {
                "total": len(scoped),
                "counts": counts_all,
                "ok_rate_24h": round(ok_24h / tot_24h * 100, 1) if tot_24h else None,
                "total_24h": tot_24h,
                "ok_rate_7d": round(ok_7d / tot_7d * 100, 1) if tot_7d else None,
                "total_7d": tot_7d,
            },
        },
        "daily_series": daily_series,
        "timeline": window_recs[-120:],
    }


def validate_listen_host(host: str, allow_non_loopback: bool = False) -> None:
    """Enforce localhost-only binding unless explicitly opted out."""
    if allow_non_loopback:
        return
    if host.lower() == "localhost":
        return
    try:
        addr = ipaddress.ip_address(host)
        if addr.is_loopback:
            return
    except ValueError:
        pass
    raise ConfigError(
        f"只读面板默认仅允许监听回环地址（127.0.0.1 / ::1），拒绝直接监听 {host}。"
        "如确需非本机监听请自行做好边缘鉴权并显式添加 --allow-non-loopback。"
    )


def _load_index_html() -> bytes:
    return (WEB_DIR / "index.html").read_bytes()


def create_server(
    *,
    host: str = "127.0.0.1",
    port: int = 25775,
    state_dir: Path | None = None,
    mask: bool = True,
    allow_non_loopback: bool = False,
) -> ThreadingHTTPServer:
    validate_listen_host(host, allow_non_loopback=allow_non_loopback)
    sdir = state_dir or get_state_dir()
    html_bytes = _load_index_html()

    class ReadOnlyDashboardHandler(BaseHTTPRequestHandler):
        server_version = "GeoProbeReadOnly/0.2"
        sys_version = ""

        def log_message(self, format: str, *args) -> None:
            # Suppress noisy per-request stderr logs unless needed
            return

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store, max-age=0")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                "connect-src 'self'; img-src 'self' data:",
            )

        def _send_bytes(self, status: int, content_type: str, body: bytes, head_only: bool = False) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers()
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _handle_read(self, head_only: bool = False) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", html_bytes, head_only=head_only)
                return

            if path == "/healthz":
                body = b'{"ok":true}'
                self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", body, head_only=head_only)
                return

            if path == "/api/status":
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
                reg = (qs.get("region") or [None])[0]
                ipv = (qs.get("ip_version") or [None])[0]
                days_raw = (qs.get("days") or ["30"])[0]
                try:
                    days = int(days_raw)
                except ValueError:
                    days = 30
                payload = build_dashboard_payload(
                    state_dir=sdir,
                    region=reg,
                    ip_version=ipv,
                    days=days,
                    mask=mask,
                )
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", body, head_only=head_only)
                return

            self._send_bytes(
                HTTPStatus.NOT_FOUND,
                "application/json; charset=utf-8",
                b'{"error":"not_found"}',
                head_only=head_only,
            )

        def do_GET(self) -> None:
            self._handle_read(head_only=False)

        def do_HEAD(self) -> None:
            self._handle_read(head_only=True)

        def _reject_write(self) -> None:
            # Drain small request body so closing the socket never triggers TCP RST before 405 is read.
            try:
                cl = int(self.headers.get("Content-Length") or "0")
                if 0 < cl <= 65536:
                    self.rfile.read(cl)
            except Exception:
                pass
            self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
            self.send_header("Allow", "GET, HEAD")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self._send_security_headers()
            body = b'{"error":"method_not_allowed","read_only":true}'
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = _reject_write
        do_PUT = _reject_write
        do_PATCH = _reject_write
        do_DELETE = _reject_write

    return ThreadingHTTPServer((host, port), ReadOnlyDashboardHandler)
