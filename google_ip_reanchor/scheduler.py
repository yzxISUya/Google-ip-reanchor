"""Scheduling helpers: process lock, CAPTCHA circuit breaker, quiet hours, and maintenance auto-degrade."""

from __future__ import annotations

import json
import os
import random
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .config import Logger, get_state_dir

MAINTAIN_OK_DAYS = 3.0
MAINTAIN_MIN_OK_RECORDS = 6
MAINTAIN_LIGHT_HOURS = 6.0
MAINTAIN_FULL_HOURS = 24.0
MAINTAIN_LIGHT_ACTIONS = 2

# Decoupled probe interval: avoid firing 6 uncookied probes on every single session
DEFAULT_PROBE_INTERVAL_HOURS = 4.0

# Exponential backoff hours on CAPTCHA / HTTP 429: 6h -> 12h -> 24h
COOLDOWN_HOURS_BY_STRIKE = (6, 12, 24)

# Local residential quiet hours (01:00..05:59 local time): skip ~75% of cron runs
QUIET_HOUR_START = 1
QUIET_HOUR_END = 6
QUIET_SKIP_PROBABILITY = 0.75


def _scope_key(region_code: str, ip_version: str | None) -> str:
    return f"{region_code}|{ip_version or 'any'}"


def _read_json(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_json_atomic(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


@contextmanager
def process_lock(region_code: str, ip_version: str | None, state_dir: Path | None = None):
    """Non-blocking per-(region, ip_version) file lock to prevent overlapping cron runs."""
    sdir = state_dir or get_state_dir()
    sdir.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in _scope_key(region_code, ip_version))
    lock_path = sdir / f"run_{safe}.lock"
    fh = open(lock_path, "a+", encoding="utf-8")
    acquired = False
    try:
        if os.name == "posix":
            import fcntl

            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except BlockingIOError:
                acquired = False
        else:
            import msvcrt

            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                acquired = True
            except OSError:
                acquired = False
        yield acquired
    finally:
        if acquired:
            try:
                if os.name == "posix":
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                else:
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
        fh.close()


class CaptchaCircuitBreaker:
    """Tracks CAPTCHA / 429 strikes and enforces exponential cooldown windows."""

    def __init__(self, state_dir: Path | None = None):
        self.state_dir = state_dir or get_state_dir()
        self.path = self.state_dir / "cooldown_state.json"

    def check(
        self,
        region_code: str,
        ip_version: str | None,
        now: datetime | None = None,
    ) -> tuple[bool, float, int]:
        """Return (in_cooldown, remaining_seconds, strikes)."""
        now = now or datetime.now(timezone.utc)
        state = _read_json(self.path)
        entry = state.get(_scope_key(region_code, ip_version), {})
        until_raw = entry.get("cooldown_until")
        strikes = int(entry.get("strikes", 0))
        if not until_raw:
            return False, 0.0, strikes
        try:
            until = datetime.fromisoformat(until_raw)
            rem = (until - now).total_seconds()
            if rem > 0:
                return True, rem, strikes
        except Exception:
            pass
        return False, 0.0, strikes

    def record_captcha(
        self,
        region_code: str,
        ip_version: str | None,
        now: datetime | None = None,
    ) -> tuple[int, int]:
        """Increment strikes and set cooldown; returns (strikes, cooldown_hours)."""
        now = now or datetime.now(timezone.utc)
        state = _read_json(self.path)
        key = _scope_key(region_code, ip_version)
        entry = state.get(key, {})
        strikes = int(entry.get("strikes", 0)) + 1
        hours = COOLDOWN_HOURS_BY_STRIKE[min(strikes - 1, len(COOLDOWN_HOURS_BY_STRIKE) - 1)]
        until = now + timedelta(hours=hours)
        state[key] = {
            "strikes": strikes,
            "last_captcha": now.isoformat(),
            "cooldown_until": until.isoformat(),
            "cooldown_hours": hours,
        }
        _write_json_atomic(self.path, state)
        return strikes, hours

    def record_clean(self, region_code: str, ip_version: str | None) -> None:
        state = _read_json(self.path)
        key = _scope_key(region_code, ip_version)
        if key in state:
            state.pop(key, None)
            _write_json_atomic(self.path, state)


def should_skip_quiet_hours(
    region: dict,
    now: datetime | None = None,
    rng: random.Random | None = None,
) -> tuple[bool, int | None]:
    """Simulate residential sleep hours in the target city's local timezone."""
    tz_name = region.get("tz") or "UTC"
    now = now or datetime.now(timezone.utc)
    try:
        local_dt = now.astimezone(ZoneInfo(tz_name))
    except (ZoneInfoNotFoundError, KeyError, ValueError):
        return False, None

    hour = local_dt.hour
    if QUIET_HOUR_START <= hour < QUIET_HOUR_END:
        r = rng.random() if rng else random.random()
        if r < QUIET_SKIP_PROBABILITY:
            return True, hour
    return False, hour


def load_probe_history(
    region_code: str | None = None,
    ip_version: str | None = None,
    state_dir: Path | None = None,
) -> list[dict]:
    sdir = state_dir or get_state_dir()
    path = sdir / "probe_history.jsonl"
    if not path.exists():
        return []
    want_v = ip_version or "any"
    out: list[dict] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if region_code and rec.get("region") != region_code:
                continue
            if ip_version is not None and rec.get("ip_version", "any") != want_v:
                continue
            out.append(rec)
    except OSError:
        return []
    return out


def ok_streak(
    region_code: str,
    ip_version: str | None,
    state_dir: Path | None = None,
) -> tuple[int, datetime | None]:
    """Return trailing consecutive strict-OK (count, earliest_ts)."""
    recs = load_probe_history(region_code, ip_version or "any", state_dir)
    count = 0
    start: datetime | None = None
    for rec in reversed(recs):
        code = rec.get("verdict_code") or (
            "OK" if str(rec.get("verdict", "")).startswith("OK") else ""
        )
        if code == "OK":
            count += 1
            try:
                start = datetime.fromisoformat(rec["ts"])
            except Exception:
                pass
        else:
            break
    return count, start


def should_run_probe(
    region_code: str,
    ip_version: str | None,
    interval_hours: float,
    *,
    state_dir: Path | None = None,
    now: datetime | None = None,
) -> tuple[bool, float]:
    """Decide whether enough time has elapsed since the last probe for this scope.

    Returns (due, hours_value):
      - when due is True, hours_value is elapsed hours since last probe (0.0 if none)
      - when due is False, hours_value is remaining hours until next probe
    """
    if interval_hours <= 0:
        return True, 0.0
    recs = load_probe_history(region_code, ip_version or "any", state_dir)
    if not recs:
        return True, 0.0
    now = now or datetime.now(timezone.utc)
    for rec in reversed(recs):
        raw_ts = rec.get("ts")
        if not raw_ts:
            continue
        try:
            last_dt = datetime.fromisoformat(raw_ts)
            if last_dt.tzinfo is None:
                last_dt = last_dt.replace(tzinfo=timezone.utc)
            elapsed_h = max(0.0, (now - last_dt.astimezone(timezone.utc)).total_seconds() / 3600.0)
            if elapsed_h >= interval_hours:
                return True, elapsed_h
            return False, interval_hours - elapsed_h
        except Exception:
            continue
    return True, 0.0


def decide_maintain(
    region: dict,
    ip_version: str | None,
    *,
    disabled: bool,
    log: Logger,
    state_dir: Path | None = None,
    now: datetime | None = None,
) -> str | None:
    """Return None (full treatment) | 'full' (daily ballast) | 'light' | 'skip'."""
    if disabled:
        return None
    sdir = state_dir or get_state_dir()
    now = now or datetime.now(timezone.utc)
    count, start = ok_streak(region["code"], ip_version, sdir)
    if count < MAINTAIN_MIN_OK_RECORDS or start is None:
        return None
    ok_days = (now - start).total_seconds() / 86400.0
    if ok_days < MAINTAIN_OK_DAYS:
        return None

    state_file = sdir / "maintain_state.json"
    state = _read_json(state_file)
    key = _scope_key(region["code"], ip_version)
    mine = state.get(key, {})

    def _hours_since(field: str) -> float | None:
        raw = mine.get(field)
        if not raw:
            return None
        try:
            return (now - datetime.fromisoformat(raw)).total_seconds() / 3600.0
        except Exception:
            return None

    since_full = _hours_since("last_full")
    since_light = _hours_since("last_light")

    if since_full is None or since_full >= MAINTAIN_FULL_HOURS:
        mode = "full"
        mine["last_full"] = now.isoformat()
        mine["last_light"] = now.isoformat()
    elif since_light is None or since_light >= MAINTAIN_LIGHT_HOURS:
        mode = "light"
        mine["last_light"] = now.isoformat()
    else:
        mode = "skip"

    if mode != "skip":
        state[key] = mine
        _write_json_atomic(state_file, state)

    desc = {
        "full": "每日全量压舱",
        "light": "轻动作维护",
        "skip": "距上次维护不足 6 小时，跳过",
    }[mode]
    log("INFO", f"保养模式：探针连续 OK {ok_days:.1f} 天（{count} 条） -> {mode}（{desc}）")
    return mode
