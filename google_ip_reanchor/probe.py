"""Five-probe Google geolocation engine with strict consensus verdicts.

Probes:
  1. google_jump   : https://www.google.com/ (detects pref=hkredirect, hl=zh-CN, google.cn, /sorry)
  2. google_terms  : https://policies.google.com/terms (Country version: United States / China / ...)
  3. yt_premium    : https://www.youtube.com/premium (distinguishes CN / UNAVAILABLE vs true GL)
  4. yt_music      : https://music.youtube.com/ (detects area unavailable vs true GL)
  5. google_ai     : notebooklm.google.com (?location=unsupported) + gemini.google.com/app (WIZ_global_data)
"""

from __future__ import annotations

import json
import random
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from .config import Logger, geo_code, get_state_dir
from .personas import PROBE_PERSONA
from .transport import Response, Transport, is_captcha_or_rate_limited

YT_GL_RE = re.compile(r'"(?:contentRegion|countryCode|INNERTUBE_CONTEXT_GL|GL)":"([A-Za-z]{2})"')
WIZ_RE = re.compile(r"WIZ_global_data\s*=\s*(\{.*?\});", re.S)
VXMUTD_COUNTRY_RE = re.compile(r'"([A-Z]{2})","[A-Z]{2}"')

DOMAIN_GL = {
    "com": "US",
    "com.hk": "HK",
    "com.tw": "TW",
    "co.jp": "JP",
    "co.uk": "GB",
    "co.kr": "KR",
    "co.in": "IN",
    "co.id": "ID",
    "co.th": "TH",
    "com.sg": "SG",
    "com.my": "MY",
    "com.au": "AU",
    "com.br": "BR",
    "com.mx": "MX",
    "com.ar": "AR",
    "co.za": "ZA",
    "ca": "CA",
    "de": "DE",
    "fr": "FR",
    "nl": "NL",
    "cn": "CN",
}

TERMS_COUNTRY_MAP = {
    "united states": "US",
    "china": "CN",
    "china mainland": "CN",
    "hong kong": "HK",
    "taiwan": "TW",
    "japan": "JP",
    "singapore": "SG",
    "south korea": "KR",
    "korea": "KR",
    "united kingdom": "GB",
    "germany": "DE",
    "netherlands": "NL",
    "france": "FR",
    "canada": "CA",
    "australia": "AU",
    "india": "IN",
    "brazil": "BR",
    "mexico": "MX",
}

TERMS_EXPLICIT_RE = re.compile(r"Country version\s*:\s*(?:<[^>]+>\s*)*([A-Za-z][A-Za-z\s\-]{1,40})", re.I)


def parse_google_jump(resp: Response) -> str:
    """Parse country code from non-redirected google.com response."""
    if is_captcha_or_rate_limited(resp):
        return "CAPTCHA"
    loc = resp.headers.get("location") or resp.headers.get("Location") or ""
    if not loc:
        return "US" if resp.status_code == 200 else ""
    loc_lower = loc.lower()
    # Key fix: Google redirects Mainland China IPs to google.com.hk with pref=hkredirect & hl=zh-CN
    if (
        ".google.cn" in loc_lower
        or "gl=cn" in loc_lower
        or "pref=hkredirect" in loc_lower
        or ("google.com.hk" in loc_lower and "hl=zh-cn" in loc_lower)
    ):
        return "CN"
    m = re.search(r"[?&]gl=([A-Za-z]{2})\b", loc)
    if m:
        return m.group(1).upper()
    m = re.search(r"google\.([a-z.]+)", loc_lower)
    if m:
        dom = m.group(1).rstrip(".")
        if dom in DOMAIN_GL:
            return DOMAIN_GL[dom]
        tail = dom.split(".")[-1].upper()
        return tail if len(tail) == 2 else "US"
    return ""


def parse_google_terms(resp: Response) -> str:
    """Parse country code from https://policies.google.com/terms (en-US)."""
    if is_captcha_or_rate_limited(resp):
        return "CAPTCHA"
    if resp.status_code != 200 or not resp.text:
        return ""
    text = resp.text
    m = TERMS_EXPLICIT_RE.search(text)
    if m:
        country_name = re.sub(r"\s+", " ", m.group(1)).strip().lower()
        for key, code in TERMS_COUNTRY_MAP.items():
            if country_name == key or country_name.startswith(key):
                return code
    # Secondary match: Google renders `Country version: ...` inside a span/div
    window_m = re.search(r"Country version.{0,200}", text, re.I | re.S)
    if window_m:
        chunk = re.sub(r"<[^>]+>", " ", window_m.group(0)).lower()
        for key, code in sorted(TERMS_COUNTRY_MAP.items(), key=lambda kv: -len(kv[0])):
            if re.search(rf"\b{re.escape(key)}\b", chunk):
                return code
    return ""


def parse_youtube_page(resp: Response) -> str:
    """Parse YouTube Premium or Music page without false-US fallback on blocked regions."""
    if is_captcha_or_rate_limited(resp):
        return "CAPTCHA"
    if resp.status_code != 200 or not resp.text:
        return ""
    text = resp.text
    lower = text.lower()
    if "www.google.cn" in lower:
        return "CN"
    if (
        "not available in your country" in lower
        or "not available in your area" in lower
        or "youtube music is not available" in lower
    ):
        return "UNAVAILABLE"
    m = YT_GL_RE.search(text)
    return m.group(1).upper() if m else ""


def parse_notebooklm(resp: Response) -> str:
    """Parse NotebookLM redirect/final URL for region eligibility."""
    if is_captcha_or_rate_limited(resp):
        return "CAPTCHA"
    final_lower = (resp.url or "").lower()
    if "location=unsupported" in final_lower or "unsupported" in final_lower:
        return "UNSUPPORTED"
    body_lower = (resp.text or "")[:12000].lower()
    if "not available in your country" in body_lower or "isn't available in your country" in body_lower:
        return "UNSUPPORTED"
    if resp.status_code == 200 and ("notebook.google.com" in final_lower or "notebooklm.google.com" in final_lower):
        return "OK"
    return ""


def parse_gemini(resp: Response) -> dict[str, object]:
    """Extract region signals from gemini.google.com/app WIZ_global_data."""
    info: dict[str, object] = {"country": "", "tz_offset": None, "eligible": None}
    if is_captcha_or_rate_limited(resp):
        info["country"] = "CAPTCHA"
        return info
    if resp.status_code != 200 or not resp.text:
        return info
    m = WIZ_RE.search(resp.text)
    if not m:
        return info
    try:
        wiz = json.loads(m.group(1))
    except Exception:
        return info
    info["tz_offset"] = wiz.get("rtQCxc")
    if isinstance(wiz.get("nGHF0e"), bool):
        info["eligible"] = wiz.get("nGHF0e")
    vx = str(wiz.get("vXmutd") or "")
    cm = VXMUTD_COUNTRY_RE.search(vx)
    if cm:
        info["country"] = cm.group(1)
    return info


def evaluate_verdict(
    *,
    target: str,
    jump: str,
    terms: str,
    yt_premium: str,
    yt_music: str,
    notebooklm: str,
    gemini: dict[str, object],
) -> tuple[str, str]:
    """Compute strict consensus (code, human_summary) from all 5 probes."""
    gem_country = str(gemini.get("country") or "")
    gem_tz = gemini.get("tz_offset")
    gem_eligible = gemini.get("eligible")

    all_vals = [jump, terms, yt_premium, yt_music, notebooklm, gem_country]
    if "CAPTCHA" in all_vals:
        return "CAPTCHA_BACKOFF", "CAPTCHA_BACKOFF（触发 Google 验证码/限流，需冷却退避）"

    if not any(all_vals):
        return "PROBE_FAIL", "PROBE_FAIL（五路探针均无响应，请检查网络或代理连通性）"

    summary = (
        f"Jump={jump or '-'} Terms={terms or '-'} "
        f"YT_Prem={yt_premium or '-'} YT_Music={yt_music or '-'} "
        f"NotebookLM={notebooklm or '-'} Gemini={gem_country or '-'}(tz={gem_tz},ok={gem_eligible})"
    )

    # Strong CN detection
    explicit_cn = "CN" in (jump, terms, yt_premium, yt_music, gem_country)
    inferred_cn = (
        yt_premium == "UNAVAILABLE"
        and yt_music == "UNAVAILABLE"
        and (gem_tz == -480 or notebooklm == "UNSUPPORTED")
    )
    if explicit_cn or inferred_cn:
        return "CN_LOCKED", f"CN_LOCKED（仍被判为中国/受限；{summary}）"

    # Strict OK consensus: no blocked probes, and core probes agree on target
    no_blocks = (
        yt_premium != "UNAVAILABLE"
        and yt_music != "UNAVAILABLE"
        and notebooklm != "UNSUPPORTED"
        and gem_eligible is not False
    )
    terms_ok = (terms == target) if terms else True
    jump_ok = (jump == target) if target == "US" and jump else (jump != "CN")
    yt_ok = (yt_premium == target) and (yt_music == target or yt_music == "")
    ai_ok = (notebooklm == "OK") or (gem_country == target)

    if no_blocks and terms_ok and jump_ok and yt_ok and (ai_ok or (terms == target and yt_music == target)):
        return "OK", f"OK（目标 {target} 达成；{summary}）"

    # Partial recovery (some probes match target, some still unavailable or mismatched)
    matches = sum(1 for v in (jump, terms, yt_premium, yt_music, gem_country) if v == target)
    if matches > 0 or notebooklm == "OK":
        return "PARTIAL", f"PARTIAL（部分恢复，尚未完全达成 {target}；{summary}）"

    return "DRIFT", f"DRIFT（偏离目标 {target}；{summary}）"


def run_probe(
    region: dict,
    transport: Transport,
    log: Logger,
    ip_version: str | None = None,
    egress_ip: str = "",
    state_dir: Path | None = None,
    delay_range: tuple[float, float] = (2.0, 5.0),
) -> dict:
    """Run all 5 clean (cookie-free) Google geolocation probes with polite pacing.

    Stops early if any probe triggers CAPTCHA/429 to avoid hammering Google.
    """
    headers_en = PROBE_PERSONA.base_headers("en-US,en;q=0.9")

    def _pause() -> None:
        lo, hi = delay_range
        if hi > 0:
            time.sleep(random.uniform(max(0.0, lo), hi))

    def _safe_get(url: str, allow_redirects: bool = True) -> Response | None:
        try:
            return transport.get(url, headers=headers_en, cookies={}, allow_redirects=allow_redirects)
        except Exception as exc:
            log("WARN", f"探针请求失败 {url}: {type(exc).__name__}: {exc}")
            return None

    jump = terms = yt_prem = yt_music = notebooklm = ""
    gemini: dict[str, object] = {"country": "", "tz_offset": None, "eligible": None}

    r_jump = _safe_get("https://www.google.com/", allow_redirects=False)
    jump = parse_google_jump(r_jump) if r_jump else ""

    if jump != "CAPTCHA":
        _pause()
        r_terms = _safe_get("https://policies.google.com/terms", allow_redirects=True)
        terms = parse_google_terms(r_terms) if r_terms else ""

    if "CAPTCHA" not in (jump, terms):
        _pause()
        r_prem = _safe_get("https://www.youtube.com/premium", allow_redirects=True)
        yt_prem = parse_youtube_page(r_prem) if r_prem else ""

    if "CAPTCHA" not in (jump, terms, yt_prem):
        _pause()
        r_music = _safe_get("https://music.youtube.com/", allow_redirects=True)
        yt_music = parse_youtube_page(r_music) if r_music else ""

    if "CAPTCHA" not in (jump, terms, yt_prem, yt_music):
        _pause()
        r_nlm = _safe_get("https://notebooklm.google.com/", allow_redirects=True)
        notebooklm = parse_notebooklm(r_nlm) if r_nlm else ""

    if "CAPTCHA" not in (jump, terms, yt_prem, yt_music, notebooklm):
        _pause()
        r_gem = _safe_get("https://gemini.google.com/app", allow_redirects=True)
        gemini = parse_gemini(r_gem) if r_gem else gemini

    target = geo_code(region)
    verdict_code, verdict_msg = evaluate_verdict(
        target=target,
        jump=jump,
        terms=terms,
        yt_premium=yt_prem,
        yt_music=yt_music,
        notebooklm=notebooklm,
        gemini=gemini,
    )

    rec = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "region": region["code"],
        "target": target,
        "ip_version": ip_version or "any",
        "egress_ip": egress_ip,
        "jump": jump,
        "terms": terms,
        "yt_premium": yt_prem,
        "yt_music": yt_music,
        "notebooklm": notebooklm,
        "gemini_country": gemini.get("country", ""),
        "gemini_tz": gemini.get("tz_offset"),
        "gemini_eligible": gemini.get("eligible"),
        "verdict_code": verdict_code,
        "verdict": verdict_msg,
    }

    sdir = state_dir or get_state_dir()
    sdir.mkdir(parents=True, exist_ok=True)
    with open(sdir / "probe_history.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    log("PROBE", verdict_msg)
    return rec
