"""Browsing session runner with domain-scoped per-persona cookies and CAPTCHA abort."""

from __future__ import annotations

import random
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from .config import Logger, accept_language, ceid_for, geo_code, get_state_dir, load_keywords
from .cookies import DomainCookieJar
from .personas import Persona, home_for_ip, jitter_coord, persona_pool_for_ip, pick_persona
from .transport import Transport, detect_public_ip, is_captcha_or_rate_limited

PLATFORM_PROBES = {
    "android": "https://connectivitycheck.gstatic.com/generate_204",
    "ios": "https://captive.apple.com/hotspot-detect.html",
    "macos": "https://captive.apple.com/hotspot-detect.html",
    "windows": "https://www.msftconnecttest.com/connecttest.txt",
}

ECO_URLS = (
    "https://about.google/",
    "https://safety.google/",
    "https://support.google.com/?hl={hl}",
    "https://store.google.com/?hl={hl}&regionRedirect=true",
    "https://play.google.com/store?hl={hl}&gl={gl}",
)

MAP_LOCAL_TERMS = {
    "en": [
        "coffee near me",
        "pharmacy near me",
        "gas station near me",
        "grocery store near me",
        "restaurants near me",
        "parking near me",
        "post office near me",
        "bakery near me",
        "gym near me",
        "hardware store near me",
    ],
    "ja": [
        "近くのコンビニ",
        "近くのカフェ",
        "近くの薬局",
        "近くのガソリンスタンド",
        "近くのスーパー",
        "近くの駐車場",
        "近くの郵便局",
        "近くのパン屋",
    ],
    "de": [
        "Tankstelle in der Nähe",
        "Apotheke in der Nähe",
        "Supermarkt in der Nähe",
        "Café in der Nähe",
        "Parkplatz in der Nähe",
        "Post in der Nähe",
    ],
    "fr": [
        "pharmacie à proximité",
        "café à proximité",
        "station-service à proximité",
        "supermarché à proximité",
        "parking à proximité",
        "boulangerie à proximité",
    ],
    "ko": ["근처 편의점", "근처 카페", "근처 약국", "근처 주유소", "근처 마트", "근처 주차장"],
    "zh": ["附近的便利店", "附近的咖啡店", "附近的藥局", "附近的加油站", "附近的超市", "附近的停車場"],
}


@dataclass
class SessionResult:
    ok: bool
    egress_ip: str
    captcha_hit: bool = False
    actions_executed: int = 0


def map_local_term(region: dict) -> str:
    base = region["hl"].split("-")[0].lower()
    return random.choice(MAP_LOCAL_TERMS.get(base, MAP_LOCAL_TERMS["en"]))


def pick_action_kind(platform: str) -> str:
    """Weighted action roulette: lower search weight (avoids JS challenge / CAPTCHA),
    higher News / Maps / YouTube / Ecosystem weights."""
    dice = random.randint(0, 99)
    if platform in ("android", "ios"):
        # Mobile household device
        cuts = [
            (10, "search"),
            (38, "news"),
            (66, "maps"),
            (84, "youtube"),
            (92, "eco"),
            (100, "netprobe"),
        ]
    else:
        # Desktop household device
        cuts = [
            (12, "search"),
            (40, "news"),
            (66, "maps"),
            (84, "youtube"),
            (95, "eco"),
            (100, "netprobe"),
        ]
    return next(kind for cut, kind in cuts if dice < cut)


def build_action_url(
    kind: str,
    platform: str,
    region: dict,
    keyword: str,
    lat: float,
    lon: float,
) -> str:
    hl = urllib.parse.quote(region["hl"])
    gl = geo_code(region)
    ceid = urllib.parse.quote(ceid_for(region))
    q = urllib.parse.quote_plus(keyword)

    if kind == "search":
        return f"https://www.google.com/search?q={q}&hl={hl}&gl={gl}"
    if kind == "news":
        if random.random() < 0.45:
            return f"https://news.google.com/rss/search?q={q}&hl={hl}&gl={gl}&ceid={ceid}"
        return f"https://news.google.com/home?hl={hl}&gl={gl}&ceid={ceid}"
    if kind == "maps":
        return f"https://www.google.com/maps/search/{q}/@{lat},{lon},17z?hl={hl}&gl={gl}"
    if kind == "youtube":
        return f"https://www.youtube.com/?hl={hl}&gl={gl}"
    if kind == "eco":
        return random.choice(ECO_URLS).format(hl=hl, gl=gl)
    return PLATFORM_PROBES.get(platform, PLATFORM_PROBES["android"])


def run_session(
    *,
    region: dict,
    interface: str | None,
    ip_version: str | None,
    actions: int,
    dry_run: bool,
    fast: bool,
    log: Logger,
    state_dir: Path | None = None,
    transport_factory=None,
) -> SessionResult:
    """Execute one local-resident browsing session bound strictly to interface/ip_version."""
    sdir = state_dir or get_state_dir()
    make_transport = transport_factory or (
        lambda candidates: Transport(candidates, interface=interface, ip_version=ip_version)
    )

    # 1. Detect and validate egress IP strictly over the requested IP family
    probe_t = make_transport(("chrome136", "chrome131", "chrome"))
    egress_ip = detect_public_ip(interface=interface, ip_version=ip_version, transport=probe_t)
    if egress_ip == "unknown":
        if ip_version is not None:
            log("ERROR", f"无法通过 IPv{ip_version} 核实出口 IP，为防止异常流量已中止本轮。")
            return SessionResult(ok=False, egress_ip="unknown")
        log("WARN", "未能识别出口 IP，人设与虚拟住址将退化为临时随机。")

    pool = persona_pool_for_ip(egress_ip)
    persona: Persona = pick_persona(pool)
    transport = make_transport(persona.impersonate_candidates)

    fam_label = f"IPv{ip_version}" if ip_version else "系统默认"
    bind_label = f" | 绑定: {interface}" if interface else ""
    log(
        "INFO",
        f"出口 IP: {egress_ip} | 协议族: {fam_label}{bind_label} | "
        f"设备: {persona.name}（固定 {len(pool)} 台）| 指纹候选: {persona.impersonate_candidates[0]}",
    )

    keywords, kw_src = load_keywords(region, transport, log, state_dir=sdir)
    if not keywords:
        return SessionResult(ok=False, egress_ip=egress_ip)
    log("INFO", f"词库就绪: {len(keywords)} 条（来源: {kw_src}）")

    home_lat, home_lon = home_for_ip(egress_ip, region)
    log(
        "INFO",
        f"固定住址: {home_lat}, {home_lon}（{region['name']} ±1.3km 内按 IP 锚定，单次抖动 ±11m）",
    )

    jar = DomainCookieJar.for_persona(sdir, egress_ip, persona.name)
    base_headers = persona.base_headers(accept_language(region))
    total = actions if actions > 0 else random.randint(5, 8)
    referers: dict[str, str] = {}
    executed = 0
    captcha_hit = False

    for i in range(1, total + 1):
        kind = pick_action_kind(persona.platform)
        if kind == "maps" and random.random() < 0.75:
            kw = map_local_term(region)
        else:
            kw = random.choice(keywords)
        lat = jitter_coord(home_lat, 1)
        lon = jitter_coord(home_lon, 1)
        url = build_action_url(kind, persona.platform, region, kw, lat, lon)

        headers = dict(base_headers)
        if kind in referers and random.random() < 0.7:
            headers["Referer"] = referers[kind]

        if dry_run:
            log("DRY", f"动作[{i}/{total}] {kind:<8} {url[:115]}")
            executed += 1
            continue

        # Domain-scoped cookies: never sends Google cookies to Apple/Microsoft probes
        req_cookies = jar.for_url(url)
        try:
            resp = transport.get(url, headers=headers, cookies=req_cookies, allow_redirects=True)
            executed += 1
            if is_captcha_or_rate_limited(resp):
                captcha_hit = True
                log("WARN", f"动作[{i}/{total}] {kind:<8} 触发 CAPTCHA/429（HTTP {resp.status_code}），立即中止本轮并冷却")
                break
            jar.update_from_response(resp.url or url, resp.set_cookie_headers, resp.cookies)
            if 200 <= resp.status_code < 400:
                referers[kind] = url
            log(
                "EXEC",
                f"动作[{i}/{total}] {kind:<8} HTTP {resp.status_code} | "
                f"cookies_sent={len(req_cookies)} | {kw[:24]} | {lat},{lon}",
            )
        except Exception as exc:
            log("WARN", f"动作[{i}/{total}] {kind:<8} 失败: {type(exc).__name__}: {exc}")

        if i < total:
            wait = random.randint(1, 3) if fast else random.randint(40, 75)
            log("WAIT", f"模拟停留 {wait}s")
            time.sleep(wait)

    if not dry_run:
        jar.save()
        log("INFO", f"设备 {persona.name} 专属 Cookie 已安全存盘（有效 {len(jar)} 条，按域名隔离）")

    return SessionResult(
        ok=not captcha_hit,
        egress_ip=egress_ip,
        captcha_hit=captcha_hit,
        actions_executed=executed,
    )
