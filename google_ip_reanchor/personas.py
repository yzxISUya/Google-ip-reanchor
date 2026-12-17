"""Realistic residential device personas and stable per-IP household anchoring."""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass


@dataclass(frozen=True)
class Persona:
    weight: int
    name: str
    # Ordered preference list of curl_cffi impersonate targets (newest -> fallback)
    impersonate_candidates: tuple[str, ...]
    user_agent: str
    platform: str  # windows | macos | android | ios
    sec_ch_ua: str | None = None
    sec_ch_ua_mobile: str | None = None
    sec_ch_ua_platform: str | None = None

    def base_headers(self, accept_lang: str) -> dict[str, str]:
        headers = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "Accept-Language": accept_lang,
            "Upgrade-Insecure-Requests": "1",
        }
        if self.sec_ch_ua:
            headers["Sec-CH-UA"] = self.sec_ch_ua
            headers["Sec-CH-UA-Mobile"] = self.sec_ch_ua_mobile or "?0"
            headers["Sec-CH-UA-Platform"] = self.sec_ch_ua_platform or '"Windows"'
        return headers


PERSONAS: tuple[Persona, ...] = (
    Persona(
        weight=34,
        name="win-chrome",
        impersonate_candidates=("chrome136", "chrome131", "chrome"),
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
        ),
        platform="windows",
        sec_ch_ua='"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99"',
        sec_ch_ua_mobile="?0",
        sec_ch_ua_platform='"Windows"',
    ),
    Persona(
        weight=22,
        name="mac-chrome",
        impersonate_candidates=("chrome136", "chrome131", "chrome"),
        user_agent=(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
        ),
        platform="macos",
        sec_ch_ua='"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99"',
        sec_ch_ua_mobile="?0",
        sec_ch_ua_platform='"macOS"',
    ),
    Persona(
        weight=16,
        name="android-chrome",
        impersonate_candidates=("chrome131_android", "chrome131", "chrome"),
        user_agent=(
            "Mozilla/5.0 (Linux; Android 15; Pixel 9) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.104 Mobile Safari/537.36"
        ),
        platform="android",
        sec_ch_ua='"Chromium";v="131", "Google Chrome";v="131", "Not_A Brand";v="24"',
        sec_ch_ua_mobile="?1",
        sec_ch_ua_platform='"Android"',
    ),
    Persona(
        weight=12,
        name="iphone-safari",
        impersonate_candidates=("safari184_ios", "safari180_ios", "safari172_ios", "safari_ios"),
        user_agent=(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1"
        ),
        platform="ios",
    ),
    Persona(
        weight=10,
        name="win-firefox",
        impersonate_candidates=("firefox135", "firefox133", "firefox"),
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0",
        platform="windows",
    ),
    Persona(
        weight=6,
        name="mac-safari",
        impersonate_candidates=("safari184", "safari180", "safari17_0", "safari"),
        user_agent=(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15"
        ),
        platform="macos",
    ),
)

PROBE_PERSONA = PERSONAS[0]


def persona_pool_for_ip(ip: str, size: int = 3) -> list[Persona]:
    """Deterministically assign a fixed household of `size` devices to an egress IP."""
    ranked = sorted(
        PERSONAS,
        key=lambda p: hashlib.sha256(f"persona|{ip}|{p.name}".encode("utf-8")).hexdigest(),
    )
    return ranked[:size]


def pick_persona(pool: list[Persona]) -> Persona:
    weights = [p.weight for p in pool]
    return random.choices(pool, weights=weights, k=1)[0]


def jitter_coord(base: float, range_units: int) -> float:
    """Jitter coordinate by +/- range_units * 1e-4 deg (1 unit ~ 11 m)."""
    offset = random.randint(-range_units, range_units) / 10000.0
    return round(base + offset, 6)


def home_for_ip(ip: str, region: dict) -> tuple[float, float]:
    """Deterministically anchor a fixed home within ~1.3 km of region center."""
    if not ip or ip == "unknown":
        return jitter_coord(region["lat"], 120), jitter_coord(region["lon"], 120)
    h = hashlib.sha256(f"home|{ip}|{region['code']}".encode("utf-8")).hexdigest()
    off_lat = (int(h[:4], 16) % 241 - 120) / 10000.0
    off_lon = (int(h[4:8], 16) % 241 - 120) / 10000.0
    return round(region["lat"] + off_lat, 6), round(region["lon"] + off_lon, 6)
