"""Configuration, logging (with rotation), regions, and keyword loading."""

from __future__ import annotations

import json
import os
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .transport import Transport

PACKAGE_DIR = Path(__file__).resolve().parent
BASE_DIR = PACKAGE_DIR.parent
DATA_DIR = BASE_DIR / "data"
SEED_DIR = DATA_DIR / "seed_keywords"
DEFAULT_TIMEOUT = 15

LOG_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB per log file
LOG_BACKUPS = 3


def get_state_dir() -> Path:
    return Path(os.environ.get("REANCHOR_HOME", Path.home() / ".google-ip-reanchor"))


def load_regions() -> dict[str, dict]:
    data = json.loads((DATA_DIR / "regions.json").read_text(encoding="utf-8"))
    return {r["code"]: r for r in data["regions"]}


def build_custom_region(
    lat: float,
    lon: float,
    gl: str | None,
    hl: str | None,
    tz: str | None,
    regions: dict[str, dict],
) -> dict:
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        raise ValueError(f"经纬度超出范围: lat={lat}, lon={lon}")
    nearest = min(
        regions.values(),
        key=lambda r: (r["lat"] - lat) ** 2 + (r["lon"] - lon) ** 2,
    )
    borrowed = gl is None or hl is None or tz is None
    gl_val = (gl or nearest["gl"]).upper()
    if gl_val == "UK":
        gl_val = "GB"
    hl_val = hl or nearest["hl"]
    tz_val = tz or nearest.get("tz", "UTC")
    base_lang = hl_val.split("-")[0]
    ceid_val = nearest.get("ceid", f"{gl_val}:{base_lang}") if not gl and not hl else f"{gl_val}:{base_lang}"
    name = f"自定义坐标 {lat:.4f},{lon:.4f}" + (f"（默认参数参考 {nearest['code']}）" if borrowed else "")
    return {
        "code": f"CUSTOM-{lat:.4f},{lon:.4f}",
        "country": gl_val,
        "city": "Custom",
        "name": name,
        "lat": lat,
        "lon": lon,
        "hl": hl_val,
        "gl": gl_val,
        "ceid": ceid_val,
        "tz": tz_val,
    }


def geo_code(region: dict) -> str:
    gl = region["gl"].upper()
    return "GB" if gl == "UK" else gl


def accept_language(region: dict) -> str:
    hl = region["hl"]
    base = hl.split("-")[0]
    if "-" in hl:
        if base.lower() == "en":
            return f"{hl},en;q=0.9"
        return f"{hl},{base};q=0.9,en-US;q=0.6,en;q=0.5"
    gl = geo_code(region)
    if base.lower() == "en":
        return f"en-{gl},en;q=0.9"
    return f"{hl}-{gl},{hl};q=0.9,en-US;q=0.6,en;q=0.5"


def ceid_for(region: dict) -> str:
    if region.get("ceid"):
        return region["ceid"]
    base = region["hl"].split("-")[0]
    return f"{geo_code(region)}:{base}"


class Logger:
    """Line logger with simple size-based file rotation."""

    def __init__(self, region_code: str, state_dir: Path | None = None):
        self.region_code = region_code
        self.state_dir = state_dir or get_state_dir()
        self.log_file = self.state_dir / "reanchor.log"

    def _rotate_if_needed(self) -> None:
        if not self.log_file.exists():
            return
        try:
            if self.log_file.stat().st_size < LOG_MAX_BYTES:
                return
            for i in range(LOG_BACKUPS - 1, 0, -1):
                src = self.state_dir / f"reanchor.log.{i}"
                dst = self.state_dir / f"reanchor.log.{i + 1}"
                if src.exists():
                    os.replace(src, dst)
            os.replace(self.log_file, self.state_dir / "reanchor.log.1")
        except OSError:
            pass

    def __call__(self, level: str, msg: str) -> None:
        line = f"[{datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC] [{level:<5}] [{self.region_code}] {msg}"
        try:
            print(line, flush=True)
        except BrokenPipeError:
            pass
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            self._rotate_if_needed()
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass


def _read_seed_keywords(country: str) -> list[str]:
    candidates = [
        SEED_DIR / f"kw_{country.upper()}.txt",
        SEED_DIR / "kw_US.txt",
    ]
    for path in candidates:
        if path.exists():
            words = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
            if words:
                return words
    return ["weather today", "local news", "coffee shops near me"]


def fetch_trending_keywords(region: dict, transport: Transport) -> list[str]:
    """Fetch local Google Trends RSS strictly via the bound transport."""
    url = f"https://trends.google.com/trending/rss?geo={geo_code(region)}"
    try:
        resp = transport.get(
            url,
            headers={"Accept-Language": accept_language(region)},
            allow_redirects=True,
        )
        if resp.status_code != 200 or not resp.text:
            return []
        root = ET.fromstring(resp.text.encode("utf-8"))
        words: list[str] = []
        for item in root.findall("./channel/item"):
            title = item.find("title")
            if title is not None and title.text and title.text.strip():
                words.append(title.text.strip())
        return words
    except Exception:
        return []


def load_keywords(
    region: dict,
    transport: Transport,
    log: Logger,
    state_dir: Path | None = None,
) -> tuple[list[str], str]:
    """Load keywords: 24h local Trends cache > live Google Trends RSS > local seed list."""
    sdir = state_dir or get_state_dir()
    sdir.mkdir(parents=True, exist_ok=True)
    country = geo_code(region)
    cache = sdir / f"kw_{country}.json"

    if cache.exists() and (time.time() - cache.stat().st_mtime) < 24 * 3600:
        try:
            words = json.loads(cache.read_text(encoding="utf-8"))
            if isinstance(words, list) and words:
                return words, "cache"
        except Exception:
            pass

    live = fetch_trending_keywords(region, transport)
    seed = _read_seed_keywords(country)
    if live:
        merged = list(dict.fromkeys(live + seed))[:100]
        try:
            tmp = cache.with_suffix(".tmp")
            tmp.write_text(json.dumps(merged, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, cache)
        except OSError:
            pass
        return merged, "trends-live"

    if seed:
        return seed, "seed"

    log("ERROR", "词库为空（热搜拉取失败且无可用种子词库）")
    return [], "none"
