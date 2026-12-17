"""Per-persona, domain-scoped persistent cookie jar.

Unlike a flat dict shared across all personas and all hosts (which would leak
Google cookies to Apple/Microsoft probes and teleport the same cookie across
Windows/Android/iOS), this jar scopes every cookie to its domain/path/secure
attribute and stores each persona's jar in its own file.
"""

from __future__ import annotations

import email.utils
import hashlib
import http.cookies
import json
import os
import time
import urllib.parse
from pathlib import Path


def _normalize_domain(domain: str) -> str:
    return domain.strip().lower().lstrip(".")


def _domain_matches(host: str, cookie_domain: str, host_only: bool) -> bool:
    host = host.lower().rstrip(".")
    cd = _normalize_domain(cookie_domain)
    if not cd:
        return False
    if host_only:
        return host == cd
    return host == cd or host.endswith("." + cd)


def _path_matches(req_path: str, cookie_path: str) -> bool:
    if not req_path:
        req_path = "/"
    if not cookie_path:
        cookie_path = "/"
    if req_path == cookie_path:
        return True
    if req_path.startswith(cookie_path):
        return cookie_path.endswith("/") or req_path[len(cookie_path)] == "/"
    return False


class DomainCookieJar:
    """JSON-serializable, domain- and path-scoped cookie jar for one persona."""

    def __init__(self, path: Path | None = None):
        self.path = path
        # key: "domain|path|name" -> record dict
        self._entries: dict[str, dict] = {}
        if path and path.exists():
            self.load()

    @classmethod
    def for_persona(cls, state_dir: Path, ip: str, persona_name: str) -> DomainCookieJar:
        ip_hash = hashlib.sha256(ip.encode("utf-8")).hexdigest()[:12]
        safe_persona = "".join(c if c.isalnum() or c in "-_" else "_" for c in persona_name)
        return cls(state_dir / f"cookies_{ip_hash}_{safe_persona}.json")

    def load(self) -> None:
        if not self.path or not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._entries = {
                    k: v for k, v in raw.items()
                    if isinstance(v, dict) and "name" in v and "domain" in v and "value" in v
                }
            self.prune_expired()
        except Exception:
            self._entries = {}

    def save(self) -> None:
        if not self.path:
            return
        self.prune_expired()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._entries, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def prune_expired(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        expired = [
            k for k, v in self._entries.items()
            if v.get("expires") is not None and v["expires"] <= now
        ]
        for k in expired:
            self._entries.pop(k, None)

    def __len__(self) -> int:
        self.prune_expired()
        return len(self._entries)

    def for_url(self, url: str, now: float | None = None) -> dict[str, str]:
        """Return matching cookies for `url`, never leaking cookies across domains."""
        now = time.time() if now is None else now
        self.prune_expired(now)
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower()
        req_path = parsed.path or "/"
        is_https = parsed.scheme.lower() == "https"
        if not host:
            return {}

        matched: list[tuple[int, str, str]] = []
        for entry in self._entries.values():
            if entry.get("secure") and not is_https:
                continue
            if not _domain_matches(host, entry["domain"], bool(entry.get("host_only", False))):
                continue
            cpath = entry.get("path") or "/"
            if not _path_matches(req_path, cpath):
                continue
            matched.append((len(cpath), entry["name"], entry["value"]))

        # Longer path takes precedence
        matched.sort(key=lambda item: item[0])
        return {name: value for _, name, value in matched}

    def set_cookie(
        self,
        *,
        name: str,
        value: str,
        domain: str,
        path: str = "/",
        host_only: bool = False,
        secure: bool = False,
        expires: float | None = None,
    ) -> None:
        norm_domain = _normalize_domain(domain)
        if not name or not norm_domain:
            return
        key = f"{norm_domain}|{path or '/'}|{name}"
        if expires is not None and expires <= time.time():
            self._entries.pop(key, None)
            return
        self._entries[key] = {
            "name": name,
            "value": value,
            "domain": norm_domain,
            "path": path or "/",
            "host_only": host_only,
            "secure": secure,
            "expires": expires,
        }

    def update_from_response(
        self,
        url: str,
        set_cookie_headers: list[str] | None = None,
        fallback_cookies: dict[str, str] | None = None,
    ) -> int:
        """Ingest Set-Cookie headers (preferred) or host-scoped fallback cookies."""
        parsed = urllib.parse.urlsplit(url)
        req_host = (parsed.hostname or "").lower()
        if not req_host:
            return 0

        added = 0
        now = time.time()
        if set_cookie_headers:
            for header_val in set_cookie_headers:
                sc = http.cookies.SimpleCookie()
                try:
                    sc.load(header_val)
                except http.cookies.CookieError:
                    continue
                for name, morsel in sc.items():
                    raw_dom = (morsel["domain"] or "").strip()
                    if raw_dom:
                        dom = _normalize_domain(raw_dom)
                        # Reject supercookie/cross-site injection
                        if not _domain_matches(req_host, dom, host_only=False):
                            continue
                        host_only = False
                    else:
                        dom = req_host
                        host_only = True

                    cpath = morsel["path"] or "/"
                    secure = bool(morsel["secure"])
                    expires: float | None = None
                    if morsel["max-age"]:
                        try:
                            expires = now + int(morsel["max-age"])
                        except ValueError:
                            pass
                    elif morsel["expires"]:
                        try:
                            dt = email.utils.parsedate_to_datetime(morsel["expires"])
                            if dt is not None:
                                expires = dt.timestamp()
                        except Exception:
                            pass

                    self.set_cookie(
                        name=name,
                        value=morsel.value,
                        domain=dom,
                        path=cpath,
                        host_only=host_only,
                        secure=secure,
                        expires=expires,
                    )
                    added += 1

        if added == 0 and fallback_cookies:
            # Fallback when transport only exposes flattened cookie dict:
            # scope strictly to the current host (host_only=True) so it never leaks.
            for name, value in fallback_cookies.items():
                if not value:
                    continue
                self.set_cookie(
                    name=name,
                    value=str(value),
                    domain=req_host,
                    path="/",
                    host_only=True,
                    secure=(parsed.scheme.lower() == "https"),
                )
                added += 1

        return added
