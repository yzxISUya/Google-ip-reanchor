"""HTTP transport built on curl_cffi with strict IPv4/IPv6 & interface isolation."""

from __future__ import annotations

import ipaddress
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .config import DEFAULT_TIMEOUT

try:
    from curl_cffi import requests as cffi_requests
    from curl_cffi.const import CurlIpResolve, CurlOpt

    HAVE_CFFI = True
except ImportError:
    cffi_requests = None
    CurlIpResolve = None
    CurlOpt = None
    HAVE_CFFI = False


class ConfigError(ValueError):
    """Raised when IP family / interface binding configuration is unsafe or invalid."""


@dataclass
class Response:
    status_code: int
    url: str
    headers: dict[str, str]
    text: str
    set_cookie_headers: list[str] = field(default_factory=list)
    cookies: dict[str, str] = field(default_factory=dict)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_network_binding(interface: str | None, ip_version: str | None) -> None:
    """Fail fast if --bind and --ip-version contradict each other or cannot be enforced."""
    if ip_version is not None and ip_version not in ("4", "6"):
        raise ConfigError(f"无效的 --ip-version: {ip_version}（仅支持 4 或 6）")

    if interface:
        try:
            addr = ipaddress.ip_address(interface)
        except ValueError:
            # Interface name such as "eth0" is valid; cannot statically check IP family.
            addr = None
        if addr is not None and ip_version is not None:
            if str(addr.version) != ip_version:
                raise ConfigError(
                    f"--bind {interface} 是 IPv{addr.version}，但指定了 --ip-version {ip_version}；"
                    "为防止串流污染另一协议栈，已中止执行。"
                )

    if (ip_version is not None or interface is not None) and not HAVE_CFFI:
        raise ConfigError(
            "已指定 --ip-version 或 --bind，但未安装 curl_cffi。"
            "标准库 urllib 无法强制绑定协议族/网卡，为避免误走默认 IPv4，拒绝降级运行！请先安装 curl_cffi。"
        )


def _ipresolve_opts(ip_version: str | None) -> dict | None:
    if not HAVE_CFFI or not ip_version:
        return None
    if ip_version == "4":
        return {CurlOpt.IPRESOLVE: CurlIpResolve.V4}
    if ip_version == "6":
        return {CurlOpt.IPRESOLVE: CurlIpResolve.V6}
    return None


def _extract_set_cookies(raw_headers) -> list[str]:
    """Extract all Set-Cookie header values from curl_cffi / urllib headers."""
    if raw_headers is None:
        return []
    if hasattr(raw_headers, "get_list"):
        try:
            return list(raw_headers.get_list("set-cookie"))
        except Exception:
            pass
    if hasattr(raw_headers, "get_all"):
        try:
            return list(raw_headers.get_all("Set-Cookie") or [])
        except Exception:
            pass
    if hasattr(raw_headers, "multi_items"):
        try:
            return [v for k, v in raw_headers.multi_items() if k.lower() == "set-cookie"]
        except Exception:
            pass
    vals = []
    try:
        for k, v in dict(raw_headers).items():
            if k.lower() == "set-cookie" and v:
                vals.append(v)
    except Exception:
        pass
    return vals


def is_captcha_or_rate_limited(resp: Response) -> bool:
    """Detect Google /sorry CAPTCHA or HTTP 429/503 rate-limit signals."""
    if resp.status_code == 429:
        return True
    loc = (resp.headers.get("location") or resp.headers.get("Location") or "").lower()
    final_url = (resp.url or "").lower()
    if "/sorry/" in loc or "/sorry/" in final_url:
        return True
    if resp.status_code in (403, 503):
        snippet = (resp.text or "")[:6000].lower()
        if "unusual traffic" in snippet or "g-recaptcha" in snippet or "/sorry/index" in snippet:
            return True
    return False


class Transport:
    """Browser-impersonated HTTP client with automatic impersonate version fallback."""

    def __init__(
        self,
        impersonate_candidates: tuple[str, ...] | str = ("chrome136", "chrome131", "chrome"),
        interface: str | None = None,
        ip_version: str | None = None,
        timeout: int = DEFAULT_TIMEOUT,
        allow_fallback_urllib: bool = False,
    ):
        if isinstance(impersonate_candidates, str):
            impersonate_candidates = (impersonate_candidates,)
        self.impersonate_candidates = impersonate_candidates
        self.active_impersonate: str = impersonate_candidates[0]
        self.interface = interface
        self.ip_version = ip_version
        self.timeout = timeout
        if not allow_fallback_urllib:
            validate_network_binding(interface, ip_version)

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        allow_redirects: bool = True,
    ) -> Response:
        headers = dict(headers or {})
        if HAVE_CFFI:
            last_err: Exception | None = None
            tried = [self.active_impersonate] + [
                c for c in self.impersonate_candidates if c != self.active_impersonate
            ]
            for imp in tried:
                kw = {
                    "headers": headers,
                    "cookies": cookies or {},
                    "allow_redirects": allow_redirects,
                    "timeout": self.timeout,
                    "impersonate": imp,
                }
                if self.interface:
                    kw["interface"] = self.interface
                opts = _ipresolve_opts(self.ip_version)
                if opts:
                    kw["curl_options"] = opts
                try:
                    r = cffi_requests.get(url, **kw)
                    self.active_impersonate = imp
                    set_cookies = _extract_set_cookies(r.headers)
                    cdict: dict[str, str] = {}
                    try:
                        cdict = dict(r.cookies.get_dict())
                    except Exception:
                        pass
                    return Response(
                        status_code=int(r.status_code),
                        url=str(getattr(r, "url", url)),
                        headers=dict(r.headers),
                        text=r.text or "",
                        set_cookie_headers=set_cookies,
                        cookies=cdict,
                    )
                except Exception as exc:
                    msg = str(exc).lower()
                    # Only fall back to next candidate when the impersonate name itself is unsupported.
                    if "impersonate" in msg or "not supported" in msg or "unknown browser" in msg:
                        last_err = exc
                        continue
                    raise
            if last_err is not None:
                raise last_err

        # Unbound stdlib fallback (only reached if neither --ip-version nor --bind was set)
        req = urllib.request.Request(url, headers=headers)
        if cookies:
            req.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
        opener = urllib.request.build_opener(
            urllib.request.HTTPRedirectHandler() if allow_redirects else _NoRedirect()
        )
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                return Response(
                    status_code=int(resp.status),
                    url=str(resp.geturl()),
                    headers=dict(resp.headers),
                    text=resp.read().decode("utf-8", "replace"),
                    set_cookie_headers=_extract_set_cookies(resp.headers),
                )
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace") if e.fp else ""
            return Response(
                status_code=int(e.code),
                url=str(e.geturl() or url),
                headers=dict(e.headers or {}),
                text=body,
                set_cookie_headers=_extract_set_cookies(e.headers),
            )


def _parse_ip_from_cf_trace(text: str) -> str | None:
    for line in text.splitlines():
        if line.startswith("ip="):
            return line.split("=", 1)[1].strip()
    return None


def detect_public_ip(
    interface: str | None = None,
    ip_version: str | None = None,
    transport: Transport | None = None,
) -> str:
    """Detect and validate public egress IP across multiple fallback endpoints.

    Validates HTTP 200, valid IP syntax, and strict IPv4/IPv6 version match.
    """
    t = transport or Transport(("chrome136", "chrome131", "chrome"), interface, ip_version, timeout=10)
    endpoints = (
        ("https://www.cloudflare.com/cdn-cgi/trace", _parse_ip_from_cf_trace),
        ("https://api64.ipify.org", lambda s: s.strip()),
        ("https://api.ip.sb/ip", lambda s: s.strip()),
    )
    for url, parser in endpoints:
        try:
            resp = t.get(url, allow_redirects=True)
            if resp.status_code != 200:
                continue
            raw_ip = parser(resp.text)
            if not raw_ip:
                continue
            addr = ipaddress.ip_address(raw_ip)
            if ip_version is not None and str(addr.version) != ip_version:
                continue
            return str(addr)
        except Exception:
            continue
    return "unknown"
