"""Unit tests for google-ip-reanchor (runs with Python stdlib, no network needed)."""

from __future__ import annotations

import json
import random
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from google_ip_reanchor.config import Logger, build_custom_region, load_regions
from google_ip_reanchor.cookies import DomainCookieJar
from google_ip_reanchor.dashboard import build_dashboard_payload, create_server, mask_ip, validate_listen_host
from google_ip_reanchor.personas import home_for_ip, persona_pool_for_ip
from google_ip_reanchor.probe import (
    evaluate_verdict,
    parse_gemini,
    parse_google_jump,
    parse_google_terms,
    parse_notebooklm,
    parse_youtube_page,
    run_probe,
)
from google_ip_reanchor.scheduler import (
    CaptchaCircuitBreaker,
    decide_maintain,
    process_lock,
    should_run_probe,
    should_skip_quiet_hours,
)
from google_ip_reanchor.session import run_session
from google_ip_reanchor.transport import (
    ConfigError,
    Response,
    detect_public_ip,
    validate_network_binding,
)


class TestProbeParsers(unittest.TestCase):
    def test_google_jump_detects_hkredirect_as_cn(self):
        resp = Response(
            status_code=302,
            url="https://www.google.com/",
            headers={
                "Location": (
                    "https://www.google.com.hk/url?sa=p&hl=zh-CN&pref=hkredirect&pval=yes"
                    "&q=https://www.google.com.hk/"
                )
            },
            text="",
        )
        self.assertEqual(parse_google_jump(resp), "CN")

    def test_google_jump_clean_us_and_jp_and_captcha(self):
        us_resp = Response(status_code=200, url="https://www.google.com/", headers={}, text="ok")
        self.assertEqual(parse_google_jump(us_resp), "US")

        jp_resp = Response(
            status_code=302,
            url="https://www.google.com/",
            headers={"Location": "https://www.google.co.jp/?gws_rd=ssl"},
            text="",
        )
        self.assertEqual(parse_google_jump(jp_resp), "JP")

        cap_resp = Response(
            status_code=302,
            url="https://www.google.com/",
            headers={"Location": "https://www.google.com/sorry/index?continue=https://www.google.com/"},
            text="",
        )
        self.assertEqual(parse_google_jump(cap_resp), "CAPTCHA")

    def test_google_terms_country(self):
        # Exact HTML structure served by policies.google.com/terms
        cn = Response(
            status_code=200,
            url="https://policies.google.com/terms",
            headers={},
            text='<p><a role="button">Country version:</a> China</p><h2>What’s covered</h2>',
        )
        us = Response(
            status_code=200,
            url="https://policies.google.com/terms",
            headers={},
            text='<p><a role="button">Country version:</a> United States</p><h2>What’s covered</h2>',
        )
        self.assertEqual(parse_google_terms(cn), "CN")
        self.assertEqual(parse_google_terms(us), "US")

    def test_youtube_unavailable_does_not_false_positive_us(self):
        # Real symptom observed on CN-flagged IPv6: page has INNERTUBE_CONTEXT_GL:"US"
        # alongside "YouTube Premium is not available in your country"
        blocked_no_cn_str = Response(
            status_code=200,
            url="https://www.youtube.com/premium",
            headers={},
            text='{"INNERTUBE_CONTEXT_GL":"US"} YouTube Premium is not available in your country',
        )
        self.assertEqual(parse_youtube_page(blocked_no_cn_str), "UNAVAILABLE")

        blocked_cn_str = Response(
            status_code=200,
            url="https://www.youtube.com/premium",
            headers={},
            text='{"INNERTUBE_CONTEXT_GL":"US"} https://www.google.cn/ YouTube Premium is not available in your country',
        )
        self.assertEqual(parse_youtube_page(blocked_cn_str), "CN")

        music_blocked = Response(
            status_code=200,
            url="https://music.youtube.com/",
            headers={},
            text="YouTube Music is not available in your area",
        )
        self.assertEqual(parse_youtube_page(music_blocked), "UNAVAILABLE")

        clean_us = Response(
            status_code=200,
            url="https://www.youtube.com/premium",
            headers={},
            text='{"INNERTUBE_CONTEXT_GL":"US"} Individual $15.99/mo',
        )
        self.assertEqual(parse_youtube_page(clean_us), "US")

    def test_notebooklm_and_gemini_parsers(self):
        nlm_bad = Response(
            status_code=200,
            url="https://notebook.google/?location=unsupported",
            headers={},
            text="<title>Gemini Notebook</title>",
        )
        nlm_ok = Response(
            status_code=200,
            url="https://notebook.google.com/",
            headers={},
            text="<title>Gemini Notebook</title>",
        )
        self.assertEqual(parse_notebooklm(nlm_bad), "UNSUPPORTED")
        self.assertEqual(parse_notebooklm(nlm_ok), "OK")

        gem_cn = Response(
            status_code=200,
            url="https://gemini.google.com/app",
            headers={},
            text='window.WIZ_global_data = {"nGHF0e":false,"rtQCxc":-480,"vXmutd":"%.@.\\"ZZ\\",\\"ZZ\\",\\"abc\\"]"};',
        )
        gem_us = Response(
            status_code=200,
            url="https://gemini.google.com/app",
            headers={},
            text='window.WIZ_global_data = {"nGHF0e":true,"rtQCxc":300,"vXmutd":"%.@.\\"US\\",\\"ZZ\\",\\"xyz\\"]"};',
        )
        self.assertEqual(parse_gemini(gem_cn), {"country": "ZZ", "tz_offset": -480, "eligible": False})
        self.assertEqual(parse_gemini(gem_us), {"country": "US", "tz_offset": 300, "eligible": True})

    def test_verdict_strict_consensus(self):
        # CN locked
        code, _ = evaluate_verdict(
            target="US",
            jump="CN",
            terms="CN",
            yt_premium="CN",
            yt_music="UNAVAILABLE",
            notebooklm="UNSUPPORTED",
            gemini={"country": "ZZ", "tz_offset": -480, "eligible": False},
        )
        self.assertEqual(code, "CN_LOCKED")

        # Partial recovery must NOT prematurely report OK
        code, _ = evaluate_verdict(
            target="US",
            jump="US",
            terms="US",
            yt_premium="US",
            yt_music="UNAVAILABLE",
            notebooklm="UNSUPPORTED",
            gemini={"country": "ZZ", "tz_offset": 300, "eligible": False},
        )
        self.assertEqual(code, "PARTIAL")

        # Full consensus US OK
        code, _ = evaluate_verdict(
            target="US",
            jump="US",
            terms="US",
            yt_premium="US",
            yt_music="US",
            notebooklm="OK",
            gemini={"country": "US", "tz_offset": 300, "eligible": True},
        )
        self.assertEqual(code, "OK")

        # CAPTCHA takes top priority
        code, _ = evaluate_verdict(
            target="US",
            jump="CAPTCHA",
            terms="US",
            yt_premium="US",
            yt_music="US",
            notebooklm="OK",
            gemini={"country": "US", "tz_offset": 300, "eligible": True},
        )
        self.assertEqual(code, "CAPTCHA_BACKOFF")


class TestCookieIsolation(unittest.TestCase):
    def test_domain_scoping_prevents_cross_site_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            jar = DomainCookieJar.for_persona(Path(tmp), "2607:9d00::1", "win-chrome")
            jar.update_from_response(
                "https://www.google.com/",
                set_cookie_headers=[
                    "NID=secret_nid; Path=/; Domain=.google.com; Secure; HttpOnly",
                    "HOSTONLY=1; Path=/search; Secure",
                ],
            )
            # Matches google subdomains over HTTPS
            self.assertEqual(jar.for_url("https://news.google.com/home"), {"NID": "secret_nid"})
            self.assertEqual(
                jar.for_url("https://www.google.com/search?q=coffee"),
                {"NID": "secret_nid", "HOSTONLY": "1"},
            )
            # Never leaks to Apple / Microsoft / YouTube or plain HTTP (Secure flag)
            self.assertEqual(jar.for_url("https://captive.apple.com/hotspot-detect.html"), {})
            self.assertEqual(jar.for_url("https://www.msftconnecttest.com/connecttest.txt"), {})
            self.assertEqual(jar.for_url("http://www.google.com/"), {})

            # Persistence + separate file per persona
            jar.save()
            jar_reload = DomainCookieJar.for_persona(Path(tmp), "2607:9d00::1", "win-chrome")
            jar_other = DomainCookieJar.for_persona(Path(tmp), "2607:9d00::1", "iphone-safari")
            self.assertEqual(jar_reload.for_url("https://www.google.com/"), {"NID": "secret_nid"})
            self.assertEqual(jar_other.for_url("https://www.google.com/"), {})


class TestSafetyAndScheduling(unittest.TestCase):
    def test_bind_vs_ip_version_mismatch_fails_fast(self):
        with mock.patch("google_ip_reanchor.transport.HAVE_CFFI", True):
            with self.assertRaises(ConfigError):
                validate_network_binding("104.223.127.114", "6")
            with self.assertRaises(ConfigError):
                validate_network_binding("2607:9d00:2000:291::5556:5c6d", "4")
            # Matching IPv6 should pass
            validate_network_binding("2607:9d00:2000:291::5556:5c6d", "6")

    def test_missing_cffi_with_ip_version_refuses_to_run(self):
        with mock.patch("google_ip_reanchor.transport.HAVE_CFFI", False):
            with self.assertRaises(ConfigError):
                validate_network_binding(None, "6")

    def test_captcha_circuit_breaker_backoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            cb = CaptchaCircuitBreaker(Path(tmp))
            t0 = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
            self.assertEqual(cb.check("US-LosAngeles", "6", t0), (False, 0.0, 0))

            s1, h1 = cb.record_captcha("US-LosAngeles", "6", t0)
            self.assertEqual((s1, h1), (1, 6))
            in_cd, rem, strikes = cb.check("US-LosAngeles", "6", t0 + timedelta(hours=2))
            self.assertTrue(in_cd)
            self.assertAlmostEqual(rem, 4 * 3600, delta=1)
            self.assertEqual(strikes, 1)

            s2, h2 = cb.record_captcha("US-LosAngeles", "6", t0 + timedelta(hours=7))
            self.assertEqual((s2, h2), (2, 12))
            s3, h3 = cb.record_captcha("US-LosAngeles", "6", t0 + timedelta(hours=20))
            self.assertEqual((s3, h3), (3, 24))

            cb.record_clean("US-LosAngeles", "6")
            self.assertEqual(cb.check("US-LosAngeles", "6", t0 + timedelta(hours=21)), (False, 0.0, 0))

    def test_maintenance_auto_degrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp)
            region = load_regions()["US-LosAngeles"]
            log = Logger("US-LosAngeles", state_dir=sdir)
            now = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)

            # Seed 7 strict OK records spanning 3.5 days
            hist = sdir / "probe_history.jsonl"
            lines = []
            for i in range(7):
                ts = (now - timedelta(hours=84 - i * 12)).isoformat()
                lines.append(
                    json.dumps(
                        {"ts": ts, "region": "US-LosAngeles", "ip_version": "6", "verdict_code": "OK"}
                    )
                )
            hist.write_text("\n".join(lines) + "\n", encoding="utf-8")

            self.assertEqual(decide_maintain(region, "6", disabled=False, log=log, state_dir=sdir, now=now), "full")
            self.assertEqual(
                decide_maintain(region, "6", disabled=False, log=log, state_dir=sdir, now=now + timedelta(hours=2)),
                "skip",
            )
            self.assertEqual(
                decide_maintain(region, "6", disabled=False, log=log, state_dir=sdir, now=now + timedelta(hours=7)),
                "light",
            )

            # A single CN_LOCKED record immediately resets maintenance back to full treatment (None)
            with open(hist, "a", encoding="utf-8") as f:
                f.write(
                    json.dumps(
                        {
                            "ts": (now + timedelta(hours=8)).isoformat(),
                            "region": "US-LosAngeles",
                            "ip_version": "6",
                            "verdict_code": "CN_LOCKED",
                        }
                    )
                    + "\n"
                )
            self.assertIsNone(
                decide_maintain(region, "6", disabled=False, log=log, state_dir=sdir, now=now + timedelta(hours=9))
            )

    def test_process_lock_blocks_reentry(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp)
            with process_lock("US-LosAngeles", "6", state_dir=sdir) as ok1:
                self.assertTrue(ok1)
                with process_lock("US-LosAngeles", "6", state_dir=sdir) as ok2:
                    self.assertFalse(ok2)

    def test_quiet_hours_skips_in_night_window(self):
        region = load_regions()["US-LosAngeles"]
        # 2026-12-17 11:00 UTC == 03:00 PST in Los Angeles (inside 01:00..06:00)
        night_utc = datetime(2026, 12, 17, 11, 0, tzinfo=timezone.utc)
        skip, hour = should_skip_quiet_hours(region, now=night_utc, rng=random.Random(1))
        if hour is not None:  # tzdata available
            self.assertEqual(hour, 3)
            self.assertTrue(skip)

    def test_personas_and_home_stability_and_custom_region(self):
        regions = load_regions()
        self.assertIn("US-LosAngeles", regions)
        la = regions["US-LosAngeles"]
        self.assertEqual(persona_pool_for_ip("2607:9d00::1"), persona_pool_for_ip("2607:9d00::1"))
        self.assertEqual(home_for_ip("2607:9d00::1", la), home_for_ip("2607:9d00::1", la))

        custom = build_custom_region(34.05, -118.24, None, None, None, regions)
        self.assertEqual(custom["gl"], "US")
        self.assertEqual(custom["hl"], "en-US")

    def test_should_run_probe_decoupled_interval(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp)
            now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
            # No history -> always due
            due, _ = should_run_probe("US-LosAngeles", "6", 4.0, state_dir=sdir, now=now)
            self.assertTrue(due)

            # Last probe 1.5h ago -> not due, ~2.5h remaining
            (sdir / "probe_history.jsonl").write_text(
                json.dumps(
                    {
                        "ts": (now - timedelta(hours=1.5)).isoformat(),
                        "region": "US-LosAngeles",
                        "ip_version": "6",
                        "verdict_code": "CN_LOCKED",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            due, rem = should_run_probe("US-LosAngeles", "6", 4.0, state_dir=sdir, now=now)
            self.assertFalse(due)
            self.assertAlmostEqual(rem, 2.5, delta=0.05)

            # Interval 0 -> always due
            due0, _ = should_run_probe("US-LosAngeles", "6", 0.0, state_dir=sdir, now=now)
            self.assertTrue(due0)

            # 4.2h later -> due again
            due2, elapsed = should_run_probe("US-LosAngeles", "6", 4.0, state_dir=sdir, now=now + timedelta(hours=2.7))
            self.assertTrue(due2)
            self.assertGreaterEqual(elapsed, 4.0)


class _FakeTransport:
    def __init__(self, responses):
        self._responses = responses
        self.calls = []

    def get(self, url, headers=None, cookies=None, allow_redirects=True):
        self.calls.append((url, dict(headers or {}), dict(cookies or {})))
        for prefix, resp in self._responses:
            if url.startswith(prefix):
                return resp
        return Response(status_code=200, url=url, headers={}, text="ok")


class TestSessionFlow(unittest.TestCase):
    def test_detect_public_ip_enforces_ip_version(self):
        fake = _FakeTransport(
            [
                ("https://www.cloudflare.com/cdn-cgi/trace", Response(200, "", {}, "ip=104.223.127.114\n")),
                ("https://api64.ipify.org", Response(200, "", {}, "2607:9d00:2000:291::5556:5c6d")),
            ]
        )
        # Asking for IPv6 skips IPv4 from CF trace and validates IPv6 from ipify
        self.assertEqual(detect_public_ip(ip_version="6", transport=fake), "2607:9d00:2000:291::5556:5c6d")

    def test_session_aborts_immediately_on_captcha(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp)
            region = load_regions()["US-LosAngeles"]
            log = Logger("US-LosAngeles", state_dir=sdir)
            fake = _FakeTransport(
                [
                    (
                        "https://www.cloudflare.com/cdn-cgi/trace",
                        Response(200, "", {}, "ip=2607:9d00:2000:291::5556:5c6d\n"),
                    ),
                    ("https://trends.google.com/", Response(200, "", {}, "<rss><channel></channel></rss>")),
                    ("https://", Response(429, "https://www.google.com/sorry/index", {}, "unusual traffic")),
                ]
            )
            res = run_session(
                region=region,
                interface=None,
                ip_version="6",
                actions=5,
                dry_run=False,
                fast=True,
                log=log,
                state_dir=sdir,
                transport_factory=lambda _c: fake,
            )
            self.assertFalse(res.ok)
            self.assertTrue(res.captcha_hit)
            self.assertEqual(res.actions_executed, 1)

    def test_run_probe_aborts_immediately_on_first_captcha(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp)
            region = load_regions()["US-LosAngeles"]
            log = Logger("US-LosAngeles", state_dir=sdir)
            fake = _FakeTransport(
                [
                    (
                        "https://www.google.com/",
                        Response(429, "https://www.google.com/sorry/index", {}, "unusual traffic"),
                    ),
                ]
            )
            rec = run_probe(
                region,
                fake,
                log,
                ip_version="6",
                egress_ip="2607:9d00::1",
                state_dir=sdir,
                delay_range=(0.0, 0.0),
            )
            self.assertEqual(rec["verdict_code"], "CAPTCHA_BACKOFF")
            # Stopped right after the 1st probe URL instead of sending all 6
            self.assertEqual(len(fake.calls), 1)


class TestReadOnlyDashboard(unittest.TestCase):
    def test_mask_ip_v4_and_v6(self):
        self.assertEqual(mask_ip("104.223.127.114"), "104.223.*.114")
        self.assertEqual(mask_ip("2607:9d00:2000:0291::5556:5c6d"), "2607:9d00:…:5c6d")
        self.assertEqual(mask_ip("unknown"), "-")

    def test_non_loopback_host_rejected_by_default(self):
        validate_listen_host("127.0.0.1")
        validate_listen_host("::1")
        validate_listen_host("localhost")
        with self.assertRaises(ConfigError):
            validate_listen_host("0.0.0.0")
        validate_listen_host("0.0.0.0", allow_non_loopback=True)

    def test_payload_aggregation_and_http_read_only_enforcement(self):
        import threading
        import urllib.error
        import urllib.request

        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp)
            # Plant a cookie file that must NEVER appear in API output
            (sdir / "cookies_deadbeef_win-chrome.json").write_text('{"secret":"SUPER_SECRET_NID"}', encoding="utf-8")
            now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
            recs = [
                {
                    "ts": (now - timedelta(days=1, hours=2)).isoformat(),
                    "region": "US-LosAngeles",
                    "target": "US",
                    "ip_version": "6",
                    "egress_ip": "2607:9d00:2000:291::5556:5c6d",
                    "jump": "CN",
                    "terms": "CN",
                    "yt_premium": "CN",
                    "yt_music": "UNAVAILABLE",
                    "notebooklm": "UNSUPPORTED",
                    "gemini_country": "ZZ",
                    "gemini_tz": -480,
                    "gemini_eligible": False,
                    "verdict_code": "CN_LOCKED",
                },
                {
                    "ts": (now - timedelta(minutes=15)).isoformat(),
                    "region": "US-LosAngeles",
                    "target": "US",
                    "ip_version": "6",
                    "egress_ip": "2607:9d00:2000:291::5556:5c6d",
                    "jump": "US",
                    "terms": "US",
                    "yt_premium": "US",
                    "yt_music": "US",
                    "notebooklm": "OK",
                    "gemini_country": "US",
                    "gemini_tz": 300,
                    "gemini_eligible": True,
                    "verdict_code": "OK",
                },
            ]
            (sdir / "probe_history.jsonl").write_text(
                "\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8"
            )

            payload = build_dashboard_payload(state_dir=sdir, now=now)
            self.assertEqual(payload["summary"]["latest"]["ip"], "2607:9d00:…:5c6d")
            self.assertEqual(payload["summary"]["latest"]["verdict_code"], "OK")
            self.assertEqual(len(payload["daily_series"]), 2)
            self.assertNotIn("SUPER_SECRET_NID", json.dumps(payload))

            # Start ephemeral localhost server and verify GET + security headers + POST rejection
            srv = create_server(host="127.0.0.1", port=0, state_dir=sdir, mask=True)
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("X-Frame-Options"), "DENY")
                    self.assertIn("Geo Probe Monitor", r.read().decode("utf-8"))

                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    raw = r.read().decode("utf-8")
                    self.assertNotIn("SUPER_SECRET_NID", raw)
                    self.assertNotIn("5556:5c6d", raw)
                    data = json.loads(raw)
                    self.assertEqual(data["summary"]["stats"]["total"], 2)

                req_post = urllib.request.Request(f"http://127.0.0.1:{port}/api/status", method="POST", data=b"{}")
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_post, timeout=5)
                self.assertEqual(ctx.exception.code, 405)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
