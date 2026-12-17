"""Command-line interface for google-ip-reanchor."""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from datetime import datetime, timezone

from . import __version__
from .config import Logger, build_custom_region, get_state_dir, load_regions
from .dashboard import create_server
from .personas import PROBE_PERSONA
from .probe import run_probe
from .scheduler import (
    DEFAULT_PROBE_INTERVAL_HOURS,
    MAINTAIN_LIGHT_ACTIONS,
    CaptchaCircuitBreaker,
    decide_maintain,
    load_probe_history,
    ok_streak,
    process_lock,
    should_run_probe,
    should_skip_quiet_hours,
)
from .session import run_session
from .transport import ConfigError, HAVE_CFFI, Transport, detect_public_ip, validate_network_binding


def _add_network_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--ip-version",
        choices=["4", "6"],
        default=None,
        help="强制出口协议族（4=仅 IPv4，6=仅 IPv6）；未指定则跟随系统默认",
    )
    p.add_argument("--ipv4", dest="ip_version", action="store_const", const="4", help="同 --ip-version 4")
    p.add_argument("--ipv6", dest="ip_version", action="store_const", const="6", help="同 --ip-version 6")
    p.add_argument("--bind", default=None, help="强制绑定源 IP 或网卡名（如 2607:9d00:... 或 eth0）")


def _add_region_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--region", default=None, help="内置区域代码，如 US-LosAngeles（可用 regions 查看）")
    p.add_argument("--lat", type=float, default=None, help="自定义纬度（须与 --lon 成对）")
    p.add_argument("--lon", type=float, default=None, help="自定义经度（须与 --lat 成对）")
    p.add_argument("--gl", default=None, help="自定义目标国家码，如 US / JP（默认自动参考最近城市）")
    p.add_argument("--hl", default=None, help="自定义语言，如 en-US / ja（默认自动参考最近城市）")
    p.add_argument("--tz", default=None, help="自定义 IANA 时区，如 America/Los_Angeles")


def _resolve_region(args: argparse.Namespace, regions: dict[str, dict]) -> dict:
    if (args.lat is None) != (args.lon is None):
        raise SystemExit("错误：--lat 与 --lon 必须成对提供。")
    if args.lat is not None:
        try:
            return build_custom_region(args.lat, args.lon, args.gl, args.hl, args.tz, regions)
        except ValueError as exc:
            raise SystemExit(f"错误：{exc}")
    if args.region:
        region = regions.get(args.region)
        if not region:
            raise SystemExit(f"错误：未知区域 {args.region}，请先执行 `python3 reanchor.py regions` 查看。")
        return region
    raise SystemExit("错误：请指定 --region（如 US-LosAngeles）或 --lat/--lon。")


def _cmd_regions(regions: dict[str, dict]) -> int:
    print(f"{'CODE':<18} {'NAME':<18} {'COORDS':<22} {'HL/GL':<12} {'TIMEZONE'}")
    print("-" * 88)
    for r in regions.values():
        coords = f"{r['lat']:.4f},{r['lon']:.4f}"
        hlgl = f"{r['hl']}/{r['gl']}"
        print(f"{r['code']:<18} {r['name']:<18} {coords:<22} {hlgl:<12} {r.get('tz', 'UTC')}")
    return 0


def _cmd_fingerprint(args: argparse.Namespace) -> int:
    validate_network_binding(args.bind, args.ip_version)
    ip = detect_public_ip(interface=args.bind, ip_version=args.ip_version)
    fam = f"（强制 IPv{args.ip_version}）" if args.ip_version else ""
    print(f"出口 IP: {ip}{fam}")
    if not HAVE_CFFI:
        print("提示：未安装 curl_cffi，无法执行 TLS JA3/JA4 指纹自检。")
        return 1

    targets = (
        ("chrome", ("chrome136", "chrome131", "chrome")),
        ("firefox", ("firefox135", "firefox133", "firefox")),
        ("safari_ios", ("safari184_ios", "safari180_ios", "safari_ios")),
    )
    for label, candidates in targets:
        try:
            t = Transport(candidates, interface=args.bind, ip_version=args.ip_version, timeout=12)
            resp = t.get("https://tls.browserleaks.com/json", allow_redirects=True)
            data = json.loads(resp.text)
            ua = str(data.get("user_agent") or "")[:72]
            print(f"  [{label:<10} -> {t.active_impersonate}] JA4={data.get('ja4')} JA3={data.get('ja3_hash')}")
            print(f"    UA={ua}")
        except Exception as exc:
            print(f"  [{label:<10}] 自检失败: {type(exc).__name__}: {exc}")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    sdir = get_state_dir()
    recs = load_probe_history(region_code=args.region, ip_version=args.ip_version, state_dir=sdir)
    if not recs:
        print(f"暂无探针历史记录（目录: {sdir}）。")
        return 0

    latest = recs[-1]
    reg_code = args.region or latest.get("region", "")
    ipv = args.ip_version or latest.get("ip_version", "any")
    ipv_arg = None if ipv == "any" else ipv
    streak_cnt, streak_start = ok_streak(reg_code, ipv_arg, sdir)

    cb = CaptchaCircuitBreaker(sdir)
    in_cd, rem, strikes = cb.check(reg_code, ipv_arg)

    print(f"状态目录   : {sdir}")
    print(f"筛选范围   : region={reg_code}  ip_version={ipv}  总记录数={len(recs)}")
    if streak_cnt > 0 and streak_start is not None:
        days = (datetime.now(timezone.utc) - streak_start).total_seconds() / 86400.0
        print(f"连续 OK    : {streak_cnt} 次（持续 {days:.2f} 天）")
    else:
        print("连续 OK    : 0 次（尚未进入保养期）")
    if in_cd:
        print(f"CAPTCHA 冷却: 生效中（剩余 {rem / 3600:.2f} 小时，累计触发 {strikes} 次）")
    else:
        print("CAPTCHA 冷却: 无")

    limit = max(1, args.limit)
    print(f"\n最近 {min(limit, len(recs))} 条探针记录:")
    for r in recs[-limit:]:
        ts = str(r.get("ts", ""))[:19].replace("T", " ")
        vc = r.get("verdict_code") or str(r.get("verdict", "")).split("（", 1)[0]
        print(
            f"  {ts}Z | {r.get('egress_ip') or '-':<28} | {vc:<15} | "
            f"Jump={r.get('jump') or '-'} Terms={r.get('terms') or '-'} "
            f"YT={r.get('yt_premium') or '-'}/{r.get('yt_music') or '-'} "
            f"NLM={r.get('notebooklm') or '-'} Gem={r.get('gemini_country') or '-'}(tz={r.get('gemini_tz')})"
        )
    return 0


def _cmd_probe(args: argparse.Namespace, regions: dict[str, dict]) -> int:
    region = _resolve_region(args, regions)
    validate_network_binding(args.bind, args.ip_version)
    log = Logger(region["code"])
    t = Transport(PROBE_PERSONA.impersonate_candidates, interface=args.bind, ip_version=args.ip_version)
    egress_ip = detect_public_ip(interface=args.bind, ip_version=args.ip_version, transport=t)
    log("INFO", f"开始五路探针 | 出口 IP: {egress_ip} | 协议族: {args.ip_version or 'any'}")
    rec = run_probe(region, t, log, ip_version=args.ip_version, egress_ip=egress_ip, delay_range=(1.0, 2.5))
    return 0 if rec["verdict_code"] == "OK" else 0


def _cmd_run(args: argparse.Namespace, regions: dict[str, dict]) -> int:
    region = _resolve_region(args, regions)
    validate_network_binding(args.bind, args.ip_version)
    log = Logger(region["code"])
    sdir = get_state_dir()
    is_interactive = sys.stdout.isatty()

    with process_lock(region["code"], args.ip_version, state_dir=sdir) as acquired:
        if not acquired:
            log("INFO", "已有同区域/协议族实例正在运行，本轮跳过（避免 cron 重叠）。")
            return 0

        cb = CaptchaCircuitBreaker(sdir)
        if not args.dry_run and not args.ignore_cooldown:
            in_cd, rem, strikes = cb.check(region["code"], args.ip_version)
            if in_cd:
                log("INFO", f"处于 CAPTCHA 退避冷却期（第 {strikes} 次触发，剩余 {rem / 3600:.2f}h），跳过本轮。")
                return 0

        disable_maintain = bool(args.no_maintain or args.dry_run or args.actions > 0 or is_interactive)
        maintain_mode = decide_maintain(
            region,
            args.ip_version,
            disabled=disable_maintain,
            log=log,
            state_dir=sdir,
        )
        if maintain_mode == "skip":
            return 0

        actions = args.actions
        if maintain_mode == "light" and actions == 0:
            actions = MAINTAIN_LIGHT_ACTIONS

        if not args.no_quiet_hours and not args.dry_run and not args.fast and not is_interactive:
            skip_night, local_hour = should_skip_quiet_hours(region)
            if skip_night:
                log("INFO", f"目标城市当地时间 {local_hour:02d}:xx（夜间作息休眠），按居民节律跳过本轮。")
                return 0

        if not is_interactive and not args.fast and not args.dry_run:
            jitter = random.randint(0, 180)
            log("INFO", f"后台定时唤醒，随机错峰等待 {jitter}s")
            time.sleep(jitter)

        res = run_session(
            region=region,
            interface=args.bind,
            ip_version=args.ip_version,
            actions=actions,
            dry_run=args.dry_run,
            fast=args.fast,
            log=log,
            state_dir=sdir,
        )

        if res.captcha_hit:
            strikes, hours = cb.record_captcha(region["code"], args.ip_version)
            log("WARN", f"已触发 CAPTCHA 熔断：第 {strikes} 次，进入 {hours} 小时冷却期。")
            return 0

        if res.ok and not args.no_probe and not args.dry_run:
            interval_h = (
                0.0
                if (args.fast and args.probe_interval_hours is None)
                else (
                    DEFAULT_PROBE_INTERVAL_HOURS
                    if args.probe_interval_hours is None
                    else args.probe_interval_hours
                )
            )
            due, hours_val = should_run_probe(
                region["code"],
                args.ip_version,
                interval_h,
                state_dir=sdir,
            )
            if not due:
                log(
                    "INFO",
                    f"距上次五路探针未满 {interval_h:g}h（还剩 {hours_val:.1f}h），本轮仅完成养护、跳过探针。",
                )
            else:
                probe_t = Transport(
                    PROBE_PERSONA.impersonate_candidates,
                    interface=args.bind,
                    ip_version=args.ip_version,
                )
                rec = run_probe(
                    region,
                    probe_t,
                    log,
                    ip_version=args.ip_version,
                    egress_ip=res.egress_ip,
                    state_dir=sdir,
                    delay_range=(0.0, 0.0) if args.fast else (2.0, 5.0),
                )
                if rec["verdict_code"] == "CAPTCHA_BACKOFF":
                    strikes, hours = cb.record_captcha(region["code"], args.ip_version)
                    log("WARN", f"探针检测到 CAPTCHA/429：第 {strikes} 次，进入 {hours} 小时冷却期。")
                else:
                    cb.record_clean(region["code"], args.ip_version)
        return 0


def _cmd_web(args: argparse.Namespace) -> int:
    srv = create_server(
        host=args.host,
        port=args.port,
        state_dir=get_state_dir(),
        mask=not args.no_mask_ip,
        allow_non_loopback=args.allow_non_loopback,
    )
    print(
        f"Geo Probe 只读看板已启动: http://{args.host}:{args.port}/ "
        f"(状态目录: {get_state_dir()}, IP脱敏={'否' if args.no_mask_ip else '是'})",
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="reanchor.py",
        description=f"google-ip-reanchor v{__version__} — Google 送中 IP 隔离养护与五路探针工具",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("regions", help="列出内置 VPS 城市与区域代码")

    p_fp = sub.add_parser("fingerprint", help="核实出口 IP 与 curl_cffi TLS 指纹")
    _add_network_args(p_fp)

    p_st = sub.add_parser("status", help="查看探针历史趋势、连续 OK 天数与冷却状态")
    p_st.add_argument("--region", default=None, help="按区域代码筛选")
    p_st.add_argument("--ip-version", choices=["4", "6"], default=None, help="按协议族筛选")
    p_st.add_argument("--ipv4", dest="ip_version", action="store_const", const="4")
    p_st.add_argument("--ipv6", dest="ip_version", action="store_const", const="6")
    p_st.add_argument("--limit", type=int, default=15, help="显示最近 N 条探针记录（默认 15）")

    p_probe = sub.add_parser("probe", help="仅运行五路 Google 地区探针")
    _add_network_args(p_probe)
    _add_region_args(p_probe)

    p_run = sub.add_parser("run", help="运行一轮隔离养护并执行五路探针")
    _add_network_args(p_run)
    _add_region_args(p_run)
    p_run.add_argument("--actions", type=int, default=0, help="手动指定本轮动作数（默认随机 5-8）")
    p_run.add_argument("--dry-run", action="store_true", help="仅打印计划动作，不发实际业务请求")
    p_run.add_argument("--fast", action="store_true", help="调试模式：动作间隔缩至 1-3 秒且跳过错峰休眠")
    p_run.add_argument("--no-probe", action="store_true", help="本轮结束后跳过五路探针")
    p_run.add_argument(
        "--probe-interval-hours",
        type=float,
        default=None,
        help=f"五路探针最小间隔小时数（默认 {DEFAULT_PROBE_INTERVAL_HOURS:g}h，0 表示每轮必测；--fast 默认立即测）",
    )
    p_run.add_argument("--no-maintain", action="store_true", help="禁用连续 OK 满 3 天后的自动降频")
    p_run.add_argument("--no-quiet-hours", action="store_true", help="禁用目标城市夜间作息降频")
    p_run.add_argument("--ignore-cooldown", action="store_true", help="强制忽略 CAPTCHA 冷却期（慎用）")

    p_web = sub.add_parser("web", help="启动仅监听回环地址的只读前端趋势看板")
    p_web.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1，禁止直接公网暴露）")
    p_web.add_argument("--port", type=int, default=25775, help="监听端口（默认 25775）")
    p_web.add_argument("--no-mask-ip", action="store_true", help="在前端显示完整 IP（默认自动脱敏）")
    p_web.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="允许绑定非回环地址（仅在确认外层有强制认证时使用）",
    )

    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    regions = load_regions()

    try:
        if args.cmd == "regions":
            return _cmd_regions(regions)
        if args.cmd == "fingerprint":
            return _cmd_fingerprint(args)
        if args.cmd == "status":
            return _cmd_status(args)
        if args.cmd == "probe":
            return _cmd_probe(args, regions)
        if args.cmd == "run":
            return _cmd_run(args, regions)
        if args.cmd == "web":
            return _cmd_web(args)
    except ConfigError as exc:
        print(f"配置安全校验未通过：{exc}", file=sys.stderr)
        return 2
    return 0
