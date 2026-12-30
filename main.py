#!/usr/bin/env python3
"""wxwatch - 微信 4.x (macOS / Windows / Linux) 消息解析与文件变化监听工具

用法（macOS / Windows 无需 sudo；Linux 提密钥需 sudo）：
  .venv/bin/python main.py extract-keys        # 一次性：从进程内存自动提取密钥
  .venv/bin/python main.py gui                 # 启动现代 PySide6 图形界面（三端统一）
  .venv/bin/python main.py decrypt             # 全量解密所有数据库到 decrypted/
  .venv/bin/python main.py schema-dump         # 导出各库表结构（调试用）
  .venv/bin/python main.py parse               # 一次性全量解析到 output/
  .venv/bin/python main.py watch               # 常驻监听文件变化，增量解析
  .venv/bin/python main.py daemon start        # 独立后台守护挂载（无需保持主界面运行）
  .venv/bin/python main.py daemon status|stop  # 查看状态或优雅停止后台守护
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from wxwatch.dataroot import runtime_data_dir

PROJECT = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) \
    else Path(__file__).resolve().parent
DATA_DIR = runtime_data_dir(PROJECT)
KEYS_FILE = DATA_DIR / "keys.json"
MIRROR_DIR = DATA_DIR / "mirror"
OUTPUT_DIR = DATA_DIR / "output"
DECRYPTED_DIR = DATA_DIR / "decrypted"
DAEMON_DIR = DATA_DIR / "daemon"


def find_db_storage() -> Path:
    from wxwatch.dataroot import locate_db_storage

    found = locate_db_storage()
    if found is None:
        sys.exit("[ERR] 未找到微信 4.x 的 db_storage。"
                 "已检查微信配置的保存目录、文档目录、用户目录和 macOS 容器目录。"
                 "请确认微信已登录，或用 --db-storage 指定。")
    return found


def _keyscan_module():
    """按平台返回密钥扫描模块（各模块在其他平台上均可安全 import）。"""
    if sys.platform == "win32":
        from wxwatch import keyscan_win
        return keyscan_win
    if sys.platform == "darwin":
        from wxwatch import keyscan_mac
        return keyscan_mac
    from wxwatch import keyscan
    return keyscan


def load_keys() -> dict:
    if not KEYS_FILE.exists() and sys.platform == "darwin":
        try:
            from wxwatch.dataroot import locate_db_storage
            from wxwatch.keyscan_mac import import_legacy_keys_mac

            ds = locate_db_storage()
            if ds is not None:
                import_legacy_keys_mac(ds, KEYS_FILE)
        except Exception:
            pass
    if not KEYS_FILE.exists():
        hint = (
            ".venv/bin/python main.py extract-keys"
            if sys.platform == "darwin"
            else "sudo .venv/bin/python main.py extract-keys"
        )
        sys.exit(f"[ERR] 缺少 keys.json。先运行: {hint}")
    return json.loads(KEYS_FILE.read_text(encoding="utf-8"))


def make_decryptor(keys: dict):
    from wxwatch.decryptor import Decryptor

    dec = Decryptor(find_db_storage(), keys, MIRROR_DIR)
    # 验证密钥仍然有效（微信重启后密钥会变化）
    probe = next((r for r in keys if r.startswith("message/message_")), None) \
        or next(iter(keys), None)
    if probe and not dec.sanity_check(probe):
        sys.exit(f"[ERR] 密钥验证失败（{probe}）。微信可能已重启，"
                 "请重新运行: sudo .venv/bin/python main.py extract-keys")
    return dec


def cmd_extract_keys(args):
    if sys.platform == "win32":
        import ctypes

        if not ctypes.windll.shell32.IsUserAnAdmin():
            sys.exit("[ERR] 读取进程内存需要管理员权限。\n"
                     "      请右键「以管理员身份运行」命令提示符/PowerShell 后重试：\n"
                     "      .venv\\Scripts\\python.exe main.py extract-keys")
        from wxwatch.keyscan_win import extract_keys_win

        db_storage = Path(args.db_storage) if getattr(args, "db_storage", None) else find_db_storage()
        extract_keys_win(db_storage, KEYS_FILE)
        return
    if sys.platform == "darwin":
        from wxwatch.keyscan_mac import extract_keys_mac

        db_storage = Path(args.db_storage) if getattr(args, "db_storage", None) else find_db_storage()
        try:
            extract_keys_mac(db_storage, KEYS_FILE)
        except (PermissionError, RuntimeError) as exc:
            sys.exit(f"[ERR] {exc}")
        from wxwatch.imagekey import _chown_user
        _chown_user(KEYS_FILE)
        return
    from wxwatch.keyscan import extract_keys

    if os.geteuid() != 0:
        sys.exit("[ERR] 读取进程内存需要 root，请用 sudo 运行：\n"
                 "      sudo .venv/bin/python main.py extract-keys")
    db_storage = Path(args.db_storage) if getattr(args, "db_storage", None) else find_db_storage()
    extract_keys(db_storage, KEYS_FILE)
    from wxwatch.imagekey import _chown_user
    _chown_user(KEYS_FILE)  # sudo 运行时还给真实用户，GUI（普通用户）才能读


def cmd_decrypt(_args):
    dec = make_decryptor(load_keys())
    print(f"[*] 解密全部数据库到 {DECRYPTED_DIR}/")
    dec.export_all(DECRYPTED_DIR)


def cmd_schema_dump(_args):
    dec = make_decryptor(load_keys())
    from wxwatch.parser import Parser

    dump = Parser(dec, find_db_storage().parent).schema_dump()
    out = OUTPUT_DIR / "schema.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(dump, ensure_ascii=False, indent=2, default=str),
                   encoding="utf-8")
    print(f"[*] 表结构已写入 {out}")
    for rel, tables in dump.items():
        if isinstance(tables, dict) and "error" not in tables:
            print(f"  {rel}: {len(tables)} 张表")


def cmd_parse(_args):
    from wxwatch.parser import Parser
    from wxwatch.watcher import MessageWatcher

    dec = make_decryptor(load_keys())
    parser = Parser(dec, find_db_storage().parent)
    w = MessageWatcher(dec, parser, OUTPUT_DIR, verbose=False)
    n = w.parse_once()
    w.refresh_conversations()
    print(f"[*] 完成，共 {n} 条消息，输出在 {OUTPUT_DIR}/")


def cmd_watch(_args):
    from wxwatch.parser import Parser
    from wxwatch.watcher import MessageWatcher

    dec = make_decryptor(load_keys())
    parser = Parser(dec, find_db_storage().parent)
    MessageWatcher(dec, parser, OUTPUT_DIR).start()


def cmd_gui(_args):
    from wxwatch.gui.app import run

    run()


def cmd_daemon(args):
    from wxwatch.daemon import (
        DaemonError,
        WxWatchDaemon,
        get_daemon_status,
        start_daemon_background,
        stop_daemon,
    )

    daemon_dir = Path(args.daemon_dir).resolve() if getattr(args, "daemon_dir", None) else DAEMON_DIR
    action = args.action

    if action == "status":
        st = get_daemon_status(daemon_dir)
        if getattr(args, "json", False):
            print(json.dumps(st, ensure_ascii=False, indent=2))
            return
        if st["running"]:
            print(f"[*] 后台守护运行中: pid={st['pid']}  状态={st['state']}")
            print(f"    账号目录: {st.get('account') or '-'}")
            print(f"    锁定消息表: {st['locked_tables']} 张")
            print(f"    本次捕获: {st['captured_session']} 条（累计入库 {st['captured_total']} 条，拦截撤回 {st['revoked_total']} 条）")
            print(f"    实时数据库: {st['db_path']}")
            print(f"    撤回备份目录: {st['revoked_media_dir']}")
            print(f"    守护日志: {st['log_path']}")
        else:
            note = "（检测到上次异常退出残留记录）" if st.get("stale") else ""
            print(f"[*] 后台守护未运行{note}")
            if st.get("last_error"):
                print(f"    最近错误: {st['last_error']}")
        return

    if action == "revokes":
        import time
        from wxwatch.daemon import DaemonPaths, DaemonStore

        paths = DaemonPaths.from_dir(daemon_dir)
        items = []
        if paths.db_path.is_file():
            with DaemonStore(paths.db_path) as store:
                items = store.query_revoked(
                    talker=getattr(args, "talker", None),
                    keyword=getattr(args, "keyword", None),
                    limit=int(getattr(args, "limit", 50) or 50),
                )
        if getattr(args, "json", False):
            print(json.dumps(items, ensure_ascii=False, indent=2))
            return
        if not items:
            print("[i] 当前暂无已拦截的撤回消息记录")
            return
        print(f"[*] 共 {len(items)} 条已拦截撤回消息（备份目录: {paths.revoked_media_dir}）：")
        for idx, m in enumerate(items, 1):
            rts = m.get("_revoked_at")
            rt_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(rts)) if rts else "-"
            chat = m.get("talker_name") or m.get("talker") or "?"
            who = m.get("sender_name") or m.get("sender") or "?"
            body = m.get("content") or m.get("title") or (m.get("file") or {}).get("name") or (m.get("media_files") or [""])[0]
            print(f"  {idx}. [{rt_str}] {chat} | {who} ({m.get('type')}): {body}  <-- {m.get('_revoke_tip') or '撤回'}")
        return

    if action == "stop":
        stopped = stop_daemon(daemon_dir)
        if stopped:
            print("[*] 后台守护已优雅停止")
        else:
            print("[i] 后台守护当前未在运行")
        return

    if action == "start":
        db_storage = Path(args.db_storage).resolve() if getattr(args, "db_storage", None) else None
        try:
            st = start_daemon_background(
                daemon_dir,
                db_storage=db_storage,
                include_history=bool(getattr(args, "include_history", False)),
                reset_cursors=bool(getattr(args, "reset_cursors", False)),
            )
        except DaemonError as exc:
            sys.exit(f"[ERR] {exc}")
        print(f"[*] 后台守护已独立挂载: pid={st['pid']}（已锁定 {st['locked_tables']} 张会话表）")
        print(f"    实时库: {st['db_path']}")
        print(f"    日志:   {st['log_path']}")
        return

    if action == "run":
        db_storage = Path(args.db_storage).resolve() if getattr(args, "db_storage", None) else find_db_storage()
        keys = load_keys()
        daemon = WxWatchDaemon(
            db_storage,
            keys,
            daemon_dir,
            skip_history=not bool(getattr(args, "include_history", False)),
            reset_cursors=bool(getattr(args, "reset_cursors", False)),
            verbose=True,
        )
        try:
            daemon.run()
        except DaemonError as exc:
            sys.exit(f"[ERR] {exc}")
        return


def cmd_extract_image_key(_args):
    """提取 V2 图片密钥：全平台优先从本机 kvcomm 离线推导（免提权、无需看图），未命中再回落内存扫描。"""
    from wxwatch.imagekey import ensure_image_key_offline, extract_image_key

    ds = find_db_storage()
    derived = ensure_image_key_offline(ds.parent, log=print)
    if derived:
        return
    if sys.platform in ("win32", "darwin"):
        sys.exit("[ERR] 未能从本机微信配置（kvcomm / cdncomm）离线推导出图片密钥（可能尚未收到 V2 图片或缺少相关配置缓存）。")
    if os.geteuid() != 0:
        sys.exit("[ERR] 离线推导未命中；回落进程内存扫描需要 root：\n"
                 "      sudo .venv/bin/python main.py extract-image-key\n"
                 "      注意：先在微信里点开一张图片，再立即运行本命令")
    extract_image_key(ds)


def cmd_watch_image_key(_args):
    """图片密钥自动抓取守护：监听 ImageUtils 缓存目录，微信一旦解码新图立即扫内存。"""
    if sys.platform != "linux":
        sys.exit("[ERR] watch-image-key 仅支持 Linux（macOS / Windows 已支持从本机配置离线推导图片密钥）")
    if os.geteuid() != 0:
        sys.exit("[ERR] 需要 root：sudo .venv/bin/python main.py watch-image-key")
    from wxwatch.imagekey import watch_and_extract

    watch_and_extract(find_db_storage())


def cmd_collect_media(args):
    from wxwatch.decryptor import Decryptor
    from wxwatch.mediacollect import MediaCollector
    from wxwatch.parser import Parser

    ds = find_db_storage()
    dec = Decryptor(ds, load_keys(), MIRROR_DIR)
    parser = Parser(dec, ds.parent)
    from wxwatch.imagedat import load_image_keys
    from wxwatch.imagekey import CONFIG_FILE, ensure_image_key_offline

    image_key, xor_key = load_image_keys(CONFIG_FILE)
    if not image_key:
        if ensure_image_key_offline(ds.parent, log=print):
            image_key, xor_key = load_image_keys(CONFIG_FILE)
    if not image_key:
        print("[i] 无 V2 图片密钥（extract-image-key），V2 图片将保留 .dat 原样")
    mc = MediaCollector(ds.parent, parser, image_key=image_key, xor_key=xor_key, copy=args.copy)
    print("[*] 构建会话/媒体映射…")
    mc.build_maps(OUTPUT_DIR / "messages.jsonl")
    print(f"    已知会话 {len(mc._names)} 个，媒体映射 {len(mc._media_map)} 条")
    print(f"[*] 收集到 {args.out} …")
    stats = mc.collect(args.out)
    for kind, s in stats.items():
        print(f"  {kind}: 共 {sum(s.values())} 个  明细 {s}")
    print("[*] 完成")


def _parse_date_bound(s: str | None, *, end_of_day: bool = False) -> int | None:
    if not s:
        return None
    from datetime import datetime

    dt = datetime.strptime(s.strip(), "%Y-%m-%d")
    if end_of_day:
        dt = dt.replace(hour=23, minute=59, second=59)
    return int(dt.timestamp())


def cmd_export_moments(args):
    from wxwatch.decryptor import Decryptor
    from wxwatch.imagedat import load_image_keys
    from wxwatch.imagekey import CONFIG_FILE, ensure_image_key_offline
    from wxwatch.parser import Parser
    from wxwatch.sns import SnsParser, export_moments_to_dir

    ds = find_db_storage()
    dec = Decryptor(ds, load_keys(), MIRROR_DIR)
    parser = Parser(dec, ds.parent)
    sp = SnsParser(dec, parser, ds.parent)
    if not sp.available():
        sys.exit("[ERR] 当前账号未找到已提取密钥的 sns/sns.db，请先确认已在微信浏览过朋友圈并执行 extract-keys")

    try:
        start_ts = _parse_date_bound(args.start, end_of_day=False)
        end_ts = _parse_date_bound(args.end, end_of_day=True)
    except ValueError:
        sys.exit("[ERR] 日期格式应为 YYYY-MM-DD，例如 2026-12-01")

    raw_users: list[str] = []
    for u in args.user or []:
        raw_users.extend(part.strip() for part in u.split(",") if part.strip())

    resolved_users: list[str] = []
    user_labels: list[str] = []
    if raw_users:
        authors = sp.authors()
        by_u = {a["username"]: a for a in authors}
        for query in raw_users:
            if query in by_u:
                resolved_users.append(query)
                user_labels.append(by_u[query]["display_name"])
                continue
            q_low = query.casefold()
            hits = [
                a for a in authors
                if q_low in str(a["display_name"]).casefold() or q_low in str(a["username"]).casefold()
            ]
            if not hits:
                resolved_users.append(query)
                user_labels.append(query)
            else:
                for h in hits:
                    if h["username"] not in resolved_users:
                        resolved_users.append(h["username"])
                        user_labels.append(h["display_name"])

    time_label = f"{args.start or '最早'} ~ {args.end or '最新'}" if (args.start or args.end) else "全部时间"
    user_label = "、".join(user_labels[:6]) + (f" 等 {len(user_labels)} 人" if len(user_labels) > 6 else "") if user_labels else "全部好友"
    print(f"[*] 正在流式读取朋友圈（时间: {time_label}，用户: {user_label}）…")
    feeds = list(
        sp.iter_moments(
            usernames=resolved_users or None,
            start_ts=start_ts,
            end_ts=end_ts,
            keyword=args.keyword,
            limit=args.limit,
        )
    )
    img_key, xor_key = load_image_keys(CONFIG_FILE)
    if not img_key and not args.no_media:
        if ensure_image_key_offline(ds.parent):
            img_key, xor_key = load_image_keys(CONFIG_FILE)
    res = export_moments_to_dir(
        feeds,
        args.out,
        fmt=args.format,
        time_label=time_label,
        user_label=user_label,
        include_media=not args.no_media,
        allow_network=not getattr(args, "offline", False),
        cache_dir=OUTPUT_DIR / ".snscache",
        image_key=img_key,
        xor_key=xor_key,
        on_media_progress=lambda d, t: print(f"    媒体处理进度: {d}/{t}", end="\r" if d < t else "\n"),
    )
    print(
        f"[*] 导出完成：共 {res['feed_count']} 条朋友圈（本地媒体 {res['media_count']} 个） -> {res['out_file']}"
    )


def cmd_status(_args):
    """检查运行环境：微信进程 / 数据目录 / 密钥有效性（不读进程内存）。"""
    import contextlib
    import io

    print("[微信进程]")
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            pid = _keyscan_module().find_wechat_pid()
        print(f"  运行中, pid={pid}")
    except Exception as e:
        print(f"  未运行（{e}）")
    print("[数据目录]")
    try:
        ds = find_db_storage()
        n = len(list(ds.rglob("*.db")))
        print(f"  {ds}（{n} 个 .db）")
    except SystemExit:
        print("  未找到微信 4.x 的 db_storage")
        return
    print("[密钥]")
    if sys.platform == "darwin":
        from wxwatch.keyscan_mac import get_sip_status, import_legacy_keys_mac
        sip_off, sip_detail = get_sip_status()
        print(f"  SIP 状态: {'已关闭 ✅' if sip_off else ('开启 ⚠️（扫描内存前需关闭）' if sip_off is False else sip_detail)}")
        if not KEYS_FILE.exists():
            imported = import_legacy_keys_mac(ds, KEYS_FILE)
            if imported:
                print(f"  已自动迁移旧版密钥: {len(imported)} 个库 → {KEYS_FILE}")
    if not KEYS_FILE.exists():
        hint = (
            ".venv/bin/python main.py extract-keys"
            if sys.platform in ("darwin", "win32")
            else "sudo .venv/bin/python main.py extract-keys"
        )
        print(f"  keys.json 不存在 → 需要一次性提取: {hint}")
        return
    keys = json.loads(KEYS_FILE.read_text(encoding="utf-8"))
    print(f"  keys.json: {len(keys)} 个密钥")
    from wxwatch.decryptor import Decryptor

    dec = Decryptor(ds, keys, MIRROR_DIR)
    ok = bad = 0
    for rel in sorted(keys):
        if not (ds / rel).exists():
            continue
        if dec.sanity_check(rel):
            ok += 1
        else:
            bad += 1
    if bad == 0:
        print(f"  校验: {ok} 个库全部通过 ✅  可以直接 parse / watch / gui（纯磁盘，不读内存）")
    else:
        hint = (
            ".venv/bin/python main.py extract-keys"
            if sys.platform in ("darwin", "win32")
            else "sudo .venv/bin/python main.py extract-keys"
        )
        print(f"  校验: {ok} 通过 / {bad} 失败 ⚠️  密钥可能已变化，重新提取: {hint}")
    print("[后台守护]")
    from wxwatch.daemon import get_daemon_status

    dst = get_daemon_status(DAEMON_DIR)
    if dst["running"]:
        print(f"  运行中 ✅ pid={dst['pid']}，已锁定 {dst['locked_tables']} 张表，累计入库 {dst['captured_total']} 条，拦截撤回 {dst['revoked_total']} 条")
    else:
        print("  未运行（可执行 `main.py daemon start` 独立后台挂载）")


def main():
    # Windows 无控制台（console=False）打包模式下 sys.stdout / sys.stderr 可能为 None，
    # 兜底重定向到 os.devnull，避免 print()/flush() 抛 AttributeError；
    # GUI 通过 QProcess 管道拉起子进程时流有效，强制行缓冲与 UTF-8 容错。
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            if sys.platform == "win32":
                stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
            else:
                stream.reconfigure(line_buffering=True)
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_keys = sub.add_parser("extract-keys",
                            help="从微信进程内存自动提取密钥（macOS 弹窗授权 / Windows 管理员 / Linux sudo）")
    p_keys.add_argument("--db-storage", help="微信 db_storage 目录（默认自动检测）")
    for name in ("decrypt", "schema-dump", "parse", "watch", "status"):
        sub.add_parser(name)
    sub.add_parser("gui", help="启动图形界面")
    p_daemon = sub.add_parser("daemon", help="独立后台监听与防撤回守护（可脱离主界面运行）")
    p_daemon.add_argument("action", choices=("start", "stop", "status", "revokes", "run"),
                          help="start: 后台挂载 | stop: 停止 | status: 查看状态 | revokes: 查看已拦截撤回 | run: 前台守护运行")
    p_daemon.add_argument("--db-storage", help="微信 db_storage 目录（默认自动检测）")
    p_daemon.add_argument("--daemon-dir", help="守护进程状态与实时库存储目录")
    p_daemon.add_argument("--include-history", action="store_true",
                          help="首次启动时不跳过历史消息（默认跳过历史，仅监听启动后新消息）")
    p_daemon.add_argument("--reset-cursors", action="store_true",
                          help="重置守护游标后重新按当前最新位置锁定")
    p_daemon.add_argument("--talker", help="按会话 username 筛选（仅 revokes 有效）")
    p_daemon.add_argument("--keyword", help="按关键词筛选（仅 revokes 有效）")
    p_daemon.add_argument("--limit", type=int, default=50, help="显示条数上限（仅 revokes 有效）")
    p_daemon.add_argument("--json", action="store_true", help="以 JSON 输出结果（status / revokes 有效）")
    sub.add_parser("extract-image-key",
                   help="提取 V2 图片密钥（优先本机 kvcomm 离线推导，无需提权与看图）")
    sub.add_parser("watch-image-key",
                   help="图片密钥自动抓取守护（sudo；监听解码缓存自动触发）")
    p_col = sub.add_parser("collect-media",
                           help="收集历史图片/视频/文件，按会话分目录")
    p_col.add_argument("--out", required=True, type=Path, help="输出目录")
    p_col.add_argument("--copy", action="store_true", help="复制而非硬链接（默认）")
    p_sns = sub.add_parser("export-moments",
                           help="导出微信朋友圈（支持可选起止日期与指定好友）")
    p_sns.add_argument("--out", required=True, type=Path, help="导出目标目录")
    p_sns.add_argument("--format", choices=("html", "json", "txt"), default="html", help="导出格式（默认 html）")
    p_sns.add_argument("--start", help="起始日期 YYYY-MM-DD（含当日）")
    p_sns.add_argument("--end", help="结束日期 YYYY-MM-DD（含当日）")
    p_sns.add_argument("--user", action="append", help="指定好友 wxid 或备注/昵称（可多次传入或逗号分隔）")
    p_sns.add_argument("--keyword", help="按正文/标题/评论关键词过滤")
    p_sns.add_argument("--limit", type=int, help="最多导出条数（默认不限）")
    p_sns.add_argument("--no-media", action="store_true", help="不导出图片与视频媒体")
    p_sns.add_argument("--offline", action="store_true", help="仅使用本机已有缓存，不联网下载 CDN 图片/视频")
    # macOS Finder 双击 .app 会传入 -psn_* 参数，过滤掉避免 argparse 报错
    argv = [a for a in sys.argv[1:] if not a.startswith("-psn_")]
    if getattr(sys, "frozen", False) and not argv:
        argv = ["gui"]  # 双击打包程序（无参数）→ 直接启动 GUI，而不是打印用法退出
    args = ap.parse_args(argv)
    {
        "extract-keys": cmd_extract_keys,
        "decrypt": cmd_decrypt,
        "schema-dump": cmd_schema_dump,
        "parse": cmd_parse,
        "watch": cmd_watch,
        "gui": cmd_gui,
        "daemon": cmd_daemon,
        "status": cmd_status,
        "extract-image-key": cmd_extract_image_key,
        "watch-image-key": cmd_watch_image_key,
        "collect-media": cmd_collect_media,
        "export-moments": cmd_export_moments,
    }[args.cmd](args)


if __name__ == "__main__":
    main()
