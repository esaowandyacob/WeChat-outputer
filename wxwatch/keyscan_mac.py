"""macOS 版自动密钥提取：直接扫描微信进程内存（Mach VM），无需手动点开会话。

与 Windows 版（wxwatch/keyscan_win.py）、Linux 版（wxwatch/keyscan.py）保持一致接口：
- 产出统一格式的 ``keys.json``（{rel_posix: {"key", "salt"}}），供全新 PySide6 GUI、
  CLI（parse / watch / decrypt / collect-media）共用。
- 支持三种免折腾提权方式：
  1. 当前进程已是 root → 直接运行扫描器；
  2. 终端已缓存 sudo 凭证 → ``sudo -n`` 直接运行；
  3. GUI 无终端场景 → 弹出 macOS 原生管理员认证框（支持 Touch ID / Apple Watch / 密码），
     彻底消除无 TTY 下 ``sudo -A -v`` 无法缓存凭证的问题。
- 自动检测并兼容迁移旧版 ``wechat_cccryptor_keys.json`` 里仍然有效的密钥。
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Sequence

from wxwatch.dataroot import _default_home
from wxwatch.keyscan import collect_db_salts, match_keys_to_dbs, write_keys_file

MEM_KEY_LINE_RE = re.compile(r"^WXMEM\s+([0-9a-fA-F]{64})\s*$")
WECHAT_EXECUTABLE = Path("/Applications/WeChat.app/Contents/MacOS/WeChat")
# The scanner visits writable memory first and then read-only data as fallback.
# Keep a finite bound so an unexpected Mach VM map can never leave the GUI hung.
MEMORY_SCAN_TIMEOUT = 180.0


def _redact_hex64(text: str) -> str:
    return re.sub(r"[0-9a-fA-F]{64}", "***", text)


def get_sip_status() -> tuple[bool | None, str]:
    """检测 macOS SIP 状态：返回 (是否已关闭, 原始说明)。"""
    if sys.platform != "darwin":
        return None, "非 macOS 平台"
    try:
        completed = subprocess.run(
            ["csrutil", "status"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, "无法执行 csrutil status"
    text = (completed.stdout or completed.stderr or "").strip()
    lowered = text.lower()
    if "disabled" in lowered:
        return True, text
    if "enabled" in lowered:
        return False, text
    return None, text or "未知 SIP 状态"


def find_wechat_pids() -> list[int]:
    """枚举正在运行的 macOS 微信主进程 PID（主进程排在最前）。"""
    if sys.platform != "darwin":
        raise RuntimeError("wxwatch.keyscan_mac 仅支持在 macOS 上调用")
    try:
        listing = subprocess.check_output(
            ["ps", "-ax", "-o", "pid=,ppid=,command="],
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"枚举微信进程失败: {exc}") from exc

    entries: list[tuple[int, int, bool]] = []
    for raw_line in listing.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
        except ValueError:
            continue
        cmd = parts[2].strip()
        exe = cmd.split(" --", 1)[0].strip()
        is_exact = exe == str(WECHAT_EXECUTABLE) or exe.endswith("/WeChat.app/Contents/MacOS/WeChat")
        if is_exact:
            entries.append((pid, ppid, True))

    if not entries:
        raise RuntimeError("未找到运行中的微信进程，请先打开并登录 Mac 版微信 4.x。")
    pid_set = {pid for pid, _, _ in entries}
    # 父进程不在同名集合中的主进程排最前
    entries.sort(key=lambda item: (item[1] in pid_set, item[0]))
    return [pid for pid, _, _ in entries]


def find_wechat_pid() -> int:
    """返回微信主进程 PID；未运行时抛 RuntimeError。"""
    return find_wechat_pids()[0]


def _db_key_scanner_source() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS")) / "wxwatch" / "scan_dbkey_mac.c"
    return Path(__file__).resolve().parent / "scan_dbkey_mac.c"


def _prebuilt_scanner_binary() -> Path | None:
    """如果打包产物里已附带预编译扫描器则直接复用（免装 Xcode Command Line Tools）。"""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    for candidate in (base / "wxwatch" / "scan_dbkey_mac", base / "scan_dbkey_mac"):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def build_db_key_scanner(source: Path | None = None, binary: Path | None = None) -> Path:
    """编译并缓存 macOS 主动内存扫描器（优先复用打包内预编译二进制）。"""
    if source is None and binary is None:
        prebuilt = _prebuilt_scanner_binary()
        if prebuilt is not None:
            return prebuilt
    src = source if source is not None else _db_key_scanner_source()
    if not src.is_file():
        raise RuntimeError(f"未找到 macOS 内存扫描器源码：{src}")
    uid = os.getuid() if hasattr(os, "getuid") else 0
    out = binary if binary is not None else Path(tempfile.gettempdir()) / f"wxwatch_scan_dbkey_mac_{uid}"
    src_stat = src.stat()
    if out.is_file() and out.stat().st_mtime >= src_stat.st_mtime and os.access(out, os.X_OK):
        return out
    clang = shutil.which("clang")
    if not clang:
        raise RuntimeError(
            "未检测到 clang 编译器，无法编译内存扫描器。请在终端运行 xcode-select --install 安装命令行工具。"
        )
    completed = subprocess.run(
        [clang, "-O2", "-o", str(out), str(src)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        detail = _redact_hex64((completed.stderr or completed.stdout or "").strip())
        raise RuntimeError(detail or "无法编译 macOS 内存扫描器")
    with contextlib.suppress(OSError):
        os.chmod(out, 0o755)
    return out


def _sudo_cached() -> bool:
    try:
        res = subprocess.run(
            ["sudo", "-n", "true"],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _escape_applescript_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _run_streaming(cmd: Sequence[str], *, timeout: float, on_line: Callable[[str], None] | None) -> tuple[int, str, str]:
    """直接或通过 sudo -n 启动子进程，边读 stderr 进度边收 stdout。"""
    proc = subprocess.Popen(
        list(cmd),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    stdout_lines: list[str] = []
    stderr_lines: list[str] = []

    def _pump(stream, bucket: list[str], emit: bool) -> None:
        if stream is None:
            return
        for raw in stream:
            bucket.append(raw)
            if emit and on_line is not None:
                text = _redact_hex64(raw.rstrip())
                if text:
                    on_line(text)

    t_out = threading.Thread(target=_pump, args=(proc.stdout, stdout_lines, False), daemon=True)
    t_err = threading.Thread(target=_pump, args=(proc.stderr, stderr_lines, True), daemon=True)
    t_out.start()
    t_err.start()
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            proc.kill()
        t_out.join(timeout=2)
        t_err.join(timeout=2)
        raise RuntimeError("微信进程内存扫描超时") from None
    t_out.join(timeout=2)
    t_err.join(timeout=2)
    return rc, "".join(stdout_lines), "".join(stderr_lines)


def run_privileged_command(
    argv: Sequence[str],
    *,
    timeout: float = MEMORY_SCAN_TIMEOUT,
    on_line: Callable[[str], None] | None = None,
    prompt: str = "微信聊天记录工具需要管理员权限来读取微信进程内存。",
) -> tuple[int, str, str]:
    """在 macOS 上以管理员权限执行只读命令，返回 (returncode, stdout, stderr)。

    优先级：
    1. 当前已是 root → 直接执行（实时流式输出）；
    2. sudo -n 缓存有效 → sudo -n 执行（实时流式输出）；
    3. 无终端/无缓存 → macOS 原生 osascript 管理员认证弹窗（支持 Touch ID / 密码），
       通过私有 0700 临时目录捕获 stdout/stderr/exitcode 并实时跟踪进度日志。
    """
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return _run_streaming(argv, timeout=timeout, on_line=on_line)
    if _sudo_cached():
        return _run_streaming(["sudo", "-n", *argv], timeout=timeout, on_line=on_line)

    tmp_dir = Path(tempfile.mkdtemp(prefix="wxwatch_mac_priv_"))
    try:
        os.chmod(tmp_dir, 0o700)
        out_file = tmp_dir / "stdout.txt"
        err_file = tmp_dir / "stderr.txt"
        rc_file = tmp_dir / "rc.txt"
        # 预先由当前用户创建文件，确保 root 写入后当前用户始终可读
        for f in (out_file, err_file, rc_file):
            f.write_text("", encoding="utf-8")
            os.chmod(f, 0o600)

        quoted_cmd = " ".join(shlex.quote(str(a)) for a in argv)
        shell_script = (
            f"{quoted_cmd} > {shlex.quote(str(out_file))} 2> {shlex.quote(str(err_file))}; "
            f"rc=$?; printf '%s' \"$rc\" > {shlex.quote(str(rc_file))}; exit 0"
        )
        apple_script = (
            f'do shell script "{_escape_applescript_string(shell_script)}" '
            f'with prompt "{_escape_applescript_string(prompt)}" '
            f'with administrator privileges'
        )
        if on_line is not None:
            on_line("[*] 正在请求 macOS 管理员授权（支持 Touch ID 或输入开机密码）…")

        stop_tail = threading.Event()
        tail_pos = [0]

        def _tail_stderr() -> None:
            while not stop_tail.is_set():
                try:
                    data = err_file.read_text(encoding="utf-8", errors="replace")
                    if len(data) > tail_pos[0]:
                        chunk = data[tail_pos[0]:]
                        tail_pos[0] = len(data)
                        if on_line is not None:
                            for line in chunk.splitlines():
                                text = _redact_hex64(line.strip())
                                if text:
                                    on_line(text)
                except OSError:
                    pass
                stop_tail.wait(0.25)

        tail_thread = threading.Thread(target=_tail_stderr, daemon=True)
        tail_thread.start()
        try:
            completed = subprocess.run(
                ["/usr/bin/osascript", "-e", apple_script],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            stop_tail.set()
            tail_thread.join(timeout=1)
            raise RuntimeError("等待管理员授权或内存扫描超时") from None
        finally:
            stop_tail.set()
            tail_thread.join(timeout=1)

        if completed.returncode != 0:
            err_msg = (completed.stderr or completed.stdout or "").strip()
            if "-128" in err_msg or "canceled" in err_msg.lower() or "cancelled" in err_msg.lower():
                raise PermissionError("已取消管理员授权，无法读取微信进程内存。")
            raise PermissionError(_redact_hex64(err_msg) or "管理员授权失败")

        stdout_text = out_file.read_text(encoding="utf-8", errors="replace")
        stderr_text = err_file.read_text(encoding="utf-8", errors="replace")
        if on_line is not None and len(stderr_text) > tail_pos[0]:
            for line in stderr_text[tail_pos[0]:].splitlines():
                text = _redact_hex64(line.strip())
                if text:
                    on_line(text)
        rc_raw = rc_file.read_text(encoding="utf-8", errors="replace").strip()
        try:
            rc = int(rc_raw)
        except ValueError:
            rc = completed.returncode
        return rc, stdout_text, stderr_text
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def legacy_mac_key_path(home: Path | None = None) -> Path:
    """旧版 macOS Tkinter 工具保存的密钥文件路径。"""
    base = home if home is not None else _default_home()
    return base / "Library" / "Application Support" / "WeChatExport" / "wechat_cccryptor_keys.json"


def _load_seed_key_bytes(out_file: Path | None = None, legacy_path: Path | None = None) -> set[bytes]:
    """从现有的 keys.json 和旧版 wechat_cccryptor_keys.json 读取候选 32B 密钥（尚未校验）。"""
    seeds: set[bytes] = set()
    if out_file is not None and out_file.is_file():
        try:
            data = json.loads(out_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for item in data.values():
                    if isinstance(item, dict) and isinstance(item.get("key"), str):
                        hx = item["key"].strip()
                        if len(hx) == 64:
                            seeds.add(bytes.fromhex(hx))
        except (OSError, ValueError, TypeError):
            pass
    lp = legacy_path if legacy_path is not None else legacy_mac_key_path()
    if lp.is_file():
        try:
            data = json.loads(lp.read_text(encoding="utf-8"))
            items = data.get("keys", []) if isinstance(data, dict) else []
            for item in items:
                if isinstance(item, dict) and isinstance(item.get("hex"), str):
                    hx = item["hex"].strip()
                    if len(hx) == 64:
                        seeds.add(bytes.fromhex(hx))
        except (OSError, ValueError, TypeError):
            pass
    return seeds


def import_legacy_keys_mac(
    db_storage: Path,
    out_file: Path | None = None,
    *,
    legacy_path: Path | None = None,
) -> dict[str, dict]:
    """校验旧版 wechat_cccryptor_keys.json 里对当前 db_storage 仍有效的密钥，
    转换成统一的 keys.json 格式；传入 out_file 且存在有效密钥时自动落盘。"""
    if not db_storage.is_dir():
        return {}
    seeds = _load_seed_key_bytes(out_file=out_file, legacy_path=legacy_path)
    if not seeds:
        return {}
    db_salts = collect_db_salts(db_storage)
    if not db_salts:
        return {}
    keys = match_keys_to_dbs({}, db_salts, db_storage, seeds, require_any=False)
    if keys and out_file is not None:
        write_keys_file(keys, out_file)
    return keys


def sync_keys_to_legacy_mac(keys: dict[str, dict], legacy_path: Path | None = None) -> None:
    """把验证通过的密钥反向同步到旧版 wechat_cccryptor_keys.json，保持双入口互通。"""
    if not keys:
        return
    try:
        from cccryptor_probe import save_validated_key
    except Exception:
        return
    target = legacy_path if legacy_path is not None else legacy_mac_key_path()
    by_hex: dict[str, list[str]] = {}
    for rel, info in keys.items():
        hx = str((info or {}).get("key") or "").strip().lower()
        if len(hx) == 64:
            by_hex.setdefault(hx, []).append(Path(rel).name)
    for hx, names in by_hex.items():
        with contextlib.suppress(Exception):
            save_validated_key(hx, names, target)


def extract_keys_mac(
    db_storage: Path,
    out_file: Path,
    *,
    legacy_path: Path | None = None,
    use_legacy_seed: bool = True,
    log: Callable[[str], None] = print,
) -> dict:
    """macOS 主流程：自动扫描微信进程内存 → 匹配全部加密库 → page-1 HMAC 校验 → 写 keys.json。

    无需用户手动点开任何微信聊天对话框；输出格式与 Windows / Linux 版完全一致。
    """
    if sys.platform != "darwin":
        raise RuntimeError("extract_keys_mac 仅支持在 macOS 上调用")

    db_salts = collect_db_salts(db_storage)
    if not db_salts:
        raise RuntimeError(f"在 {db_storage} 下未发现加密数据库文件")
    log(f"[*] 在 {db_storage} 下发现 {len(db_salts)} 个加密数据库")

    seed_keys: set[bytes] = set()
    validated: dict[str, dict] = {}
    if use_legacy_seed:
        seed_keys = _load_seed_key_bytes(out_file=out_file, legacy_path=legacy_path)
        if seed_keys:
            validated = match_keys_to_dbs({}, db_salts, db_storage, seed_keys, require_any=False)
            if validated:
                log(f"[*] 已有有效密钥已覆盖 {len(validated)}/{len(db_salts)} 个数据库")

    pending_dbs = [
        db_path
        for _salt, db_path in sorted(db_salts.items(), key=lambda kv: str(kv[1]))
        if db_path.relative_to(db_storage).as_posix() not in validated
    ]

    if not pending_dbs:
        log(f"[*] 全部 {len(db_salts)} 个数据库密钥已就绪，无需重复扫描内存")
        write_keys_file(validated, out_file)
        sync_keys_to_legacy_mac(validated, legacy_path=legacy_path)
        return validated

    sip_disabled, sip_detail = get_sip_status()
    if sip_disabled is False:
        if validated:
            log(f"[!] 检测到 macOS SIP 处于开启状态（{sip_detail}），无法扫描缺失的 {len(pending_dbs)} 个库；保留现有 {len(validated)} 个有效库密钥")
            write_keys_file(validated, out_file)
            return validated
        raise RuntimeError(
            "检测到 macOS 系统完整性保护（SIP）处于开启状态，无法读取微信进程内存。\n"
            "请在恢复模式打开终端执行 csrutil disable 并重启后再试。"
        )

    try:
        pids = find_wechat_pids()
    except RuntimeError as exc:
        if validated:
            log(f"[!] {exc} 保留现有 {len(validated)} 个有效库密钥")
            write_keys_file(validated, out_file)
            return validated
        raise

    scanner = build_db_key_scanner()
    unbound: set[bytes] = set(seed_keys)
    scan_errors: list[str] = []

    for pid in pids:
        log(f"[*] 自动扫描微信进程 PID {pid} 内存（待覆盖 {len(pending_dbs)} 个库，无需手动操作微信）…")
        try:
            rc, stdout_text, stderr_text = run_privileged_command(
                # Pass 1/2 cover writable memory where WeChat keeps loaded
                # cipher contexts. The scanner's RO fallback spans multiple GB
                # of mapped frameworks and is opt-in, not part of normal GUI
                # extraction (it can exceed the authorization timeout).
                [str(scanner), str(pid), *(str(p) for p in pending_dbs)],
                on_line=log,
            )
        except (PermissionError, RuntimeError) as exc:
            scan_errors.append(str(exc))
            break

        new_count = 0
        for raw_line in stdout_text.splitlines():
            match = MEM_KEY_LINE_RE.fullmatch(raw_line.strip())
            if not match:
                continue
            raw_key = bytes.fromhex(match.group(1))
            if raw_key not in unbound:
                unbound.add(raw_key)
                new_count += 1
        if rc not in (0, 3):
            detail = _redact_hex64(stderr_text.strip())
            if detail:
                scan_errors.append(detail)
        log(f"[*] 进程 {pid} 内存扫描完成，新增 {new_count} 个候选密钥")
        if unbound:
            validated = match_keys_to_dbs({}, db_salts, db_storage, unbound, require_any=False)
            pending_dbs = [
                db_path
                for _salt, db_path in sorted(db_salts.items(), key=lambda kv: str(kv[1]))
                if db_path.relative_to(db_storage).as_posix() not in validated
            ]
            if not pending_dbs:
                break

    if not validated:
        reason = scan_errors[0] if scan_errors else "微信内存中未命中可用数据库密钥，请确认微信已登录且 SIP 已关闭。"
        raise RuntimeError(reason)

    write_keys_file(validated, out_file)
    sync_keys_to_legacy_mac(validated, legacy_path=legacy_path)
    log(f"[*] 成功验证并保存 {len(validated)}/{len(db_salts)} 个数据库密钥 → {out_file}")
    return validated


def main(argv: list[str] | None = None):
    import argparse

    p = argparse.ArgumentParser(description="从 macOS 微信进程内存提取 SQLCipher 4 密钥")
    p.add_argument("--db-storage", required=True, type=Path)
    p.add_argument("--out", default=Path("keys.json"), type=Path)
    args = p.parse_args(argv)
    try:
        extract_keys_mac(args.db_storage, args.out)
    except (PermissionError, RuntimeError) as exc:
        print(f"[ERR] {exc}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
