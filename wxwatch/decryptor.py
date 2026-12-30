"""加密数据库的镜像与解密打开。

微信 db 使用 WAL 模式，WAL 预分配固定 4MB（大小不变，只能看 mtime）。
策略：把 db+wal 镜像到本地副本，用 sqlcipher3 以 raw key 打开副本查询，
WAL 的 salt/校验和验证由 SQLite 原生完成，拷贝时的尾部坏帧会被自动丢弃。

主 db 仅在 size/mtime 变化时重拷（checkpoint 才变），WAL 每次触发重拷。
"""

from __future__ import annotations

import contextlib
import os
import shutil
import sys
import threading
import time
from pathlib import Path

try:
    from sqlcipher3 import dbapi2 as sqlite
except ImportError:
    # Windows（PyInstaller 包）：无 sqlcipher3 轮子，回退标准库 sqlite3——
    # 其底层加载的是随包捆绑的 SQLCipher 版 sqlite3.dll（msys2 预编译），
    # PRAGMA key / cipher_compatibility / sqlcipher_export 均可用。
    import sqlite3 as sqlite  # type: ignore[no-redef]


_STDERR_MUTE_LOCK = threading.Lock()
_STDERR_MUTE_DEPTH = 0
_STDERR_SAVED_FD: int | None = None
_STDERR_TARGET_FD: int | None = None


@contextlib.contextmanager
def mute_c_stderr():
    """线程安全地屏蔽 C 层（sqlcipher/sqlite）直接写到 fd 2 的 ERROR CORE 日志。

    多线程并发进入时通过引用计数共享同一个保存的原始 fd，避免交叉 dup2 破坏进程 stderr。"""
    global _STDERR_MUTE_DEPTH, _STDERR_SAVED_FD, _STDERR_TARGET_FD
    entered = False
    with _STDERR_MUTE_LOCK:
        if _STDERR_MUTE_DEPTH == 0:
            try:
                fd = sys.stderr.fileno()
                if fd >= 0:
                    sys.stderr.flush()
                    saved = os.dup(fd)
                    devnull = os.open(os.devnull, os.O_WRONLY)
                    try:
                        os.dup2(devnull, fd)
                    finally:
                        os.close(devnull)
                    _STDERR_SAVED_FD = saved
                    _STDERR_TARGET_FD = fd
                    _STDERR_MUTE_DEPTH = 1
                    entered = True
            except (AttributeError, ValueError, OSError):
                pass
        else:
            _STDERR_MUTE_DEPTH += 1
            entered = True
    try:
        yield
    finally:
        if entered:
            with _STDERR_MUTE_LOCK:
                _STDERR_MUTE_DEPTH -= 1
                if _STDERR_MUTE_DEPTH <= 0:
                    _STDERR_MUTE_DEPTH = 0
                    saved = _STDERR_SAVED_FD
                    target = _STDERR_TARGET_FD
                    _STDERR_SAVED_FD = None
                    _STDERR_TARGET_FD = None
                    if saved is not None and target is not None:
                        with contextlib.suppress(OSError):
                            os.dup2(saved, target)
                        with contextlib.suppress(OSError):
                            os.close(saved)


def _atomic_copy(src: Path, dst: Path, *, allow_existing_on_lock: bool = False):
    """先拷临时文件再 rename：读者永远拿到完整文件，不会读到写一半的镜像。

    多线程并发刷新同一路径时，使用线程唯一临时名避免互相覆盖；
    Windows 上若目标镜像正被其他线程的 SQLite 连接占用（WinError 32/5），
    先短暂退避重试，仍被占用且已有完整旧镜像时（非强制重拷）安全复用旧镜像。"""
    tmp = dst.with_name(f"{dst.name}.tmp{os.getpid()}.{threading.get_ident()}")
    try:
        shutil.copyfile(src, tmp)
        last_err: OSError | None = None
        for attempt in range(4):
            try:
                os.replace(tmp, dst)
                return
            except PermissionError as e:
                last_err = e
                time.sleep(0.06 * (attempt + 1))
        if allow_existing_on_lock and dst.exists() and dst.stat().st_size > 0:
            return
        if last_err is not None:
            raise last_err
    finally:
        with contextlib.suppress(OSError):
            if tmp.exists():
                tmp.unlink()


class Decryptor:
    def __init__(self, db_storage: Path, keys: dict, mirror_dir: Path):
        self.db_storage = Path(db_storage)
        self.keys = keys  # {rel_path: {"key": hex, "salt": hex}}
        self.mirror_dir = Path(mirror_dir)
        self.mirror_dir.mkdir(parents=True, exist_ok=True)
        self._state: dict[str, tuple[int, float]] = {}  # rel -> (size, mtime) of main db
        self._locks_guard = threading.Lock()
        self._path_locks: dict[str, threading.RLock] = {}

    def _lock_for(self, rel: str) -> threading.RLock:
        with self._locks_guard:
            lock = self._path_locks.get(rel)
            if lock is None:
                lock = threading.RLock()
                self._path_locks[rel] = lock
            return lock

    def _key_for(self, rel: str) -> str:
        if rel not in self.keys:
            raise KeyError(f"keys.json 中没有 {rel} 的密钥")
        return self.keys[rel]["key"]

    def mirror_path(self, rel: str) -> Path:
        return self.mirror_dir / rel

    def refresh(self, rel: str, copy_main: bool | None = None) -> Path:
        """刷新单个 db 的镜像（db + wal）。返回镜像 db 路径（线程安全）。"""
        with self._lock_for(rel):
            src = self.db_storage / rel
            dst = self.mirror_path(rel)
            dst.parent.mkdir(parents=True, exist_ok=True)

            st = src.stat()
            sig = (st.st_size, st.st_mtime)
            forced = copy_main is True
            need_main = forced if copy_main is not None else (
                self._state.get(rel) != sig or not dst.exists()
            )
            copied_any = False
            if need_main:
                _atomic_copy(src, dst, allow_existing_on_lock=not forced)
                if dst.exists():
                    self._state[rel] = sig
                    copied_any = True
            wal = src.with_name(src.name + "-wal")
            if wal.exists():
                # WAL 未变化时不重拷（大库 WAL 可达数百 MB，每次刷新都拷会拖垮轮询）
                wst = wal.stat()
                wsig = (wst.st_size, wst.st_mtime)
                wdst = dst.with_name(dst.name + "-wal")
                if self._state.get(rel + "-wal") != wsig or not wdst.exists():
                    _atomic_copy(wal, wdst, allow_existing_on_lock=not forced)
                    if wdst.exists():
                        self._state[rel + "-wal"] = wsig
                        copied_any = True
            # 旧 shm 会让 SQLite 走 wal-index 恢复，仅在刷新了镜像时尝试删除；
            # Windows 上若其他线程正持有连接，忽略锁冲突以免破坏并发读取。
            shm = dst.with_name(dst.name + "-shm")
            if copied_any and shm.exists():
                with contextlib.suppress(OSError):
                    shm.unlink()
            return dst

    def connect(self, rel: str, refresh: bool = True) -> sqlite.Connection:
        """打开镜像后的加密库（只读语义，但连接本身可读写镜像副本）。

        微信可能在拷贝瞬间 checkpoint/写入 → 镜像撕裂（HMAC 校验失败/库损坏），
        或 Windows 多线程并发刷新瞬间锁冲突 → 线性退避重试。"""
        last_err: Exception | None = None
        for attempt in range(3):
            try:
                dst = self.refresh(rel, copy_main=True if attempt else None) if refresh \
                    else self.mirror_path(rel)
            except OSError as e:
                last_err = e
                dst = self.mirror_path(rel)
                if not (dst.exists() and dst.stat().st_size > 0):
                    time.sleep(0.2 * (attempt + 1))
                    continue
            conn = sqlite.connect(str(dst), timeout=10)
            try:
                with mute_c_stderr():
                    conn.execute(f"PRAGMA key=\"x'{self._key_for(rel)}'\"")
                    conn.execute("PRAGMA cipher_compatibility = 4")
                    conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
                return conn
            except (sqlite.DatabaseError, OSError) as e:
                last_err = e
                conn.close()
                time.sleep(0.3 * (attempt + 1))
        raise last_err  # type: ignore[misc]

    def sanity_check(self, rel: str) -> bool:
        try:
            conn = self.connect(rel)
            try:
                conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
                return True
            finally:
                conn.close()
        except Exception:
            return False

    def export_plaintext(self, rel: str, out_path: Path) -> Path:
        """把某个加密库完整导出为明文 sqlite（含 WAL 内容）。"""
        dst = self.refresh(rel, copy_main=True)
        out_path = Path(out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if out_path.exists():
            out_path.unlink()
        conn = sqlite.connect(str(dst), timeout=30)
        try:
            conn.execute(f"PRAGMA key=\"x'{self._key_for(rel)}'\"")
            conn.execute(f"ATTACH DATABASE '{out_path}' AS plaintext KEY ''")
            conn.execute("SELECT sqlcipher_export('plaintext')")
            conn.execute("DETACH DATABASE plaintext")
        finally:
            conn.close()
        return out_path

    def export_all(self, out_dir: Path) -> list[Path]:
        outs = []
        for rel in sorted(self.keys):
            src = self.db_storage / rel
            if not src.exists():
                continue
            t0 = time.time()
            try:
                out = self.export_plaintext(rel, Path(out_dir) / rel)
                outs.append(out)
                print(f"  [OK] {rel} -> {out} ({time.time()-t0:.1f}s)")
            except Exception as e:
                print(f"  [FAIL] {rel}: {e}")
        return outs
