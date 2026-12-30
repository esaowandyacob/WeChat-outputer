"""独立无 GUI 后台守护进程（wxwatch-daemon）与实时数据库存储层。

设计目标（P0 架构剥离）：
1. 无 GUI 依赖：完全不导入 PySide6，可脱离主客户端独立后台挂载常驻；
2. 镜像物理隔离：守护进程使用专属 `daemon/mirror/` 目录，与主 GUI 的 `mirror/` 零锁冲突；
3. 实时 SQLite 存储（WAL 模式）：增量消息写入 `daemon/realtime.db`（单调自增 `seq`）与可选 `events.jsonl`，
   主 GUI 仅作为“显示与控制层”按 `seq` 流式读取，关闭主界面不影响后台守护继续捕获；
4. 跨平台生命周期与心跳：`daemon.json` 原子心跳、`daemon.pid` 存活校验、`daemon.stop` 跨平台优雅停机；
5. 预留扩展钩子（Hooks）与 `revoked` 字段/索引，为 P1 防撤回独立后台拦截提供直接基础设施。
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path

from wxwatch.dataroot import runtime_data_dir

HEARTBEAT_INTERVAL_SEC = 2.0
POLL_FALLBACK_SEC = 3.0
HEARTBEAT_STALE_SEC = 15.0


class DaemonError(RuntimeError):
    """守护进程运行或控制异常。"""


class DaemonAlreadyRunningError(DaemonError):
    """已有守护进程实例在运行。"""


@dataclasses.dataclass(frozen=True)
class DaemonPaths:
    daemon_dir: Path
    mirror_dir: Path
    db_path: Path
    events_jsonl: Path
    revoked_jsonl: Path
    revoked_media_dir: Path
    staging_media_dir: Path
    status_file: Path
    pid_file: Path
    stop_file: Path
    log_file: Path

    @classmethod
    def from_dir(cls, daemon_dir: Path | None = None) -> DaemonPaths:
        base = Path(daemon_dir).resolve() if daemon_dir is not None else (runtime_data_dir() / "daemon")
        return cls(
            daemon_dir=base,
            mirror_dir=base / "mirror",
            db_path=base / "realtime.db",
            events_jsonl=base / "events.jsonl",
            revoked_jsonl=base / "revoked_messages.jsonl",
            revoked_media_dir=base / "revoked_media",
            staging_media_dir=base / ".staging_media",
            status_file=base / "daemon.json",
            pid_file=base / "daemon.pid",
            stop_file=base / "daemon.stop",
            log_file=base / "daemon.log",
        )

    def ensure_dirs(self) -> None:
        self.daemon_dir.mkdir(parents=True, exist_ok=True)
        self.mirror_dir.mkdir(parents=True, exist_ok=True)
        self.revoked_media_dir.mkdir(parents=True, exist_ok=True)


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
        os.replace(tmp_name, path)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def is_pid_alive(pid: int | None) -> bool:
    """跨平台判断进程是否存活。"""
    if not isinstance(pid, int) or pid <= 0:
        return False
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            kernel32.GetExitCodeProcess.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return ctypes.get_last_error() == 5  # ERROR_ACCESS_DENIED 仍表明进程存在
            try:
                code = wintypes.DWORD(0)
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return False
                return code.value == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    # 若目标恰好是当前进程拉起的直系子进程且已退出，非阻塞收尸避免僵尸进程误判为存活
    if hasattr(os, "waitpid") and hasattr(os, "WNOHANG"):
        with contextlib.suppress(ChildProcessError, OSError):
            waited_pid, _ = os.waitpid(pid, os.WNOHANG)
            if waited_pid == pid:
                return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


class DaemonStore:
    """守护进程产生的本地明文 SQLite 实时库（WAL 模式，支持 GUI 并发增量读取）。"""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=10.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS daemon_cursors (
                    table_key  TEXT PRIMARY KEY,
                    local_id   INTEGER NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS realtime_messages (
                    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
                    table_key    TEXT NOT NULL,
                    local_id     INTEGER NOT NULL,
                    server_id    INTEGER,
                    talker       TEXT NOT NULL,
                    talker_name  TEXT,
                    sender       TEXT,
                    sender_name  TEXT,
                    msg_type     TEXT,
                    timestamp    INTEGER,
                    time_str     TEXT,
                    revoked      INTEGER NOT NULL DEFAULT 0,
                    revoked_at   REAL,
                    revoke_tip   TEXT,
                    revoke_seq   INTEGER,
                    payload_json TEXT NOT NULL,
                    received_at  REAL NOT NULL,
                    UNIQUE(table_key, local_id)
                );

                CREATE INDEX IF NOT EXISTS idx_rt_talker_server
                    ON realtime_messages(talker, server_id);
                CREATE INDEX IF NOT EXISTS idx_rt_talker_seq
                    ON realtime_messages(talker, seq DESC);
                CREATE INDEX IF NOT EXISTS idx_rt_revoked_seq
                    ON realtime_messages(revoked, seq DESC);
                """
            )
            cols = {
                str(r[1]).lower()
                for r in self._conn.execute("PRAGMA table_info(realtime_messages)").fetchall()
            }
            if "revoke_seq" not in cols:
                self._conn.execute("ALTER TABLE realtime_messages ADD COLUMN revoke_seq INTEGER")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rt_revoke_seq ON realtime_messages(revoke_seq)"
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            with contextlib.suppress(Exception):
                self._conn.close()

    def __enter__(self) -> DaemonStore:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    # ---------- 游标持久化 ----------

    def load_cursors(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT table_key, local_id FROM daemon_cursors"
            ).fetchall()
            return {str(r["table_key"]): int(r["local_id"]) for r in rows}

    def save_cursors(self, cursors: dict[str, int]) -> None:
        if not cursors:
            return
        now = time.time()
        items = [(k, int(v), now) for k, v in cursors.items() if isinstance(v, int)]
        if not items:
            return
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO daemon_cursors(table_key, local_id, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(table_key) DO UPDATE SET
                    local_id = CASE
                        WHEN excluded.local_id > daemon_cursors.local_id THEN excluded.local_id
                        ELSE daemon_cursors.local_id
                    END,
                    updated_at = excluded.updated_at
                """,
                items,
            )
            self._conn.commit()

    def clear_cursors(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM daemon_cursors")
            self._conn.commit()

    # ---------- 消息入库与查询 ----------

    def record_message(self, msg: dict) -> int | None:
        """写入一条增量消息。若 (table_key, local_id) 已存在则忽略并返回 None。"""
        table_key = str(msg.get("table") or "")
        local_id = msg.get("local_id")
        if not table_key or not isinstance(local_id, int):
            return None
        server_id = msg.get("server_id")
        if not isinstance(server_id, int):
            try:
                server_id = int(server_id) if server_id is not None else None
            except (TypeError, ValueError):
                server_id = None
        talker = str(msg.get("talker") or "")
        payload = json.dumps(msg, ensure_ascii=False)
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO realtime_messages (
                    table_key, local_id, server_id, talker, talker_name,
                    sender, sender_name, msg_type, timestamp, time_str,
                    payload_json, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    table_key,
                    local_id,
                    server_id,
                    talker,
                    msg.get("talker_name"),
                    msg.get("sender"),
                    msg.get("sender_name"),
                    msg.get("type"),
                    msg.get("timestamp"),
                    msg.get("time"),
                    payload,
                    now,
                ),
            )
            self._conn.commit()
            if cur.rowcount and cur.lastrowid:
                return int(cur.lastrowid)
            return None

    def latest_seq(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM realtime_messages"
            ).fetchone()
            return int(row["max_seq"]) if row else 0

    def count_messages(self, *, revoked_only: bool = False) -> int:
        sql = "SELECT COUNT(*) AS cnt FROM realtime_messages"
        if revoked_only:
            sql += " WHERE revoked = 1"
        with self._lock:
            row = self._conn.execute(sql).fetchone()
            return int(row["cnt"]) if row else 0

    @staticmethod
    def _unpack_row(row: sqlite3.Row) -> tuple[int, dict]:
        seq = int(row["seq"])
        try:
            msg = json.loads(row["payload_json"])
        except (ValueError, TypeError):
            msg = {}
        msg["_seq"] = seq
        if row["revoked"]:
            msg["_revoked"] = True
            msg["_revoked_at"] = row["revoked_at"]
            if row["revoke_tip"]:
                msg["_revoke_tip"] = row["revoke_tip"]
            if "revoke_seq" in row.keys() and row["revoke_seq"] is not None:
                msg["_revoke_seq"] = int(row["revoke_seq"])
        return seq, msg

    def fetch_since(self, after_seq: int = 0, limit: int = 200) -> list[tuple[int, dict]]:
        """按单调递增 seq 增量拉取新消息，供主 GUI 显示层轮询上屏。"""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq, payload_json, revoked, revoked_at, revoke_tip, revoke_seq
                FROM realtime_messages
                WHERE seq > ?
                ORDER BY seq ASC
                LIMIT ?
                """,
                (int(after_seq), max(1, int(limit))),
            ).fetchall()
        return [self._unpack_row(r) for r in rows]

    def fetch_recent(self, limit: int = 100, *, revoked_only: bool = False) -> list[tuple[int, dict]]:
        """获取最近 N 条消息（按时间顺序正序返回，便于直接依次上屏）。"""
        where = "WHERE revoked = 1" if revoked_only else ""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT seq, payload_json, revoked, revoked_at, revoke_tip, revoke_seq
                FROM realtime_messages
                {where}
                ORDER BY seq DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
        items = [self._unpack_row(r) for r in reversed(rows)]
        return items

    # ---------- P1 防撤回查询与归档能力 ----------

    def find_by_server_id(self, talker: str, server_id: int) -> tuple[int, dict] | None:
        """按会话与微信服务端 msgid 查找已缓存的原消息。"""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT seq, payload_json, revoked, revoked_at, revoke_tip, revoke_seq
                FROM realtime_messages
                WHERE talker = ? AND server_id = ?
                ORDER BY seq DESC
                LIMIT 1
                """,
                (talker, int(server_id)),
            ).fetchone()
        return self._unpack_row(row) if row else None

    def find_by_table_local(self, table_key: str, local_id: int) -> tuple[int, dict] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT seq, payload_json, revoked, revoked_at, revoke_tip, revoke_seq
                FROM realtime_messages
                WHERE table_key = ? AND local_id = ?
                LIMIT 1
                """,
                (table_key, int(local_id)),
            ).fetchone()
        return self._unpack_row(row) if row else None

    def list_recent_candidates(
        self,
        since_ts: float,
        *,
        file_since_ts: float | None = None,
        limit: int = 300,
    ) -> list[tuple[int, str, int, dict]]:
        """返回近期窗口内尚未被撤回的非系统消息，用于原地 UPDATE 型撤回巡检。"""
        f_since = float(file_since_ts if file_since_ts is not None else since_ts)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq, table_key, local_id, payload_json, revoked, revoked_at, revoke_tip, revoke_seq
                FROM realtime_messages
                WHERE revoked = 0
                  AND COALESCE(msg_type, '') != 'system'
                  AND (
                      received_at >= ?
                      OR (msg_type IN ('appmsg/file', 'appmsg/file_forward') AND received_at >= ?)
                  )
                ORDER BY seq DESC
                LIMIT ?
                """,
                (float(since_ts), f_since, max(1, int(limit))),
            ).fetchall()
        out: list[tuple[int, str, int, dict]] = []
        for r in rows:
            seq, msg = self._unpack_row(r)
            out.append((seq, str(r["table_key"]), int(r["local_id"]), msg))
        return out

    def mark_revoked(
        self,
        seq: int,
        *,
        revoke_tip: str | None = None,
        updated_payload: dict | None = None,
        revoked_at: float | None = None,
    ) -> int:
        """将指定 seq 的缓存消息幂等标记为被撤回，返回分配的 revoke_seq (>0)；若已撤回过或不存在返回 0。"""
        now = float(revoked_at if revoked_at is not None else time.time())
        with self._lock:
            row = self._conn.execute(
                "SELECT revoked FROM realtime_messages WHERE seq = ?", (int(seq),)
            ).fetchone()
            if row is None or int(row["revoked"] or 0) == 1:
                return 0
            max_row = self._conn.execute(
                "SELECT COALESCE(MAX(revoke_seq), 0) AS m FROM realtime_messages"
            ).fetchone()
            next_rseq = int(max_row["m"] if max_row else 0) + 1
            if updated_payload is not None:
                payload_copy = dict(updated_payload)
                payload_copy["_revoke_seq"] = next_rseq
                cur = self._conn.execute(
                    """
                    UPDATE realtime_messages
                    SET revoked = 1, revoked_at = ?, revoke_tip = ?, revoke_seq = ?, payload_json = ?
                    WHERE seq = ? AND revoked = 0
                    """,
                    (
                        now,
                        revoke_tip,
                        next_rseq,
                        json.dumps(payload_copy, ensure_ascii=False),
                        int(seq),
                    ),
                )
            else:
                cur = self._conn.execute(
                    """
                    UPDATE realtime_messages
                    SET revoked = 1, revoked_at = ?, revoke_tip = ?, revoke_seq = ?
                    WHERE seq = ? AND revoked = 0
                    """,
                    (now, revoke_tip, next_rseq, int(seq)),
                )
            self._conn.commit()
            return next_rseq if cur.rowcount else 0

    def latest_revoke_seq(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(revoke_seq), 0) AS m FROM realtime_messages WHERE revoked = 1"
            ).fetchone()
            return int(row["m"]) if row else 0

    def fetch_revoked_since(self, after_revoke_seq: int = 0, limit: int = 100) -> list[tuple[int, dict]]:
        """按单调递增 revoke_seq 拉取最新被撤回的消息事件，供 GUI 实时提醒上屏。"""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq, payload_json, revoked, revoked_at, revoke_tip, revoke_seq
                FROM realtime_messages
                WHERE revoked = 1 AND COALESCE(revoke_seq, seq) > ?
                ORDER BY COALESCE(revoke_seq, seq) ASC
                LIMIT ?
                """,
                (int(after_revoke_seq), max(1, int(limit))),
            ).fetchall()
        out: list[tuple[int, dict]] = []
        for r in rows:
            seq, msg = self._unpack_row(r)
            rseq = int(r["revoke_seq"] if r["revoke_seq"] is not None else seq)
            out.append((rseq, msg))
        return out

    def find_revoked_for_talker(self, talker: str) -> tuple[dict[tuple[str, int], dict], dict[int, dict]]:
        """返回某会话所有已拦截撤回消息的双索引：(by_(table_key,local_id), by_server_id)，供会话页原位恢复。"""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq, table_key, local_id, server_id, payload_json, revoked, revoked_at, revoke_tip, revoke_seq
                FROM realtime_messages
                WHERE revoked = 1 AND talker = ?
                ORDER BY seq ASC
                """,
                (talker,),
            ).fetchall()
        by_tl: dict[tuple[str, int], dict] = {}
        by_sid: dict[int, dict] = {}
        for r in rows:
            _seq, msg = self._unpack_row(r)
            by_tl[(str(r["table_key"]), int(r["local_id"]))] = msg
            if r["server_id"] is not None:
                try:
                    sid = int(r["server_id"])
                    if sid > 0:
                        by_sid[sid] = msg
                except (TypeError, ValueError):
                    pass
        return by_tl, by_sid

    def query_revoked(
        self,
        *,
        talker: str | None = None,
        type_filter: str | None = None,
        keyword: str | None = None,
        start_ts: float | None = None,
        end_ts: float | None = None,
        limit: int = 300,
    ) -> list[dict]:
        """多条件查询已拦截的撤回消息（按撤回发生时间倒序）。"""
        conds = ["revoked = 1"]
        params: list[object] = []
        if talker:
            conds.append("talker = ?")
            params.append(talker)
        if type_filter:
            if type_filter == "emoji":
                conds.append("msg_type IN ('emoji', 'appmsg/emoji')")
            else:
                conds.append("COALESCE(msg_type, '') LIKE ?")
                params.append(f"{type_filter}%")
        if start_ts is not None:
            conds.append("COALESCE(revoked_at, timestamp, 0) >= ?")
            params.append(float(start_ts))
        if end_ts is not None:
            conds.append("COALESCE(revoked_at, timestamp, 0) <= ?")
            params.append(float(end_ts))
        where_sql = " AND ".join(conds)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT seq, payload_json, revoked, revoked_at, revoke_tip, revoke_seq
                FROM realtime_messages
                WHERE {where_sql}
                ORDER BY COALESCE(revoked_at, 0) DESC, seq DESC
                LIMIT ?
                """,
                (*params, max(1, int(limit) * (3 if keyword else 1))),
            ).fetchall()
        kw = (keyword or "").strip().casefold()
        results: list[dict] = []
        for r in rows:
            _seq, msg = self._unpack_row(r)
            if kw:
                haystack = " ".join(
                    str(v or "")
                    for v in (
                        msg.get("content"),
                        msg.get("title"),
                        msg.get("desc"),
                        msg.get("talker"),
                        msg.get("talker_name"),
                        msg.get("sender"),
                        msg.get("sender_name"),
                        msg.get("_revoke_tip"),
                        (msg.get("file") or {}).get("name") if isinstance(msg.get("file"), dict) else "",
                        (msg.get("quote") or {}).get("content") if isinstance(msg.get("quote"), dict) else "",
                    )
                ).casefold()
                if kw not in haystack:
                    continue
            results.append(msg)
            if len(results) >= max(1, int(limit)):
                break
        return results


MessageHook = Callable[[dict, DaemonStore], None]


class WxWatchDaemon:
    """无 GUI 独立监听守护运行器。"""

    def __init__(
        self,
        db_storage: Path,
        keys: dict,
        daemon_dir: Path | None = None,
        *,
        skip_history: bool = True,
        reset_cursors: bool = False,
        write_jsonl: bool = True,
        verbose: bool = True,
        enable_recall: bool = True,
        hooks: list[MessageHook] | None = None,
        decryptor=None,
        parser=None,
    ):
        self.db_storage = Path(db_storage)
        self.keys = keys
        self.paths = DaemonPaths.from_dir(daemon_dir)
        self.paths.ensure_dirs()
        self.skip_history = skip_history
        self.reset_cursors = reset_cursors
        self.write_jsonl = write_jsonl
        self.verbose = verbose
        self.enable_recall = enable_recall
        self.hooks: list[MessageHook] = list(hooks or [])

        self._injected_dec = decryptor
        self._injected_parser = parser
        self.store: DaemonStore | None = None
        self.recall_guard = None
        self.watcher = None

        self._started_at = 0.0
        self._last_heartbeat = 0.0
        self._last_poll = 0.0
        self._locked_tables = 0
        self._session_captured = 0
        self._state = "idle"
        self._last_error: str | None = None
        self._stopping = False

    def _write_status(self, state: str | None = None, *, error: str | None = None) -> None:
        if state is not None:
            self._state = state
        if error is not None:
            self._last_error = error
        now = time.time()
        self._last_heartbeat = now
        total_stored = self.store.count_messages() if self.store is not None else 0
        revoked_total = self.store.count_messages(revoked_only=True) if self.store is not None else 0
        latest_seq = self.store.latest_seq() if self.store is not None else 0
        latest_rseq = self.store.latest_revoke_seq() if self.store is not None else 0
        payload = {
            "pid": os.getpid(),
            "state": self._state,
            "started_at": self._started_at,
            "heartbeat_at": now,
            "db_storage": str(self.db_storage),
            "account": self.db_storage.parent.name,
            "locked_tables": self._locked_tables,
            "captured_session": self._session_captured,
            "captured_total": total_stored,
            "revoked_total": revoked_total,
            "latest_seq": latest_seq,
            "latest_revoke_seq": latest_rseq,
            "db_path": str(self.paths.db_path),
            "revoked_jsonl": str(self.paths.revoked_jsonl),
            "revoked_media_dir": str(self.paths.revoked_media_dir),
            "log_path": str(self.paths.log_file),
            "last_error": self._last_error,
        }
        with contextlib.suppress(OSError):
            _atomic_write_json(self.paths.status_file, payload)

    def _on_ready(self, table_count: int) -> None:
        self._locked_tables = int(table_count)
        self._write_status("running")
        if self.verbose:
            print(
                f"[daemon] 就绪 (pid={os.getpid()})，已锁定 {table_count} 张消息表，"
                f"实时库: {self.paths.db_path}"
            )

    def _on_message(self, msg: dict) -> None:
        if self.store is None:
            return
        seq = self.store.record_message(msg)
        if seq is None:
            return
        msg_with_seq = dict(msg)
        msg_with_seq["_seq"] = seq
        self._session_captured += 1
        if self.write_jsonl:
            line = json.dumps(msg_with_seq, ensure_ascii=False)
            with contextlib.suppress(OSError):
                with open(self.paths.events_jsonl, "a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
        if self.recall_guard is not None:
            try:
                if self.recall_guard.on_message(msg_with_seq, self.store):
                    self._write_status()
            except Exception as exc:
                if self.verbose:
                    print(f"[daemon][WARN] 防撤回处理异常: {exc}")
        for hook in self.hooks:
            try:
                hook(msg_with_seq, self.store)
            except Exception as exc:
                if self.verbose:
                    print(f"[daemon][WARN] hook 执行异常: {exc}")
        if self.verbose:
            t = msg.get("time") or "??:??"
            who = msg.get("sender_name") or msg.get("talker_name") or msg.get("talker") or "?"
            print(f"[daemon][#{seq}][{t}] {msg.get('talker_name') or msg.get('talker')} | {who}: {msg.get('type')}")

    def _on_tick(self) -> None:
        if self.paths.stop_file.exists():
            if self.verbose:
                print("[daemon] 检测到停止信号文件，准备退出…")
            self.request_stop()
            return
        now = time.time()
        if now - self._last_heartbeat >= HEARTBEAT_INTERVAL_SEC:
            self._write_status()
        # 低频兜底增量扫描与原地 UPDATE 撤回巡检
        if self.watcher is not None and (now - self._last_poll >= POLL_FALLBACK_SEC):
            self._last_poll = now
            self.watcher.parser._msg_tables = None
            self.watcher.parse_once()
            self._scan_revokes()

    def _scan_revokes(self, _new_count: int = 0) -> None:
        if self.recall_guard is None or self.store is None or self._stopping:
            return
        try:
            if self.recall_guard.scan_inplace_revokes(self.store):
                self._write_status()
        except Exception as exc:
            if self.verbose:
                print(f"[daemon][WARN] 撤回巡检异常: {exc}")

    def request_stop(self) -> None:
        self._stopping = True
        if self.watcher is not None:
            self.watcher.stop()

    def run(self) -> None:
        """启动并阻塞运行守护进程，直至收到停止信号或调用 request_stop()。"""
        current = get_daemon_status(self.paths.daemon_dir)
        if current["running"] and current.get("pid") != os.getpid():
            raise DaemonAlreadyRunningError(
                f"守护进程已在运行 (pid={current['pid']})"
            )

        with contextlib.suppress(OSError):
            self.paths.stop_file.unlink()

        self._started_at = time.time()
        self._last_poll = self._started_at
        self.paths.pid_file.write_text(str(os.getpid()), encoding="utf-8")

        prev_handlers: dict[int, object] = {}
        if threading.current_thread() is threading.main_thread():
            def _handle_sig(_signum, _frame):
                self.request_stop()

            for sig_name in ("SIGTERM", "SIGINT"):
                sig = getattr(signal, sig_name, None)
                if sig is not None:
                    with contextlib.suppress(ValueError, OSError):
                        prev_handlers[sig] = signal.getsignal(sig)
                        signal.signal(sig, _handle_sig)

        self.store = DaemonStore(self.paths.db_path)
        try:
            if self.reset_cursors:
                self.store.clear_cursors()
            initial_cursors = self.store.load_cursors()
            self._locked_tables = len(initial_cursors)
            self._write_status("starting")

            if self._injected_dec is not None:
                dec = self._injected_dec
            else:
                from wxwatch.decryptor import Decryptor

                dec = Decryptor(self.db_storage, self.keys, self.paths.mirror_dir)
                probe = next(
                    (r for r in self.keys if r.startswith("message/message_") and (self.db_storage / r).exists()),
                    None,
                ) or next((r for r in self.keys if (self.db_storage / r).exists()), None)
                if probe and not dec.sanity_check(probe):
                    raise DaemonError(f"密钥验证失败（{probe}），微信可能已重启，请先重新提取密钥")

            if self._injected_parser is not None:
                parser = self._injected_parser
            else:
                from wxwatch.parser import Parser

                parser = Parser(dec, self.db_storage.parent)

            if self.enable_recall:
                from wxwatch.recall import RecallGuard

                self.recall_guard = RecallGuard(
                    self.paths,
                    self.db_storage.parent,
                    decryptor=dec,
                    parser=parser,
                    verbose=self.verbose,
                )
            else:
                self.recall_guard = None

            from wxwatch.watcher import MessageWatcher

            self.watcher = MessageWatcher(
                dec,
                parser,
                self.paths.daemon_dir,
                verbose=False,
                persist=False,
                on_message=self._on_message,
                skip_history=self.skip_history,
                on_ready=self._on_ready,
                initial_cursors=initial_cursors,
                on_cursors_changed=self.store.save_cursors,
                on_tick=self._on_tick,
                on_after_parse=self._scan_revokes,
            )
            self.watcher.start()
            self._write_status("stopped")
        except Exception as exc:
            self._write_status("error", error=str(exc))
            raise
        finally:
            for sig, handler in prev_handlers.items():
                with contextlib.suppress(ValueError, OSError):
                    signal.signal(sig, handler)
            with contextlib.suppress(OSError):
                if self.paths.pid_file.exists():
                    recorded = self.paths.pid_file.read_text(encoding="utf-8").strip()
                    if recorded == str(os.getpid()):
                        self.paths.pid_file.unlink()
            with contextlib.suppress(OSError):
                self.paths.stop_file.unlink()
            if self.store is not None:
                self.store.close()
                self.store = None


# ---------- 进程控制与状态查询（CLI & GUI 共享，无 Qt 依赖） ----------


def get_daemon_status(daemon_dir: Path | None = None) -> dict:
    """读取并核验后台守护进程当前真实状态。"""
    paths = DaemonPaths.from_dir(daemon_dir)
    data: dict = {}
    if paths.status_file.is_file():
        with contextlib.suppress(OSError, ValueError):
            loaded = json.loads(paths.status_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded

    pid = data.get("pid")
    if not isinstance(pid, int) and paths.pid_file.is_file():
        with contextlib.suppress(OSError, ValueError):
            pid = int(paths.pid_file.read_text(encoding="utf-8").strip())

    alive = is_pid_alive(pid)
    raw_state = str(data.get("state") or "stopped")
    heartbeat_at = float(data.get("heartbeat_at") or 0.0)
    heartbeat_age = (time.time() - heartbeat_at) if heartbeat_at > 0 else None

    running = bool(alive and raw_state in ("starting", "running"))
    stale = bool(not alive and raw_state in ("starting", "running"))
    if stale:
        state = "stopped"
    elif alive and raw_state not in ("stopped", "error"):
        state = raw_state if raw_state in ("starting", "running") else "running"
    else:
        state = raw_state if raw_state in ("stopped", "error") else "stopped"

    return {
        "running": running,
        "state": state,
        "stale": stale,
        "pid": pid if alive else None,
        "last_pid": pid,
        "started_at": data.get("started_at"),
        "heartbeat_at": heartbeat_at or None,
        "heartbeat_age": heartbeat_age,
        "heartbeat_healthy": bool(
            running and (heartbeat_age is None or heartbeat_age <= HEARTBEAT_STALE_SEC)
        ),
        "account": data.get("account"),
        "db_storage": data.get("db_storage"),
        "locked_tables": int(data.get("locked_tables") or 0),
        "captured_session": int(data.get("captured_session") or 0),
        "captured_total": int(data.get("captured_total") or 0),
        "revoked_total": int(data.get("revoked_total") or 0),
        "latest_seq": int(data.get("latest_seq") or 0),
        "latest_revoke_seq": int(data.get("latest_revoke_seq") or 0),
        "daemon_dir": str(paths.daemon_dir),
        "db_path": str(paths.db_path),
        "revoked_jsonl": str(paths.revoked_jsonl),
        "revoked_media_dir": str(paths.revoked_media_dir),
        "log_path": str(paths.log_file),
        "last_error": data.get("last_error"),
    }


def build_daemon_command(extra_args: list[str] | None = None) -> tuple[str, list[str]]:
    """构造启动独立后台守护子进程的可执行文件与参数（兼容源码与 PyInstaller 冻结包）。"""
    tail = ["daemon", "run", *(extra_args or [])]
    if getattr(sys, "frozen", False):
        return sys.executable, tail
    project = Path(__file__).resolve().parent.parent
    if sys.executable and Path(sys.executable).exists():
        py = Path(sys.executable)
    else:
        py = (
            project / ".venv" / "Scripts" / "python.exe"
            if sys.platform == "win32"
            else project / ".venv" / "bin" / "python"
        )
    return str(py), [str(project / "main.py"), *tail]


def _read_log_tail(log_file: Path, max_lines: int = 12) -> str:
    if not log_file.is_file():
        return ""
    try:
        lines = log_file.read_text(encoding="utf-8", errors="replace").strip().splitlines()
        return "\n".join(lines[-max_lines:])
    except OSError:
        return ""


def start_daemon_background(
    daemon_dir: Path | None = None,
    *,
    db_storage: Path | None = None,
    include_history: bool = False,
    reset_cursors: bool = False,
    wait_timeout: float = 10.0,
) -> dict:
    """跨平台拉起脱离当前终端/GUI 的后台独立守护进程，并等待其进入就绪状态。"""
    paths = DaemonPaths.from_dir(daemon_dir)
    paths.ensure_dirs()

    status = get_daemon_status(paths.daemon_dir)
    if status["running"]:
        return status

    with contextlib.suppress(OSError):
        paths.stop_file.unlink()
    with contextlib.suppress(OSError):
        paths.pid_file.unlink()

    extra: list[str] = ["--daemon-dir", str(paths.daemon_dir)]
    if db_storage is not None:
        extra.extend(["--db-storage", str(db_storage)])
    if include_history:
        extra.append("--include-history")
    if reset_cursors:
        extra.append("--reset-cursors")

    exe, argv = build_daemon_command(extra)
    env = os.environ.copy()
    env.setdefault("PYTHONUNBUFFERED", "1")

    log_handle = open(paths.log_file, "a", encoding="utf-8", errors="replace")
    try:
        popen_kwargs: dict = {
            "stdin": subprocess.DEVNULL,
            "stdout": log_handle,
            "stderr": subprocess.STDOUT,
            "close_fds": True,
            "env": env,
        }
        if sys.platform == "win32":
            flags = (
                getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
                | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
                | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            )
            popen_kwargs["creationflags"] = flags
        else:
            popen_kwargs["start_new_session"] = True

        proc = subprocess.Popen([exe, *argv], **popen_kwargs)
    finally:
        log_handle.close()

    deadline = time.time() + max(0.5, wait_timeout)
    ready_status: dict | None = None
    while time.time() < deadline:
        rc = proc.poll()
        st = get_daemon_status(paths.daemon_dir)
        if st["running"] and st.get("pid") == proc.pid and st.get("state") == "running":
            ready_status = st
            break
        if rc is not None:
            tail = _read_log_tail(paths.log_file)
            err_msg = st.get("last_error") or tail or f"守护子进程提前退出 (code={rc})"
            raise DaemonError(f"后台守护启动失败：{err_msg}")
        time.sleep(0.15)

    if ready_status is None:
        st = get_daemon_status(paths.daemon_dir)
        if st["running"]:
            ready_status = st
        else:
            tail = _read_log_tail(paths.log_file)
            raise DaemonError(f"后台守护启动超时。日志输出：\n{tail}" if tail else "后台守护启动超时")

    # 若父进程常驻（如 GUI 主窗口），后台守护线程自动 reap 子进程退出状态，避免 POSIX 僵尸进程；
    # 若父进程是短生命周期 CLI，daemon=True 不会阻塞父进程退出，子进程由 init/launchd 接管。
    threading.Thread(
        target=proc.wait,
        name=f"wxwatch-daemon-reaper-{proc.pid}",
        daemon=True,
    ).start()
    return ready_status



def _terminate_pid_force(pid: int) -> None:
    if sys.platform == "win32":
        with contextlib.suppress(Exception):
            import ctypes

            PROCESS_TERMINATE = 0x0001
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            handle = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
            if handle:
                try:
                    kernel32.TerminateProcess(handle, 1)
                finally:
                    kernel32.CloseHandle(handle)
        return
    sig = getattr(signal, "SIGKILL", signal.SIGTERM)
    with contextlib.suppress(OSError):
        os.kill(pid, sig)


def stop_daemon(daemon_dir: Path | None = None, *, timeout: float = 6.0) -> bool:
    """优雅停止独立后台守护进程；若未运行则返回 False。"""
    paths = DaemonPaths.from_dir(daemon_dir)
    st = get_daemon_status(paths.daemon_dir)
    pid = st.get("pid")
    if not st["running"] or not isinstance(pid, int):
        with contextlib.suppress(OSError):
            paths.pid_file.unlink()
        with contextlib.suppress(OSError):
            paths.stop_file.unlink()
        return False

    paths.ensure_dirs()
    paths.stop_file.write_text(str(time.time()), encoding="utf-8")
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGTERM)

    deadline = time.time() + max(0.5, timeout)
    while time.time() < deadline:
        if not is_pid_alive(pid):
            break
        time.sleep(0.1)

    if is_pid_alive(pid):
        _terminate_pid_force(pid)
        time.sleep(0.15)

    with contextlib.suppress(OSError):
        paths.pid_file.unlink()
    with contextlib.suppress(OSError):
        paths.stop_file.unlink()
    if paths.status_file.is_file():
        with contextlib.suppress(OSError, ValueError):
            payload = json.loads(paths.status_file.read_text(encoding="utf-8"))
            if isinstance(payload, dict):
                payload["state"] = "stopped"
                payload["heartbeat_at"] = time.time()
                _atomic_write_json(paths.status_file, payload)
    return not is_pid_alive(pid)
