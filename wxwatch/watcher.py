"""文件变化监听 + 增量解析。

微信 db 用 WAL 模式且 WAL 预分配固定 4MB，文件大小不变，
因此监听 mtime（watchdog modified 事件，匹配 .db / .db-wal）。
事件去抖后：重拷 WAL 镜像 → 按游标增量解析新消息 → 追加 JSONL 输出。
"""

from __future__ import annotations

import json
import threading
import time
from hashlib import md5 as _md5
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


def md5(s: str) -> str:
    return _md5(s.encode()).hexdigest()

# 监听这些目录（相对 db_storage）
WATCH_DIRS = ["message", "session", "contact"]
WATCH_SUFFIXES = (".db", ".db-wal")
DEBOUNCE_SEC = 1.0


class _TriggerHandler(FileSystemEventHandler):
    """把相关文件事件转换为去抖后的触发信号。"""

    def __init__(self, trigger):
        self._trigger = trigger
        self._timer: threading.Timer | None = None
        self._lock = threading.Lock()

    def on_modified(self, event):
        self._maybe(event)

    def on_created(self, event):
        self._maybe(event)

    def _maybe(self, event):
        if event.is_directory:
            return
        if not event.src_path.endswith(WATCH_SUFFIXES):
            return
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
            self._timer = threading.Timer(DEBOUNCE_SEC, self._trigger)
            self._timer.daemon = True
            self._timer.start()

    def cancel(self):
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None


class MessageWatcher:
    def __init__(self, decryptor, parser, out_dir: Path, verbose: bool = True,
                 persist: bool = True, on_message=None,
                 skip_history: bool | None = None, on_ready=None,
                 initial_cursors: dict[str, int] | None = None,
                 on_cursors_changed=None, on_tick=None, on_after_parse=None):
        """persist=False 时只解析不落盘（GUI 实时预览 / Daemon 自定义存储用）；
        skip_history: 启动时是否只采集当前最大游标而不吐出历史消息（默认 persist=False 时为 True，避免 GUI 灌入几十万条历史导致卡死）；
        on_message: 每条新消息的回调（在解析线程中调用）；
        on_ready: 初始化完成回调 on_ready(table_count)；
        initial_cursors / on_cursors_changed / on_tick: 供独立后台 Daemon 注入外部游标持久化与心跳回调。"""
        self.dec = decryptor
        self.parser = parser
        self.out_dir = Path(out_dir)
        if persist:
            (self.out_dir / "chats").mkdir(parents=True, exist_ok=True)
        self.verbose = verbose
        self.persist = persist
        self.on_message = on_message
        self.skip_history = (not persist) if skip_history is None else bool(skip_history)
        self.on_ready = on_ready
        self.on_cursors_changed = on_cursors_changed
        self.on_tick = on_tick
        self.on_after_parse = on_after_parse
        self._state_file = self.out_dir / "state.json"
        if initial_cursors is not None:
            self._cursors = dict(initial_cursors)
        else:
            self._cursors = self._load_state() if persist else {}
        self._observer: Observer | None = None
        self._handler: _TriggerHandler | None = None
        self._running = False
        self._stop_event = threading.Event()
        self._lock = threading.Lock()

    def _load_state(self) -> dict[str, int]:
        if self._state_file.exists():
            try:
                return json.loads(self._state_file.read_text())
            except (json.JSONDecodeError, OSError):
                pass
        return {}

    def _save_state(self):
        if self.on_cursors_changed is not None:
            try:
                self.on_cursors_changed(dict(self._cursors))
            except Exception:
                pass
        if not self.persist:
            return
        self._state_file.write_text(json.dumps(self._cursors), encoding="utf-8")

    # ---------- 输出 ----------

    def _emit(self, msg: dict):
        if self.on_message is not None:
            try:
                self.on_message(msg)
            except Exception:
                pass
        if not self.persist:
            return
        line = json.dumps(msg, ensure_ascii=False)
        # 全局流（显式 UTF-8：Windows 控制台区域写入不能依赖默认编码）
        with open(self.out_dir / "messages.jsonl", "a", encoding="utf-8") as f:
            f.write(line + "\n")
        # 固定附加完整会话 ID 摘要，保证同名、清洗后同名和重启后的会话始终隔离。
        name = msg.get("talker_name") or msg["talker"]
        safe = "".join(c if c.isalnum() or c in " _-@" else "_" for c in name)[:64].strip()
        safe = f"{safe}__{md5(msg['talker'])}"
        with open(self.out_dir / "chats" / f"{safe}.jsonl", "a", encoding="utf-8") as f:
            f.write(line + "\n")
        if self.verbose:
            t = msg.get("time") or "??:??"
            who = msg.get("sender_name") or msg.get("talker_name") or msg["talker"]
            preview = self._preview(msg)
            print(f"[{t}] {msg.get('talker_name','?')}"
                  + (f" | {who}" if msg.get("sender") else "")
                  + f": {preview}")

    @staticmethod
    def _preview(msg: dict) -> str:
        if msg.get("content"):
            p = str(msg["content"])
        elif msg.get("title"):
            p = f"[{msg['type'].split('/')[-1]}] {msg['title']}"
        elif msg.get("file"):
            p = f"[文件] {msg['file'].get('name')}"
        elif msg.get("media_files"):
            p = f"[{msg['type']}] {msg['media_files'][0]}"
        else:
            p = f"[{msg.get('type','?')}]"
        p = p.splitlines()[0]
        return p[:80] + "…" if len(p) > 80 else p

    # ---------- 增量解析 ----------

    def init_cursors(self) -> int:
        """将游标快进到各消息表当前最新 local_id，不吐出历史消息。"""
        with self._lock:
            snap = self.parser.snapshot_cursors(cancel=self._stop_event.is_set)
            for tbl, lid in snap.items():
                self._cursors[tbl] = max(self._cursors.get(tbl, 0), lid)
            if self._cursors:
                self._save_state()
            return len(self._cursors)

    def parse_once(self) -> int:
        """执行一轮增量解析，返回新消息数。"""
        with self._lock:
            count = 0
            try:
                for msg in self.parser.iter_messages(since=self._cursors):
                    if self._stop_event.is_set():
                        break
                    self._emit(msg)
                    lid = msg.get("local_id")
                    if isinstance(lid, int):
                        self._cursors[msg["table"]] = max(
                            self._cursors.get(msg["table"], 0), lid)
                    count += 1
            except Exception as e:
                print(f"[WARN] 解析出错: {e}")
            if count and (self.persist or self.on_cursors_changed is not None):
                self._save_state()
            return count

    def refresh_conversations(self):
        if not self.persist:
            return
        try:
            sessions = self.parser.sessions()
            with open(self.out_dir / "conversations.json", "w", encoding="utf-8") as f:
                json.dump(sessions, f, ensure_ascii=False, indent=2)
        except Exception as e:
            print(f"[WARN] 会话列表更新失败: {e}")

    # ---------- 监听 ----------

    def start(self):
        self._stop_event.clear()
        self._running = True
        self._handler = _TriggerHandler(self._on_trigger)
        self._observer = Observer()
        for d in WATCH_DIRS:
            path = self.dec.db_storage / d
            if path.exists():
                self._observer.schedule(self._handler, str(path), recursive=False)
        self._observer.start()
        if self.skip_history and not self._cursors:
            if self.verbose:
                print("[*] 初始化实时监听游标（跳过历史消息）...")
            table_count = self.init_cursors()
            if self.verbose:
                print(f"[*] 就绪，已锁定 {table_count} 张会话表。开始监听新消息 (Ctrl+C 退出)")
            if self.on_ready is not None and not self._stop_event.is_set():
                try:
                    self.on_ready(table_count)
                except Exception:
                    pass
        else:
            if self.verbose:
                print("[*] 初始全量解析 ...")
            n = self.parse_once()
            self.refresh_conversations()
            if self.verbose:
                print(f"[*] 完成，{n} 条消息。开始监听文件变化 (Ctrl+C 退出)")
            if self.on_ready is not None and not self._stop_event.is_set():
                try:
                    self.on_ready(len(self._cursors))
                except Exception:
                    pass
        try:
            while self._running and not self._stop_event.is_set():
                if self.on_tick is not None:
                    try:
                        self.on_tick()
                    except Exception:
                        pass
                self._stop_event.wait(0.25)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def _on_trigger(self):
        if not self._running or self._stop_event.is_set():
            return
        # 文件变化可能带来新会话表，刷新表发现；不清空已有联系人避免并发重读抖动
        self.parser._msg_tables = None
        n = self.parse_once()
        if n:
            self.refresh_conversations()
            if self.verbose:
                print(f"[*] +{n} 条新消息 ({time.strftime('%H:%M:%S')})")
        
        # P1：WAL 触发增量解析后立即回调守护钩子，支持原地 UPDATE 型撤回的秒级检测
        if self.on_after_parse is not None:
            try:
                self.on_after_parse(n)
            except Exception as e:
                if self.verbose:
                    print(f"[WARN] on_after_parse 钩子执行失败: {e}")

    def stop(self):
        self._running = False
        self._stop_event.set()
        if self._handler is not None:
            self._handler.cancel()
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=5)
            except Exception:
                pass
            self._observer = None
        self._save_state()
