"""GUI 与 CLI 共享的数据后端：密钥/解密器/解析器的装配，会话/消息/搜索/统计查询。"""

from __future__ import annotations

import heapq
import json
import re
import sys
import time
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path

from wxwatch.dataroot import runtime_data_dir
from wxwatch.decryptor import Decryptor, mute_c_stderr
from wxwatch.parser import Parser

PROJECT = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) \
    else Path(__file__).resolve().parent.parent.parent
DATA_DIR = runtime_data_dir(PROJECT)
KEYS_FILE = DATA_DIR / "keys.json"
CONFIG_FILE = DATA_DIR / "config.json"
MIRROR_DIR = DATA_DIR / "mirror"
OUTPUT_DIR = DATA_DIR / "output"
DAEMON_DIR = DATA_DIR / "daemon"
THUMB_CACHE = OUTPUT_DIR / ".thumbcache"
EMOJI_CACHE = OUTPUT_DIR / ".emojicache"
AVATAR_CACHE = OUTPUT_DIR / ".avatarcache"
SNS_CACHE = OUTPUT_DIR / ".snscache"


def cli_invocation(args: list[str]) -> tuple[str, list[str]]:
    """GUI 内调用 CLI 子命令的统一入口（可执行文件, 完整参数）。

    冻结（PyInstaller）时 exe 自身即 CLI：wxwatch.exe extract-keys …
    源码运行时优先复用当前启动 GUI 的 Python 解释器（兼容 conda / venv / 系统 Python），
    不可用时再回退到项目内的 .venv。"""
    if getattr(sys, "frozen", False):
        return sys.executable, list(args)
    if sys.executable and Path(sys.executable).exists():
        py = Path(sys.executable)
    else:
        py = (PROJECT / ".venv" / "Scripts" / "python.exe" if sys.platform == "win32"
              else PROJECT / ".venv" / "bin" / "python")
    return str(py), [str(PROJECT / "main.py"), *args]


class Backend:
    def __init__(self, db_storage: Path | None = None, *, daemon_dir: Path | None = None):
        self.daemon_dir = Path(daemon_dir) if daemon_dir is not None else DAEMON_DIR
        if db_storage is None:
            from wxwatch.dataroot import locate_db_storage

            db_storage = locate_db_storage()
            if db_storage is None:
                raise RuntimeError("未找到微信 4.x 数据目录 db_storage")
        if not KEYS_FILE.exists() and sys.platform == "darwin":
            try:
                from wxwatch.keyscan_mac import import_legacy_keys_mac

                import_legacy_keys_mac(db_storage, KEYS_FILE)
            except Exception:
                pass
        if not KEYS_FILE.exists():
            hint = (
                ".venv/bin/python main.py extract-keys"
                if sys.platform == "darwin"
                else "sudo .venv/bin/python main.py extract-keys"
            )
            raise RuntimeError(f"缺少 keys.json，请先运行: {hint}")
        keys = json.loads(KEYS_FILE.read_text(encoding="utf-8"))
        self.db_storage = db_storage
        self.dec = Decryptor(db_storage, keys, MIRROR_DIR)
        self.parser = Parser(self.dec, db_storage.parent)
        self._sessions: list[dict] | None = None
        self._avatars = None

    # ---------- 会话 ----------

    def sessions(self, refresh: bool = False) -> list[dict]:
        if self._sessions is None or refresh:
            self._sessions = self.parser.sessions()
        return self._sessions

    def session_msg_present(self) -> set[str]:
        """有消息的会话 username 集合（每张表 EXISTS 探测，远快于 COUNT(*)；带缓存）。"""
        if getattr(self, "_present", None) is not None:
            return self._present
        present: set[str] = set()
        by_db: dict[str, list[tuple[str, str]]] = {}
        for rel, table, talker in self.parser._resolve_msg_tables():
            by_db.setdefault(rel, []).append((table, talker))
        for rel, items in by_db.items():
            try:
                conn = self.dec.connect(rel)
            except Exception:
                continue  # 镜像瞬时不可用，下次刷新自愈
            try:
                for table, talker in items:
                    try:
                        with mute_c_stderr():
                            row = conn.execute(f'SELECT 1 FROM "{table}" LIMIT 1').fetchone()
                        if row:
                            present.add(talker)
                    except Exception:
                        continue
            finally:
                conn.close()
        self._present = present
        return present

    # ---------- 媒体解码 ----------

    @contextmanager
    def open_voice_lookup(self):
        """Reuse media-shard connections for one export, on its worker thread."""
        from wxwatch.decryptor import sqlite
        from wxwatch.voice import VoiceIndex

        with ExitStack() as stack:
            indexes = None

            def lookup(msg: dict) -> bytes | None:
                nonlocal indexes
                if indexes is None:
                    indexes = []
                    for rel in sorted(self.dec.keys):
                        if not re.fullmatch(r"message/media_\d+\.db", rel, re.IGNORECASE):
                            continue
                        try:
                            conn = stack.enter_context(closing(self.dec.connect(rel)))
                            indexes.append(VoiceIndex(conn))
                        except (sqlite.DatabaseError, OSError):
                            continue
                for index in indexes:
                    try:
                        if data := index.lookup(msg):
                            return data
                    except sqlite.DatabaseError:
                        continue
                return None

            yield lookup

    def image_keys(self) -> tuple[bytes | None, int | None]:
        if getattr(self, "_img_keys", None) is None:
            from wxwatch.imagedat import load_image_keys

            key, xor_key = load_image_keys(CONFIG_FILE)
            if key is None:
                try:
                    from wxwatch.imagekey import ensure_image_key_offline

                    if ensure_image_key_offline(self.db_storage.parent):
                        key, xor_key = load_image_keys(CONFIG_FILE)
                except Exception:
                    pass
            self._img_keys = (key, xor_key)
        return self._img_keys

    def image_key(self) -> bytes | None:
        return self.image_keys()[0]

    def media_preview(self, path: str) -> str | None:
        """把 .dat 图片解密并转成缩略缓存 jpg，返回缓存路径（可直接显示）。"""
        from wxwatch.imagedat import decode_dat

        p = Path(path)
        THUMB_CACHE.mkdir(parents=True, exist_ok=True)
        cache = THUMB_CACHE / (p.stem + ".img")
        if cache.exists():
            return str(cache)
        key, xor_key = self.image_keys()
        raw = decode_dat(p, key, xor_key)
        if raw is None:
            return None
        cache.write_bytes(raw)
        return str(cache)

    def resolve_emoji(self, msg: dict, *, allow_network: bool = True) -> str | None:
        """解析并缓存微信表情（GIF/PNG/WEBP/JPG），返回本地文件路径。"""
        from wxwatch.emoji import resolve_emoji_file

        try:
            emo_index = self.parser.emoticon_index()
        except Exception:
            emo_index = None
        p = resolve_emoji_file(
            msg,
            EMOJI_CACHE,
            emoticon_index=emo_index,
            allow_network=allow_network,
        )
        return str(p) if p else None

    # ---------- 真实用户 / 群聊头像 ----------

    def avatar_store(self):
        if self._avatars is None:
            from wxwatch.avatar import AvatarStore

            self._avatars = AvatarStore(self.dec, self.parser, AVATAR_CACHE)
        return self._avatars

    def avatar_path(self, username: str | None, *, allow_network: bool = False) -> str | None:
        """返回用户或群聊真实头像的本地文件路径（默认仅查本地库与磁盘缓存，不阻塞网络）。"""
        if not username:
            return None
        store = self.avatar_store()
        p = store.resolve(username, allow_network=allow_network) if allow_network else store.get_cached(username)
        return str(p) if p else None

    def group_member_avatar_paths(self, room_username: str, limit: int = 4, *, allow_network: bool = False) -> list[str]:
        """群聊本身无头像时，收集前 limit 位群成员的真实头像路径用于拼图。"""
        if not room_username or not room_username.endswith("@chatroom"):
            return []
        members = self.parser.chatroom_members(room_username)
        if not members:
            return []
        store = self.avatar_store()
        paths: list[str] = []
        for m in members:
            p = store.resolve(m, allow_network=allow_network) if allow_network else store.get_cached(m)
            if p is not None:
                paths.append(str(p))
                if len(paths) >= limit:
                    break
        return paths

    def media_preview_for(self, msg: dict) -> tuple[str | None, str | None]:
        """返回 (预览路径, 点击打开路径)。

        优先级：表情缓存/CDN → 微信自身解码缓存 temp/ImageUtils/<md5>{_h,}.jpg
        → 视频 _thumb.jpg → 解密 .dat（需对应格式密钥）。"""
        if msg.get("type") in ("emoji", "appmsg/emoji"):
            p = self.resolve_emoji(msg)
            return (p, p) if p else (None, None)
        cache_dir = self.db_storage.parent / "temp" / "ImageUtils"
        md5v = msg.get("media_md5")
        if md5v:
            for name in (f"{md5v}_h.jpg", f"{md5v}.jpg"):
                p = cache_dir / name
                if p.exists():
                    return str(p), str(p)
        files = msg.get("media_files") or []
        if msg.get("type") == "video":
            thumb = next((f for f in files if f.endswith("_thumb.jpg")), None)
            mp4 = next((f for f in files if f.lower().endswith(".mp4")), None)
            return thumb, mp4 or thumb
        if files:
            p = self.media_preview(files[0])
            return p, p
        return None, None

    def session_msg_stats(self, refresh: bool = False, cancel=None) -> dict[str, dict]:
        """统计每个有消息会话的条数与最早/最晚消息时间戳（跨消息分片合并）。"""
        if not refresh and getattr(self, "_msg_stats", None) is not None:
            return self._msg_stats
        stats: dict[str, dict] = {}
        by_db: dict[str, list[tuple[str, str]]] = {}
        for rel, table, talker in self.parser._resolve_msg_tables():
            if cancel and cancel():
                return {}
            by_db.setdefault(rel, []).append((table, talker))
        for rel, items in by_db.items():
            if cancel and cancel():
                return {}
            try:
                conn = self.dec.connect(rel)
            except Exception:
                continue
            try:
                for table, talker in items:
                    if cancel and cancel():
                        return {}
                    try:
                        with mute_c_stderr():
                            row = conn.execute(
                                f'SELECT count(*), min(create_time), max(create_time) FROM "{table}"'
                            ).fetchone()
                    except Exception:
                        continue
                    if not row or not row[0]:
                        continue
                    cnt = int(row[0])
                    min_ts = _norm_ts(row[1])
                    max_ts = _norm_ts(row[2])
                    prev = stats.get(talker)
                    if prev is None:
                        stats[talker] = {"count": cnt, "min_ts": min_ts, "max_ts": max_ts}
                    else:
                        prev["count"] += cnt
                        if min_ts is not None and (prev["min_ts"] is None or min_ts < prev["min_ts"]):
                            prev["min_ts"] = min_ts
                        if max_ts is not None and (prev["max_ts"] is None or max_ts > prev["max_ts"]):
                            prev["max_ts"] = max_ts
            finally:
                conn.close()
        self._msg_stats = stats
        self._present = set(stats)
        return stats

    def exportable_sessions(self, refresh: bool = False, cancel=None) -> list[dict]:
        """返回可导出的有消息会话列表（附带条数与起止时间），按最近消息倒序。"""
        stats = self.session_msg_stats(refresh=refresh, cancel=cancel)
        if cancel and cancel():
            return []
        by_user = {s["username"]: s for s in self.sessions(refresh=refresh)}
        items: list[dict] = []
        for talker, st in stats.items():
            base = by_user.get(talker)
            if base:
                rec = dict(base)
            else:
                rec = {
                    "username": talker,
                    "display_name": self.parser.display_name(talker) or talker,
                    "type": "group" if talker.endswith("@chatroom") else "single",
                    "last_time": fmt_ts(st["max_ts"]) if st["max_ts"] else None,
                    "last_msg_preview": "",
                }
            rec["msg_count"] = st["count"]
            rec["first_ts"] = st["min_ts"]
            rec["last_ts"] = st["max_ts"]
            rec["first_time"] = fmt_ts(st["min_ts"]) if st["min_ts"] else ""
            if not rec.get("last_time") and st["max_ts"]:
                rec["last_time"] = fmt_ts(st["max_ts"])
            items.append(rec)
        items.sort(key=lambda s: (s.get("last_ts") or 0, s.get("last_time") or ""), reverse=True)
        return items

    # ---------- 消息（按会话，直接查镜像库） ----------

    def messages_for(self, talker: str, limit: int | None = 300,
                     before: tuple[str, int] | None = None,
                     start_ts: int | None = None,
                     end_ts: int | None = None) -> list[dict]:
        """取某会话的消息（跨分片合并），支持可选条数上限与起止时间戳过滤。

        before: (db_rel, local_id) 分页上界，取更早的消息。
        start_ts / end_ts: Unix 秒级时间戳闭区间 [start_ts, end_ts]（自动兼容毫秒级 create_time）。
        """
        tables = [(rel, t) for rel, t, u in self.parser._resolve_msg_tables()
                  if u == talker]
        out: list[dict] = []
        for rel, table in tables:
            try:
                conn = self.dec.connect(rel)
            except Exception:
                continue  # 镜像瞬时不可用，跳过该分片
            try:
                n2i = self.parser.name2id(rel, conn)
                sql = (f'SELECT local_id, server_id, local_type, sort_seq, real_sender_id,'
                       f' create_time, message_content, packed_info_data FROM "{table}"')
                conds: list[str] = []
                params: list = []
                if before and before[0] == rel:
                    conds.append("local_id < ?")
                    params.append(before[1])
                if start_ts is not None:
                    conds.append("(CASE WHEN create_time > 1000000000000 THEN create_time / 1000 ELSE create_time END) >= ?")
                    params.append(int(start_ts))
                if end_ts is not None:
                    conds.append("(CASE WHEN create_time > 1000000000000 THEN create_time / 1000 ELSE create_time END) <= ?")
                    params.append(int(end_ts))
                if conds:
                    sql += " WHERE " + " AND ".join(conds)
                sql += " ORDER BY local_id DESC"
                if limit is not None:
                    sql += " LIMIT ?"
                    params.append(int(limit))
                try:
                    with mute_c_stderr():
                        rows = conn.execute(sql, tuple(params)).fetchall()
                except Exception:
                    continue  # 撕裂镜像：跳过该分片，下次刷新自愈
                for row in rows:
                    try:
                        out.append(self.parser._normalize(rel, table, talker, row, n2i))
                    except Exception:
                        continue
            finally:
                conn.close()
        out.sort(key=lambda m: (m.get("sort_seq") or 0, m.get("timestamp") or 0, m.get("local_id") or 0))
        if limit is not None:
            out = out[-limit:]
        return self._restore_revoked_in_chat(talker, out)

    def _restore_revoked_in_chat(self, talker: str, msgs: list[dict]) -> list[dict]:
        """若后台守护已拦截该会话中的撤回消息，在会话流中原位恢复撤回前的原始消息。"""
        if not msgs:
            return msgs
        from wxwatch.daemon import DaemonPaths, DaemonStore
        from wxwatch.recall import parse_revoke_xml

        paths = DaemonPaths.from_dir(getattr(self, "daemon_dir", DAEMON_DIR))
        if not paths.db_path.is_file():
            return msgs
        try:
            with DaemonStore(paths.db_path) as store:
                by_tl, by_sid = store.find_revoked_for_talker(talker)
        except Exception:
            return msgs
        if not by_tl and not by_sid:
            return msgs

        existing_sids = {
            int(m["server_id"])
            for m in msgs
            if m.get("type") != "system" and isinstance(m.get("server_id"), int) and m["server_id"] > 0
        }
        restored_list: list[dict] = []
        for m in msgs:
            tl_key = (str(m.get("table") or ""), int(m.get("local_id") or 0))
            sid = m.get("server_id") if isinstance(m.get("server_id"), int) else None
            if tl_key in by_tl:
                orig = dict(by_tl[tl_key])
                orig["_revoked"] = True
                restored_list.append(orig)
                continue
            if m.get("type") == "system":
                rev = parse_revoke_xml(m.get("content"))
                if rev is not None:
                    target_sid = rev.get("target_server_id") or sid
                    if target_sid and int(target_sid) in by_sid and int(target_sid) not in existing_sids:
                        orig = dict(by_sid[int(target_sid)])
                        orig["_revoked"] = True
                        if not orig.get("_revoke_tip"):
                            orig["_revoke_tip"] = rev["tip"]
                        restored_list.append(orig)
                        continue
            elif sid and sid in by_sid:
                orig = dict(m)
                cached = by_sid[sid]
                orig["_revoked"] = True
                orig["_revoke_tip"] = cached.get("_revoke_tip")
                orig["_revoked_at"] = cached.get("_revoked_at")
                restored_list.append(orig)
                continue
            restored_list.append(m)
        return restored_list

    # ---------- 搜索（直接扫描加密消息库，不依赖先执行 parse） ----------

    @staticmethod
    def _search_timestamp(message: dict) -> float:
        value = message.get("timestamp") or 0
        try:
            value = float(value)
        except (TypeError, ValueError):
            return 0.0
        return value / 1000.0 if value > 1000000000000 else value

    @staticmethod
    def _search_text(message: dict) -> str:
        fields = (
            "content", "title", "desc", "emoji_caption", "emoji_package",
            "talker", "talker_name", "sender", "sender_name", "file_name",
        )
        values = [str(message.get(k) or "") for k in fields]
        attrs = message.get("media_attrs") or {}
        if isinstance(attrs, dict):
            values.extend(str(v or "") for v in attrs.values())
        return " ".join(values).casefold()

    def _search_database(self, keyword: str, talker: str | None,
                         type_filter: str | None, limit: int,
                         cancel=None, progress=None):
        """Search every Msg_* table and normalize rows exactly like the chat view.

        The old implementation only searched output/messages.jsonl, which is an
        optional artifact produced by the CLI parser. A fresh GUI installation
        therefore always returned zero results. This path reads the encrypted
        mirror directly and works before any full parse/export has run.
        """
        heap: list[tuple[tuple[float, int, int], int, dict]] = []
        seen: set[tuple[str, int]] = set()
        scanned = 0
        sequence = 0
        tables = self.parser._resolve_msg_tables()
        for rel, table, table_talker in tables:
            if talker and table_talker != talker:
                continue
            if cancel and cancel():
                return
            try:
                conn = self.dec.connect(rel)
            except Exception:
                continue
            try:
                n2i = self.parser.name2id(rel, conn)
                sql = (
                    f'SELECT local_id, server_id, local_type, sort_seq, real_sender_id, '
                    f'create_time, message_content, packed_info_data FROM "{table}" '
                    'ORDER BY local_id DESC'
                )
                with mute_c_stderr():
                    rows = conn.execute(sql)
                    for row in rows:
                        scanned += 1
                        if cancel and cancel():
                            return
                        if progress and scanned % 1000 == 0:
                            progress(scanned)
                        try:
                            message = self.parser._normalize(rel, table, table_talker, row, n2i)
                        except Exception:
                            continue
                        if talker and message.get("talker") != talker:
                            continue
                        mtype = str(message.get("type") or "")
                        if type_filter:
                            if type_filter == "emoji":
                                matches_type = mtype in {"emoji", "appmsg/emoji"}
                            else:
                                matches_type = mtype.startswith(type_filter)
                            if not matches_type:
                                continue
                        if keyword and keyword not in self._search_text(message):
                            continue
                        key = (rel + ":" + table, int(message.get("local_id") or 0))
                        if key in seen:
                            continue
                        seen.add(key)
                        sequence += 1
                        rank = (
                            self._search_timestamp(message),
                            int(message.get("sort_seq") or 0),
                            int(message.get("local_id") or 0),
                        )
                        item = (rank, sequence, message)
                        if len(heap) < limit:
                            heapq.heappush(heap, item)
                        elif rank > heap[0][0]:
                            heapq.heapreplace(heap, item)
            except Exception:
                # A torn mirror or schema variant should not hide results from
                # other shards. The next refresh will retry this database.
                continue
            finally:
                conn.close()
        for _rank, _sequence, message in sorted(heap, key=lambda item: item[0], reverse=True):
            if cancel and cancel():
                return
            yield message

    def search(self, keyword: str | None = None, talker: str | None = None,
               type_filter: str | None = None, limit: int = 500,
               cancel=None, progress=None):
        """Search current encrypted message shards; blank keyword browses recent rows."""
        kw = (keyword or "").strip().casefold()
        yield from self._search_database(kw, talker, type_filter, max(1, limit), cancel, progress)

    # ---------- 实时 ----------

    def make_watcher(self, on_message, *, skip_history: bool = True, on_ready=None):
        from wxwatch.watcher import MessageWatcher

        return MessageWatcher(
            self.dec,
            self.parser,
            OUTPUT_DIR,
            verbose=False,
            persist=False,
            on_message=on_message,
            skip_history=skip_history,
            on_ready=on_ready,
        )

    # ---------- 独立后台守护协同 ----------

    def daemon_status(self) -> dict:
        from wxwatch.daemon import get_daemon_status

        return get_daemon_status(self.daemon_dir)

    def start_daemon(self, *, reset_cursors: bool = False) -> dict:
        from wxwatch.daemon import start_daemon_background

        return start_daemon_background(
            self.daemon_dir,
            db_storage=self.db_storage,
            reset_cursors=reset_cursors,
        )

    def stop_daemon(self) -> bool:
        from wxwatch.daemon import stop_daemon

        return stop_daemon(self.daemon_dir)

    def open_daemon_store(self):
        from wxwatch.daemon import DaemonPaths, DaemonStore

        paths = DaemonPaths.from_dir(self.daemon_dir)
        return DaemonStore(paths.db_path)

    def revoked_messages(
        self,
        *,
        talker: str | None = None,
        type_filter: str | None = None,
        keyword: str | None = None,
        start_ts: float | None = None,
        end_ts: float | None = None,
        limit: int = 300,
        prepare_preview: bool = False,
    ) -> list[dict]:
        """查询后台防撤回守护已拦截的消息记录（可选在后台线程预生成缩略预览路径）。"""
        from wxwatch.daemon import DaemonPaths, DaemonStore

        paths = DaemonPaths.from_dir(self.daemon_dir)
        if not paths.db_path.is_file():
            return []
        with DaemonStore(paths.db_path) as store:
            items = store.query_revoked(
                talker=talker,
                type_filter=type_filter,
                keyword=keyword,
                start_ts=start_ts,
                end_ts=end_ts,
                limit=limit,
            )
        if prepare_preview:
            for m in items:
                if m.get("_preview_path") and Path(str(m["_preview_path"])).is_file():
                    continue
                if m.get("type") in ("image", "video", "emoji", "appmsg/emoji"):
                    try:
                        preview, open_path = self.media_preview_for(m)
                        if preview:
                            m["_preview_path"] = preview
                        if open_path and not m.get("_open_path"):
                            m["_open_path"] = open_path
                    except Exception:
                        pass
        return items

    # ---------- 朋友圈解析与导出（P2） ----------

    def sns_parser(self):
        if getattr(self, "_sns_parser", None) is None:
            from wxwatch.sns import SnsParser

            self._sns_parser = SnsParser(self.dec, self.parser, self.db_storage.parent)
        return self._sns_parser

    def sns_authors(self, refresh: bool = False) -> list[dict]:
        if refresh or getattr(self, "_sns_authors", None) is None:
            self._sns_authors = self.sns_parser().authors()
        return self._sns_authors

    def sns_cache_dir(self) -> Path:
        return getattr(self, "_sns_cache_dir", None) or SNS_CACHE

    def fetch_sns_media(
        self,
        feed_id: str,
        idx: int,
        med: dict,
        *,
        kind: str = "full",
        allow_network: bool = True,
    ) -> str | None:
        from wxwatch.sns import resolve_or_fetch_sns_media

        img_key, xor_key = self.image_keys()
        p = resolve_or_fetch_sns_media(
            str(feed_id or "0"),
            int(idx),
            med,
            self.sns_cache_dir(),
            kind=kind,
            allow_network=allow_network,
            image_key=img_key,
            xor_key=xor_key,
        )
        return str(p) if p and p.is_file() else None

    def iter_moments(
        self,
        *,
        usernames: list[str] | set[str] | None = None,
        start_ts: int | None = None,
        end_ts: int | None = None,
        keyword: str | None = None,
        limit: int | None = None,
        prepare_preview: bool = False,
        allow_network: bool = True,
        cancel=None,
        progress=None,
    ):
        sp = self.sns_parser()
        for item in sp.iter_moments(
            usernames=usernames,
            start_ts=start_ts,
            end_ts=end_ts,
            keyword=keyword,
            limit=limit,
            resolve_local_media=True,
            cancel=cancel,
            progress=progress,
        ):
            if prepare_preview:
                uname = item.get("username")
                if uname and hasattr(self, "avatar_path"):
                    try:
                        av = self.avatar_path(uname, allow_network=False)
                        if av:
                            item["_avatar_path"] = av
                    except Exception:
                        pass
                fid = str(item.get("feed_id") or "0")
                for idx, med in enumerate(item.get("media") or []):
                    if cancel and cancel():
                        break
                    if med.get("is_live_photo"):
                        continue
                    prev = self.fetch_sns_media(fid, idx, med, kind="thumb", allow_network=allow_network)
                    if prev:
                        med["_preview_path"] = prev
            yield item

    def export_moments(
        self,
        *,
        out_dir: Path,
        fmt: str = "html",
        usernames: list[str] | set[str] | None = None,
        start_ts: int | None = None,
        end_ts: int | None = None,
        keyword: str | None = None,
        time_label: str = "全部时间",
        user_label: str = "全部好友",
        include_media: bool = True,
        allow_network: bool = True,
        cancel=None,
        progress=None,
        on_media_progress=None,
    ) -> dict:
        from wxwatch.sns import export_moments_to_dir

        feeds = list(
            self.iter_moments(
                usernames=usernames,
                start_ts=start_ts,
                end_ts=end_ts,
                keyword=keyword,
                cancel=cancel,
                progress=progress,
            )
        )
        img_key, xor_key = self.image_keys()
        return export_moments_to_dir(
            feeds,
            out_dir,
            fmt=fmt,
            time_label=time_label,
            user_label=user_label,
            include_media=include_media,
            allow_network=allow_network,
            cache_dir=self.sns_cache_dir(),
            image_key=img_key,
            xor_key=xor_key,
            cancel=cancel or (lambda: False),
            on_media_progress=on_media_progress,
        )


def _norm_ts(ts) -> int | None:
    if ts is None:
        return None
    try:
        val = int(ts)
    except (TypeError, ValueError):
        return None
    if val <= 0:
        return None
    if val > 10**12:
        val //= 1000
    return val


def fmt_ts(ts) -> str:
    val = _norm_ts(ts)
    if val is None:
        return "-"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(val))
    except (ValueError, OverflowError, OSError):
        return str(ts)


_PREVIEW_TYPE_LABELS = {
    "image": "图片",
    "video": "视频",
    "voice": "语音",
    "emoji": "表情",
    "appmsg/emoji": "表情",
    "location": "位置",
    "card": "名片",
    "voip": "通话",
    "system": "系统消息",
    "pat": "拍一拍",
}


def msg_preview(msg: dict, maxlen: int = 60) -> str:
    mtype = str(msg.get("type") or "")
    if mtype in ("emoji", "appmsg/emoji"):
        from wxwatch.emoji import emoji_label

        p = emoji_label(msg)
    elif msg.get("content"):
        p = str(msg["content"])
        # voip / 系统消息（含 revokemsg、sysmsgtemplate 等）可能是 XML，提取可读文本
        stripped = p.lstrip()
        if "<" in stripped and (
            stripped.startswith("<")
            or "<sysmsg" in stripped
            or "<voipmsg" in stripped
        ):
            import re as _re
            from wxwatch.recall import parse_revoke_xml

            rev = parse_revoke_xml(p)
            if rev and rev.get("tip"):
                p = rev["tip"]
            else:
                # sysmsgtemplate：提取 <plain> 或 CDATA，否则剔除标签
                cd = _re.findall(r"<!\[CDATA\[(.*?)\]\]>", p, _re.S)
                useful = [
                    c.strip()
                    for c in cd
                    if c.strip()
                    and not c.strip().startswith("<")
                    and not _re.fullmatch(r"\$[^$]+\$", c.strip())
                ]
                if useful:
                    p = " ".join(useful)
                elif stripped.startswith(("<?xml", "<voipmsg", "<sysmsg")) or "<sysmsg" in stripped:
                    p = f"[{_PREVIEW_TYPE_LABELS.get(mtype, mtype or '系统消息')}]"
    elif msg.get("title"):
        p = f"[{mtype.split('/')[-1] or '分享'}] {msg['title']}"
    elif msg.get("file"):
        p = f"[文件] {msg['file'].get('name')}"
    elif msg.get("quote"):
        p = f"[引用] {msg['quote'].get('content')}"
    else:
        p = f"[{_PREVIEW_TYPE_LABELS.get(mtype, mtype or '?')}]"
    p = " ".join(str(p).split())
    return p[:maxlen] + "…" if len(p) > maxlen else p
