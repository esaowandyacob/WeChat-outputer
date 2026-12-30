"""P1 防撤回引擎（RecallGuard）：双模撤回检测 + 零拷贝媒体硬链接暂存 + 语音预抓取永久归档。

微信 4.x 撤回机制实测兼容两种形态：
1. 原地 UPDATE 覆盖型（微信 4.x 主流）：对方/自己撤回消息时，微信不新增行，而是直接对原消息行执行 UPDATE，
   保留原 `local_id` 与 `server_id`，将 `local_type` 改为 `10000`，`message_content` 覆盖为
   `<sysmsg type="revokemsg"><revokemsg><content>“xxx”撤回了一条消息</content><revoketime>0</revoketime></revokemsg></sysmsg>`，
   并同步从磁盘删除对应的图片 `.dat` / 视频 / 附件文件；
2. 新增系统行引用型（跨端/部分版本）：新增一条 `local_type=10000` 系统消息，XML 内通过 `<msgid>` 或 `<newmsgid>`
   指向被撤回原消息的 `server_id`，提示文案位于 `<replacemsg>` 或 `<content>`。

本模块在消息到达瞬间对媒体文件建立硬链接保护（跨分区自动回退拷贝）并从 `media_*.db` 预提取 SILK 语音，
一旦检测到撤回立即将原消息与媒体（自动解码图片为 JPG/PNG、转码语音为 MP3/WAV）永久归档到 `daemon/revoked_media/`
与 `daemon/revoked_messages.jsonl`，并更新 `realtime.db` 供主客户端在「防撤回」「会话」「实时监听」页直接展示。
"""

from __future__ import annotations

import contextlib
import html
import json
import os
import re
import shutil
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from wxwatch.dataroot import runtime_data_dir
from wxwatch.decryptor import mute_c_stderr

# 普通消息微信撤回上限 2 分钟，留足 6 分钟余量；文档附件微信允许 3 小时内撤回
RECALL_WINDOW_DEFAULT_SEC = 360.0
RECALL_WINDOW_FILE_SEC = 3 * 3600 + 300.0
STAGING_CLEANUP_INTERVAL_SEC = 60.0

_SENDER_PREFIX_RE = re.compile(r"^[A-Za-z0-9_.@-]{2,128}:\s*\n", re.S)
_XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_CUSTOM_TAG_RE = re.compile(r"</?_wc_custom_link_[^>]*>", re.I)
_REVOKE_BLOCK_RE = re.compile(r"<revokemsg\b.*?</revokemsg>", re.S | re.I)
_REPLACEMSG_RE = re.compile(
    r"<replacemsg>\s*(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?\s*</replacemsg>", re.S | re.I
)
_CONTENT_TAG_RE = re.compile(
    r"<content>\s*(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?\s*</content>", re.S | re.I
)
_NEWMSGID_RE = re.compile(r"<newmsgid>\s*(\d+)\s*</newmsgid>", re.I)
_MSGID_RE = re.compile(r"<msgid>\s*(\d+)\s*</msgid>", re.I)
_SESSION_RE = re.compile(
    r"<session>\s*(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?\s*</session>", re.S | re.I
)
_REVOKETIME_RE = re.compile(r"<revoketime>\s*(\d+)\s*</revoketime>", re.I)

_MEDIA_TYPES = frozenset(
    {
        "image",
        "video",
        "voice",
        "emoji",
        "appmsg/emoji",
        "appmsg/file",
        "appmsg/image_forward",
        "appmsg/file_forward",
    }
)


def _clean_tip(raw: str | None) -> str:
    if not raw:
        return ""
    txt = _CUSTOM_TAG_RE.sub("", raw)
    txt = re.sub(r"<[^>]+>", "", txt)
    txt = html.unescape(txt)
    return " ".join(txt.split()).strip()


def parse_revoke_xml(content: object) -> dict | None:
    """解析微信撤回系统消息 XML。非撤回消息返回 None。

    返回字典包含：
      - tip: 可读撤回提示（如 '“张三”撤回了一条消息'）
      - target_server_id: int | None（新增行模式下的 <newmsgid> 或 <msgid>）
      - session: str | None
      - revoke_time: int | None
    """
    if content is None:
        return None
    text = str(content).strip()
    if not text:
        return None
    if "&lt;" in text and "<" not in text:
        text = html.unescape(text)
    text = _SENDER_PREFIX_RE.sub("", text, count=1).strip()

    low = text.lower()
    is_xml_revoke = "<revokemsg" in low or 'type="revokemsg"' in low or "type='revokemsg'" in low
    if not is_xml_revoke:
        return None

    clean_xml = _XML_ILLEGAL_RE.sub("", text)
    start = clean_xml.find("<sysmsg")
    if start >= 0:
        end = clean_xml.rfind("</sysmsg>")
        xml_slice = clean_xml[start : end + len("</sysmsg>")] if end > start else clean_xml[start:]
    else:
        m_blk = _REVOKE_BLOCK_RE.search(clean_xml)
        xml_slice = m_blk.group(0) if m_blk else clean_xml

    tip = ""
    target_sid: int | None = None
    session: str | None = None
    rev_time: int | None = None

    try:
        root = ET.fromstring(xml_slice)
    except ET.ParseError:
        root = None

    if root is not None:
        rev_node = root if root.tag.lower() == "revokemsg" else root.find(".//revokemsg")
        scope = rev_node if rev_node is not None else root
        for tag in ("replacemsg", "content"):
            el = scope.find(tag)
            if el is not None:
                candidate = _clean_tip("".join(el.itertext()))
                if candidate:
                    tip = candidate
                    break
        for id_tag in ("newmsgid", "msgid"):
            val = (scope.findtext(id_tag) or "").strip()
            if val.isdigit() and int(val) > 0:
                target_sid = int(val)
                break
        sess_val = (scope.findtext("session") or "").strip()
        if sess_val:
            session = sess_val
        rt_val = (scope.findtext("revoketime") or "").strip()
        if rt_val.isdigit() and int(rt_val) > 0:
            rev_time = int(rt_val)

    # 正则兜底（应对截断或未闭合标签）
    if not tip:
        for rx in (_REPLACEMSG_RE, _CONTENT_TAG_RE):
            m = rx.search(xml_slice)
            if m:
                candidate = _clean_tip(m.group(1))
                if candidate:
                    tip = candidate
                    break
    if target_sid is None:
        for rx in (_NEWMSGID_RE, _MSGID_RE):
            m = rx.search(xml_slice)
            if m and int(m.group(1)) > 0:
                target_sid = int(m.group(1))
                break
    if session is None:
        m = _SESSION_RE.search(xml_slice)
        if m and m.group(1).strip():
            session = m.group(1).strip()
    if rev_time is None:
        m = _REVOKETIME_RE.search(xml_slice)
        if m and int(m.group(1)) > 0:
            rev_time = int(m.group(1))

    return {
        "tip": tip or "撤回了一条消息",
        "target_server_id": target_sid,
        "session": session,
        "revoke_time": rev_time,
    }


def _detect_image_ext(raw: bytes) -> str:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if raw.startswith(b"GIF8"):
        return ".gif"
    if raw.startswith(b"RIFF"):
        return ".webp"
    if raw.startswith(b"BM"):
        return ".bmp"
    return ".jpg"


def _hardlink_or_copy(src: Path, dst: Path) -> bool:
    """优先建立硬链接（零拷贝且防源文件被微信 unlink 删除），跨分区时回退为复制。"""
    if not src.is_file():
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        return True
    try:
        os.link(src, dst)
        return True
    except OSError:
        try:
            shutil.copy2(src, dst)
            return True
        except OSError:
            return False


class RecallGuard:
    """后台守护防撤回处理器：负责新消息媒体暂存、双模撤回检测与原消息/媒体永久归档。"""

    def __init__(
        self,
        paths,
        wechat_root: Path | None = None,
        *,
        decryptor=None,
        parser=None,
        window_sec: float = RECALL_WINDOW_DEFAULT_SEC,
        file_window_sec: float = RECALL_WINDOW_FILE_SEC,
        verbose: bool = True,
    ):
        self.paths = paths
        self.wechat_root = Path(wechat_root) if wechat_root is not None else None
        self.dec = decryptor
        self.parser = parser
        self.window_sec = max(10.0, float(window_sec))
        self.file_window_sec = max(self.window_sec, float(file_window_sec))
        self.verbose = verbose

        # seq -> {"ts": float, "files": list[Path], "voice": Path | None, "complete": bool}
        self._staged: dict[int, dict] = {}
        self._last_cleanup = 0.0
        self._img_keys_loaded = False
        self._image_key: bytes | None = None
        self._xor_key: int | None = None
        self._voice_transcoder = None

        self.paths.revoked_media_dir.mkdir(parents=True, exist_ok=True)
        self.paths.staging_media_dir.mkdir(parents=True, exist_ok=True)

    # ---------- 图片与语音解码辅助 ----------

    def _get_image_keys(self) -> tuple[bytes | None, int | None]:
        if not self._img_keys_loaded:
            self._img_keys_loaded = True
            cfg = runtime_data_dir() / "config.json"
            try:
                from wxwatch.imagedat import load_image_keys

                key, xkey = load_image_keys(cfg)
                if key is None and self.wechat_root is not None:
                    from wxwatch.imagekey import ensure_image_key_offline

                    if ensure_image_key_offline(self.wechat_root):
                        key, xkey = load_image_keys(cfg)
                self._image_key, self._xor_key = key, xkey
            except Exception:
                self._image_key, self._xor_key = None, None
        return self._image_key, self._xor_key

    def _lookup_voice_bytes(self, msg: dict) -> bytes | None:
        for p in msg.get("media_files") or []:
            fp = Path(p)
            if fp.is_file():
                with contextlib.suppress(OSError):
                    raw = fp.read_bytes()
                    if raw:
                        return raw
        if self.dec is None or not hasattr(self.dec, "keys") or not hasattr(self.dec, "connect"):
            return None
        from wxwatch.voice import VoiceIndex

        for rel in sorted(getattr(self.dec, "keys", {}) or {}):
            if not re.fullmatch(r"message/media_\d+\.db", str(rel), re.IGNORECASE):
                continue
            try:
                conn = self.dec.connect(rel, refresh=True)
            except Exception:
                continue
            try:
                with mute_c_stderr():
                    data = VoiceIndex(conn).lookup(msg)
                if data:
                    return data
            except Exception:
                continue
            finally:
                with contextlib.suppress(Exception):
                    conn.close()
        return None

    def _discover_source_files(self, msg: dict) -> list[Path]:
        """收集消息当前磁盘上存在的全部媒体/附件路径（含异步落盘重探测）。"""
        candidates: list[str] = list(msg.get("media_files") or [])
        f_info = msg.get("file")
        if isinstance(f_info, dict) and f_info.get("path"):
            candidates.append(str(f_info["path"]))

        # 若消息刚入库瞬间微信尚未完成缩略图/原图或附件落盘，按元数据补探一次
        mtype = str(msg.get("type") or "")
        talker = msg.get("talker")
        ts = msg.get("timestamp")
        md5_hex = msg.get("media_md5")
        if self.parser is not None and talker and ts:
            if md5_hex and mtype in ("image", "video", "voice") and hasattr(self.parser, "_media_paths"):
                base_map = {"image": 3, "video": 43, "voice": 34}
                with contextlib.suppress(Exception):
                    for extra in self.parser._media_paths(base_map[mtype], talker, ts, md5_hex):
                        if extra not in candidates:
                            candidates.append(extra)
            if isinstance(f_info, dict) and f_info.get("name") and not f_info.get("path"):
                if hasattr(self.parser, "_attach_file_paths"):
                    probe_msg = {"file": dict(f_info)}
                    with contextlib.suppress(Exception):
                        self.parser._attach_file_paths(probe_msg, talker, ts)
                    if probe_msg["file"].get("path"):
                        candidates.append(str(probe_msg["file"]["path"]))

        # 顺带检查微信自身的 ImageUtils 解码缓存（若用户在撤回前点开或微信已预渲染）
        if md5_hex and self.wechat_root is not None and mtype in ("image", "emoji", "appmsg/emoji"):
            cache_dir = self.wechat_root / "temp" / "ImageUtils"
            for name in (f"{md5_hex}_h.jpg", f"{md5_hex}.jpg"):
                cp = cache_dir / name
                if cp.is_file() and str(cp) not in candidates:
                    candidates.append(str(cp))

        found: list[Path] = []
        seen: set[str] = set()
        for c in candidates:
            fp = Path(c)
            key = str(fp)
            if key not in seen and fp.is_file():
                seen.add(key)
                found.append(fp)
        return found

    def _stage_media_for(self, seq: int, msg: dict) -> None:
        """在消息刚到达（或巡检窗口内）建立硬链接/语音暂存，防止撤回时被微信删除。"""
        mtype = str(msg.get("type") or "")
        if mtype not in _MEDIA_TYPES and not msg.get("media_files") and not msg.get("file"):
            return

        entry = self._staged.setdefault(
            seq,
            {"ts": time.time(), "mtype": mtype, "files": [], "voice": None},
        )

        if mtype == "voice":
            if entry["voice"] is None:
                raw_voice = self._lookup_voice_bytes(msg)
                if raw_voice:
                    vp = self.paths.staging_media_dir / f"seq{seq}_voice.bin"
                    with contextlib.suppress(OSError):
                        vp.parent.mkdir(parents=True, exist_ok=True)
                        vp.write_bytes(raw_voice)
                        entry["voice"] = vp
            return

        existing_names = {p.name.split("__", 1)[-1] for p in entry["files"] if p.is_file()}
        sources = self._discover_source_files(msg)
        for idx, src in enumerate(sources):
            if src.name in existing_names:
                continue
            staged_dst = self.paths.staging_media_dir / f"seq{seq}_{idx}__{src.name}"
            if _hardlink_or_copy(src, staged_dst):
                entry["files"].append(staged_dst)
                existing_names.add(src.name)

    def _cleanup_expired_staging(self, active_seqs: set[int] | None = None) -> None:
        now = time.time()
        if now - self._last_cleanup < STAGING_CLEANUP_INTERVAL_SEC:
            return
        self._last_cleanup = now
        keep = active_seqs or set()
        expired = [
            seq
            for seq, info in self._staged.items()
            if seq not in keep
            and (
                now - float(info.get("ts") or 0)
                > (self.file_window_sec if info.get("mtype") == "appmsg/file" else self.window_sec + 120.0)
            )
        ]
        for seq in expired:
            info = self._staged.pop(seq, None) or {}
            for fp in info.get("files") or []:
                with contextlib.suppress(OSError):
                    Path(fp).unlink(missing_ok=True)
            vp = info.get("voice")
            if vp:
                with contextlib.suppress(OSError):
                    Path(vp).unlink(missing_ok=True)

    # ---------- 永久归档与记录更新 ----------

    @staticmethod
    def _safe_filename(name: str) -> str:
        cleaned = "".join(c if c.isalnum() or c in "._-@" else "_" for c in name).strip("._")
        return cleaned[:96] or "file"

    def _promote_media(self, seq: int, orig_msg: dict) -> dict:
        """将暂存池（或尚存的原路径）媒体永久归档到 daemon/revoked_media/ 并自动解码/转码。"""
        updated = dict(orig_msg)
        self._stage_media_for(seq, updated)
        entry = self._staged.pop(seq, None) or {"files": [], "voice": None}

        saved_paths: list[str] = []
        decoded_preview: str | None = None
        mtype = str(updated.get("type") or "")

        # 1. 语音：优先转码为可直接播放的 MP3 / WAV
        voice_file: Path | None = entry.get("voice")
        if mtype == "voice":
            raw_voice: bytes | None = None
            if voice_file and Path(voice_file).is_file():
                with contextlib.suppress(OSError):
                    raw_voice = Path(voice_file).read_bytes()
                with contextlib.suppress(OSError):
                    Path(voice_file).unlink(missing_ok=True)
            if raw_voice is None:
                raw_voice = self._lookup_voice_bytes(updated)
            if raw_voice:
                from wxwatch.voice import VoiceTranscoder

                if self._voice_transcoder is None:
                    self._voice_transcoder = VoiceTranscoder()
                out_bytes, _mime, ext, _playable = self._voice_transcoder.prepare(raw_voice)
                dst = self.paths.revoked_media_dir / f"seq{seq}_voice{ext}"
                with contextlib.suppress(OSError):
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(out_bytes)
                    saved_paths.append(str(dst))
                    updated["_revoked_voice_path"] = str(dst)

        # 2. 图片 / 视频 / 文件 / 表情
        staged_files: list[Path] = [Path(p) for p in (entry.get("files") or []) if Path(p).is_file()]
        # 优先原图（不含 _t.dat），缩略图排后面作为保底
        staged_files.sort(key=lambda p: (1 if p.name.endswith("_t.dat") else 0, p.name))

        for idx, staged in enumerate(staged_files):
            orig_name = staged.name.split("__", 1)[-1]
            safe_orig = self._safe_filename(orig_name)
            dst_raw = self.paths.revoked_media_dir / f"seq{seq}_{idx}_{safe_orig}"
            if _hardlink_or_copy(staged, dst_raw):
                # 若是加密 .dat 图片，当场尝试解码为通用明文图片，方便永久直接查看
                if dst_raw.suffix.lower() == ".dat":
                    try:
                        from wxwatch.imagedat import decode_dat

                        img_key, xor_key = self._get_image_keys()
                        decoded = decode_dat(dst_raw, img_key, xor_key)
                        if decoded:
                            ext = _detect_image_ext(decoded)
                            stem = dst_raw.stem[:-2] if dst_raw.stem.endswith("_t") else dst_raw.stem
                            dst_img = self.paths.revoked_media_dir / f"{stem}{ext}"
                            dst_img.write_bytes(decoded)
                            saved_paths.insert(0, str(dst_img))
                            if decoded_preview is None:
                                decoded_preview = str(dst_img)
                    except Exception:
                        pass
                elif dst_raw.suffix.lower() in (".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"):
                    if decoded_preview is None:
                        decoded_preview = str(dst_raw)
                saved_paths.append(str(dst_raw))
            with contextlib.suppress(OSError):
                staged.unlink(missing_ok=True)

        if saved_paths:
            if updated.get("media_files"):
                updated["_original_media_files"] = list(updated["media_files"])
            updated["media_files"] = saved_paths
            updated["_backup_media"] = saved_paths
            if decoded_preview:
                updated["_preview_path"] = decoded_preview
                updated["_open_path"] = saved_paths[0]
            elif mtype == "video":
                mp4 = next((p for p in saved_paths if p.lower().endswith(".mp4")), None)
                thumb = next((p for p in saved_paths if p.lower().endswith(".jpg")), None)
                if thumb:
                    updated["_preview_path"] = thumb
                if mp4 or thumb:
                    updated["_open_path"] = mp4 or thumb
            if isinstance(updated.get("file"), dict):
                f_copy = dict(updated["file"])
                if f_copy.get("path"):
                    f_copy["original_path"] = f_copy["path"]
                f_copy["path"] = saved_paths[0]
                updated["file"] = f_copy

        return updated

    def _archive_revoked(self, seq: int, orig_msg: dict, tip: str, store) -> int | None:
        """统一归档被撤回的原消息，幂等更新数据库并追加写入 revoked_messages.jsonl。"""
        if orig_msg.get("_revoked"):
            return None
        now = time.time()
        promoted = self._promote_media(seq, orig_msg)
        promoted["_seq"] = seq
        promoted["_revoked"] = True
        promoted["_revoked_at"] = now
        promoted["_revoke_tip"] = tip

        revoke_seq = store.mark_revoked(
            seq,
            revoke_tip=tip,
            updated_payload=promoted,
            revoked_at=now,
        )
        if not revoke_seq:
            return None
        promoted["_revoke_seq"] = revoke_seq

        record = {
            "revoke_seq": revoke_seq,
            "seq": seq,
            "revoked_at": now,
            "revoked_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
            "revoke_tip": tip,
            "talker": promoted.get("talker"),
            "talker_name": promoted.get("talker_name"),
            "sender": promoted.get("sender"),
            "sender_name": promoted.get("sender_name"),
            "original_time": promoted.get("time"),
            "original_type": promoted.get("type"),
            "original_message": promoted,
        }
        with contextlib.suppress(OSError):
            self.paths.revoked_jsonl.parent.mkdir(parents=True, exist_ok=True)
            with open(self.paths.revoked_jsonl, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")

        if self.verbose:
            who = promoted.get("sender_name") or promoted.get("talker_name") or promoted.get("talker") or "?"
            print(
                f"[daemon][防撤回 #{revoke_seq}] 已拦截撤回: "
                f"{promoted.get('talker_name') or promoted.get('talker')} | {who} ({promoted.get('type')}) -> {tip}"
            )
        return int(revoke_seq)

    # ---------- 消息到达入口（实时暂存 + 新增行型撤回检测） ----------

    def on_message(self, msg: dict, store) -> int | None:
        """每当守护进程捕获到一条新消息时调用。"""
        seq = msg.get("_seq")
        mtype = str(msg.get("type") or "")

        if mtype == "system":
            rev = parse_revoke_xml(msg.get("content"))
            if rev is None:
                return None
            talker = str(msg.get("talker") or rev.get("session") or "")
            hit = None
            target_sid = rev.get("target_server_id")
            if talker and target_sid:
                hit = store.find_by_server_id(talker, target_sid)
            if hit is None and talker and msg.get("server_id"):
                try:
                    sid = int(msg["server_id"])
                    if sid > 0:
                        candidate = store.find_by_server_id(talker, sid)
                        if candidate and candidate[1].get("type") != "system":
                            hit = candidate
                except (TypeError, ValueError):
                    pass
            if hit is None:
                return None
            orig_seq, orig_msg = hit
            if orig_seq == seq or orig_msg.get("type") == "system":
                return None
            return self._archive_revoked(orig_seq, orig_msg, rev["tip"], store)

        if isinstance(seq, int):
            self._stage_media_for(seq, msg)
        return None

    # ---------- 原地 UPDATE 型撤回巡检（微信 4.x 核心路径） ----------

    def _inspect_db_rows(self, by_table: dict[str, list[int]]) -> dict[tuple[str, int], tuple[int, str]]:
        """批量读取微信库中指定 (table_key, local_id) 的最新 (base_type, decoded_content)。"""
        results: dict[tuple[str, int], tuple[int, str]] = {}

        # 支持单元测试在 FakeParser 上直接提供 inspect_current_rows(table_key, local_ids)
        if self.parser is not None and hasattr(self.parser, "inspect_current_rows"):
            for table_key, lids in by_table.items():
                for lid, (ltype, content) in self.parser.inspect_current_rows(table_key, lids).items():
                    results[(table_key, int(lid))] = (int(ltype or 0) & 0xFFFFFFFF, str(content or ""))
            return results

        if self.dec is None or not hasattr(self.dec, "connect"):
            return results

        by_db: dict[str, list[tuple[str, str, list[int]]]] = {}
        for table_key, lids in by_table.items():
            if ":" not in table_key or not lids:
                continue
            rel, tbl = table_key.split(":", 1)
            by_db.setdefault(rel, []).append((table_key, tbl, lids))

        for rel, items in by_db.items():
            try:
                conn = self.dec.connect(rel, refresh=True)
            except Exception:
                continue
            try:
                with mute_c_stderr():
                    for table_key, tbl, lids in items:
                        placeholders = ",".join("?" for _ in lids)
                        safe_tbl = tbl.replace('"', '""')
                        sql = (
                            f'SELECT local_id, local_type, message_content '
                            f'FROM "{safe_tbl}" WHERE local_id IN ({placeholders})'
                        )
                        try:
                            rows = conn.execute(sql, tuple(lids)).fetchall()
                        except Exception:
                            continue
                        for lid, ltype, raw_content in rows:
                            base_type = (int(ltype) if ltype is not None else 0) & 0xFFFFFFFF
                            text = ""
                            if base_type in (10000, 10002):
                                if self.parser is not None and hasattr(self.parser, "_decode_content"):
                                    text = self.parser._decode_content(raw_content) or ""
                                elif isinstance(raw_content, bytes):
                                    text = raw_content.decode("utf-8", errors="replace")
                                elif raw_content is not None:
                                    text = str(raw_content)
                            results[(table_key, int(lid))] = (base_type, text)
            finally:
                with contextlib.suppress(Exception):
                    conn.close()
        return results

    def scan_inplace_revokes(self, store) -> int:
        """巡检近期接收窗口内的非系统消息，检测是否已被微信原地 UPDATE 覆盖为撤回系统消息。"""
        now = time.time()
        candidates = store.list_recent_candidates(
            since_ts=now - self.window_sec,
            file_since_ts=now - self.file_window_sec,
            limit=300,
        )
        if not candidates:
            self._cleanup_expired_staging()
            return 0

        active_seqs: set[int] = set()
        by_table: dict[str, list[int]] = {}
        by_key: dict[tuple[str, int], tuple[int, dict]] = {}

        for seq, table_key, local_id, msg in candidates:
            active_seqs.add(seq)
            # 对尚未暂存到文件的近期媒体消息补抓一次（应对微信异步落盘缩略图/语音）
            info = self._staged.get(seq)
            mtype = str(msg.get("type") or "")
            if mtype in _MEDIA_TYPES:
                need_retry = info is None or (
                    (mtype == "voice" and info.get("voice") is None)
                    or (mtype != "voice" and not info.get("files"))
                )
                if need_retry:
                    self._stage_media_for(seq, msg)
            by_table.setdefault(table_key, []).append(local_id)
            by_key[(table_key, local_id)] = (seq, msg)

        current_rows = self._inspect_db_rows(by_table)
        intercepted = 0
        for key, (base_type, text) in current_rows.items():
            if base_type not in (10000, 10002):
                continue
            rev = parse_revoke_xml(text)
            if rev is None and "撤回" not in text:
                continue
            tip = rev["tip"] if rev else (_clean_tip(text) or "撤回了一条消息")
            seq, orig_msg = by_key[key]
            if self._archive_revoked(seq, orig_msg, tip, store):
                intercepted += 1

        self._cleanup_expired_staging(active_seqs)
        return intercepted
