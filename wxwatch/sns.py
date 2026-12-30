"""微信 4.x 朋友圈（sns/sns.db）流式解析、按日期与用户筛选及 HTML/JSON/TXT 导出。

真机 schema 要点：
1. `sns/sns.db` -> `SnsTimeLine(tid INTEGER PRIMARY KEY DESC, user_name TEXT, content TEXT, pack_info_buf TEXT)`
   - `tid` 在协议层为无符号 64 位整数（高位为 1 时在 SQLite 有符号 INTEGER 中呈负数），
     `ORDER BY (tid < 0) DESC, tid DESC` 严格等价于按无符号 64 位 `tid` 从新到旧单调排序；
   - `pack_info_buf` 虽声明为 TEXT 但存有原始二进制 protobuf，查询时严禁以 UTF-8 TEXT 直接读取该列，
     `content` 列统一通过 `CAST(content AS BLOB)` 读取并兼容 zstd 解压；
   - XML 根节点为 `<SnsDataItem>`（或直接 `<TimelineObject>`），其中可能包含 UTF-16 代理对数字字符实体
     （如 `&#55357;&#56832;`）与非法控制字符引用，解析前需先还原代理对并剔除 XML 1.0 禁止控制字符。
2. 互动信息优先从 `<SnsDataItem><LocalExtraInfo>`（`like_user_list` / `comment_user_list`）提取，
   并自动合并 `SnsMessage_tmp3`（或 `SnsMessage*`）表中的点赞与评论记录。
3. 本地缓存媒体：按动态月份扫描 `cache/<YYYY-MM>/Sns/Video/`（明文 MP4，按文件 MD5 / 大小与 `<url md5>` 精确匹配）
   及 `cache/<YYYY-MM>/Sns/Img/<2hex>/<30hex>`（支持 `decode_dat` 解密），未命中本地缓存时在 HTML 中优雅保留九宫格图片/链接卡片。
"""

from __future__ import annotations

import contextlib
import hashlib
import html
import json
import re
import shutil
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

import zstandard as zstd

from wxwatch.decryptor import mute_c_stderr
from wxwatch.parser import clean_visible_name

_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_XML_ILLEGAL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff]")
_NUMERIC_ENTITY_RE = re.compile(r"&#(x[0-9a-fA-F]+|\d+);")
_SURROGATE_PAIR_RE = re.compile(
    r"&#(x[dD][89aAbB][0-9a-fA-F]{2}|55[2-9]\d\d|56[0-3]\d\d);"
    r"&#(x[dD][cCdDeEfF][0-9a-fA-F]{2}|56[3-9]\d\d|57[0-3]\d\d);"
)

SNS_CONTENT_TYPES: dict[int, tuple[str, str]] = {
    1: ("photo", "图文"),
    2: ("text", "纯文字"),
    3: ("link", "链接分享"),
    4: ("music", "音乐"),
    5: ("video_link", "视频链接"),
    15: ("video", "短视频"),
    26: ("note", "笔记"),
    28: ("finder", "视频号"),
    34: ("finder_live", "视频号直播"),
    36: ("miniapp", "小程序"),
    42: ("music", "音乐"),
    50: ("finder", "视频号"),
    54: ("live_photo", "实况图文"),
}


def _parse_entity_code(token: str) -> int:
    if token.lower().startswith("x"):
        return int(token[1:], 16)
    return int(token, 10)


def sanitize_sns_xml(raw_xml: str) -> str:
    """合并 UTF-16 代理对数字实体为真实 Emoji 字符，并移除 XML 1.0 非法控制字符与孤立代理项。"""
    if not raw_xml:
        return ""

    def _merge_pair(match: re.Match) -> str:
        hi = _parse_entity_code(match.group(1))
        lo = _parse_entity_code(match.group(2))
        if 0xD800 <= hi <= 0xDBFF and 0xDC00 <= lo <= 0xDFFF:
            cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
            return chr(cp)
        return ""

    s = _SURROGATE_PAIR_RE.sub(_merge_pair, raw_xml)

    def _clean_single_entity(match: re.Match) -> str:
        try:
            code = _parse_entity_code(match.group(1))
        except ValueError:
            return ""
        if code in (0x09, 0x0A, 0x0D) or (0x20 <= code <= 0xD7FF) or (0xE000 <= code <= 0xFFFD) or (0x10000 <= code <= 0x10FFFF):
            return match.group(0)
        return ""

    s = _NUMERIC_ENTITY_RE.sub(_clean_single_entity, s)
    return _XML_ILLEGAL_CHAR_RE.sub("", s)


def _decode_blob_or_text(raw: object) -> str:
    if raw is None:
        return ""
    if isinstance(raw, memoryview):
        raw = bytes(raw)
    if isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
        if data.startswith(_ZSTD_MAGIC):
            try:
                data = zstd.ZstdDecompressor().decompress(data, max_output_size=32 * 1024 * 1024)
            except zstd.ZstdError:
                pass
        return data.decode("utf-8", errors="replace").rstrip("\x00")
    return str(raw).rstrip("\x00")


def _int_or_zero(val: object) -> int:
    if val is None:
        return 0
    try:
        return int(str(val).strip())
    except (TypeError, ValueError):
        return 0


def _fmt_time(ts: int | None) -> str:
    if not ts or ts <= 0:
        return ""
    if ts > 10**12:
        ts //= 1000
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
    except (OSError, OverflowError, ValueError):
        return str(ts)


def tid_to_uint64(tid: int) -> int:
    return int(tid) & 0xFFFFFFFFFFFFFFFF


def _join_cdn_url(base_url: str, token: str) -> str:
    base = (base_url or "").strip()
    tok = (token or "").strip()
    if not base:
        return ""
    if not tok or "token=" in base:
        return base
    sep = "&" if "?" in base else "?"
    return f"{base}{sep}token={tok}"


def parse_sns_xml(
    xml_text: str,
    *,
    tid: int = 0,
    fallback_username: str = "",
    name_resolver=None,
) -> dict | None:
    """将单条 SnsTimeLine 的 XML 解析为结构化朋友圈字典。"""
    cleaned = sanitize_sns_xml(xml_text).strip()
    start = cleaned.find("<")
    if start < 0:
        return None
    try:
        root = ET.fromstring(cleaned[start:])
    except ET.ParseError:
        return None

    tl = root if root.tag == "TimelineObject" else root.find("TimelineObject")
    if tl is None:
        tl = root.find(".//TimelineObject")
    if tl is None:
        return None
    extra = root.find("LocalExtraInfo") if root.tag != "TimelineObject" else None

    resolve = name_resolver or (lambda u: None)
    username = ((tl.findtext("username") or "").strip() or (fallback_username or "").strip())
    raw_nick = (
        (extra.findtext("nickname") if extra is not None else None)
        or tl.findtext("nickname")
        or tl.findtext("publicUserName")
        or ""
    ).strip()
    display_name = clean_visible_name(resolve(username)) or clean_visible_name(raw_nick) or username

    create_time = _int_or_zero(tl.findtext("createTime"))
    if create_time > 10**12:
        create_time //= 1000
    utid = tid_to_uint64(tid) if tid else _int_or_zero(tl.findtext("id"))
    xml_id = (tl.findtext("id") or "").strip() or (str(utid) if utid else "")

    content_desc = (tl.findtext("contentDesc") or "").strip()
    is_top = _int_or_zero(tl.findtext("isTop")) == 1
    is_private = _int_or_zero(tl.findtext("private")) == 1

    # 地理位置
    loc_node = tl.find("location")
    location = ""
    if loc_node is not None:
        city = (loc_node.attrib.get("city") or loc_node.findtext("city") or "").strip()
        poi = (loc_node.attrib.get("poiName") or loc_node.findtext("poiName") or "").strip()
        if city and poi and poi != city:
            location = f"{city} · {poi}"
        else:
            location = poi or city

    # 内容对象与分享信息
    co = tl.find("ContentObject")
    raw_ctype = _int_or_zero(co.findtext("type")) if co is not None else 2
    type_code, type_label = SNS_CONTENT_TYPES.get(raw_ctype, (f"type_{raw_ctype}", "动态"))
    share_title = ((co.findtext("title") or "") if co is not None else "").strip()
    share_desc = ((co.findtext("description") or "") if co is not None else "").strip()
    share_url = ((co.findtext("contentUrl") or "") if co is not None else "").strip()

    # 视频号 / 音乐特殊节点补充标题
    if co is not None:
        finder = co.find("finderFeed")
        if finder is not None and not share_title:
            f_nick = (finder.findtext("nickname") or "").strip()
            f_desc = (finder.findtext("desc") or "").strip()
            share_title = "：".join(p for p in (f_nick, f_desc) if p)[:160]
        music = co.find("musicShareItem")
        if music is not None:
            singer = (music.findtext("mvSingerName") or "").strip()
            if singer and share_title and singer not in share_title:
                share_title = f"{share_title} - {singer}"

    # 媒体列表（九宫格图片 / 短视频 / 链接封面）
    media_items: list[dict] = []
    if co is not None:
        for med in co.findall(".//mediaList/media"):
            mid = (med.findtext("id") or "").strip()
            mtype = _int_or_zero(med.findtext("type"))  # 2: 图片, 4/6: 视频
            url_el = med.find("url")
            thumb_el = med.find("thumb")
            url = ((url_el.text or "") if url_el is not None else "").strip()
            thumb = ((thumb_el.text or "") if thumb_el is not None else "").strip()
            u_tok = (url_el.attrib.get("token") or "") if url_el is not None else ""
            t_tok = (thumb_el.attrib.get("token") or "") if thumb_el is not None else ""
            u_md5 = ((url_el.attrib.get("md5") or "") if url_el is not None else "").strip().lower()
            v_md5 = ((url_el.attrib.get("videomd5") or "") if url_el is not None else "").strip().lower()
            enc = (med.findtext("enc") or "0").strip()
            sz_el = med.find("size")
            width = _int_or_zero(sz_el.attrib.get("width")) if sz_el is not None else 0
            height = _int_or_zero(sz_el.attrib.get("height")) if sz_el is not None else 0
            total_size = _int_or_zero(sz_el.attrib.get("totalSize")) if sz_el is not None else 0
            duration = float(med.findtext("videoDuration") or 0.0) if (med.findtext("videoDuration") or "").strip() else 0.0
            m_title = (med.findtext("title") or "").strip()
            media_items.append(
                {
                    "id": mid,
                    "media_type": "video" if mtype in (4, 6) or raw_ctype == 15 else "image",
                    "raw_media_type": mtype,
                    "url": url,
                    "full_url": _join_cdn_url(url, u_tok),
                    "thumb_url": thumb,
                    "full_thumb_url": _join_cdn_url(thumb, t_tok),
                    "md5": u_md5,
                    "video_md5": v_md5,
                    "encrypted": enc not in ("", "0"),
                    "width": width,
                    "height": height,
                    "total_size": total_size,
                    "duration": duration,
                    "title": m_title,
                    "local_path": None,
                }
            )
            # 微信 4.x 实况照片（LivePhoto）：提取内嵌的实况短视频节点
            live_node = med.find(".//LivePhoto/liveMedia")
            if live_node is None:
                live_node = med.find("LivePhoto")
            if live_node is not None:
                lu_el = live_node.find("url")
                if lu_el is not None:
                    lu_url = (lu_el.text or "").strip()
                    lu_tok = lu_el.attrib.get("token") or ""
                    lu_md5 = (lu_el.attrib.get("md5") or "").strip().lower()
                    lsz_el = live_node.find("size")
                    l_tsz = _int_or_zero(lsz_el.attrib.get("totalSize")) if lsz_el is not None else 0
                    l_dur = (
                        float(live_node.findtext("videoDuration") or 0.0)
                        if (live_node.findtext("videoDuration") or "").strip()
                        else 0.0
                    )
                    media_items.append(
                        {
                            "id": (live_node.findtext("id") or f"{mid}_live").strip(),
                            "media_type": "video",
                            "is_live_photo": True,
                            "raw_media_type": _int_or_zero(live_node.findtext("type")) or 6,
                            "url": lu_url,
                            "full_url": _join_cdn_url(lu_url, lu_tok),
                            "thumb_url": thumb,
                            "full_thumb_url": _join_cdn_url(thumb, t_tok),
                            "md5": lu_md5,
                            "video_md5": lu_md5,
                            "encrypted": (live_node.findtext("enc") or "0").strip() not in ("", "0"),
                            "width": width,
                            "height": height,
                            "total_size": l_tsz,
                            "duration": l_dur,
                            "title": m_title,
                            "local_path": None,
                        }
                    )

    if raw_ctype == 1 and not media_items:
        type_code, type_label = "text", "纯文字"

    # 点赞与评论（来自 LocalExtraInfo）
    likes: list[dict] = []
    comments: list[dict] = []
    if extra is not None:
        for lk in extra.findall(".//like_user_list/user_comment"):
            if _int_or_zero(lk.findtext("b_deleted")) == 1:
                continue
            lu = (lk.findtext("username") or "").strip()
            ln = clean_visible_name(resolve(lu)) or clean_visible_name(lk.findtext("nickname")) or lu
            if lu or ln:
                likes.append(
                    {
                        "username": lu,
                        "display_name": ln,
                        "timestamp": _int_or_zero(lk.findtext("create_time")),
                    }
                )
        for cm in extra.findall(".//comment_user_list/user_comment"):
            if _int_or_zero(cm.findtext("b_deleted")) == 1:
                continue
            cu = (cm.findtext("username") or "").strip()
            cn = clean_visible_name(resolve(cu)) or clean_visible_name(cm.findtext("nickname")) or cu
            ru = (cm.findtext("ref_username") or "").strip()
            rn = (clean_visible_name(resolve(ru)) or ru) if ru else ""
            ctext = (cm.findtext("content") or "").strip()
            cts = _int_or_zero(cm.findtext("create_time"))
            cid = (cm.findtext("comment_64id") or cm.findtext("comment_id") or "").strip()
            if ctext or cu:
                comments.append(
                    {
                        "comment_id": cid,
                        "username": cu,
                        "display_name": cn,
                        "reply_to": ru,
                        "reply_to_name": rn,
                        "content": ctext,
                        "timestamp": cts,
                        "time": _fmt_time(cts),
                    }
                )

    app_name = ""
    app_info = tl.find("appInfo")
    if app_info is not None:
        app_name = (app_info.findtext("appName") or "").strip()

    return {
        "tid": int(tid) if tid else _int_or_zero(xml_id),
        "feed_id": str(utid) if utid else xml_id,
        "username": username,
        "nickname": raw_nick,
        "display_name": display_name,
        "timestamp": create_time,
        "time": _fmt_time(create_time),
        "content": content_desc,
        "content_type": raw_ctype,
        "type": type_code,
        "type_label": type_label,
        "title": share_title,
        "desc": share_desc,
        "link_url": share_url,
        "location": location,
        "source_app": app_name,
        "is_top": is_top,
        "is_private": is_private,
        "media": media_items,
        "likes": likes,
        "comments": comments,
    }


class SnsCacheLocator:
    """按月份懒加载索引 `cache/<YYYY-MM>/Sns/` 下的本地图片与视频缓存。"""

    def __init__(self, wechat_root: Path):
        self.root = Path(wechat_root)
        self._loaded_months: set[str] = set()
        # 32-hex hash (2-char dir + 30-char stem) -> Path
        self._by_path_hash: dict[str, Path] = {}
        # 视频文件实际内容 MD5 -> Path
        self._video_by_md5: dict[str, Path] = {}
        # 视频文件字节大小 -> list[Path]（当 md5 唯一尺寸命中时的快速辅助）
        self._video_by_size: dict[int, list[Path]] = {}

    def _ensure_month(self, ym: str) -> None:
        if not ym or ym in self._loaded_months:
            return
        self._loaded_months.add(ym)
        sns_dir = self.root / "cache" / ym / "Sns"
        if not sns_dir.is_dir():
            return
        for category in ("Img", "Video"):
            cat_dir = sns_dir / category
            if not cat_dir.is_dir():
                continue
            try:
                subdirs = list(cat_dir.iterdir())
            except OSError:
                continue
            for sub in subdirs:
                if not sub.is_dir():
                    continue
                prefix = sub.name.lower()
                try:
                    files = list(sub.iterdir())
                except OSError:
                    continue
                for f in files:
                    if not f.is_file():
                        continue
                    if len(prefix) == 2 and len(f.stem) == 30:
                        self._by_path_hash[prefix + f.stem.lower()] = f
                    else:
                        self._by_path_hash[f.stem.lower()] = f
                    if category == "Video" and f.suffix.lower() in (".mp4", ".tmp"):
                        try:
                            st = f.stat()
                        except OSError:
                            continue
                        if 0 < st.st_size <= 250 * 1024 * 1024:
                            self._video_by_size.setdefault(st.st_size, []).append(f)
                            with contextlib.suppress(OSError):
                                digest = hashlib.md5(f.read_bytes()).hexdigest().lower()
                                self._video_by_md5[digest] = f

    def resolve_media(self, feed_timestamp: int, media_item: dict) -> Path | None:
        """尝试定位某条朋友圈媒体在本地缓存中的文件路径。"""
        if feed_timestamp and feed_timestamp > 0:
            ts = feed_timestamp // 1000 if feed_timestamp > 10**12 else feed_timestamp
            dt = datetime.fromtimestamp(ts)
            months = {dt.strftime("%Y-%m")}
            # 兼顾跨月浏览缓存（如上月底发的朋友圈在本月初刷到并缓存）
            now_ym = datetime.now().strftime("%Y-%m")
            months.add(now_ym)
            if dt.month == 12:
                months.add(f"{dt.year + 1}-01")
            else:
                months.add(f"{dt.year}-{dt.month + 1:02d}")
            for ym in months:
                self._ensure_month(ym)
        else:
            cache_root = self.root / "cache"
            if cache_root.is_dir():
                for d in cache_root.iterdir():
                    if d.is_dir():
                        self._ensure_month(d.name)

        m_md5 = (media_item.get("md5") or "").lower()
        v_md5 = (media_item.get("video_md5") or "").lower()
        mid = str(media_item.get("id") or "").strip()
        url = str(media_item.get("url") or "").strip()

        # 1. 视频优先按明文 MP4 的内容 MD5 精确命中
        if media_item.get("media_type") == "video":
            for h in (v_md5, m_md5):
                if h and h in self._video_by_md5:
                    return self._video_by_md5[h]
            tsz = int(media_item.get("total_size") or 0)
            if tsz > 0 and len(self._video_by_size.get(tsz, [])) == 1:
                return self._video_by_size[tsz][0]

        # 2. 路径哈希候选匹配（兼容自定义测试样本与常见 MD5 映射）
        candidates = [h for h in (m_md5, v_md5, mid.lower()) if h]
        if mid:
            candidates.append(hashlib.md5(mid.encode("utf-8")).hexdigest())
        if url:
            candidates.append(hashlib.md5(url.encode("utf-8")).hexdigest())
        for h in candidates:
            hit = self._by_path_hash.get(h)
            if hit is not None and hit.is_file():
                return hit
        return None


class SnsParser:
    """朋友圈数据库流式读取器（支持大库按时间窗口提前截断与指定好友过滤）。"""

    def __init__(self, decryptor, parser=None, wechat_root: Path | None = None):
        self.dec = decryptor
        self.parser = parser
        root = wechat_root or (decryptor.db_storage.parent if getattr(decryptor, "db_storage", None) else None)
        self.root = Path(root) if root is not None else None
        self.cache_locator = SnsCacheLocator(self.root) if self.root is not None else None

    def sns_dbs(self) -> list[str]:
        rels = [
            r
            for r in sorted(getattr(self.dec, "keys", {}) or {})
            if re.fullmatch(r"sns/sns(?:_\d+)?\.db", str(r), re.IGNORECASE)
        ]
        if getattr(self.dec, "db_storage", None) is not None:
            rels = [r for r in rels if (self.dec.db_storage / r).is_file()]
        return rels

    def available(self) -> bool:
        return bool(self.sns_dbs())

    def _display_name(self, username: str | None) -> str | None:
        if not username or self.parser is None:
            return None
        with contextlib.suppress(Exception):
            return self.parser.display_name(username)
        return None

    def authors(self) -> list[dict]:
        """统计朋友圈库中出现过的全部发布人及动态条数（按条数倒序），供 GUI 用户选择器使用。"""
        counts: dict[str, int] = {}
        for rel in self.sns_dbs():
            try:
                conn = self.dec.connect(rel)
            except Exception:
                continue
            try:
                with mute_c_stderr():
                    rows = conn.execute(
                        "SELECT user_name, COUNT(*) FROM SnsTimeLine "
                        "WHERE user_name IS NOT NULL AND user_name != '' "
                        "GROUP BY user_name"
                    ).fetchall()
                for uname, cnt in rows:
                    u = str(uname).strip()
                    if u:
                        counts[u] = counts.get(u, 0) + int(cnt or 0)
            except Exception:
                continue
            finally:
                with contextlib.suppress(Exception):
                    conn.close()

        result: list[dict] = []
        for uname, cnt in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            name = clean_visible_name(self._display_name(uname)) or uname
            result.append(
                {
                    "username": uname,
                    "display_name": name,
                    "feed_count": cnt,
                }
            )
        return result

    def _load_extra_interactions(self, conn) -> dict[int, tuple[list[dict], list[dict]]]:
        """从 SnsMessage* 互动消息表加载补充点赞与评论（按 uint64 feed_id 聚合）。"""
        tables = [
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'SnsMessage%'"
            ).fetchall()
        ]
        interactions: dict[int, tuple[list[dict], list[dict]]] = {}
        for tbl in tables:
            safe_tbl = tbl.replace('"', '""')
            cols = {str(r[1]).lower() for r in conn.execute(f'PRAGMA table_info("{safe_tbl}")').fetchall()}
            if not {"feed_id", "type", "from_username"}.issubset(cols):
                continue
            del_cond = "WHERE COALESCE(del_status, 0) = 0" if "del_status" in cols else ""
            sql = (
                f'SELECT feed_id, type, create_time, from_username, from_nickname, '
                f'to_username, to_nickname, CAST(content AS BLOB) '
                f'FROM "{safe_tbl}" {del_cond} ORDER BY create_time ASC'
            )
            try:
                rows = conn.execute(sql).fetchall()
            except Exception:
                continue
            for fid, mtype, cts, f_user, f_nick, t_user, t_nick, raw_c in rows:
                if fid is None:
                    continue
                ufid = tid_to_uint64(int(fid))
                likes, comments = interactions.setdefault(ufid, ([], []))
                fu = str(f_user or "").strip()
                fn = clean_visible_name(self._display_name(fu)) or clean_visible_name(f_nick) or fu
                tu = str(t_user or "").strip()
                tn = (clean_visible_name(self._display_name(tu)) or clean_visible_name(t_nick) or tu) if tu else ""
                text = _decode_blob_or_text(raw_c).strip()
                ts_val = _int_or_zero(cts)
                if int(mtype or 0) == 1 and not text:
                    likes.append({"username": fu, "display_name": fn, "timestamp": ts_val})
                elif text:
                    comments.append(
                        {
                            "comment_id": "",
                            "username": fu,
                            "display_name": fn,
                            "reply_to": tu,
                            "reply_to_name": tn,
                            "content": text,
                            "timestamp": ts_val,
                            "time": _fmt_time(ts_val),
                        }
                    )
        return interactions

    def iter_moments(
        self,
        *,
        usernames: list[str] | set[str] | None = None,
        start_ts: int | None = None,
        end_ts: int | None = None,
        keyword: str | None = None,
        limit: int | None = None,
        resolve_local_media: bool = True,
        cancel=None,
        progress=None,
    ):
        """流式遍历朋友圈动态（按时间从新到旧）。

        - usernames: 可选指定一个或多个好友 username（空/None 表示全部好友）
        - start_ts / end_ts: Unix 秒级闭区间 [start_ts, end_ts]
        - keyword: 可选关键词（匹配正文、分享标题、发布人、地点、评论内容）
        """
        user_list = [u.strip() for u in (usernames or []) if u and u.strip()]
        user_set = set(user_list)
        kw = (keyword or "").strip().casefold()
        yielded = 0
        scanned = 0

        for rel in self.sns_dbs():
            if cancel and cancel():
                return
            try:
                conn = self.dec.connect(rel)
            except Exception:
                continue
            try:
                with mute_c_stderr():
                    extra_map = self._load_extra_interactions(conn)
                params: list[object] = []
                where = ""
                if user_list and len(user_list) <= 200:
                    placeholders = ",".join("?" for _ in user_list)
                    where = f"WHERE user_name IN ({placeholders})"
                    params.extend(user_list)
                # 按无符号 64 位 tid 严格降序分批流式读取（yield 期间绝不持有 mute_c_stderr fd 重定向）
                sql = (
                    f"SELECT tid, user_name, CAST(content AS BLOB) "
                    f"FROM SnsTimeLine {where} "
                    f"ORDER BY (tid < 0) DESC, tid DESC"
                )
                with mute_c_stderr():
                    cursor = conn.execute(sql, tuple(params))
                older_streak = 0
                stop_shard = False
                while not stop_shard:
                    if cancel and cancel():
                        return
                    with mute_c_stderr():
                        batch = cursor.fetchmany(128)
                    if not batch:
                        break
                    for tid, uname, raw_content in batch:
                        if cancel and cancel():
                            return
                        scanned += 1
                        if progress and scanned % 250 == 0:
                            progress(scanned, yielded)
                        if user_set and str(uname or "").strip() not in user_set:
                            continue
                        xml_text = _decode_blob_or_text(raw_content)
                        if not xml_text:
                            continue
                        item = parse_sns_xml(
                            xml_text,
                            tid=int(tid),
                            fallback_username=str(uname or ""),
                            name_resolver=self._display_name,
                        )
                        if item is None:
                            continue
                        if user_set and item["username"] not in user_set:
                            continue

                        ts = int(item.get("timestamp") or 0)
                        if end_ts is not None and ts > int(end_ts):
                            continue
                        if start_ts is not None and ts > 0 and ts < int(start_ts):
                            # 置顶动态可能出现在较新的 tid 段，容忍连续 40 条非置顶旧动态后提前终止扫描
                            if not item.get("is_top"):
                                older_streak += 1
                                if older_streak >= 40:
                                    stop_shard = True
                                    break
                            continue
                        older_streak = 0

                        # 合并 SnsMessage* 互动表中的补充点赞与评论
                        ufid = tid_to_uint64(int(tid))
                        if ufid in extra_map:
                            ex_likes, ex_comments = extra_map[ufid]
                            seen_likes = {lk["username"] for lk in item["likes"] if lk.get("username")}
                            for lk in ex_likes:
                                if lk["username"] and lk["username"] not in seen_likes:
                                    item["likes"].append(lk)
                                    seen_likes.add(lk["username"])
                            seen_cm = {
                                (c.get("username"), c.get("content"), c.get("timestamp"))
                                for c in item["comments"]
                            }
                            for cm in ex_comments:
                                sig = (cm.get("username"), cm.get("content"), cm.get("timestamp"))
                                if sig not in seen_cm:
                                    item["comments"].append(cm)
                                    seen_cm.add(sig)

                        if kw:
                            hay = " ".join(
                                [
                                    item.get("content") or "",
                                    item.get("title") or "",
                                    item.get("desc") or "",
                                    item.get("display_name") or "",
                                    item.get("username") or "",
                                    item.get("location") or "",
                                    *(c.get("content") or "" for c in item.get("comments") or []),
                                ]
                            ).casefold()
                            if kw not in hay:
                                continue

                        if resolve_local_media and self.cache_locator is not None:
                            for med in item["media"]:
                                lp = self.cache_locator.resolve_media(ts, med)
                                if lp is not None:
                                    med["local_path"] = str(lp)

                        yield item
                        yielded += 1
                        if limit is not None and yielded >= int(limit):
                            return
            finally:
                with contextlib.suppress(Exception):
                    conn.close()


# ---------- 朋友圈多格式导出（HTML 时间线画册 / JSON / TXT） ----------


def _detect_img_ext(data: bytes) -> str:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"GIF8"):
        return ".gif"
    if data.startswith(b"RIFF"):
        return ".webp"
    if data.startswith(b"BM"):
        return ".bmp"
    return ".jpg"


def _export_sns_media(
    feeds: list[dict],
    media_dir: Path,
    rel_prefix: str,
    image_key: bytes | None = None,
    xor_key: int | None = None,
    *,
    cancel=lambda: False,
) -> tuple[dict[str, str], int]:
    """将命中的本地缓存朋友圈图片（自动解密 .dat）与视频复制到导出目录 media/。"""
    from wxwatch.imagedat import decode_dat

    rel_map: dict[str, str] = {}
    exported_count = 0
    for feed in feeds:
        if cancel():
            break
        fid = feed.get("feed_id") or "0"
        for idx, med in enumerate(feed.get("media") or []):
            src_str = med.get("local_path")
            if not src_str:
                continue
            if src_str in rel_map:
                med["exported_rel"] = rel_map[src_str]
                continue
            src = Path(src_str)
            if not src.is_file():
                continue
            media_dir.mkdir(parents=True, exist_ok=True)
            if med.get("media_type") == "video" or src.suffix.lower() in (".mp4", ".mov"):
                out_name = f"sns_{fid}_{idx}.mp4"
                dst = media_dir / out_name
                if not dst.is_file():
                    shutil.copy2(src, dst)
                    exported_count += 1
                rel = f"{rel_prefix}{out_name}"
                rel_map[src_str] = rel
                med["exported_rel"] = rel
            else:
                decoded = decode_dat(src, image_key, xor_key)
                if decoded:
                    ext = _detect_img_ext(decoded)
                    out_name = f"sns_{fid}_{idx}{ext}"
                    dst = media_dir / out_name
                    if not dst.is_file():
                        dst.write_bytes(decoded)
                        exported_count += 1
                    rel = f"{rel_prefix}{out_name}"
                    rel_map[src_str] = rel
                    med["exported_rel"] = rel
    return rel_map, exported_count


def export_moments_to_dir(
    feeds: list[dict],
    out_dir: Path,
    *,
    fmt: str = "html",
    title: str = "微信朋友圈导出",
    time_label: str = "全部时间",
    user_label: str = "全部好友",
    include_media: bool = True,
    image_key: bytes | None = None,
    xor_key: int | None = None,
    cancel=lambda: False,
) -> dict:
    """将筛选后的朋友圈列表导出到目标目录，支持 html / json / txt 三种格式。"""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    fmt = fmt.lower().strip()
    if fmt not in ("html", "json", "txt"):
        raise ValueError(f"不支持的朋友圈导出格式: {fmt}")

    # 深拷贝一份，避免修改传入对象引用
    items = json.loads(json.dumps(feeds, ensure_ascii=False))
    media_count = 0
    if include_media:
        _, media_count = _export_sns_media(
            items,
            out_dir / "media",
            "media/",
            image_key=image_key,
            xor_key=xor_key,
            cancel=cancel,
        )

    out_file = out_dir / f"moments.{fmt}"
    if fmt == "json":
        payload = {
            "title": title,
            "time_range": time_label,
            "users": user_label,
            "count": len(items),
            "exported_media_count": media_count,
            "moments": items,
        }
        out_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    elif fmt == "txt":
        lines = [
            f"=== {title} ===",
            f"时间范围：{time_label}    筛选用户：{user_label}    共 {len(items)} 条动态",
            "",
        ]
        for idx, it in enumerate(items, 1):
            header = f"[{idx}] {it.get('display_name') or it.get('username')}  ({it.get('time')})  [{it.get('type_label')}]"
            lines.append(header)
            if it.get("content"):
                lines.append(it["content"])
            if it.get("title"):
                link_part = f" -> {it['link_url']}" if it.get("link_url") else ""
                lines.append(f"  [分享] {it['title']}{link_part}")
            if it.get("location"):
                lines.append(f"  📍 {it['location']}")
            for m in it.get("media") or []:
                ref = m.get("exported_rel") or m.get("local_path") or m.get("url") or "(媒体)"
                lines.append(f"  [{m.get('media_type')}] {ref}")
            if it.get("likes"):
                like_names = "、".join(lk.get("display_name") or lk.get("username") or "" for lk in it["likes"])
                lines.append(f"  ❤️ {like_names}")
            for cm in it.get("comments") or []:
                reply_str = f" 回复 {cm['reply_to_name']}" if cm.get("reply_to_name") else ""
                lines.append(f"  💬 {cm.get('display_name')}{reply_str}: {cm.get('content')}")
            lines.append("-" * 60)
        out_file.write_text("\n".join(lines), encoding="utf-8")
    else:
        _write_moments_html(
            items,
            out_file,
            title=title,
            time_label=time_label,
            user_label=user_label,
            media_count=media_count,
        )

    return {
        "out_file": out_file,
        "feed_count": len(items),
        "media_count": media_count,
    }


def _write_moments_html(
    items: list[dict],
    out_file: Path,
    *,
    title: str,
    time_label: str,
    user_label: str,
    media_count: int,
) -> None:
    parts = [
        "<!doctype html><html lang='zh-CN'><meta charset='utf-8'>",
        "<meta name='referrer' content='no-referrer'>",
        f"<title>{html.escape(title)}</title>",
        "<style>"
        "*{box-sizing:border-box}"
        "body{font-family:'PingFang SC','Microsoft YaHei UI','Segoe UI Emoji','Apple Color Emoji',sans-serif;"
        "max-width:820px;margin:0 auto;padding:24px 16px 56px;background:#f3f5f8;color:#181c24}"
        ".hdr{background:#fff;border:1px solid #e5e8ef;border-radius:16px;padding:18px 22px;margin-bottom:18px;"
        "box-shadow:0 2px 10px rgba(15,23,42,.05)}"
        ".hdr h1{font-size:20px;margin:0 0 6px;font-weight:700}"
        ".hdr .sub{color:#64748b;font-size:13px}"
        ".feed{background:#fff;border:1px solid #e5e8ef;border-radius:14px;padding:16px 18px;margin:12px 0;"
        "box-shadow:0 1px 4px rgba(15,23,42,.03)}"
        ".top{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:8px}"
        ".author{color:#3b5998;font-weight:700;font-size:15px}"
        ".meta{color:#94a3b8;font-size:12px}"
        ".badge{display:inline-block;background:#eef2ff;color:#4f46e5;border-radius:6px;padding:1px 7px;"
        "font-size:11px;font-weight:600;margin-left:8px}"
        ".body{font-size:14.5px;line-height:1.65;white-space:pre-wrap;word-break:break-word;margin:6px 0 10px}"
        ".grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px;max-width:510px;margin:8px 0}"
        ".grid.single{grid-template-columns:minmax(0,280px)}"
        ".grid img{width:100%;aspect-ratio:1/1;object-fit:cover;border-radius:8px;border:1px solid #e5e8ef;background:#f8fafc}"
        ".grid.single img{aspect-ratio:auto;max-height:320px}"
        "video{max-width:340px;max-height:340px;border-radius:10px;background:#000;display:block;margin:8px 0}"
        ".mplaceholder{background:#f8fafc;border:1px dashed #cbd5e1;border-radius:8px;padding:14px 10px;"
        "color:#64748b;font-size:12px;text-align:center}"
        ".share{background:#f8fafc;border:1px solid #e5e8ef;border-radius:10px;padding:10px 13px;margin:8px 0}"
        ".share a{color:#1e293b;text-decoration:none;font-weight:600;font-size:13.5px}"
        ".share a:hover{color:#07c160;text-decoration:underline}"
        ".share .sdesc{color:#64748b;font-size:12px;margin-top:4px}"
        ".loc{color:#576b95;font-size:12px;margin-top:6px}"
        ".social{background:#f7f8fa;border-radius:8px;padding:8px 12px;margin-top:10px;font-size:12.5px;line-height:1.6}"
        ".likes{color:#576b95;font-weight:600}"
        ".cm{margin-top:3px;color:#1e293b}.cm .who{color:#576b95;font-weight:600}"
        "</style>",
        "<div class='hdr'>",
        f"<h1>{html.escape(title)}</h1>",
        f"<div class='sub'>时间范围：{html.escape(time_label)} · 用户：{html.escape(user_label)} · "
        f"共 {len(items):,} 条动态（本地导出媒体 {media_count:,} 个）</div>",
        "</div>",
    ]

    for it in items:
        author = html.escape(str(it.get("display_name") or it.get("username") or "?"))
        t_str = html.escape(str(it.get("time") or ""))
        t_label = html.escape(str(it.get("type_label") or "动态"))
        body_html = f"<div class='body'>{html.escape(it['content'])}</div>" if it.get("content") else ""

        media_list = it.get("media") or []
        media_html = ""
        if media_list:
            videos = [m for m in media_list if m.get("media_type") == "video"]
            images = [m for m in media_list if m.get("media_type") != "video"]
            for vm in videos:
                rel = vm.get("exported_rel")
                if rel:
                    href = html.escape(quote(rel, safe="/"), quote=True)
                    media_html += f"<video controls preload='metadata' src='{href}'></video>"
                else:
                    media_html += "<div class='mplaceholder'>🎬 视频未在本地缓存</div>"
            if images:
                gcls = "grid single" if len(images) == 1 else "grid"
                cells: list[str] = []
                for im in images:
                    rel = im.get("exported_rel")
                    if rel:
                        href = html.escape(quote(rel, safe="/"), quote=True)
                        cells.append(f"<a href='{href}' target='_blank'><img src='{href}' loading='lazy'></a>")
                    else:
                        cells.append("<div class='mplaceholder'>🖼 图片未在本地缓存</div>")
                media_html += f"<div class='{gcls}'>{''.join(cells)}</div>"

        share_html = ""
        if it.get("title") or it.get("link_url"):
            stitle = html.escape(it.get("title") or it.get("link_url") or "分享链接")
            sdesc = f"<div class='sdesc'>{html.escape(it['desc'])}</div>" if it.get("desc") else ""
            if it.get("link_url"):
                lurl = html.escape(it["link_url"], quote=True)
                share_html = f"<div class='share'><a href='{lurl}' target='_blank' rel='noreferrer'>🔗 {stitle}</a>{sdesc}</div>"
            else:
                share_html = f"<div class='share'><div>🔗 <b>{stitle}</b></div>{sdesc}</div>"

        loc_html = f"<div class='loc'>📍 {html.escape(it['location'])}</div>" if it.get("location") else ""

        social_parts: list[str] = []
        if it.get("likes"):
            lnames = "、".join(html.escape(lk.get("display_name") or lk.get("username") or "") for lk in it["likes"])
            social_parts.append(f"<div class='likes'>❤️ {lnames}</div>")
        for cm in it.get("comments") or []:
            c_who = html.escape(cm.get("display_name") or cm.get("username") or "?")
            if cm.get("reply_to_name"):
                c_head = f"<span class='who'>{c_who}</span> 回复 <span class='who'>{html.escape(cm['reply_to_name'])}</span>"
            else:
                c_head = f"<span class='who'>{c_who}</span>"
            social_parts.append(f"<div class='cm'>{c_head}：{html.escape(cm.get('content') or '')}</div>")
        social_html = f"<div class='social'>{''.join(social_parts)}</div>" if social_parts else ""

        parts.append(
            f"<div class='feed'>"
            f"<div class='top'><div><span class='author'>{author}</span><span class='badge'>{t_label}</span></div>"
            f"<span class='meta'>{t_str}</span></div>"
            f"{body_html}{media_html}{share_html}{loc_html}{social_html}"
            f"</div>"
        )

    parts.append("</html>")
    out_file.write_text("\n".join(parts), encoding="utf-8")
