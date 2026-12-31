"""微信 4.x 朋友圈（sns/sns.db）流式解析、CDN 联网拉取（含 ISAAC64 解密）及多格式导出。

真机验证协议与 schema 要点：
1. `sns/sns.db` -> `SnsTimeLine(tid INTEGER PRIMARY KEY DESC, user_name TEXT, content TEXT, pack_info_buf TEXT)`
   - `tid` 为无符号 64 位整数存入有符号 INTEGER，`ORDER BY (tid < 0) DESC, tid DESC` 严格等价于按时间从新到旧排序；
   - `pack_info_buf` 存有二进制 protobuf，查询仅读 `CAST(content AS BLOB)` 避免 UTF-8 解码异常；
   - XML 中的 UTF-16 代理对数字字符实体（如 `&#55357;&#56832;`）在解析前合并还原为真实 Emoji。
2. 陌生人/非好友动态：`user_name` 可能为 `v3_...@stranger` 加密 ID。优先查 `contact.db`（含 `encrypt_username`），
   未命中通讯录时取朋友圈 XML 内 `<nickname>` / `<publicPhotoAccountNickName>`，杜绝长串加密 ID 乱码。
3. 朋友圈媒体获取（本地缓存 + 联网 CDN 双通道）：
   - 本地缓存：`cache/<YYYY-MM>/Sns/Video/`（按文件 MD5 匹配）与 `cache/<YYYY-MM>/Sns/Img/`（`decode_dat`）；
   - 联网 CDN：拼接 `?token=<token>&idx=<enc_idx>` 直连腾讯 `qpic.cn` CDN 获取数据；
     若 `enc_idx` / `key` 启用加密，采用微信标准 ISAAC64 流密码（64 位无符号整数 `key` 作种子，大端字节序）解密：
     **图片全文件流异或，MP4 短视频仅对前 128KB（131072 字节）流异或**，解密结果持久化缓存于 `.snscache/`。
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import hashlib
import html
import json
import os
import re
import shutil
import struct
import tempfile
import threading
import time
import urllib.request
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
_QUICK_NICK_RE = re.compile(
    r"<(?:nickname|publicPhotoAccountNickName)>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</(?:nickname|publicPhotoAccountNickName)>",
    re.S,
)

_M64 = 0xFFFFFFFFFFFFFFFF
_VIDEO_ENCRYPT_PREFIX_BYTES = 131072  # 微信朋友圈 CDN 视频仅对前 128KB 进行 ISAAC64 流异或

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
        if (
            code in (0x09, 0x0A, 0x0D)
            or (0x20 <= code <= 0xD7FF)
            or (0xE000 <= code <= 0xFFFD)
            or (0x10000 <= code <= 0x10FFFF)
        ):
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
    return int(tid) & _M64


def is_raw_stranger_id(text: str | None) -> bool:
    """判断是否为类似 `v3_020b...@stranger` / `v1_...` 的加密陌生人原始账号标识。"""
    if not text:
        return False
    s = text.strip()
    if s.endswith("@stranger") or s.startswith(("v1_", "v2_", "v3_", "v4_")):
        return True
    return len(s) > 64 and " " not in s and all(ord(c) < 128 for c in s)


def format_fallback_username(username: str | None) -> str:
    """当通讯录与 XML 均无可用昵称时，把超长加密 @stranger ID 格式化为短可读标签。"""
    u = (username or "").strip()
    if not u:
        return "未知用户"
    if is_raw_stranger_id(u):
        core = u.split("@", 1)[0]
        for pref in ("v1_", "v2_", "v3_", "v4_"):
            if core.startswith(pref):
                core = core[len(pref) :]
                break
        short = core[-6:] if len(core) >= 6 else core
        return f"微信用户_{short}" if short else "陌生人"
    return u


def _resolve_best_name(username: str, xml_nick: str | None, name_resolver=None) -> str:
    """优先级：通讯录备注/昵称（排除原样回退 ID） > XML 内置昵称 > 友好短标识。"""
    u = (username or "").strip()
    if name_resolver is not None and u:
        resolved = clean_visible_name(name_resolver(u))
        if resolved and resolved != u and not is_raw_stranger_id(resolved):
            return resolved
    nick = clean_visible_name(xml_nick)
    if nick and not is_raw_stranger_id(nick):
        return nick
    return format_fallback_username(u)


def build_sns_cdn_url(base_url: str, token: str = "", enc_idx: str = "") -> str:
    """构造微信朋友圈腾讯 CDN 可直接访问的带鉴权 URL（`?token=<tok>&idx=<enc_idx>`）。"""
    base = (base_url or "").strip()
    tok = (token or "").strip()
    if not base:
        return ""
    if not tok or "token=" in base:
        return base
    idx = (enc_idx or "").strip()
    if not idx or idx == "0":
        idx = "1"
    sep = "&" if "?" in base else "?"
    return f"{base}{sep}token={tok}&idx={idx}"


# ---------- 微信朋友圈 CDN ISAAC64 流密码解密 ----------


def isaac64_keystream(seed_key: int, nbytes: int) -> bytes:
    """标准 64-bit ISAAC 伪随机字节流（与微信朋友圈 SnsImageDownload C++ 实现完全一致）。"""
    if nbytes <= 0:
        return b""
    mm = [0] * 256
    randrsl = [int(seed_key) & _M64] + [0] * 255
    a = b = c = 0
    golden = 0x9E3779B97F4A7C13
    aa = bb = cc = dd = ee = ff = gg = hh = golden

    def _mix(a: int, b: int, c: int, d: int, e: int, f: int, g: int, h: int):
        a = (a - e) & _M64
        f ^= h >> 9
        h = (h + a) & _M64
        b = (b - f) & _M64
        g ^= (a << 9) & _M64
        a = (a + b) & _M64
        c = (c - g) & _M64
        h ^= b >> 23
        b = (b + c) & _M64
        d = (d - h) & _M64
        a ^= (c << 15) & _M64
        c = (c + d) & _M64
        e = (e - a) & _M64
        b ^= d >> 14
        d = (d + e) & _M64
        f = (f - b) & _M64
        c ^= (e << 20) & _M64
        e = (e + f) & _M64
        g = (g - c) & _M64
        d ^= f >> 17
        f = (f + g) & _M64
        h = (h - d) & _M64
        e ^= (g << 14) & _M64
        g = (g + h) & _M64
        return a, b, c, d, e, f, g, h

    for _ in range(4):
        aa, bb, cc, dd, ee, ff, gg, hh = _mix(aa, bb, cc, dd, ee, ff, gg, hh)
    for i in range(0, 256, 8):
        aa = (aa + randrsl[i]) & _M64
        bb = (bb + randrsl[i + 1]) & _M64
        cc = (cc + randrsl[i + 2]) & _M64
        dd = (dd + randrsl[i + 3]) & _M64
        ee = (ee + randrsl[i + 4]) & _M64
        ff = (ff + randrsl[i + 5]) & _M64
        gg = (gg + randrsl[i + 6]) & _M64
        hh = (hh + randrsl[i + 7]) & _M64
        aa, bb, cc, dd, ee, ff, gg, hh = _mix(aa, bb, cc, dd, ee, ff, gg, hh)
        mm[i : i + 8] = [aa, bb, cc, dd, ee, ff, gg, hh]
    for i in range(0, 256, 8):
        aa = (aa + mm[i]) & _M64
        bb = (bb + mm[i + 1]) & _M64
        cc = (cc + mm[i + 2]) & _M64
        dd = (dd + mm[i + 3]) & _M64
        ee = (ee + mm[i + 4]) & _M64
        ff = (ff + mm[i + 5]) & _M64
        gg = (gg + mm[i + 6]) & _M64
        hh = (hh + mm[i + 7]) & _M64
        aa, bb, cc, dd, ee, ff, gg, hh = _mix(aa, bb, cc, dd, ee, ff, gg, hh)
        mm[i : i + 8] = [aa, bb, cc, dd, ee, ff, gg, hh]

    ks = bytearray()
    while len(ks) < nbytes:
        c = (c + 1) & _M64
        b = (b + c) & _M64
        for i in range(256):
            x = mm[i]
            mod = i & 3
            if mod == 0:
                a = (~(a ^ ((a << 21) & _M64))) & _M64
            elif mod == 1:
                a ^= a >> 5
            elif mod == 2:
                a ^= (a << 12) & _M64
            else:
                a ^= a >> 33
            a = (a + mm[(i + 128) & 255]) & _M64
            y = (mm[(x >> 3) & 255] + a + b) & _M64
            mm[i] = y
            b = (mm[(y >> 11) & 255] + x) & _M64
            randrsl[i] = b
        ks.extend(struct.pack(">256Q", *reversed(randrsl)))
    return bytes(ks[:nbytes])


def _looks_plaintext_media(data: bytes) -> bool:
    if len(data) < 12:
        return False
    if data.startswith((b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n", b"GIF8", b"RIFF", b"BM", b"wxgf")):
        return True
    if data[4:8] == b"ftyp":
        return True
    return False


def isaac64_decrypt_media(data: bytes, key: int, *, is_video: bool = False) -> bytes:
    """对朋友圈 CDN 响应字节按需执行 ISAAC64 解密（已为明文或 key<=0 时原样返回）。"""
    if not data or key <= 0 or _looks_plaintext_media(data):
        return data
    n = min(len(data), _VIDEO_ENCRYPT_PREFIX_BYTES) if is_video else len(data)
    ks = isaac64_keystream(key, n)
    dec_head = (int.from_bytes(data[:n], "big") ^ int.from_bytes(ks, "big")).to_bytes(n, "big")
    return dec_head + data[n:]


# ---------- XML 解析 ----------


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

    username = (tl.findtext("username") or "").strip() or (fallback_username or "").strip()
    raw_nick = (
        (extra.findtext("nickname") if extra is not None else None)
        or tl.findtext("nickname")
        or tl.findtext("publicPhotoAccountNickName")
        or tl.findtext("publicUserName")
        or ""
    ).strip()
    display_name = _resolve_best_name(username, raw_nick, name_resolver)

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
    if share_title.startswith("当前微信版本不支持展示该内容"):
        share_title = ""
    share_desc = ((co.findtext("description") or "") if co is not None else "").strip()
    share_url = ((co.findtext("contentUrl") or "") if co is not None else "").strip()
    source_nick = (tl.findtext("sourceNickName") or tl.findtext("publicUserName") or "").strip()
    if source_nick and not share_desc:
        share_desc = source_nick

    finder_node = co.find("finderFeed") if co is not None else None
    is_finder_card = raw_ctype in (28, 34, 50) or finder_node is not None
    is_link_card = (
        not is_finder_card
        and (
            raw_ctype in (3, 4, 5, 26, 36, 42)
            or (bool(share_url) and raw_ctype not in (1, 2, 15, 54))
        )
    )
    card_kind = "finder_card" if is_finder_card else ("link_card" if is_link_card else "timeline_media")
    finder_info: dict | None = None

    if co is not None:
        music = co.find("musicShareItem")
        if music is not None:
            singer = (music.findtext("mvSingerName") or "").strip()
            album = (music.findtext("mvAlbumName") or "").strip()
            if singer and share_title and singer not in share_title:
                share_title = f"{share_title} - {singer}"
            if album and not share_desc:
                share_desc = album

    # 媒体列表：严格只取 ContentObject 直接子级 mediaList/media，避免误混入 finderFeed 子节点
    media_items: list[dict] = []
    if co is not None:
        for med in co.findall("mediaList/media"):
            mid = (med.findtext("id") or "").strip()
            mtype = _int_or_zero(med.findtext("type"))  # 2: 图片, 4/6: 视频
            url_el = med.find("url")
            thumb_el = med.find("thumb")
            enc_el = med.find("enc")

            url = ((url_el.text or "") if url_el is not None else "").strip()
            thumb = ((thumb_el.text or "") if thumb_el is not None else "").strip()
            u_tok = (url_el.attrib.get("token") or "") if url_el is not None else ""
            u_eidx = (url_el.attrib.get("enc_idx") or "") if url_el is not None else ""
            u_key = _int_or_zero(url_el.attrib.get("key")) if url_el is not None else 0
            t_tok = (thumb_el.attrib.get("token") or "") if thumb_el is not None else ""
            t_eidx = (thumb_el.attrib.get("enc_idx") or "") if thumb_el is not None else ""
            t_key = _int_or_zero(thumb_el.attrib.get("key")) if thumb_el is not None else 0
            enc_val = ((enc_el.text or "0") if enc_el is not None else "0").strip()
            enc_key = _int_or_zero(enc_el.attrib.get("key")) if enc_el is not None else 0

            u_md5 = ((url_el.attrib.get("md5") or "") if url_el is not None else "").strip().lower()
            v_md5 = ((url_el.attrib.get("videomd5") or "") if url_el is not None else "").strip().lower()
            sz_el = med.find("size")
            width = _int_or_zero(sz_el.attrib.get("width")) if sz_el is not None else 0
            height = _int_or_zero(sz_el.attrib.get("height")) if sz_el is not None else 0
            total_size = _int_or_zero(sz_el.attrib.get("totalSize")) if sz_el is not None else 0
            duration = (
                float(med.findtext("videoDuration") or 0.0)
                if (med.findtext("videoDuration") or "").strip()
                else 0.0
            )
            m_title = (med.findtext("title") or "").strip()
            if m_title and not share_title and is_link_card:
                share_title = m_title
            is_vid = (not is_link_card) and (mtype in (4, 6) or raw_ctype == 15)

            eff_ukey = u_key or enc_key
            eff_tkey = t_key or enc_key
            item_entry = {
                "id": mid,
                "role": "link_cover" if is_link_card else "timeline",
                "media_type": "video" if is_vid else "image",
                "raw_media_type": mtype,
                "url": url,
                "full_url": build_sns_cdn_url(url, u_tok, u_eidx),
                # 注意：微信 ISAAC64 密钥为 uint64（常大于 2^63-1），必须以 str 存储避免 Qt QVariant / SQLite 有符号溢出为 -1
                "url_key": str(eff_ukey) if eff_ukey > 0 else "",
                "thumb_url": thumb,
                "full_thumb_url": build_sns_cdn_url(thumb, t_tok, t_eidx),
                "thumb_key": str(eff_tkey) if eff_tkey > 0 else "",
                "md5": u_md5,
                "video_md5": v_md5,
                "encrypted": bool((u_key or enc_key or t_key) or enc_val not in ("", "0")),
                "width": width,
                "height": height,
                "total_size": total_size,
                "duration": duration,
                "title": m_title,
                "local_path": None,
            }
            media_items.append(item_entry)

            # 微信 4.x 实况照片（LivePhoto）：提取内嵌的实况短视频节点
            live_node = med.find(".//LivePhoto/liveMedia")
            if live_node is None:
                live_node = med.find("LivePhoto")
            if live_node is not None:
                lu_el = live_node.find("url")
                lenc_el = live_node.find("enc")
                if lu_el is not None:
                    item_entry["has_live_video"] = True
                    lu_url = (lu_el.text or "").strip()
                    lu_tok = lu_el.attrib.get("token") or ""
                    lu_eidx = lu_el.attrib.get("enc_idx") or ""
                    lu_key = _int_or_zero(lu_el.attrib.get("key")) or (
                        _int_or_zero(lenc_el.attrib.get("key")) if lenc_el is not None else 0
                    )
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
                            "role": "live_video",
                            "media_type": "video",
                            "is_live_photo": True,
                            "raw_media_type": _int_or_zero(live_node.findtext("type")) or 6,
                            "url": lu_url,
                            "full_url": build_sns_cdn_url(lu_url, lu_tok, lu_eidx),
                            "url_key": str(lu_key) if lu_key > 0 else "",
                            "thumb_url": thumb,
                            "full_thumb_url": build_sns_cdn_url(thumb, t_tok, t_eidx),
                            "thumb_key": str(eff_tkey) if eff_tkey > 0 else "",
                            "md5": lu_md5,
                            "video_md5": lu_md5,
                            "encrypted": bool(lu_key or (live_node.findtext("enc") or "0").strip() not in ("", "0")),
                            "width": width,
                            "height": height,
                            "total_size": l_tsz,
                            "duration": l_dur,
                            "title": m_title,
                            "local_path": None,
                        }
                    )

        # 公众号 mmreadershare 兜底封面图（当 mediaList 为空但 mmreadershare 带封面 URL 时）
        if is_link_card and not media_items:
            mmr = co.find("mmreadershare")
            if mmr is not None:
                cov_url = (mmr.findtext("cover_pic_image_url") or "").strip()
                if cov_url:
                    media_items.append(
                        {
                            "id": f"{xml_id}_mmr_cover",
                            "role": "link_cover",
                            "media_type": "image",
                            "raw_media_type": 2,
                            "url": cov_url,
                            "full_url": cov_url,
                            "url_key": "",
                            "thumb_url": cov_url,
                            "full_thumb_url": cov_url,
                            "thumb_key": "",
                            "md5": "",
                            "video_md5": "",
                            "encrypted": False,
                            "width": 0,
                            "height": 0,
                            "total_size": 0,
                            "duration": 0.0,
                            "title": share_title,
                            "local_path": None,
                        }
                    )

        # 视频号（finderFeed）专属解析：提取作者、描述与明文高清封面（若有 decodeKey 则同时关联视频）
        if finder_node is not None:
            f_nick = (finder_node.findtext("nickname") or "").strip()
            f_desc = (finder_node.findtext("desc") or "").strip()
            f_obj_id = (finder_node.findtext("objectId") or "").strip()
            fmed = finder_node.find(".//mediaList/media")
            f_cover = ""
            f_thumb = ""
            f_vid_url = ""
            f_dkey = 0
            f_dur = 0.0
            f_w = 0
            f_h = 0
            if fmed is not None:
                f_cover = ((fmed.findtext("coverUrl") or "").strip()) + ((fmed.findtext("cover_url_token") or "").strip())
                f_thumb = ((fmed.findtext("thumbUrl") or "").strip()) + ((fmed.findtext("thumb_url_token") or "").strip())
                f_vid_url = ((fmed.findtext("url") or "").strip()) + ((fmed.findtext("url_token") or "").strip())
                f_dkey = _int_or_zero(fmed.findtext("decodeKey") or finder_node.findtext("decodeKey"))
                try:
                    f_dur = float(fmed.findtext("videoPlayDuration") or 0.0)
                except ValueError:
                    f_dur = 0.0
                try:
                    f_w = int(float(fmed.findtext("width") or 0))
                    f_h = int(float(fmed.findtext("height") or 0))
                except ValueError:
                    f_w = f_h = 0
            best_cover = f_cover or f_thumb
            has_playable_finder_video = bool(f_vid_url and (f_dkey > 0 or "encfilekey=" not in f_vid_url))
            finder_info = {
                "object_id": f_obj_id,
                "nickname": f_nick,
                "desc": f_desc,
                "duration": f_dur,
                "playable_video": has_playable_finder_video,
            }
            if not share_title:
                share_title = f"视频号 · {f_nick}" if f_nick else "视频号动态"
            if f_desc and not share_desc:
                share_desc = f_desc
            if has_playable_finder_video:
                media_items.append(
                    {
                        "id": f_obj_id or f"{xml_id}_finder",
                        "role": "finder_media",
                        "media_type": "video",
                        "raw_media_type": 4,
                        "url": f_vid_url,
                        "full_url": f_vid_url,
                        "url_key": str(f_dkey) if f_dkey > 0 else "",
                        "thumb_url": best_cover,
                        "full_thumb_url": best_cover,
                        "thumb_key": "",
                        "md5": "",
                        "video_md5": "",
                        "encrypted": bool(f_dkey),
                        "width": f_w,
                        "height": f_h,
                        "total_size": 0,
                        "duration": f_dur,
                        "title": f_desc or share_title,
                        "local_path": None,
                    }
                )
            elif best_cover:
                media_items.append(
                    {
                        "id": f_obj_id or f"{xml_id}_finder_cover",
                        "role": "finder_cover",
                        "media_type": "image",
                        "is_finder_cover": True,
                        "raw_media_type": 2,
                        "url": best_cover,
                        "full_url": best_cover,
                        "url_key": "",
                        "thumb_url": f_thumb or best_cover,
                        "full_thumb_url": f_thumb or best_cover,
                        "thumb_key": "",
                        "md5": "",
                        "video_md5": "",
                        "encrypted": False,
                        "width": f_w,
                        "height": f_h,
                        "total_size": 0,
                        "duration": f_dur,
                        "title": f_desc or share_title,
                        "local_path": None,
                    }
                )

    if raw_ctype == 1 and not media_items:
        type_code, type_label = "text", "纯文字"

    likes: list[dict] = []
    comments: list[dict] = []
    if extra is not None:
        for lk in extra.findall(".//like_user_list/user_comment"):
            if _int_or_zero(lk.findtext("b_deleted")) == 1:
                continue
            lu = (lk.findtext("username") or "").strip()
            ln = _resolve_best_name(lu, lk.findtext("nickname"), name_resolver)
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
            cn = _resolve_best_name(cu, cm.findtext("nickname"), name_resolver)
            ru = (cm.findtext("ref_username") or "").strip()
            rn = _resolve_best_name(ru, None, name_resolver) if ru else ""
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
        "card_kind": card_kind,
        "finder": finder_info,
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


# ---------- 本地缓存定位 + 联网 CDN 下载解密缓存 ----------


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


def _normalize_image_bytes(data: bytes) -> bytes | None:
    if not data:
        return None
    if data.startswith(b"wxgf"):
        from wxwatch.imagedat import wxgf_to_jpeg

        return wxgf_to_jpeg(data)
    if data.startswith((b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n", b"GIF8", b"RIFF", b"BM")):
        return data
    return None


_INFLIGHT_GUARD = threading.Lock()
_INFLIGHT_LOCKS: dict[str, threading.Lock] = {}
_DEAD_CDN_URLS: set[str] = set()  # 进程内缓存已确认 HTTP 400/403/404/410 过期的 CDN URL，避免重复等待


def _slot_lock(key: str) -> threading.Lock:
    with _INFLIGHT_GUARD:
        lk = _INFLIGHT_LOCKS.get(key)
        if lk is None:
            if len(_INFLIGHT_LOCKS) > 2048:
                _INFLIGHT_LOCKS.clear()
            lk = threading.Lock()
            _INFLIGHT_LOCKS[key] = lk
        return lk


def _http_download_cdn_ex(url: str, timeout: float = 16.0) -> tuple[bytes | None, int]:
    """直连优先下载朋友圈 CDN 资源，返回 (data, status_code_or_0)。确定性 4xx 过期立即返回不重试。"""
    if not url or not url.startswith(("http://", "https://")):
        return None, 0
    if os.environ.get("WECHAT_EXPORT_OFFLINE", "").strip() == "1":
        return None, 0
    if url in _DEAD_CDN_URLS:
        return None, 404

    headers = {"User-Agent": "MicroMessenger Client"}
    direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    default_opener = urllib.request.build_opener()
    url_variants = [url]
    if url.startswith("http://") and not url.startswith("http://127.0.0.1") and not url.startswith("http://localhost"):
        url_variants.append("https://" + url[len("http://") :])

    last_code = 0
    for attempt in range(2):
        cand_url = url_variants[min(attempt, len(url_variants) - 1)]
        for opener in (direct_opener, default_opener):
            try:
                req = urllib.request.Request(cand_url, headers=headers)
                with opener.open(req, timeout=timeout) as resp:
                    if resp.status == 200:
                        data = resp.read()
                        if data:
                            return data, 200
            except urllib.error.HTTPError as he:
                last_code = int(he.code)
                if he.code in (400, 403, 404, 410):
                    if len(_DEAD_CDN_URLS) < 8192:
                        _DEAD_CDN_URLS.add(url)
                    return None, last_code
            except Exception:
                continue
        if attempt == 0:
            time.sleep(0.2)
    return None, last_code


def _http_download_cdn(url: str, timeout: float = 16.0) -> bytes | None:
    data, _code = _http_download_cdn_ex(url, timeout=timeout)
    return data


def _atomic_write_bytes(dst: Path, data: bytes) -> Path:
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(dst.parent),
        prefix=f".{dst.name}.{threading.get_ident()}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_name, dst)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        if dst.is_file() and dst.stat().st_size > 0:
            return dst
        raise
    return dst


def resolve_or_fetch_sns_media(
    feed_id: str,
    idx: int,
    med: dict,
    cache_dir: Path,
    *,
    kind: str = "full",
    allow_network: bool = True,
    image_key: bytes | None = None,
    xor_key: int | None = None,
    timeout: float = 18.0,
) -> Path | None:
    """获取某项朋友圈媒体的本地明文文件（Single-Flight 并发合并 + 严格隔离原图 img_ 与缩略图 thm_）。"""
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    mid_raw = str(med.get("id") or idx)
    stable_id = hashlib.md5(f"{feed_id}:{idx}:{mid_raw}".encode("utf-8")).hexdigest()[:20]
    is_video = med.get("media_type") == "video"

    # Single-Flight 锁：预览线程与用户点击打开线程针对同一资源不重复发 HTTP、不争抢同一文件
    with _slot_lock(f"{cache_dir}:{stable_id}:{kind}"):
        # 1. 检查持久化 .snscache 是否已有解密完成的明文产物
        if is_video and kind == "full":
            cached_mp4 = cache_dir / f"vid_{stable_id}.mp4"
            if cached_mp4.is_file() and cached_mp4.stat().st_size > 0:
                return cached_mp4
        else:
            if kind == "thumb":
                # 缩略图请求：优先用高清原图(若已下载)，否则用缩略图
                for pfx in ("img", "thm"):
                    for ext in (".jpg", ".png", ".webp", ".gif", ".bmp"):
                        cand = cache_dir / f"{pfx}_{stable_id}{ext}"
                        if cand.is_file() and cand.stat().st_size > 0:
                            return cand
            else:
                # 高清原图请求（kind="full"）：必须返回高清 img_ 缓存，绝不退回 thm_
                for ext in (".jpg", ".png", ".webp", ".gif", ".bmp"):
                    cand = cache_dir / f"img_{stable_id}{ext}"
                    if cand.is_file() and cand.stat().st_size > 0:
                        return cand
                # 明确！如果在 full 请求下没找到 img_，必须清空本次流程的缓存命中纪录，直接走联网拉取，绝不在此阶段返回 thm_

        # 2. 检查微信本地目录缓存 (local_path)
        lp_str = med.get("local_path")
        if lp_str:
            lp = Path(lp_str)
            if lp.is_file():
                if is_video and kind == "full":
                    return lp
                if not is_video:
                    from wxwatch.imagedat import decode_dat

                    decoded = decode_dat(lp, image_key, xor_key)
                    if decoded:
                        ext = _detect_img_ext(decoded)
                        dst = cache_dir / f"img_{stable_id}{ext}"
                        return _atomic_write_bytes(dst, decoded)

        # 3. 联网从腾讯朋友圈 CDN 拉取并执行 ISAAC64 解密
        if not allow_network or os.environ.get("WECHAT_EXPORT_OFFLINE", "").strip() == "1":
            return None

        if is_video and kind == "full":
            v_url = med.get("full_url") or med.get("url") or ""
            v_key = _int_or_zero(med.get("url_key"))
            raw, _vcode = _http_download_cdn_ex(v_url, timeout=max(timeout, 28.0))
            if not raw:
                return None
            dec_vid = isaac64_decrypt_media(raw, v_key, is_video=True)
            if len(dec_vid) >= 12 and dec_vid[4:8] == b"ftyp":
                return _atomic_write_bytes(cache_dir / f"vid_{stable_id}.mp4", dec_vid)
            return None

        t_url = med.get("full_thumb_url") or med.get("thumb_url") or ""
        t_key = _int_or_zero(med.get("thumb_key"))
        f_url = med.get("full_url") or med.get("url") or ""
        f_key = _int_or_zero(med.get("url_key"))
        is_link_cover = med.get("role") == "link_cover"

        # 链接分享卡片（如公众号/网易云音乐/QQ音乐）：其 <url> 常为网页或 MP3 音频流，封面图在 <thumb> 中
        if is_video or kind == "thumb" or is_link_cover:
            attempts = []
            if t_url:
                attempts.append(("thm", t_url, t_key))
            if not is_video and f_url and f_url != t_url:
                attempts.append(("img", f_url, f_key))
            for tag_prefix, target_url, seed_key in attempts:
                raw, _c = _http_download_cdn_ex(target_url, timeout=timeout)
                if not raw:
                    continue
                dec = isaac64_decrypt_media(raw, seed_key, is_video=False)
                img_bytes = _normalize_image_bytes(dec)
                if img_bytes:
                    ext = _detect_img_ext(img_bytes)
                    return _atomic_write_bytes(cache_dir / f"{tag_prefix}_{stable_id}{ext}", img_bytes)
            return None

        # kind == "full" 且为朋友圈配图：第一优先严格拉取全尺寸高清原图 f_url（存 img_）
        primary_url = f_url or t_url
        primary_key = f_key if f_url else t_key
        raw, _fcode = _http_download_cdn_ex(primary_url, timeout=max(timeout, 22.0))
        if raw:
            dec = isaac64_decrypt_media(raw, primary_key, is_video=False)
            img_bytes = _normalize_image_bytes(dec)
            if img_bytes:
                ext = _detect_img_ext(img_bytes)
                return _atomic_write_bytes(cache_dir / f"img_{stable_id}{ext}", img_bytes)

        # 当高清原图已在微信 CDN 过期淘汰 (如 5~7 天前的动态返回 HTTP 404 X-ErrNo=-169) 或不可转码时，
        # 自动优雅回退到保留的缩略图（存为 thm_，绝不写入 img_ 污染原图命名空间，确保不报错扑空）
        for ext in (".jpg", ".png", ".webp", ".gif", ".bmp"):
            existing_thm = cache_dir / f"thm_{stable_id}{ext}"
            if existing_thm.is_file() and existing_thm.stat().st_size > 0:
                return existing_thm
        if t_url and t_url != primary_url:
            raw_t, _tc = _http_download_cdn_ex(t_url, timeout=timeout)
            if raw_t:
                dec_t = isaac64_decrypt_media(raw_t, t_key, is_video=False)
                img_t = _normalize_image_bytes(dec_t)
                if img_t:
                    ext = _detect_img_ext(img_t)
                    return _atomic_write_bytes(cache_dir / f"thm_{stable_id}{ext}", img_t)
        return None


class SnsCacheLocator:
    """按月份懒加载索引 `cache/<YYYY-MM>/Sns/` 下的本地图片与视频缓存。"""

    def __init__(self, wechat_root: Path):
        self.root = Path(wechat_root)
        self._loaded_months: set[str] = set()
        self._by_path_hash: dict[str, Path] = {}
        self._video_by_md5: dict[str, Path] = {}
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
        if feed_timestamp and feed_timestamp > 0:
            ts = feed_timestamp // 1000 if feed_timestamp > 10**12 else feed_timestamp
            dt = datetime.fromtimestamp(ts)
            months = {dt.strftime("%Y-%m"), datetime.now().strftime("%Y-%m")}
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

        if media_item.get("media_type") == "video":
            for h in (v_md5, m_md5):
                if h and h in self._video_by_md5:
                    return self._video_by_md5[h]
            tsz = int(media_item.get("total_size") or 0)
            if tsz > 0 and len(self._video_by_size.get(tsz, [])) == 1:
                return self._video_by_size[tsz][0]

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
            name = self.parser.display_name(username)
            if name and name != username and not is_raw_stranger_id(name):
                return name
        return None

    def authors(self) -> list[dict]:
        """统计朋友圈库中出现过的全部发布人及动态条数（对非通讯录陌生人自动从动态 XML 提取真实昵称）。"""
        counts: dict[str, int] = {}
        xml_nicks: dict[str, str] = {}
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
                missing_nicks: list[str] = []
                for uname, cnt in rows:
                    u = str(uname).strip()
                    if not u:
                        continue
                    counts[u] = counts.get(u, 0) + int(cnt or 0)
                    if self._display_name(u) is None and u not in xml_nicks:
                        missing_nicks.append(u)
                # 对未命中通讯录的用户（如 @stranger），取其最新一条动态提取 XML 内的真实昵称
                for u in missing_nicks:
                    try:
                        with mute_c_stderr():
                            sample = conn.execute(
                                "SELECT CAST(content AS BLOB) FROM SnsTimeLine "
                                "WHERE user_name = ? ORDER BY (tid < 0) DESC, tid DESC LIMIT 1",
                                (u,),
                            ).fetchone()
                        if sample and sample[0]:
                            txt = sanitize_sns_xml(_decode_blob_or_text(sample[0]))
                            for m in _QUICK_NICK_RE.finditer(txt):
                                cand = clean_visible_name(m.group(1))
                                if cand and not is_raw_stranger_id(cand):
                                    xml_nicks[u] = cand
                                    break
                    except Exception:
                        continue
            except Exception:
                continue
            finally:
                with contextlib.suppress(Exception):
                    conn.close()

        result: list[dict] = []
        for uname, cnt in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            name = _resolve_best_name(uname, xml_nicks.get(uname), self._display_name)
            result.append(
                {
                    "username": uname,
                    "display_name": name,
                    "feed_count": cnt,
                }
            )
        return result

    def _load_extra_interactions(self, conn) -> dict[int, tuple[list[dict], list[dict]]]:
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
                fn = _resolve_best_name(fu, f_nick, self._display_name)
                tu = str(t_user or "").strip()
                tn = _resolve_best_name(tu, t_nick, self._display_name) if tu else ""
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
                            if not item.get("is_top"):
                                older_streak += 1
                                if older_streak >= 40:
                                    stop_shard = True
                                    break
                            continue
                        older_streak = 0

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


# ---------- 朋友圈多格式导出（支持并发联网获取 + ISAAC64 解密 + 实时进度回调） ----------


def _export_sns_media(
    feeds: list[dict],
    media_dir: Path,
    rel_prefix: str,
    *,
    cache_dir: Path | None = None,
    allow_network: bool = True,
    image_key: bytes | None = None,
    xor_key: int | None = None,
    cancel=lambda: False,
    on_progress=None,
) -> int:
    """并发准备并复制全部朋友圈图片/视频（含视频封面 poster）到导出目录 media/。"""
    work_cache = Path(cache_dir) if cache_dir is not None else (media_dir.parent / ".snscache_tmp")
    tasks: list[tuple[str, int, dict]] = []
    for feed in feeds:
        fid = str(feed.get("feed_id") or "0")
        for idx, med in enumerate(feed.get("media") or []):
            tasks.append((fid, idx, med))

    total = len(tasks)
    if total == 0:
        return 0
    if on_progress:
        on_progress(0, total)

    exported_count = 0
    completed = 0

    def _process_one(job: tuple[str, int, dict]) -> tuple[dict, Path | None, Path | None]:
        fid, idx, med = job
        if cancel():
            return med, None, None
        main_file = resolve_or_fetch_sns_media(
            fid,
            idx,
            med,
            work_cache,
            kind="full",
            allow_network=allow_network,
            image_key=image_key,
            xor_key=xor_key,
        )
        poster_file: Path | None = None
        if med.get("media_type") == "video" and not cancel():
            poster_file = resolve_or_fetch_sns_media(
                fid,
                idx,
                med,
                work_cache,
                kind="thumb",
                allow_network=allow_network,
                image_key=image_key,
                xor_key=xor_key,
            )
        return med, main_file, poster_file

    max_workers = 6 if allow_network else 2
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_to_job = {pool.submit(_process_one, job): job for job in tasks}
        for fut in concurrent.futures.as_completed(future_to_job):
            fid, idx, _ = future_to_job[fut]
            completed += 1
            if cancel():
                break
            try:
                med, main_file, poster_file = fut.result()
            except Exception:
                med, main_file, poster_file = future_to_job[fut][2], None, None
            if main_file and main_file.is_file():
                media_dir.mkdir(parents=True, exist_ok=True)
                ext = ".mp4" if med.get("media_type") == "video" else (main_file.suffix.lower() or ".jpg")
                out_name = f"sns_{fid}_{idx}{ext}"
                dst = media_dir / out_name
                if not dst.is_file():
                    shutil.copy2(main_file, dst)
                    exported_count += 1
                med["exported_rel"] = f"{rel_prefix}{out_name}"
            if poster_file and poster_file.is_file():
                media_dir.mkdir(parents=True, exist_ok=True)
                p_name = f"sns_{fid}_{idx}_poster{poster_file.suffix.lower() or '.jpg'}"
                p_dst = media_dir / p_name
                if not p_dst.is_file():
                    shutil.copy2(poster_file, p_dst)
                med["exported_poster_rel"] = f"{rel_prefix}{p_name}"
            if on_progress:
                on_progress(completed, total)

    if cache_dir is None and work_cache.is_dir():
        shutil.rmtree(work_cache, ignore_errors=True)
    return exported_count


def export_moments_to_dir(
    feeds: list[dict],
    out_dir: Path,
    *,
    fmt: str = "html",
    title: str = "微信朋友圈导出",
    time_label: str = "全部时间",
    user_label: str = "全部好友",
    include_media: bool = True,
    allow_network: bool = True,
    cache_dir: Path | None = None,
    image_key: bytes | None = None,
    xor_key: int | None = None,
    cancel=lambda: False,
    on_media_progress=None,
) -> dict:
    """将筛选后的朋友圈列表导出到目标目录，支持 html / json / txt 三种格式。"""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    fmt = fmt.lower().strip()
    if fmt not in ("html", "json", "txt"):
        raise ValueError(f"不支持的朋友圈导出格式: {fmt}")

    if is_raw_stranger_id(user_label):
        user_label = format_fallback_username(user_label)

    items = json.loads(json.dumps(feeds, ensure_ascii=False))
    for it in items:
        if is_raw_stranger_id(it.get("display_name")):
            it["display_name"] = _resolve_best_name(it.get("username") or "", it.get("nickname"))

    media_count = 0
    if include_media and items:
        media_count = _export_sns_media(
            items,
            out_dir / "media",
            "media/",
            cache_dir=cache_dir,
            allow_network=allow_network,
            image_key=image_key,
            xor_key=xor_key,
            cancel=cancel,
            on_progress=on_media_progress,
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
        from wxwatch.emoji import replace_wechat_text_emojis

        for idx, it in enumerate(items, 1):
            header = f"[{idx}] {it.get('display_name') or it.get('username')}  ({it.get('time')})  [{it.get('type_label')}]"
            lines.append(header)
            if it.get("content"):
                lines.append(replace_wechat_text_emojis(it["content"]))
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
                lines.append(f"  💬 {cm.get('display_name')}{reply_str}: {replace_wechat_text_emojis(cm.get('content') or '')}")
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


def _avatar_color_css(seed: str) -> str:
    palette = (
        "#07c160", "#3b82f6", "#f59e0b", "#ef4444", "#8b5cf6",
        "#ec4899", "#14b8a6", "#f97316", "#6366f1", "#10b981",
    )
    h = hashlib.md5((seed or "?").encode("utf-8", "ignore")).digest()[0]
    return palette[h % len(palette)]


def _write_moments_html(
    items: list[dict],
    out_file: Path,
    *,
    title: str,
    time_label: str,
    user_label: str,
    media_count: int,
) -> None:
    from wxwatch.emoji import render_wechat_text_html

    parts = [
        "<!doctype html><html lang='zh-CN'><meta charset='utf-8'>",
        "<meta name='referrer' content='no-referrer'>",
        f"<title>{html.escape(title)}</title>",
        "<style>"
        "*{box-sizing:border-box}"
        "body{font-family:'PingFang SC','Microsoft YaHei UI','Segoe UI Emoji','Apple Color Emoji',sans-serif;"
        "max-width:760px;margin:0 auto;padding:0 0 64px;background:#fff;color:#191919}"
        ".cover{background:linear-gradient(135deg,#1e293b 0%,#334155 55%,#0f766e 100%);color:#fff;"
        "padding:38px 28px 26px;margin-bottom:10px;border-bottom-left-radius:14px;border-bottom-right-radius:14px}"
        ".cover h1{font-size:22px;margin:0 0 8px;font-weight:700;letter-spacing:.3px}"
        ".cover .sub{color:rgba(255,255,255,.82);font-size:13px}"
        ".feed{display:flex;gap:14px;padding:18px 22px;border-bottom:1px solid #f0f1f4}"
        ".av{width:42px;height:42px;border-radius:7px;flex-shrink:0;display:flex;align-items:center;"
        "justify-content:center;color:#fff;font-weight:700;font-size:16px;user-select:none}"
        ".main{flex:1;min-width:0}"
        ".author{color:#576b95;font-weight:700;font-size:15.5px;line-height:1.35}"
        ".badge{display:inline-block;background:#f1f5f9;color:#64748b;border-radius:5px;padding:1px 6px;"
        "font-size:11px;font-weight:500;margin-left:8px;vertical-align:middle}"
        ".body{font-size:15px;line-height:1.65;word-break:break-word;margin:6px 0 9px;color:#191919}"
        ".grid{display:grid;grid-template-columns:repeat(3,116px);gap:5px;margin:8px 0}"
        ".grid.four{grid-template-columns:repeat(2,116px)}"
        ".grid.single{grid-template-columns:minmax(0,260px)}"
        ".cell{position:relative;width:116px;height:116px;overflow:hidden;border-radius:4px;background:#f3f4f6}"
        ".grid.single .cell{width:auto;height:auto;max-width:260px;max-height:280px;border-radius:6px;background:transparent}"
        ".cell img{width:116px;height:116px;object-fit:cover;display:block}"
        ".grid.single .cell img{width:auto;height:auto;max-width:260px;max-height:280px;border-radius:6px}"
        ".live-wrap video{display:none;width:100%;height:100%;object-fit:cover;border-radius:inherit}"
        ".live-wrap.playing img{display:none}.live-wrap.playing video{display:block}"
        ".live-pill{position:absolute;top:6px;left:6px;background:rgba(0,0,0,.62);color:#fff;font-size:10px;"
        "font-weight:700;padding:2px 7px;border-radius:10px;cursor:pointer;z-index:2;letter-spacing:.4px}"
        "video.standalone{max-width:300px;max-height:340px;border-radius:8px;background:#000;display:block;margin:8px 0}"
        ".mplaceholder{background:#f8fafc;border:1px dashed #cbd5e1;border-radius:6px;padding:14px 10px;"
        "color:#94a3b8;font-size:12px;text-align:center;width:116px;height:116px;display:flex;align-items:center;justify-content:center}"
        ".link-card{display:flex;align-items:center;gap:11px;background:#f7f7f7;padding:8px 11px;border-radius:5px;"
        "margin:8px 0;max-width:460px;text-decoration:none;color:#191919;transition:background .15s}"
        ".link-card:hover{background:#efefef}"
        ".link-card .lthumb{width:46px;height:46px;border-radius:4px;object-fit:cover;flex-shrink:0;background:#e2e8f0}"
        ".link-card .licon{width:46px;height:46px;border-radius:4px;background:#e2e8f0;color:#64748b;display:flex;"
        "align-items:center;justify-content:center;font-size:20px;flex-shrink:0}"
        ".link-card .ltxt{flex:1;min-width:0}"
        ".link-card .ltitle{font-size:13.5px;font-weight:500;line-height:1.4;color:#191919;"
        "display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}"
        ".link-card .ldesc{color:#888;font-size:11.5px;margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}"
        ".finder-card{position:relative;width:210px;border-radius:8px;overflow:hidden;background:#1e293b;margin:8px 0}"
        ".finder-card img{width:100%;max-height:280px;object-fit:cover;display:block}"
        ".finder-card .fbar{position:absolute;left:0;right:0;bottom:0;padding:22px 10px 8px;"
        "background:linear-gradient(transparent,rgba(0,0,0,.78));color:#fff}"
        ".finder-card .ftag{font-size:11.5px;font-weight:600;color:#fb923c}"
        ".finder-card .fdesc{font-size:11.5px;color:rgba(255,255,255,.9);margin-top:2px;"
        "white-space:nowrap;overflow:hidden;text-overflow:ellipsis}"
        ".foot{display:flex;flex-wrap:wrap;gap:10px;align-items:center;color:#999;font-size:12px;margin-top:8px}"
        ".loc{color:#576b95;font-size:12px}"
        ".social{background:#f7f7f7;border-radius:5px;padding:7px 11px;margin-top:9px;font-size:13px;line-height:1.6}"
        ".likes{color:#576b95;font-weight:600;padding-bottom:3px}"
        ".likes.with-cm{border-bottom:1px solid #ebebeb;margin-bottom:4px}"
        ".cm{margin-top:2px;color:#191919}.cm .who{color:#576b95;font-weight:600}"
        "</style>",
        "<script>function toggleLive(el){var w=el.parentElement,v=w.querySelector('video');if(!v)return;"
        "if(w.classList.contains('playing')){v.pause();w.classList.remove('playing');}"
        "else{w.classList.add('playing');v.currentTime=0;v.play();v.onended=function(){w.classList.remove('playing');};}}</script>",
        "<div class='cover'>",
        f"<h1>{html.escape(title)}</h1>",
        f"<div class='sub'>时间范围：{html.escape(time_label)} · 用户：{html.escape(user_label)} · "
        f"共 {len(items):,} 条朋友圈（已导出媒体 {media_count:,} 个）</div>",
        "</div>",
    ]

    for it in items:
        raw_name = str(it.get("display_name") or format_fallback_username(it.get("username")))
        author = html.escape(raw_name)
        first_ch = html.escape((raw_name.strip()[:1] or "微").upper())
        av_bg = _avatar_color_css(str(it.get("username") or raw_name))
        t_str = html.escape(str(it.get("time") or ""))
        t_label = str(it.get("type_label") or "")
        badge_html = (
            f"<span class='badge'>{html.escape(t_label)}</span>"
            if t_label and t_label not in ("图文", "纯文字", "链接分享")
            else ""
        )
        body_html = (
            f"<div class='body'>{render_wechat_text_html(it['content'])}</div>"
            if it.get("content")
            else ""
        )

        card_kind = it.get("card_kind") or "timeline_media"
        media_list = list(it.get("media") or [])
        media_html = ""
        share_html = ""

        if card_kind == "link_card":
            # 原版微信左缩略图 + 右标题摘要一体式公众号/网页分享卡片
            cover_rel = next((m.get("exported_rel") for m in media_list if m.get("exported_rel")), None)
            if cover_rel:
                chref = html.escape(quote(cover_rel, safe="/"), quote=True)
                thumb_part = f"<img class='lthumb' src='{chref}' loading='lazy'>"
            else:
                thumb_part = "<div class='licon'>🔗</div>"
            stitle = render_wechat_text_html(it.get("title") or it.get("link_url") or "分享链接", preserve_newlines=False)
            sdesc = f"<div class='ldesc'>{html.escape(it['desc'])}</div>" if it.get("desc") else ""
            txt_part = f"<div class='ltxt'><div class='ltitle'>{stitle}</div>{sdesc}</div>"
            if it.get("link_url"):
                lurl = html.escape(it["link_url"], quote=True)
                share_html = f"<a class='link-card' href='{lurl}' target='_blank' rel='noreferrer'>{thumb_part}{txt_part}</a>"
            else:
                share_html = f"<div class='link-card'>{thumb_part}{txt_part}</div>"
        elif card_kind == "finder_card":
            # 视频号专属卡片
            finfo = it.get("finder") or {}
            fnick = finfo.get("nickname") or it.get("title") or "视频号"
            fdesc = finfo.get("desc") or it.get("desc") or ""
            vid_m = next((m for m in media_list if m.get("media_type") == "video" and m.get("exported_rel")), None)
            cov_m = next((m for m in media_list if m.get("exported_rel")), None)
            if vid_m:
                vhref = html.escape(quote(vid_m["exported_rel"], safe="/"), quote=True)
                phref = vid_m.get("exported_poster_rel")
                pattr = f" poster='{html.escape(quote(phref, safe='/'), quote=True)}'" if phref else ""
                media_html = f"<video class='standalone' controls preload='metadata'{pattr} src='{vhref}'></video>"
            elif cov_m:
                chref = html.escape(quote(cov_m["exported_rel"], safe="/"), quote=True)
                d_html = f"<div class='fdesc'>{render_wechat_text_html(fdesc, preserve_newlines=False)}</div>" if fdesc else ""
                media_html = (
                    f"<div class='finder-card'><a href='{chref}' target='_blank'><img src='{chref}' loading='lazy'></a>"
                    f"<div class='fbar'><div class='ftag'>视频号 · {html.escape(fnick)}</div>{d_html}</div></div>"
                )
        else:
            # 普通图文 / 实况照片（合并 LIVE 原位切换）/ 短视频
            live_map: dict[int, dict] = {}
            display_imgs: list[tuple[int, dict]] = []
            standalone_videos: list[dict] = []
            for idx_m, m in enumerate(media_list):
                if m.get("is_live_photo") and display_imgs:
                    live_map[display_imgs[-1][0]] = m
                elif m.get("media_type") == "video":
                    standalone_videos.append(m)
                else:
                    display_imgs.append((idx_m, m))

            if display_imgs:
                gcls = "grid single" if len(display_imgs) == 1 else ("grid four" if len(display_imgs) == 4 else "grid")
                cells: list[str] = []
                for orig_i, im in display_imgs:
                    rel = im.get("exported_rel")
                    lv = live_map.get(orig_i)
                    lv_rel = lv.get("exported_rel") if lv else None
                    if rel and lv_rel:
                        ihref = html.escape(quote(rel, safe="/"), quote=True)
                        vhref = html.escape(quote(lv_rel, safe="/"), quote=True)
                        cells.append(
                            f"<div class='cell live-wrap'>"
                            f"<span class='live-pill' onclick='toggleLive(this)' title='点击播放实况动态'>● LIVE</span>"
                            f"<a href='{ihref}' target='_blank'><img src='{ihref}' loading='lazy'></a>"
                            f"<video playsinline controls src='{vhref}'></video></div>"
                        )
                    elif rel:
                        ihref = html.escape(quote(rel, safe="/"), quote=True)
                        cells.append(f"<div class='cell'><a href='{ihref}' target='_blank'><img src='{ihref}' loading='lazy'></a></div>")
                    else:
                        cells.append("<div class='mplaceholder'>图片已过期</div>")
                media_html += f"<div class='{gcls}'>{''.join(cells)}</div>"

            for vm in standalone_videos:
                rel = vm.get("exported_rel")
                poster = vm.get("exported_poster_rel")
                poster_attr = f" poster='{html.escape(quote(poster, safe='/'), quote=True)}'" if poster else ""
                if rel:
                    href = html.escape(quote(rel, safe="/"), quote=True)
                    media_html += f"<video class='standalone' controls preload='metadata'{poster_attr} src='{href}'></video>"
                elif poster:
                    href = html.escape(quote(poster, safe="/"), quote=True)
                    media_html += f"<div class='grid single'><div class='cell'><img src='{href}' loading='lazy'></div></div>"
                else:
                    media_html += "<div class='mplaceholder' style='width:200px;height:90px'>🎬 视频已过期</div>"

        foot_bits = []
        if it.get("location"):
            foot_bits.append(f"<span class='loc'>📍 {html.escape(it['location'])}</span>")
        if t_str:
            foot_bits.append(f"<span>{t_str}</span>")
        if it.get("source_app"):
            foot_bits.append(f"<span>{html.escape(it['source_app'])}</span>")
        foot_html = f"<div class='foot'>{''.join(foot_bits)}</div>" if foot_bits else ""

        social_parts: list[str] = []
        has_cm = bool(it.get("comments"))
        if it.get("likes"):
            lnames = "，".join(html.escape(lk.get("display_name") or "") for lk in it["likes"] if lk.get("display_name"))
            lcls = "likes with-cm" if has_cm else "likes"
            social_parts.append(f"<div class='{lcls}'>❤️ {lnames}</div>")
        for cm in it.get("comments") or []:
            c_who = html.escape(cm.get("display_name") or "?")
            if cm.get("reply_to_name"):
                c_head = f"<span class='who'>{c_who}</span> 回复 <span class='who'>{html.escape(cm['reply_to_name'])}</span>"
            else:
                c_head = f"<span class='who'>{c_who}</span>"
            cm_body = render_wechat_text_html(cm.get("content") or "", preserve_newlines=False)
            social_parts.append(f"<div class='cm'>{c_head}：{cm_body}</div>")
        social_html = f"<div class='social'>{''.join(social_parts)}</div>" if social_parts else ""

        parts.append(
            f"<div class='feed'>"
            f"<div class='av' style='background:{av_bg}'>{first_ch}</div>"
            f"<div class='main'><div class='author'>{author}{badge_html}</div>"
            f"{body_html}{media_html}{share_html}{foot_html}{social_html}</div>"
            f"</div>"
        )

    parts.append("</html>")
    out_file.write_text("\n".join(parts), encoding="utf-8")
