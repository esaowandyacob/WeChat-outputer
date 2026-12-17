"""微信 4.x 表情（Emoji / Sticker）解析、元数据索引与本地缓存下载。

微信 4.x 聊天中的自定义表情与商店表情（base_type=47 / appmsg sub_type=2）：
- 消息 XML 的 `<emoji ...>` 包含 md5、cdnurl、encrypturl、externurl、thumburl、aeskey、productid 等属性。
- `emoticon/emoticon.db` 中：
  - `kNonStoreEmoticonTable` 保存收藏表情的下载地址与 AES 密钥，可补全消息 XML 缺失的地址；
  - `kStoreEmoticonCaptionsTable` 与 `kStoreEmoticonPackageTable` 保存商店表情的中文文案与表情包名称。
- 下载严格限制在微信官方 CDN 白名单（*.qq.com / *.qpic.cn / *.wechat.com），
  结果按 md5 原子缓存到本地目录；离线或设置 WECHAT_EXPORT_OFFLINE=1 时跳过联网。
"""

from __future__ import annotations

import base64
import html
import os
import re
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlparse

from wxwatch.decryptor import mute_c_stderr

_EMOJI_HOST_SUFFIXES = (".qq.com", ".qpic.cn", ".wechat.com")
_EMOJI_MAGICS = (b"GIF8", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"RIFF", b"BM")
_MD5_HEX_RE = re.compile(r"^[0-9a-f]{32}$")
_XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_ATTR_RE = re.compile(r'([A-Za-z0-9_]+)\s*=\s*"([^"]*)"')
_EMOJI_ATTR_KEYS = (
    "fromusername",
    "md5",
    "androidmd5",
    "cdnurl",
    "encrypturl",
    "externurl",
    "thumburl",
    "aeskey",
    "productid",
    "type",
    "len",
    "width",
    "height",
    "desc",
)
_CAPTION_LANG_RANK = {
    "zh_cn": 0,
    "default": 1,
    "zh_tw": 2,
    "zh_hk": 3,
    "en": 4,
}


def is_allowed_emoji_url(url: str) -> bool:
    """仅允许从微信官方 CDN 域下载表情，防止消息 XML 中的任意外部地址触发 SSRF。"""
    if not url:
        return False
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").casefold()
    if parsed.scheme not in ("http", "https") or not host:
        return False
    return any(host == suffix[1:] or host.endswith(suffix) for suffix in _EMOJI_HOST_SUFFIXES)


def _read_varint(buf: bytes, pos: int) -> tuple[int, int] | None:
    result = 0
    shift = 0
    while pos < len(buf) and shift < 35:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    return None


def decode_emoji_desc(raw: str | None) -> str:
    """解码微信表情 XML 的 desc 字段（通常为 base64 编码的多语言 protobuf）。"""
    s = (raw or "").strip()
    if not s:
        return ""
    if any(ord(ch) > 127 for ch in s):
        return s
    if len(s) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
        try:
            pad = "=" * (-len(s) % 4)
            data = base64.b64decode(s + pad)
        except Exception:
            data = b""
        if data and data[0] == 0x0A:
            best_rank = 99
            best_text = ""
            pos = 0
            while pos < len(data):
                tag_res = _read_varint(data, pos)
                if not tag_res:
                    break
                tag, pos = tag_res
                wire = tag & 0x07
                if wire == 2:
                    ln_res = _read_varint(data, pos)
                    if not ln_res:
                        break
                    ln, pos = ln_res
                    sub = data[pos:pos + ln]
                    pos += ln
                    if (tag >> 3) == 1:
                        lang = ""
                        val = ""
                        sp = 0
                        while sp < len(sub):
                            st = _read_varint(sub, sp)
                            if not st:
                                break
                            stag, sp = st
                            swire = stag & 0x07
                            if swire == 2:
                                sln_res = _read_varint(sub, sp)
                                if not sln_res:
                                    break
                                sln, sp = sln_res
                                sval = sub[sp:sp + sln].decode("utf-8", errors="ignore").strip()
                                sp += sln
                                if (stag >> 3) == 1:
                                    lang = sval
                                elif (stag >> 3) == 2:
                                    val = sval
                            else:
                                break
                        if val:
                            rank = _CAPTION_LANG_RANK.get(lang.casefold(), 9)
                            if rank < best_rank:
                                best_rank = rank
                                best_text = val
                else:
                    break
            if best_text:
                return best_text
            # 兼容单条扁平结构：tag 1 = lang, tag 2 = caption
            lang = ""
            val = ""
            sp = 0
            while sp < len(data):
                st = _read_varint(data, sp)
                if not st:
                    break
                stag, sp = st
                if (stag & 0x07) != 2:
                    break
                sln_res = _read_varint(data, sp)
                if not sln_res:
                    break
                sln, sp = sln_res
                if sp + sln > len(data):
                    break
                sval = data[sp:sp + sln].decode("utf-8", errors="ignore").strip()
                sp += sln
                if (stag >> 3) == 1:
                    lang = sval
                elif (stag >> 3) == 2:
                    val = sval
            if val and lang:
                return val
            # 确认为无中文文案的 protobuf 串时丢弃，不把 base64 乱码暴露给用户
            return ""
    return s


def parse_emoji_xml(text: str | None) -> dict[str, str]:
    """从消息 XML 中解析 `<emoji ...>` 属性，兼容轻度格式异常的 XML。"""
    if not text or "<" not in text:
        return {}
    clean = _XML_ILLEGAL_RE.sub("", text)
    raw_attrs: dict[str, str] = {}
    try:
        root = ET.fromstring(clean)
        node = root.find(".//emoji")
        if node is None and root.tag.casefold() == "emoji":
            node = root
        if node is not None:
            raw_attrs = {k.casefold(): v for k, v in node.attrib.items() if v}
    except ET.ParseError:
        pass

    if not raw_attrs:
        start = clean.casefold().find("<emoji")
        if start >= 0:
            end = clean.find(">", start)
            snippet = clean[start: (end + 1 if end > start else start + 8000)]
            for key, value in _ATTR_RE.findall(snippet):
                if value:
                    raw_attrs[key.casefold()] = html.unescape(value)

    if not raw_attrs:
        return {}

    attrs: dict[str, str] = {}
    for key in _EMOJI_ATTR_KEYS:
        val = (raw_attrs.get(key) or "").strip()
        if val:
            attrs[key] = val

    if attrs.get("desc"):
        decoded = decode_emoji_desc(attrs["desc"])
        if decoded:
            attrs["desc"] = decoded
        else:
            attrs.pop("desc", None)

    # 统一归一化 md5（优先 md5，其次 androidmd5）
    md5_val = (attrs.get("md5") or attrs.pop("androidmd5", "")).casefold()
    if md5_val:
        attrs["md5"] = md5_val
    attrs.pop("androidmd5", None)
    return attrs


def load_emoticon_index(decryptor) -> dict[str, dict[str, str]]:
    """从 emoticon/emoticon.db 读取收藏表情 URL 与商店表情名称索引（md5 -> 元数据）。"""
    index: dict[str, dict[str, str]] = {}
    if decryptor is None:
        return index
    keys = getattr(decryptor, "keys", None)
    if isinstance(keys, Mapping) and "emoticon/emoticon.db" not in keys:
        return index
    try:
        conn = decryptor.connect("emoticon/emoticon.db")
    except Exception:
        return index

    try:
        with mute_c_stderr():
            tables = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }

            packages: dict[str, str] = {}
            if "kStoreEmoticonPackageTable" in tables:
                try:
                    for pid, pname in conn.execute(
                        "SELECT package_id_, package_name_ FROM kStoreEmoticonPackageTable"
                    ):
                        if pid and pname:
                            packages[str(pid)] = str(pname).strip()
                except Exception:
                    pass

            if "kNonStoreEmoticonTable" in tables:
                try:
                    cols = [
                        r[1]
                        for r in conn.execute('PRAGMA table_info("kNonStoreEmoticonTable")')
                    ]
                    wanted = [
                        c
                        for c in (
                            "md5",
                            "caption",
                            "product_id",
                            "aes_key",
                            "thumb_url",
                            "cdn_url",
                            "extern_url",
                            "encrypt_url",
                        )
                        if c in cols
                    ]
                    if "md5" in wanted:
                        col_sql = ", ".join(f'"{c}"' for c in wanted)
                        for row in conn.execute(
                            f'SELECT {col_sql} FROM "kNonStoreEmoticonTable"'
                        ):
                            rec = dict(zip(wanted, row))
                            md5_hex = str(rec.get("md5") or "").strip().casefold()
                            if not _MD5_HEX_RE.match(md5_hex):
                                continue
                            entry = index.setdefault(md5_hex, {})
                            mapping = (
                                ("cdn_url", "cdnurl"),
                                ("encrypt_url", "encrypturl"),
                                ("extern_url", "externurl"),
                                ("thumb_url", "thumburl"),
                                ("aes_key", "aeskey"),
                                ("caption", "caption"),
                                ("product_id", "productid"),
                            )
                            for src, dst in mapping:
                                val = str(rec.get(src) or "").strip()
                                if val and not entry.get(dst):
                                    entry[dst] = val
                            pid = entry.get("productid")
                            if pid and pid in packages and not entry.get("package_name"):
                                entry["package_name"] = packages[pid]
                except Exception:
                    pass

            if "kStoreEmoticonCaptionsTable" in tables:
                try:
                    best_rank: dict[str, int] = {}
                    for pid, md5_raw, lang, caption in conn.execute(
                        "SELECT package_id_, md5_, language_, caption_ "
                        "FROM kStoreEmoticonCaptionsTable"
                    ):
                        md5_hex = str(md5_raw or "").strip().casefold()
                        cap = str(caption or "").strip()
                        if not _MD5_HEX_RE.match(md5_hex) or not cap:
                            continue
                        rank = _CAPTION_LANG_RANK.get(str(lang or "").strip().casefold(), 9)
                        entry = index.setdefault(md5_hex, {})
                        if md5_hex not in best_rank or rank < best_rank[md5_hex]:
                            best_rank[md5_hex] = rank
                            entry["caption"] = cap
                        if pid:
                            pid_s = str(pid)
                            entry.setdefault("productid", pid_s)
                            if pid_s in packages and not entry.get("package_name"):
                                entry["package_name"] = packages[pid_s]
                except Exception:
                    pass
    finally:
        conn.close()
    return index


def _detect_emoji_ext(data: bytes) -> str:
    if data.startswith(b"GIF8"):
        return ".gif"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"RIFF"):
        return ".webp"
    if data.startswith(b"BM"):
        return ".bmp"
    return ".jpg"


def _emoji_md5_from_msg(msg: Mapping[str, Any]) -> str:
    for candidate in (
        msg.get("media_md5"),
        (msg.get("media_attrs") or {}).get("md5"),
    ):
        val = str(candidate or "").strip().casefold()
        if _MD5_HEX_RE.match(val):
            return val
    return ""


def resolve_emoji_file(
    msg: Mapping[str, Any],
    cache_dir: Path,
    emoticon_index: Mapping[str, Mapping[str, str]] | None = None,
    *,
    allow_network: bool = True,
    timeout: float = 12.0,
) -> Path | None:
    """获取表情原图本地文件路径（优先命中缓存，否则从微信 CDN 下载/解密并缓存）。"""
    md5_hex = _emoji_md5_from_msg(msg)
    if not md5_hex:
        return None

    cache_dir = Path(cache_dir)
    missed = False
    if cache_dir.is_dir():
        for cached in cache_dir.glob(f"{md5_hex}.*"):
            if cached.suffix == ".miss":
                missed = True
                continue
            if cached.suffix == ".tmp" or cached.name.endswith(".tmp"):
                continue
            if cached.is_file() and cached.stat().st_size > 0:
                return cached

    if not allow_network or os.environ.get("WECHAT_EXPORT_OFFLINE"):
        return None

    attrs: dict[str, str] = {}
    for k, v in (msg.get("media_attrs") or {}).items():
        if v:
            attrs[str(k).casefold()] = str(v).strip()

    fallback = (emoticon_index or {}).get(md5_hex) or {}
    has_fallback_url = False
    for key in ("cdnurl", "encrypturl", "externurl", "thumburl", "aeskey"):
        val = str(fallback.get(key) or "").strip()
        if val and not attrs.get(key):
            attrs[key] = val
            if key != "aeskey":
                has_fallback_url = True

    if missed and not has_fallback_url:
        return None

    sources: list[tuple[str, bytes | None]] = []
    if attrs.get("cdnurl"):
        sources.append((attrs["cdnurl"], None))
    aes_hex = attrs.get("aeskey", "")
    if attrs.get("encrypturl") and re.fullmatch(r"[0-9a-fA-F]{32}", aes_hex):
        sources.append((attrs["encrypturl"], bytes.fromhex(aes_hex)))
    if attrs.get("externurl"):
        sources.append((attrs["externurl"], None))
    if attrs.get("thumburl"):
        sources.append((attrs["thumburl"], None))

    if not sources:
        return None

    data: bytes | None = None
    for url, aes_key in sources:
        if not is_allowed_emoji_url(url):
            continue
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "MicroMessenger Client"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = resp.read(20 * 1024 * 1024)
        except Exception:
            continue
        if aes_key is not None:
            try:
                from Crypto.Cipher import AES
                from Crypto.Util import Padding

                payload = Padding.unpad(
                    AES.new(aes_key, AES.MODE_CBC, aes_key).decrypt(payload), 16
                )
            except Exception:
                continue
        if payload.startswith(b"wxgf"):
            from wxwatch.imagedat import wxgf_to_jpeg

            payload = wxgf_to_jpeg(payload) or b""
        if any(payload.startswith(m) for m in _EMOJI_MAGICS):
            data = payload
            break

    cache_dir.mkdir(parents=True, exist_ok=True)
    miss_marker = cache_dir / f"{md5_hex}.miss"
    if data is None:
        try:
            miss_marker.touch()
        except OSError:
            pass
        return None

    try:
        miss_marker.unlink(missing_ok=True)
    except OSError:
        pass

    target = cache_dir / f"{md5_hex}{_detect_emoji_ext(data)}"
    from wxwatch.imagedat import _write_atomic

    _write_atomic(target, data)
    return target


def emoji_label(msg: Mapping[str, Any]) -> str:
    """生成表情的人类可读文本，如 `[表情: 笑]` 或 `[表情: 恩师乔治·笑]`。"""
    caption = decode_emoji_desc(str(msg.get("emoji_caption") or "").strip())
    if not caption:
        caption = decode_emoji_desc(str((msg.get("media_attrs") or {}).get("desc") or "").strip())
    pkg = str(msg.get("emoji_package") or "").strip()
    if caption and pkg and pkg != caption:
        return f"[表情: {pkg}·{caption}]"
    if caption:
        return f"[表情: {caption}]"
    if pkg:
        return f"[表情: {pkg}]"
    return "[表情]"
