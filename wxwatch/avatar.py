"""微信 4.x 用户与群聊头像读取、本地缓存与官方 CDN 按需拉取。

优先级：
1. 本地加密库 `head_image/head_image.db` 中的 `head_image.image_buffer`（离线、零延迟、覆盖活跃好友与群聊）；
2. 联系人表 `contact/contact.db` 的 `small_head_url` / `big_head_url`（限制微信官方域名白名单，异步下载并原子落盘缓存）；
3. 群聊成员列表（供 UI 在群本身无独立头像时合成 2×2 群头像）。
"""

from __future__ import annotations

import hashlib
import os
import threading
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from wxwatch.decryptor import mute_c_stderr

_ALLOWED_AVATAR_SUFFIXES = (
    "qlogo.cn",
    "qpic.cn",
    "wechat.com",
    "qq.com",
)

_MAX_AVATAR_BYTES = 2 * 1024 * 1024


def is_allowed_avatar_url(url: str) -> bool:
    """只允许微信官方头像 CDN 域名，防止恶意 URL 访问内网或本地文件。"""
    if not url:
        return False
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").casefold()
    if parsed.scheme not in ("http", "https") or not host:
        return False
    return any(host == s or host.endswith("." + s) for s in _ALLOWED_AVATAR_SUFFIXES)


def detect_image_ext(data: bytes) -> str | None:
    """根据文件头魔数识别图片扩展名，非图片返回 None。"""
    if not data or len(data) < 12:
        return None
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return ".webp"
    if data.startswith(b"BM"):
        return ".bmp"
    return None


def _cache_key(username: str) -> str:
    return hashlib.md5(username.encode("utf-8", errors="ignore")).hexdigest()


def _atomic_write(target: Path, data: bytes) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.tmp{os.getpid()}.{threading.get_ident()}")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    return target


def _find_cached(cache_dir: Path, username: str) -> Path | None:
    stem = _cache_key(username)
    for ext in (".jpg", ".png", ".webp", ".gif", ".bmp"):
        p = cache_dir / f"{stem}{ext}"
        if p.is_file():
            return p
    return None


def extract_head_image_db(decryptor, cache_dir: Path) -> dict[str, Path]:
    """从 head_image/head_image.db 批量提取真实头像到本地缓存目录。"""
    out: dict[str, Path] = {}
    keys = getattr(decryptor, "keys", {}) or {}
    if "head_image/head_image.db" not in keys:
        return out
    try:
        conn = decryptor.connect("head_image/head_image.db")
    except Exception:
        return out
    cache_dir.mkdir(parents=True, exist_ok=True)
    try:
        with mute_c_stderr():
            cols = [r[1] for r in conn.execute('PRAGMA table_info("head_image")')]
            if "username" not in cols or "image_buffer" not in cols:
                return out
            for username, buf in conn.execute(
                "SELECT username, image_buffer FROM head_image "
                "WHERE image_buffer IS NOT NULL AND length(image_buffer) > 0"
            ):
                if not username or not isinstance(buf, (bytes, bytearray)):
                    continue
                raw = bytes(buf)
                ext = detect_image_ext(raw)
                if not ext:
                    continue
                target = cache_dir / f"{_cache_key(str(username))}{ext}"
                if not target.is_file() or target.stat().st_size != len(raw):
                    try:
                        _atomic_write(target, raw)
                    except OSError:
                        continue
                out[str(username)] = target
    except Exception:
        pass
    finally:
        conn.close()
    return out


def download_avatar_url(
    username: str,
    urls: list[str],
    cache_dir: Path,
    *,
    allow_network: bool = True,
    timeout: float = 6.0,
) -> Path | None:
    """按 URL 列表下载单个用户/群头像并缓存到 cache_dir。"""
    existing = _find_cached(cache_dir, username)
    if existing is not None:
        return existing
    if not allow_network or os.environ.get("WECHAT_EXPORT_OFFLINE"):
        return None
    for raw_url in urls:
        url = (raw_url or "").strip()
        if not is_allowed_avatar_url(url):
            continue
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (wxwatch)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(_MAX_AVATAR_BYTES + 1)
        except Exception:
            continue
        if not data or len(data) > _MAX_AVATAR_BYTES:
            continue
        ext = detect_image_ext(data)
        if not ext:
            continue
        target = cache_dir / f"{_cache_key(username)}{ext}"
        try:
            return _atomic_write(target, data)
        except OSError:
            return None
    return None


class AvatarStore:
    """进程内头像索引与磁盘缓存管理器（线程安全）。"""

    def __init__(self, decryptor, parser, cache_dir: Path):
        self.dec = decryptor
        self.parser = parser
        self.cache_dir = Path(cache_dir)
        self._lock = threading.Lock()
        self._db_loaded = False
        self._paths: dict[str, Path] = {}
        self._failed_urls: set[str] = set()

    def ensure_local_db(self) -> None:
        """延迟加载一次 head_image.db，把本地头像提取到磁盘缓存。"""
        if self._db_loaded:
            return
        with self._lock:
            if self._db_loaded:
                return
            extracted = extract_head_image_db(self.dec, self.cache_dir)
            self._paths.update(extracted)
            self._db_loaded = True

    def get_cached(self, username: str | None) -> Path | None:
        """非阻塞读取本地已缓存头像（先查内存，再查磁盘，不触发网络请求）。"""
        if not username:
            return None
        self.ensure_local_db()
        p = self._paths.get(username)
        if p is not None and p.is_file():
            return p
        hit = _find_cached(self.cache_dir, username)
        if hit is not None:
            with self._lock:
                self._paths[username] = hit
            return hit
        return None

    def candidate_urls(self, username: str) -> list[str]:
        contacts = self.parser.contacts()
        c = contacts.get(username)
        if not c:
            return []
        urls: list[str] = []
        for k in ("small_head_url", "big_head_url"):
            u = (c.get(k) or "").strip()
            if u and u not in urls:
                urls.append(u)
        return urls

    def resolve(self, username: str | None, *, allow_network: bool = True) -> Path | None:
        """解析用户/群头像路径：本地 DB/缓存优先，缺失时按需从微信官方 CDN 拉取。"""
        if not username:
            return None
        hit = self.get_cached(username)
        if hit is not None:
            return hit
        if not allow_network or username in self._failed_urls:
            return None
        urls = self.candidate_urls(username)
        if not urls:
            self._failed_urls.add(username)
            return None
        downloaded = download_avatar_url(
            username,
            urls,
            self.cache_dir,
            allow_network=allow_network,
            timeout=1.5,
        )
        if downloaded is not None:
            with self._lock:
                self._paths[username] = downloaded
            return downloaded
        self._failed_urls.add(username)
        return None
