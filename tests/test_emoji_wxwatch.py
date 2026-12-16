"""wxwatch 表情解析、emoticon.db 索引、CDN 下载解密、气泡渲染与导出单元测试。"""

from __future__ import annotations

import base64
import io
import json
import os
import sqlite3
import sys
from pathlib import Path

import pytest
from Crypto.Cipher import AES
from Crypto.Util import Padding

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wxwatch.emoji import (
    decode_emoji_desc,
    emoji_label,
    is_allowed_emoji_url,
    load_emoticon_index,
    parse_emoji_xml,
    resolve_emoji_file,
)

# 1x1 最小有效 GIF89a
TINY_GIF = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00"
    b"!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00"
    b"\x02\x02D\x01\x00;"
)


def _ensure_qapp():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    QtWidgets = pytest.importorskip("PySide6.QtWidgets")
    app = QtWidgets.QApplication.instance()
    if app is None:
        app = QtWidgets.QApplication([])
    return app


def test_decode_emoji_desc_protobuf_and_plain() -> None:
    # 真实微信 4.x base64-protobuf（zh_cn="谢谢"）
    raw = "Cg8KBXpoX2NuEgbosKLosKIKCQoFemhfdHcSAAoLCgdkZWZhdWx0EgA="
    assert decode_emoji_desc(raw) == "谢谢"
    assert decode_emoji_desc("笑哭") == "笑哭"
    # 仅含空值的 protobuf 应丢弃，不返回 base64 乱码
    empty_pb = base64.b64encode(b"\x0a\x0b\x0a\x07default\x12\x00").decode()
    assert decode_emoji_desc(empty_pb) == ""


def test_parse_emoji_xml_standard_and_malformed() -> None:
    xml = (
        '<msg><emoji fromusername="wxid_a" md5="ABCDEF0123456789ABCDEF0123456789" '
        'cdnurl="http://vweixinf.tc.qq.com/110/20401/stodownload?m=1&amp;hy=SH" '
        'encrypturl="http://wxapp.tc.qq.com/262/enc?a=1&amp;b=2" '
        'aeskey="00112233445566778899aabbccddeeff" '
        'desc="Cg8KBXpoX2NuEgbosKLosKIKCQoFemhfdHcSAAoLCgdkZWZhdWx0EgA=" /></msg>'
    )
    attrs = parse_emoji_xml(xml)
    assert attrs["md5"] == "abcdef0123456789abcdef0123456789"
    assert attrs["cdnurl"] == "http://vweixinf.tc.qq.com/110/20401/stodownload?m=1&hy=SH"
    assert attrs["encrypturl"] == "http://wxapp.tc.qq.com/262/enc?a=1&b=2"
    assert attrs["aeskey"] == "00112233445566778899aabbccddeeff"
    assert attrs["desc"] == "谢谢"

    # 残缺 XML 应回落到正则提取
    broken = '<msg><emoji androidmd5="11223344556677889900aabbccddeeff" cdnurl="http://wxapp.tc.qq.com/x?a=1&amp;b=2" <unclosed>'
    attrs2 = parse_emoji_xml(broken)
    assert attrs2["md5"] == "11223344556677889900aabbccddeeff"
    assert attrs2["cdnurl"] == "http://wxapp.tc.qq.com/x?a=1&b=2"


def test_is_allowed_emoji_url() -> None:
    assert is_allowed_emoji_url("http://vweixinf.tc.qq.com/110/20401/stodownload?m=1")
    assert is_allowed_emoji_url("https://wxapp.tc.qq.com/x")
    assert is_allowed_emoji_url("https://img.qpic.cn/a.gif")
    assert not is_allowed_emoji_url("http://evil.example/qq.com")
    assert not is_allowed_emoji_url("http://qq.com.evil.example/x")
    assert not is_allowed_emoji_url("file:///C:/Windows/win.ini")


def test_load_emoticon_index_nonstore_and_store_captions(tmp_path: Path) -> None:
    db_path = tmp_path / "emoticon.db"
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "CREATE TABLE kNonStoreEmoticonTable("
            "md5 TEXT, caption TEXT, product_id TEXT, aes_key TEXT, "
            "thumb_url TEXT, cdn_url TEXT, extern_url TEXT, encrypt_url TEXT)"
        )
        conn.execute(
            "CREATE TABLE kStoreEmoticonPackageTable(package_id_ TEXT, package_name_ TEXT)"
        )
        conn.execute(
            "CREATE TABLE kStoreEmoticonCaptionsTable("
            "package_id_ TEXT, md5_ TEXT, language_ TEXT, caption_ TEXT)"
        )
        conn.execute(
            "INSERT INTO kStoreEmoticonPackageTable VALUES ('pkg_1', '小猫咪')"
        )
        conn.execute(
            "INSERT INTO kNonStoreEmoticonTable VALUES (?, '', 'pkg_1', 'aa', '', 'http://wxapp.tc.qq.com/a', '', '')",
            ("11" * 16,),
        )
        conn.execute(
            "INSERT INTO kStoreEmoticonCaptionsTable VALUES ('pkg_1', ?, 'en', 'laugh')",
            ("22" * 16,),
        )
        conn.execute(
            "INSERT INTO kStoreEmoticonCaptionsTable VALUES ('pkg_1', ?, 'zh_CN', '大笑')",
            ("22" * 16,),
        )

    class _FakeDec:
        keys = {"emoticon/emoticon.db": {"key": "00" * 32, "salt": "00" * 16}}

        def connect(self, rel: str):
            assert rel == "emoticon/emoticon.db"
            return sqlite3.connect(db_path)

    idx = load_emoticon_index(_FakeDec())
    assert idx["11" * 16]["cdnurl"] == "http://wxapp.tc.qq.com/a"
    assert idx["11" * 16]["package_name"] == "小猫咪"
    assert idx["22" * 16]["caption"] == "大笑"
    assert idx["22" * 16]["package_name"] == "小猫咪"
    assert emoji_label({"emoji_caption": "大笑", "emoji_package": "小猫咪"}) == "[表情: 小猫咪·大笑]"


def test_resolve_emoji_file_encrypturl_and_cache(tmp_path: Path, monkeypatch) -> None:
    md5_hex = "ab" * 16
    aes_key = bytes(range(16))
    encrypted = AES.new(aes_key, AES.MODE_CBC, aes_key).encrypt(Padding.pad(TINY_GIF, 16))
    requested: list[str] = []

    def fake_urlopen(req, timeout=0):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        requested.append(url)
        return io.BytesIO(encrypted)

    monkeypatch.delenv("WECHAT_EXPORT_OFFLINE", raising=False)
    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    msg = {
        "type": "emoji",
        "media_md5": md5_hex,
        "media_attrs": {
            "cdnurl": "http://evil.example/blocked.gif",
            "encrypturl": "http://vweixinf.tc.qq.com/enc?m=1",
            "aeskey": aes_key.hex(),
        },
    }
    cache_dir = tmp_path / "emojicache"
    p1 = resolve_emoji_file(msg, cache_dir)
    assert p1 is not None and p1.suffix == ".gif" and p1.read_bytes() == TINY_GIF
    assert requested == ["http://vweixinf.tc.qq.com/enc?m=1"]

    # 第二次直接命中本地缓存，不再请求网络
    p2 = resolve_emoji_file(msg, cache_dir, allow_network=False)
    assert p2 == p1
    assert len(requested) == 1


def test_bubble_message_renders_animated_gif_emoji_and_batch_export_includes_emoji(tmp_path: Path) -> None:
    app = _ensure_qapp()
    QtCore = pytest.importorskip("PySide6.QtCore")
    from wxwatch.gui.page_export import _BatchExportWorker
    from wxwatch.gui.widgets import BubbleMessage

    gif_path = tmp_path / ("cd" * 16 + ".gif")
    gif_path.write_bytes(TINY_GIF)

    emoji_msg = {
        "time": "2026-12-10 10:00:00",
        "timestamp": 1796868000,
        "talker": "wxid_a",
        "talker_name": "张三",
        "sender_name": "张三",
        "direction": "recv",
        "type": "emoji",
        "media_md5": "cd" * 16,
        "emoji_caption": "谢谢",
        "_preview_path": str(gif_path),
        "_open_path": str(gif_path),
    }

    # BubbleMessage 应使用 QMovie 渲染动图表情
    bubble = BubbleMessage(emoji_msg, show_sender=True)
    assert bubble._movie is not None
    bubble._movie.stop()
    bubble.deleteLater()
    app.processEvents()

    # 批量导出勾选媒体时应自动导出表情并嵌入 HTML
    class _EmojiBackend:
        def image_keys(self):
            return None, None

        def resolve_emoji(self, msg):
            return str(gif_path)

        def messages_for(self, talker, limit=None, before=None, start_ts=None, end_ts=None):
            return [emoji_msg]

    out_dir = tmp_path / "export_out"
    results: list[dict] = []
    worker = _BatchExportWorker(
        _EmojiBackend(),
        [{"username": "wxid_a", "display_name": "张三"}],
        "html",
        out_dir,
        True,
        None,
        None,
        "全部时间",
    )
    worker.finished_batch.connect(results.append)
    worker.start()
    deadline = QtCore.QElapsedTimer()
    deadline.start()
    while not results and deadline.elapsed() < 5000:
        app.processEvents()
    worker.wait(2000)

    assert len(results) == 1
    res = results[0]
    assert res["exported_count"] == 1
    assert res["total_media"] == 1
    html_file = Path(res["exported_files"][0])
    html_text = html_file.read_text(encoding="utf-8")
    assert "class='emoji'" in html_text
    assert f"media/emoji_{gif_path.name}" in html_text
    assert (out_dir / "media" / f"emoji_{gif_path.name}").read_bytes() == TINY_GIF
