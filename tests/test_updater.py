"""跨平台应用内更新检查（wxwatch/updater.py）与 macOS 表情增强单元测试。"""

from __future__ import annotations

import io
import json
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wxwatch.updater import (  # noqa: E402
    UpdateInfo,
    check_for_updates,
    is_newer_version,
    parse_version_tuple,
)


def test_version_parsing_and_comparison() -> None:
    assert parse_version_tuple("v1.2.0") == (1, 2, 0)
    assert parse_version_tuple("1.10.2-beta.1") == (1, 10, 2)
    assert is_newer_version("1.2.0", "1.1.0") is True
    assert is_newer_version("v1.10.0", "v1.2.0") is True
    assert is_newer_version("1.1.0", "1.1.0") is False
    assert is_newer_version("1.0.9", "1.1.0") is False
    assert is_newer_version("1.2.0", "1.2.0-rc1") is True
    assert is_newer_version("1.2.0-rc1", "1.2.0") is False


def test_check_for_updates_respects_offline_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WXWATCH_NO_UPDATE_CHECK", "1")
    assert check_for_updates("1.1.0") is None
    monkeypatch.delenv("WXWATCH_NO_UPDATE_CHECK", raising=False)
    monkeypatch.setenv("WECHAT_EXPORT_OFFLINE", "1")
    assert check_for_updates("1.1.0") is None


def test_check_for_updates_parses_github_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WECHAT_EXPORT_OFFLINE", raising=False)
    monkeypatch.delenv("WXWATCH_NO_UPDATE_CHECK", raising=False)

    payload = {
        "tag_name": "v1.2.0",
        "name": "wxwatch v1.2.0",
        "html_url": "https://github.com/esaowandyacob/WeChat-outputer/releases/tag/v1.2.0",
        "body": "修复若干问题",
    }

    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda req, timeout=6.0: _FakeResp(json.dumps(payload).encode("utf-8")),
    )
    info = check_for_updates("1.1.0")
    assert isinstance(info, UpdateInfo)
    assert info.has_update is True
    assert info.latest_version == "1.2.0"
    assert info.tag_name == "v1.2.0"
    assert info.html_url.endswith("/v1.2.0")

    same = check_for_updates("1.2.0")
    assert same is not None and same.has_update is False


def test_check_for_updates_returns_none_on_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WECHAT_EXPORT_OFFLINE", raising=False)
    monkeypatch.delenv("WXWATCH_NO_UPDATE_CHECK", raising=False)

    def _boom(req, timeout=6.0):
        raise OSError("offline")

    monkeypatch.setattr("urllib.request.urlopen", _boom)
    assert check_for_updates("1.1.0") is None


def test_macos_emoticon_index_includes_store_captions_and_extern_url(tmp_path: Path) -> None:
    from read_wechat_conversation import classify_message, load_emoticon_index

    db_path = tmp_path / "emoticon.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE kNonStoreEmoticonTable "
        "(md5 TEXT, cdn_url TEXT, encrypt_url TEXT, extern_url TEXT, thumb_url TEXT, aes_key TEXT, product_id TEXT)"
    )
    conn.execute(
        "INSERT INTO kNonStoreEmoticonTable VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "a" * 32,
            "",
            "",
            "https://emoji.qpic.cn/ext.gif",
            "https://emoji.qpic.cn/thumb.jpg",
            "",
            "pack_01",
        ),
    )
    conn.execute("CREATE TABLE kStoreEmoticonPackageTable (product_id TEXT, name TEXT)")
    conn.execute("INSERT INTO kStoreEmoticonPackageTable VALUES ('pack_01', '开心猫')")
    conn.execute("CREATE TABLE kStoreEmoticonCaptionsTable (md5 TEXT, language TEXT, caption TEXT, product_id TEXT)")
    conn.execute(
        "INSERT INTO kStoreEmoticonCaptionsTable VALUES (?, 'en', 'Thanks', 'pack_01')",
        ("a" * 32,),
    )
    conn.execute(
        "INSERT INTO kStoreEmoticonCaptionsTable VALUES (?, 'zh_CN', '谢谢', 'pack_01')",
        ("a" * 32,),
    )
    conn.commit()
    conn.close()

    class _FakeBackend:
        def __init__(self, path: Path):
            self._conn = sqlite3.connect(path)
            self._conn.row_factory = sqlite3.Row

        def query(self, sql: str):
            return [dict(r) for r in self._conn.execute(sql).fetchall()]

    backend = _FakeBackend(db_path)
    try:
        idx = load_emoticon_index([backend])
    finally:
        backend._conn.close()

    entry = idx["a" * 32]
    assert entry["externurl"] == "https://emoji.qpic.cn/ext.gif"
    assert entry["thumburl"] == "https://emoji.qpic.cn/thumb.jpg"
    assert entry["desc"] == "谢谢"
    assert entry["pack_name"] == "开心猫"

    # classify_message 在带可解码 desc 时展示友好文案，空内容保持 [表情]
    assert classify_message(47, 0, "", {}) == ("emoji", "[表情]")
    xml = '<msg><emoji md5="' + "a" * 32 + '" desc="CgV6aF9jbhIG5pS25Yiw" /></msg>'
    kind, text = classify_message(47, 0, xml, {})
    assert kind == "emoji"
    assert "收到" in text
