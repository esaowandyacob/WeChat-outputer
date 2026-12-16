"""批量导出页（ExportPage）与时间范围过滤单元测试。"""

from __future__ import annotations

import datetime as dt
import json
import os
import struct
import sys
from pathlib import Path

import pytest
from Crypto.Cipher import AES
from Crypto.Util import Padding

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wxwatch.imagedat import V2_MAGIC
from wxwatch.gui.page_export import (
    _BatchExportWorker,
    date_bounds_to_timestamps,
    safe_export_name,
)

JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01" + b"body" * 20 + b"\xff\xd9"


def _ensure_qapp():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    QtWidgets = pytest.importorskip("PySide6.QtWidgets")
    app = QtWidgets.QApplication.instance()
    if app is None:
        app = QtWidgets.QApplication([])
    return app


def _encode_v2(plain: bytes, key: bytes, xor_key: int, xor_size: int = 8) -> bytes:
    head, tail = plain[:-xor_size], plain[-xor_size:]
    return (
        V2_MAGIC
        + struct.pack("<II", len(head), xor_size)
        + b"\x01"
        + AES.new(key, AES.MODE_ECB).encrypt(Padding.pad(head, 16))
        + bytes(b ^ xor_key for b in tail)
    )


def test_safe_export_name_sanitizes_windows_chars() -> None:
    assert safe_export_name('群聊: A/B*C?"<D>|E') == "群聊_ A_B_C___D__E"
    assert safe_export_name("  ...  ", fallback="chat") == "chat"


def test_date_bounds_to_timestamps() -> None:
    s, e = date_bounds_to_timestamps(dt.date(2026, 12, 1), dt.date(2026, 12, 16))
    assert s is not None and e is not None and s < e
    assert dt.datetime.fromtimestamp(s).strftime("%Y-%m-%d %H:%M:%S") == "2026-12-01 00:00:00"
    assert dt.datetime.fromtimestamp(e).strftime("%Y-%m-%d %H:%M:%S") == "2026-12-16 23:59:59"
    with pytest.raises(ValueError):
        date_bounds_to_timestamps(dt.date(2026, 12, 20), dt.date(2026, 12, 1))


class _FakeBackend:
    def __init__(self, sessions: list[dict], messages: dict[str, list[dict]], img_key: bytes | None = None, xor_key: int | None = None):
        self._sessions = sessions
        self._messages = messages
        self._img_key = img_key
        self._xor_key = xor_key

    def exportable_sessions(self, refresh: bool = False) -> list[dict]:
        return list(self._sessions)

    def image_keys(self) -> tuple[bytes | None, int | None]:
        return self._img_key, self._xor_key

    def messages_for(self, talker: str, limit=None, before=None, start_ts=None, end_ts=None) -> list[dict]:
        rows = list(self._messages.get(talker, []))
        if start_ts is not None:
            rows = [m for m in rows if (m.get("timestamp") or 0) >= start_ts]
        if end_ts is not None:
            rows = [m for m in rows if (m.get("timestamp") or 0) <= end_ts]
        return rows


def test_batch_export_worker_filters_time_and_decodes_v2_media(tmp_path: Path) -> None:
    app = _ensure_qapp()
    QtCore = pytest.importorskip("PySide6.QtCore")

    key = b"0123456789abcdef"
    xor_key = 0xAA
    dat = tmp_path / "pic.dat"
    dat.write_bytes(_encode_v2(JPEG, key, xor_key))

    ts_nov = int(dt.datetime(2026, 11, 10, 12, 0, 0).timestamp())
    ts_dec = int(dt.datetime(2026, 12, 5, 15, 30, 0).timestamp())
    sessions = [
        {"username": "wxid_a", "display_name": "张三", "type": "single", "msg_count": 2, "first_time": "2026-11-10 12:00:00", "last_time": "2026-12-05 15:30:00"},
        {"username": "123@chatroom", "display_name": "工作群:1", "type": "group", "msg_count": 1, "first_time": "2026-11-10 12:00:00", "last_time": "2026-11-10 12:00:00"},
        {"username": "wxid_b", "display_name": "张三", "type": "single", "msg_count": 1, "first_time": "2026-12-05 15:30:00", "last_time": "2026-12-05 15:30:00"},
    ]
    messages = {
        "wxid_a": [
            {"time": "2026-11-10 12:00:00", "timestamp": ts_nov, "talker": "wxid_a", "talker_name": "张三", "sender_name": "张三", "type": "text", "content": "旧消息"},
            {"time": "2026-12-05 15:30:00", "timestamp": ts_dec, "talker": "wxid_a", "talker_name": "张三", "sender_name": "张三", "type": "image", "content": "", "media_files": [str(dat)]},
        ],
        "123@chatroom": [
            {"time": "2026-11-10 12:00:00", "timestamp": ts_nov, "talker": "123@chatroom", "talker_name": "工作群:1", "sender_name": "李四", "type": "text", "content": "十一月消息"},
        ],
        "wxid_b": [
            {"time": "2026-12-05 15:30:00", "timestamp": ts_dec, "talker": "wxid_b", "talker_name": "张三", "sender_name": "张三", "type": "text", "content": "十二月消息"},
        ],
    }
    backend = _FakeBackend(sessions, messages, img_key=key, xor_key=xor_key)
    start_ts, end_ts = date_bounds_to_timestamps(dt.date(2026, 12, 1), dt.date(2026, 12, 31))
    out_dir = tmp_path / "out_html"

    results: list[dict] = []
    worker = _BatchExportWorker(backend, sessions, "html", out_dir, True, start_ts, end_ts, "2026-12-01 至 2026-12-31")
    worker.finished_batch.connect(results.append)
    worker.start()
    deadline = QtCore.QElapsedTimer()
    deadline.start()
    while not results and deadline.elapsed() < 5000:
        app.processEvents()
    worker.wait(2000)

    assert len(results) == 1
    res = results[0]
    assert res["exported_count"] == 2
    assert res["total_msgs"] == 2
    assert res["total_media"] == 1
    assert res["skipped"] == ["工作群:1"]
    assert res["errors"] == []
    assert Path(res["index_path"]).is_file()
    # 同名会话自动消歧不覆盖
    assert len(res["exported_files"]) == 2
    assert res["exported_files"][0] != res["exported_files"][1]
    # V2 .dat 已自动解密成 .jpg 并嵌入 HTML
    first_html = Path(res["exported_files"][0])
    decoded_img = first_html.parent / "media" / "pic.jpg"
    assert decoded_img.is_file() and decoded_img.read_bytes() == JPEG
    assert "media/pic.jpg" in first_html.read_text(encoding="utf-8")


def test_export_page_selection_persists_across_filters() -> None:
    _ensure_qapp()
    from wxwatch.gui.page_export import ExportPage

    sessions = [
        {"username": "wxid_1", "display_name": "Alice", "type": "single", "msg_count": 10, "first_time": "2026-01-01 00:00:00", "last_time": "2026-12-01 00:00:00", "last_msg_preview": "hi"},
        {"username": "100@chatroom", "display_name": "Dev Group", "type": "group", "msg_count": 50, "first_time": "2026-06-01 00:00:00", "last_time": "2026-12-10 00:00:00", "last_msg_preview": "ok"},
        {"username": "filehelper", "display_name": "文件传输助手", "type": "single", "msg_count": 5, "first_time": "2026-02-01 00:00:00", "last_time": "2026-03-01 00:00:00", "last_msg_preview": "doc"},
    ]

    class _DummyMain:
        backend = _FakeBackend(sessions, {})

    page = ExportPage(_DummyMain())
    page._on_sessions_loaded(sessions, "")
    # 默认隐藏系统号 filehelper → 显示 2 条
    assert page.table.rowCount() == 2

    # 过滤只看 Alice 并全选
    page.filter_edit.setText("alice")
    assert page.table.rowCount() == 1
    page.select_all_visible()
    assert page._selected == {"wxid_1"}

    # 清空过滤后，Alice 的勾选状态保持
    page.filter_edit.setText("")
    assert page.table.rowCount() == 2
    assert page._selected == {"wxid_1"}

    # 再点全选 → 2 条全中；取消隐藏系统号并全选 → 3 条全中
    page.select_all_visible()
    assert page._selected == {"wxid_1", "100@chatroom"}
    page.hide_sys_check.setChecked(False)
    assert page.table.rowCount() == 3
    page.select_all_visible()
    assert page._selected == {"wxid_1", "100@chatroom", "filehelper"}

    # 时间预设验证
    page.apply_time_preset(30)
    s_ts, e_ts, label = page.selected_time_bounds()
    assert s_ts is not None and e_ts is not None and s_ts < e_ts and "至" in label
    page.apply_time_preset(None)
    assert page.selected_time_bounds() == (None, None, "全部时间")
