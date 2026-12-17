"""会话页原始 ID 修复、线程安全镜像、真实头像提取与自绘会话列表单元测试。"""

from __future__ import annotations

import io
import os
import sqlite3
import struct
import sys
import threading
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wxwatch.avatar import (  # noqa: E402
    AvatarStore,
    detect_image_ext,
    download_avatar_url,
    extract_head_image_db,
    is_allowed_avatar_url,
)
from wxwatch.decryptor import Decryptor  # noqa: E402
from wxwatch.parser import Parser  # noqa: E402

def _make_png(r: int = 7, g: int = 193, b: int = 96) -> bytes:
    """动态生成最小合法 1x1 RGB PNG（带正确 CRC），确保 libpng / Qt 可解码。"""
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes([0, r, g, b]))
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


_TINY_PNG = _make_png()


class _FakeDecryptor:
    """用明文 SQLite 文件模拟 Decryptor，支持按需注入瞬时失败。"""

    def __init__(self, dbs: dict[str, Path]):
        self.dbs = dbs
        self.keys = {k: {"key": "00" * 32} for k in dbs}
        self.fail_once: set[str] = set()

    def connect(self, rel: str, refresh: bool = True):
        if rel in self.fail_once:
            self.fail_once.remove(rel)
            raise PermissionError(f"[WinError 32] locked: {rel}")
        return sqlite3.connect(str(self.dbs[rel]))


def test_decryptor_refresh_tolerates_windows_lock_and_concurrency(tmp_path: Path, monkeypatch) -> None:
    db_storage = tmp_path / "db_storage"
    (db_storage / "contact").mkdir(parents=True)
    src = db_storage / "contact" / "contact.db"
    src.write_bytes(b"sqlite-dummy-payload" * 10)

    dec = Decryptor(db_storage, {"contact/contact.db": {"key": "00" * 32}}, tmp_path / "mirror")
    # 首次刷新成功
    dst = dec.refresh("contact/contact.db")
    assert dst.is_file() and dst.read_bytes() == src.read_bytes()

    # 并发 6 线程同时刷新同一库不会冲突报错
    errors: list[Exception] = []

    def worker():
        try:
            for _ in range(5):
                dec.refresh("contact/contact.db", copy_main=True)
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors

    # 模拟 Windows 上 os.replace 因其他连接占用抛出 PermissionError，非强制刷新应安全复用已有镜像
    src.write_bytes(b"updated-payload-bytes" * 12)
    monkeypatch.setattr("os.replace", lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("WinError 32")))
    reused = dec.refresh("contact/contact.db", copy_main=None)
    assert reused == dst and reused.is_file()


def test_parser_contacts_no_poison_and_resolves_openim_stranger_and_unnamed_group(tmp_path: Path) -> None:
    contact_db = tmp_path / "contact.db"
    conn = sqlite3.connect(contact_db)
    conn.execute(
        "CREATE TABLE contact (username TEXT, nick_name TEXT, remark TEXT, alias TEXT, "
        "small_head_url TEXT, big_head_url TEXT)"
    )
    conn.execute(
        "INSERT INTO contact VALUES (?, ?, ?, ?, ?, ?)",
        ("wxid_alice", "爱丽丝", "备注小爱", "alice_id", "https://wx.qlogo.cn/a/132", ""),
    )
    conn.execute(
        "INSERT INTO contact VALUES (?, ?, ?, ?, ?, ?)",
        ("wxid_bob", "鲍勃", "", "", "https://wx.qlogo.cn/b/132", ""),
    )
    conn.execute(
        "INSERT INTO contact VALUES (?, ?, ?, ?, ?, ?)",
        ("99999@chatroom", "", "", "", "", ""),
    )
    conn.execute(
        "CREATE TABLE stranger (username TEXT, nick_name TEXT, remark TEXT, alias TEXT, "
        "small_head_url TEXT, big_head_url TEXT)"
    )
    conn.execute(
        "INSERT INTO stranger VALUES (?, ?, ?, ?, ?, ?)",
        ("wxid_stranger", "路人甲", "", "", "https://wx.qlogo.cn/s/132", ""),
    )
    conn.execute(
        "CREATE TABLE openim_contact (username TEXT, nickname TEXT, remark TEXT, "
        "small_head_url TEXT, big_head_url TEXT)"
    )
    conn.execute(
        "INSERT INTO openim_contact VALUES (?, ?, ?, ?, ?)",
        ("12345@openim", "企业客服", "", "https://wework.qpic.cn/kefu", ""),
    )
    conn.execute("CREATE TABLE chat_room (id INTEGER PRIMARY KEY, username TEXT)")
    conn.execute("INSERT INTO chat_room VALUES (1, '99999@chatroom')")
    conn.execute("CREATE TABLE name2id (username TEXT)")
    conn.execute("INSERT INTO name2id (rowid, username) VALUES (10, 'wxid_alice')")
    conn.execute("INSERT INTO name2id (rowid, username) VALUES (11, 'wxid_bob')")
    conn.execute("CREATE TABLE chatroom_member (room_id INTEGER, member_id INTEGER)")
    conn.execute("INSERT INTO chatroom_member VALUES (1, 10)")
    conn.execute("INSERT INTO chatroom_member VALUES (1, 11)")
    conn.commit()
    conn.close()

    session_db = tmp_path / "session.db"
    sconn = sqlite3.connect(session_db)
    sconn.execute(
        "CREATE TABLE SessionTable (username TEXT, unread_count INT, is_hidden INT, "
        "last_timestamp INT, last_msg_type INT, last_msg_sender TEXT, "
        "last_sender_display_name TEXT, summary TEXT)"
    )
    sconn.execute(
        "INSERT INTO SessionTable VALUES ('wxid_nocontact', 0, 0, 1797400000, 1, '', '', 'hi')"
    )
    sconn.execute(
        "CREATE TABLE SessionNoContactInfoTable (username TEXT, session_title TEXT)"
    )
    sconn.execute(
        "INSERT INTO SessionNoContactInfoTable VALUES ('wxid_nocontact', '临时通知号')"
    )
    sconn.commit()
    sconn.close()

    fake_dec = _FakeDecryptor({
        "contact/contact.db": contact_db,
        "session/session.db": session_db,
    })
    fake_dec.fail_once.add("contact/contact.db")

    parser = Parser(fake_dec, tmp_path / "wxid_self_abcd")
    # 首次打开 contact.db 瞬时失败返回空，但绝不永久毒化缓存
    assert parser.contacts() == {}
    # 下一次调用应恢复正常并加载全部联系人、陌生人、企业微信与未命名群名
    assert parser.display_name("wxid_alice") == "备注小爱"
    assert parser.display_name("wxid_stranger") == "路人甲"
    assert parser.display_name("12345@openim") == "企业客服"
    assert parser.display_name("99999@chatroom") == "备注小爱、鲍勃"
    assert parser.chatroom_members("99999@chatroom") == ["wxid_alice", "wxid_bob"]
    assert parser.contacts()["12345@openim"]["small_head_url"] == "https://wework.qpic.cn/kefu"

    sess = parser.sessions()
    assert sess[0]["display_name"] == "临时通知号"


def test_avatar_url_allowlist_and_store(tmp_path: Path, monkeypatch) -> None:
    assert is_allowed_avatar_url("https://wx.qlogo.cn/mmhead/ver_1/abc/132")
    assert is_allowed_avatar_url("https://wework.qpic.cn/wwhead/xyz/0")
    assert is_allowed_avatar_url("https://mmhead.c2c.wechat.com/a")
    assert not is_allowed_avatar_url("file:///etc/passwd")
    assert not is_allowed_avatar_url("https://qlogo.cn.evil.com/a")
    assert not is_allowed_avatar_url("https://example.com/a.png")
    assert detect_image_ext(_TINY_PNG) == ".png"

    hi_db = tmp_path / "head_image.db"
    conn = sqlite3.connect(hi_db)
    conn.execute("CREATE TABLE head_image (username TEXT, md5 TEXT, image_buffer BLOB, update_time INT)")
    conn.execute("INSERT INTO head_image VALUES ('wxid_local', 'm1', ?, 1)", (_TINY_PNG,))
    conn.execute("INSERT INTO head_image VALUES ('wxid_bad', 'm2', ?, 1)", (b"not-an-image",))
    conn.commit()
    conn.close()

    fake_dec = _FakeDecryptor({"head_image/head_image.db": hi_db})

    class _DummyParser:
        def contacts(self):
            return {
                "wxid_remote": {"small_head_url": "https://wx.qlogo.cn/mmhead/remote/132", "big_head_url": ""},
            }

    cache_dir = tmp_path / "avatar_cache"
    extracted = extract_head_image_db(fake_dec, cache_dir)
    assert "wxid_local" in extracted and "wxid_bad" not in extracted
    assert extracted["wxid_local"].suffix == ".png"

    # 模拟 CDN 下载
    calls = []

    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _fake_urlopen(req, timeout=6.0):
        calls.append(req.full_url)
        return _FakeResp(_TINY_PNG)

    monkeypatch.delenv("WECHAT_EXPORT_OFFLINE", raising=False)
    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)

    store = AvatarStore(fake_dec, _DummyParser(), cache_dir)
    assert store.get_cached("wxid_local") == extracted["wxid_local"]
    remote_path = store.resolve("wxid_remote", allow_network=True)
    assert remote_path is not None and remote_path.is_file()
    assert len(calls) == 1
    # 第二次命中磁盘缓存，不再发网络请求
    assert store.resolve("wxid_remote", allow_network=True) == remote_path
    assert len(calls) == 1

    # 离线模式不发网络请求
    monkeypatch.setenv("WECHAT_EXPORT_OFFLINE", "1")
    assert download_avatar_url("wxid_other", ["https://wx.qlogo.cn/x"], cache_dir) is None


def test_conversations_page_delegate_and_avatar_rendering(tmp_path: Path) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QRect
    from PySide6.QtGui import QImage, QPainter
    from PySide6.QtWidgets import QApplication, QStyleOptionViewItem

    from wxwatch.gui.page_conversations import ConversationsPage, _SessionItemDelegate
    from wxwatch.gui.widgets import (
        Avatar,
        BubbleMessage,
        render_group_collage_avatar,
        render_monogram_avatar,
        render_rounded_avatar,
    )

    app = QApplication.instance() or QApplication([])
    img_path = tmp_path / "av.png"
    img_path.write_bytes(_TINY_PNG)

    pm_single = render_rounded_avatar(img_path, size=40)
    assert pm_single is not None and not pm_single.isNull()
    pm_collage = render_group_collage_avatar([img_path, img_path, img_path], size=40)
    assert pm_collage is not None and not pm_collage.isNull()
    pm_mono = render_monogram_avatar("测试", size=40)
    assert not pm_mono.isNull()

    av = Avatar("张三", size=36, image_path=img_path)
    assert av.pixmap() is not None and not av.pixmap().isNull()

    class _StubBackend:
        def avatar_path(self, username, *, allow_network=False):
            return str(img_path) if username in ("wxid_1", "room_1@chatroom") else None

        def group_member_avatar_paths(self, room_username, limit=4, *, allow_network=False):
            return [str(img_path), str(img_path)]

    class _StubMain:
        backend = _StubBackend()

    page = ConversationsPage(_StubMain())
    page.resize(900, 600)
    page._on_sessions(
        [
            {
                "username": "room_1@chatroom",
                "display_name": "超长测试群名用于验证省略号与群徽章不发生裁切或错位",
                "type": "group",
                "last_time": "2026-12-17 09:30:00",
                "last_msg_preview": "这是一条非常长的测试消息摘要，应该自动省略而不是撑出横向滚动条",
            },
            {
                "username": "wxid_1",
                "display_name": "张三",
                "type": "single",
                "last_time": "2026-12-17 09:10:00",
                "last_msg_preview": "早上好",
            },
        ],
        None,
    )
    assert page.list.count() == 2
    assert page.list.horizontalScrollBarPolicy() == page.list.horizontalScrollBarPolicy().ScrollBarAlwaysOff
    assert isinstance(page.list.itemDelegate(), _SessionItemDelegate)

    # 验证自绘 delegate 在离屏画布上无报错渲染
    canvas = QImage(320, 140, QImage.Format.Format_ARGB32)
    painter = QPainter(canvas)
    opt = QStyleOptionViewItem()
    opt.rect = QRect(0, 0, 310, _SessionItemDelegate.ROW_HEIGHT)
    page._delegate.paint(painter, opt, page.list.model().index(0, 0))
    painter.end()

    # 验证气泡使用真实头像路径
    bubble = BubbleMessage(
        {
            "direction": "received",
            "sender": "wxid_1",
            "sender_name": "张三",
            "type": "text",
            "content": "你好",
            "time": "2026-12-17 09:10:00",
            "_avatar_path": str(img_path),
        },
        show_sender=True,
        backend=_StubBackend(),
    )
    assert bubble.findChildren(Avatar)[0].pixmap() is not None

    bubble.deleteLater()
    page.on_close()
    page.close()
    page.deleteLater()
    app.processEvents()


def test_invisible_names_group_ext_buffer_and_system_bubble(tmp_path: Path) -> None:
    """验证不可见字符昵称清洗、chat_room.ext_buffer 群内昵称兜底、系统消息居中胶囊与防空白头像。"""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from wxwatch.gui.backend import msg_preview
    from wxwatch.gui.widgets import Avatar, BubbleMessage, _first_visible_char, render_monogram_avatar
    from wxwatch.parser import Parser, _parse_chatroom_ext_buffer, clean_visible_name

    # 1. 不可见占位符与控制字符清洗
    assert clean_visible_name("\u3164\u3164") is None
    assert clean_visible_name("\x7f\x7f\x7f") is None
    assert clean_visible_name("\u3000\u200b ") is None
    assert clean_visible_name("\u3164天商 女") == "天商 女"
    assert _first_visible_char("\u3164", fallback="wxid_abc") == "W"

    # 2. 解析 chat_room.ext_buffer 中的群内昵称
    def _pb_str(field_no: int, text: str) -> bytes:
        raw = text.encode("utf-8")
        return bytes([(field_no << 3) | 2, len(raw)]) + raw

    entry = _pb_str(1, "wxid_blank") + _pb_str(2, "\u3164群内真名")
    ext_buf = bytes([(1 << 3) | 2, len(entry)]) + entry
    assert _parse_chatroom_ext_buffer(ext_buf) == {"wxid_blank": "群内真名"}

    # 3. 空白昵称联系人在群聊中优先回退群内昵称，私聊回退微信号 alias
    contact_db = tmp_path / "contact.db"
    conn = sqlite3.connect(contact_db)
    conn.execute(
        "CREATE TABLE contact (username TEXT, nick_name TEXT, remark TEXT, alias TEXT, small_head_url TEXT, big_head_url TEXT)"
    )
    conn.execute(
        "INSERT INTO contact VALUES (?, ?, ?, ?, ?, ?)",
        ("wxid_blank", "\u3164", "", "real_alias", "", ""),
    )
    conn.execute("CREATE TABLE chat_room (id INT, username TEXT, ext_buffer BLOB)")
    conn.execute(
        "INSERT INTO chat_room VALUES (?, ?, ?)",
        (1, "room_x@chatroom", ext_buf),
    )
    conn.commit()
    conn.close()

    class _Dec:
        def connect(self, rel: str):
            assert rel == "contact/contact.db"
            return sqlite3.connect(contact_db)

    parser = Parser(_Dec(), tmp_path / "wxid_self_0001")
    assert parser.display_name("wxid_blank", room="room_x@chatroom") == "群内真名"
    assert parser.display_name("wxid_blank") == "real_alias"

    # 4. 系统消息 XML 预览提取与居中胶囊渲染（无空白左侧头像）
    revoke_xml = '<?xml version="1.0"?><sysmsg type="revokemsg"><revokemsg><replacemsg><![CDATA["张三"撤回了一条消息]]></replacemsg></revokemsg></sysmsg>'
    assert "撤回了一条消息" in msg_preview({"type": "system", "content": revoke_xml})

    app = QApplication.instance() or QApplication([])
    pm = render_monogram_avatar("\u3164", size=36, color_seed="wxid_blank")
    assert not pm.isNull()

    sys_bubble = BubbleMessage(
        {"type": "system", "content": revoke_xml, "time": "2026-12-17 10:00:00"},
        show_sender=True,
    )
    assert sys_bubble.findChildren(Avatar) == []

    invis_bubble = BubbleMessage(
        {
            "direction": "recv",
            "sender": "wxid_blank",
            "sender_name": "\u3164",
            "talker": "room_x@chatroom",
            "talker_name": "测试群",
            "type": "text",
            "content": "你好",
            "time": "2026-12-17 10:01:00",
        },
        show_sender=True,
    )
    from PySide6.QtWidgets import QLabel
    assert len(invis_bubble.findChildren(Avatar)) == 1
    label_texts = [lb.text() for lb in invis_bubble.findChildren(QLabel)]
    assert any("wxid_blank" in t for t in label_texts)
    assert not any("\u3164" in t for t in label_texts)

    # 5. 切换会话时旧气泡立即隐藏脱离父控件，不会残影重叠
    from wxwatch.gui.page_conversations import ConversationsPage

    class _StubMain:
        backend = None

    conv_page = ConversationsPage(_StubMain())
    conv_page._current = "room_a@chatroom"
    conv_page._render_msgs(
        "room_a@chatroom",
        [
            {"direction": "recv", "sender": "u1", "sender_name": "甲", "type": "text", "content": "第一条", "time": "2026-12-17 09:00:00"},
            {"direction": "recv", "sender": "u2", "sender_name": "乙", "type": "text", "content": "第二条", "time": "2026-12-17 09:01:00"},
        ],
    )
    assert len(conv_page.msg_box.findChildren(BubbleMessage)) == 2
    conv_page._current = "room_b@chatroom"
    conv_page._render_msgs(
        "room_b@chatroom",
        [
            {"direction": "recv", "sender": "u3", "sender_name": "丙", "type": "text", "content": "新会话", "time": "2026-12-17 09:02:00"},
        ],
    )
    assert len(conv_page.msg_box.findChildren(BubbleMessage)) == 1
    conv_page.on_close()
    conv_page.close()
    conv_page.deleteLater()

    sys_bubble.deleteLater()
    invis_bubble.deleteLater()
    app.processEvents()
