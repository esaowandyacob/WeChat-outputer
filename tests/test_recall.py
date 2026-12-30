"""P1 防撤回全链路单元测试：覆盖 XML 解析、微信 4.x 原地 UPDATE 撤回、新增行撤回、
磁盘图片/语音被删后恢复、独立后台守护离线拦截、会话页原位恢复与 RevokedPage GUI 渲染。"""

from __future__ import annotations

import json
import os
import sqlite3
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest
from Crypto.Cipher import AES
from Crypto.Util import Padding

from wxwatch.daemon import (
    DaemonPaths,
    DaemonStore,
    get_daemon_status,
    start_daemon_background,
    stop_daemon,
)
from wxwatch.imagedat import V1_KEY, V1_MAGIC
from wxwatch.parser import md5
from wxwatch.recall import RecallGuard, parse_revoke_xml

JPEG_SAMPLE = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00payload\xff\xd9"
WAV_SAMPLE = b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\xc0]\x00\x00\x80\xbb\x00\x00\x02\x00\x10\x00data\x00\x00\x00\x00"


def _encode_v1_dat(plain: bytes) -> bytes:
    return (
        V1_MAGIC
        + struct.pack("<II", len(plain), 0)
        + b"\x00"
        + AES.new(V1_KEY, AES.MODE_ECB).encrypt(Padding.pad(plain, 16))
    )


def test_parse_revoke_xml_variants():
    # 1. 微信 4.x 真机原地覆盖形态（含群聊发送者前缀 + <content>）
    xml_v4 = (
        'wxid_sender_01:\n'
        '<sysmsg type="revokemsg"><revokemsg>'
        '<content>“张三”撤回了一条消息</content>'
        '<revoketime>0</revoketime>'
        '</revokemsg></sysmsg>'
    )
    r1 = parse_revoke_xml(xml_v4)
    assert r1 is not None
    assert r1["tip"] == "“张三”撤回了一条消息"
    assert r1["target_server_id"] is None

    # 2. 新增行引用形态（<newmsgid> / <msgid> + CDATA <replacemsg>）
    xml_insert = (
        '<sysmsg type="revokemsg"><revokemsg>'
        '<session>wxid_bob</session>'
        '<msgid>123</msgid>'
        '<newmsgid>887766554433</newmsgid>'
        '<replacemsg><![CDATA["Bob" 撤回了一条消息]]></replacemsg>'
        '</revokemsg></sysmsg>'
    )
    r2 = parse_revoke_xml(xml_insert)
    assert r2 is not None
    assert r2["tip"] == '"Bob" 撤回了一条消息'
    assert r2["target_server_id"] == 887766554433
    assert r2["session"] == "wxid_bob"

    # 3. 非撤回普通系统消息应返回 None
    assert parse_revoke_xml('<sysmsg type="sysmsgtemplate"><sysmsgtemplate/></sysmsg>') is None
    assert parse_revoke_xml("普通聊天内容：今天不要撤回") is None


def test_inplace_update_revoke_preserves_text_and_unlinked_image(tmp_path: Path):
    paths = DaemonPaths.from_dir(tmp_path / "daemon")
    paths.ensure_dirs()
    wechat_root = tmp_path / "wx_root"
    img_dir = wechat_root / "msg" / "attach" / md5("wxid_alice") / "2026-12" / "Img"
    img_dir.mkdir(parents=True)
    dat_file = img_dir / "aabbccddeeff00112233445566778899.dat"
    dat_file.write_bytes(_encode_v1_dat(JPEG_SAMPLE))

    class _FakeInspectParser:
        def __init__(self):
            self.current: dict[int, tuple[int, str]] = {
                10: (1, "这是一条机密报价：9800 元"),
                11: (3, "<msg><img/></msg>"),
            }

        def inspect_current_rows(self, table_key: str, local_ids: list[int]):
            return {lid: self.current[lid] for lid in local_ids if lid in self.current}

    fake_parser = _FakeInspectParser()
    guard = RecallGuard(paths, wechat_root, parser=fake_parser, verbose=False)

    with DaemonStore(paths.db_path) as store:
        m_text = {
            "table": "message/message_0.db:Msg_alice",
            "local_id": 10,
            "server_id": 900010,
            "talker": "wxid_alice",
            "talker_name": "爱丽丝",
            "sender": "wxid_alice",
            "sender_name": "爱丽丝",
            "type": "text",
            "time": "2026-12-30 15:00:01",
            "timestamp": 1767078001,
            "content": "这是一条机密报价：9800 元",
        }
        seq_t = store.record_message(m_text)
        assert seq_t is not None
        guard.on_message({**m_text, "_seq": seq_t}, store)

        m_img = {
            "table": "message/message_0.db:Msg_alice",
            "local_id": 11,
            "server_id": 900011,
            "talker": "wxid_alice",
            "talker_name": "爱丽丝",
            "sender": "wxid_alice",
            "sender_name": "爱丽丝",
            "type": "image",
            "time": "2026-12-30 15:00:05",
            "timestamp": 1767078005,
            "media_md5": "aabbccddeeff00112233445566778899",
            "media_files": [str(dat_file)],
        }
        seq_i = store.record_message(m_img)
        assert seq_i is not None
        guard.on_message({**m_img, "_seq": seq_i}, store)

        # 未撤回时巡检返回 0
        assert guard.scan_inplace_revokes(store) == 0

        # 模拟对方在微信中撤回这两条消息：原地 UPDATE 为 10000 并从磁盘彻底删除原 .dat 图片
        dat_file.unlink()
        assert not dat_file.exists()
        revoke_xml = (
            '<sysmsg type="revokemsg"><revokemsg>'
            '<content>“爱丽丝”撤回了一条消息</content><revoketime>0</revoketime>'
            '</revokemsg></sysmsg>'
        )
        fake_parser.current[10] = (10000, revoke_xml)
        fake_parser.current[11] = (10000, revoke_xml)

        assert guard.scan_inplace_revokes(store) == 2
        # 幂等：再次巡检不得重复归档
        assert guard.scan_inplace_revokes(store) == 0

        revoked = store.query_revoked(talker="wxid_alice")
        assert len(revoked) == 2
        by_lid = {m["local_id"]: m for m in revoked}
        assert by_lid[10]["content"] == "这是一条机密报价：9800 元"
        assert by_lid[10]["_revoke_tip"] == "“爱丽丝”撤回了一条消息"

        img_rec = by_lid[11]
        preview_jpg = Path(img_rec["_preview_path"])
        assert preview_jpg.is_file()
        assert preview_jpg.suffix == ".jpg"
        assert preview_jpg.read_bytes() == JPEG_SAMPLE

    # 验证独立历史归档文件 revoked_messages.jsonl 同步写入
    lines = paths.revoked_jsonl.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2


def test_inserted_row_revoke_and_voice_db_prefetch(tmp_path: Path):
    paths = DaemonPaths.from_dir(tmp_path / "daemon")
    paths.ensure_dirs()

    media_db = tmp_path / "media_0.db"
    conn = sqlite3.connect(media_db)
    conn.execute("CREATE TABLE VoiceInfo (svr_id INTEGER, voice_data BLOB)")
    conn.execute("INSERT INTO VoiceInfo VALUES (?, ?)", (77665544, WAV_SAMPLE))
    conn.commit()
    conn.close()

    class _FakeDec:
        keys = {"message/media_0.db": {"key": "dummy"}}

        def connect(self, rel: str, refresh: bool = True):
            return sqlite3.connect(media_db)

    guard = RecallGuard(paths, tmp_path, decryptor=_FakeDec(), verbose=False)
    with DaemonStore(paths.db_path) as store:
        m_voice = {
            "table": "message/message_0.db:Msg_bob",
            "local_id": 21,
            "server_id": 77665544,
            "talker": "wxid_bob",
            "talker_name": "鲍勃",
            "sender": "wxid_bob",
            "sender_name": "鲍勃",
            "type": "voice",
            "time": "2026-12-30 15:10:00",
            "timestamp": 1767078600,
        }
        seq_v = store.record_message(m_voice)
        assert seq_v is not None
        guard.on_message({**m_voice, "_seq": seq_v}, store)

        # 模拟微信在撤回瞬间清空 VoiceInfo 中的语音数据，并新增一条 <newmsgid> 撤回系统消息
        c2 = sqlite3.connect(media_db)
        c2.execute("DELETE FROM VoiceInfo WHERE svr_id = ?", (77665544,))
        c2.commit()
        c2.close()

        m_rev = {
            "table": "message/message_0.db:Msg_bob",
            "local_id": 22,
            "server_id": 77665599,
            "talker": "wxid_bob",
            "talker_name": "鲍勃",
            "type": "system",
            "content": (
                '<sysmsg type="revokemsg"><revokemsg>'
                '<session>wxid_bob</session><newmsgid>77665544</newmsgid>'
                '<replacemsg><![CDATA[“鲍勃”撤回了一条语音]]></replacemsg>'
                '</revokemsg></sysmsg>'
            ),
        }
        seq_r = store.record_message(m_rev)
        rseq = guard.on_message({**m_rev, "_seq": seq_r}, store)
        assert rseq == 1

        revoked = store.query_revoked(talker="wxid_bob", type_filter="voice")
        assert len(revoked) == 1
        saved_voice = Path(revoked[0]["_revoked_voice_path"])
        assert saved_voice.is_file()
        assert saved_voice.read_bytes() == WAV_SAMPLE


def test_detached_daemon_intercepts_revoke_without_gui_and_restores_in_ui(monkeypatch, tmp_path: Path):
    sqlcipher = pytest.importorskip("sqlcipher3")
    sc_sqlite = sqlcipher.dbapi2

    key_hex = "33" * 31 + "44"
    data_dir = tmp_path / "rt_data"
    data_dir.mkdir(parents=True)
    daemon_dir = data_dir / "daemon"
    ds = tmp_path / "xwechat_files" / "wxid_owner_01" / "db_storage"
    (ds / "message").mkdir(parents=True)
    (ds / "contact").mkdir(parents=True)
    (ds / "session").mkdir(parents=True)

    talker = "wxid_colleague"
    msg_table = f"Msg_{md5(talker)}"

    def _init_enc(db_file: Path, statements: list[tuple[str, tuple]]):
        conn = sc_sqlite.connect(str(db_file))
        conn.execute(f"PRAGMA key=\"x'{key_hex}'\"")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        for sql, params in statements:
            conn.execute(sql, params)
        conn.commit()
        conn.close()

    _init_enc(
        ds / "contact" / "contact.db",
        [
            ("CREATE TABLE contact (id INTEGER PRIMARY KEY, username TEXT, alias TEXT, remark TEXT, nick_name TEXT)", ()),
            ("INSERT INTO contact VALUES (1, ?, 'col', '同事小王', '小王')", (talker,)),
        ],
    )
    _init_enc(
        ds / "session" / "session.db",
        [
            (
                "CREATE TABLE SessionTable (username TEXT, type INTEGER, unread_count INTEGER,"
                " summary TEXT, last_timestamp INTEGER, last_msg_sender TEXT,"
                " last_sender_display_name TEXT, is_hidden INTEGER)",
                (),
            ),
            ("INSERT INTO SessionTable VALUES (?, 0, 0, 'hi', 1767080000, ?, '小王', 0)", (talker, talker)),
        ],
    )
    msg_db = ds / "message" / "message_0.db"
    _init_enc(
        msg_db,
        [
            ("CREATE TABLE Name2Id (user_name TEXT)", ()),
            ("INSERT INTO Name2Id VALUES (?)", (talker,)),
            (
                f'CREATE TABLE "{msg_table}" ('
                "local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER,"
                " sort_seq INTEGER, real_sender_id INTEGER, create_time INTEGER,"
                " message_content BLOB, packed_info_data BLOB)",
                (),
            ),
            (f'INSERT INTO "{msg_table}" VALUES (1, 60001, 1, 1, 1, 1767080001, ?, ?)', ("历史消息", b"")),
        ],
    )

    keys = {
        "contact/contact.db": {"key": key_hex},
        "session/session.db": {"key": key_hex},
        "message/message_0.db": {"key": key_hex},
    }
    (data_dir / "keys.json").write_text(json.dumps(keys), encoding="utf-8")
    monkeypatch.setenv("WXWATCH_DATA_DIR", str(data_dir))

    # 1. 无 GUI 状态下独立挂载后台防撤回守护进程
    st = start_daemon_background(daemon_dir, db_storage=ds, wait_timeout=10.0)
    assert st["running"] is True
    try:
        # 2. 对方发送一条新消息 (local_id=2)
        conn = sc_sqlite.connect(str(msg_db))
        conn.execute(f"PRAGMA key=\"x'{key_hex}'\"")
        conn.execute(
            f'INSERT INTO "{msg_table}" VALUES (2, 60002, 1, 2, 1, 1767080010, ?, ?)',
            ("千万别告诉别人密码是 13579", b""),
        )
        conn.commit()
        conn.close()

        with DaemonStore(daemon_dir / "realtime.db") as store:
            deadline = time.time() + 8.0
            while time.time() < deadline:
                if store.fetch_since(0):
                    break
                time.sleep(0.12)
            assert store.count_messages() == 1

        # 3. 对方撤回消息：微信 4.x 原地 UPDATE local_id=2 为 local_type=10000 <revokemsg>
        conn = sc_sqlite.connect(str(msg_db))
        conn.execute(f"PRAGMA key=\"x'{key_hex}'\"")
        conn.execute(
            f'UPDATE "{msg_table}" SET local_type = 10000, message_content = ? WHERE local_id = 2',
            (
                '<sysmsg type="revokemsg"><revokemsg>'
                '<content>“同事小王”撤回了一条消息</content><revoketime>0</revoketime>'
                '</revokemsg></sysmsg>',
            ),
        )
        conn.commit()
        conn.close()

        # 等待后台守护进程自动检测并完成防撤回拦截
        with DaemonStore(daemon_dir / "realtime.db") as store:
            deadline = time.time() + 8.0
            while time.time() < deadline:
                if store.count_messages(revoked_only=True) == 1:
                    break
                time.sleep(0.15)
            assert store.count_messages(revoked_only=True) == 1

        # 4. 验证 CLI `main.py daemon revokes --json` 直接读取拦截结果
        project_root = Path(__file__).resolve().parent.parent
        cli_res = subprocess.run(
            [
                sys.executable,
                "main.py",
                "daemon",
                "revokes",
                "--daemon-dir",
                str(daemon_dir),
                "--json",
            ],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            check=False,
        )
        assert cli_res.returncode == 0, cli_res.stderr
        cli_items = json.loads(cli_res.stdout)
        assert len(cli_items) == 1
        assert cli_items[0]["content"] == "千万别告诉别人密码是 13579"

        # 5. 验证此时才打开主客户端 GUI：
        #    (a) 会话页 messages_for 原位恢复出撤回前的文字并带 _revoked 标记；
        #    (b) 防撤回页 RevokedPage 表格展示该条拦截记录。
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        QtWidgets = pytest.importorskip("PySide6.QtWidgets")
        QtCore = pytest.importorskip("PySide6.QtCore")
        from wxwatch.decryptor import Decryptor
        from wxwatch.gui.backend import Backend
        from wxwatch.gui.page_revoked import RevokedPage
        from wxwatch.parser import Parser

        app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
        backend = object.__new__(Backend)
        backend.db_storage = ds
        backend.daemon_dir = daemon_dir
        backend.dec = Decryptor(ds, keys, data_dir / "mirror")
        backend.parser = Parser(backend.dec, ds.parent)
        backend._sessions = None
        backend._avatars = None

        chat_msgs = backend.messages_for(talker)
        by_id = {m["local_id"]: m for m in chat_msgs}
        assert by_id[2]["type"] == "text"
        assert by_id[2]["content"] == "千万别告诉别人密码是 13579"
        assert by_id[2]["_revoked"] is True
        assert by_id[2]["_revoke_tip"] == "“同事小王”撤回了一条消息"

        class _StubMain:
            pass

        stub = _StubMain()
        stub.backend = backend
        rev_page = RevokedPage(stub)
        rev_page.on_show()
        timer = QtCore.QElapsedTimer()
        timer.start()
        while rev_page.table.rowCount() == 0 and timer.elapsed() < 3000:
            app.processEvents()
        assert rev_page.table.rowCount() == 1
        assert "千万别告诉别人密码是 13579" in rev_page.table.item(0, 4).text()

        # 关闭 GUI 页面不得中断独立后台守护
        rev_page.on_close()
        rev_page.close()
        rev_page.deleteLater()
        app.processEvents()
        assert get_daemon_status(daemon_dir)["running"] is True
    finally:
        assert stop_daemon(daemon_dir, timeout=6.0) is True
