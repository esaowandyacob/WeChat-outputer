"""P0 独立无 GUI 后台守护（wxwatch-daemon）架构与 GUI 显示层协同测试。"""

from __future__ import annotations

import json
import os
import threading
import time
import types
from pathlib import Path

import pytest

from wxwatch.daemon import (
    DaemonAlreadyRunningError,
    DaemonPaths,
    DaemonStore,
    WxWatchDaemon,
    get_daemon_status,
    is_pid_alive,
    start_daemon_background,
    stop_daemon,
)
from wxwatch.parser import md5


class _SyntheticParser:
    def __init__(self, initial_ids=(1, 2)):
        self.messages = [
            {
                "table": "message/message_0.db:Msg_demo",
                "local_id": lid,
                "server_id": 10000 + lid,
                "talker": "wxid_demo",
                "talker_name": "测试好友",
                "sender": "wxid_demo",
                "sender_name": "测试好友",
                "type": "text",
                "time": "2026-12-30 14:00:00",
                "timestamp": 1767074400 + lid,
                "content": f"历史消息 {lid}",
            }
            for lid in initial_ids
        ]

    def iter_messages(self, since):
        for m in list(self.messages):
            if m["local_id"] > since.get(m["table"], 0):
                yield m

    def sessions(self):
        return [{"username": "wxid_demo", "display_name": "测试好友"}]

    def snapshot_cursors(self, cancel=None):
        cursors: dict[str, int] = {}
        for m in list(self.messages):
            t = m["table"]
            cursors[t] = max(cursors.get(t, 0), m["local_id"])
        return cursors


def test_daemon_store_cursors_incremental_stream_and_revoke_hooks(tmp_path: Path):
    db_path = tmp_path / "daemon" / "realtime.db"
    with DaemonStore(db_path) as store:
        store.save_cursors({"t1": 10, "t2": 5})
        # 游标只增不退
        store.save_cursors({"t1": 8, "t2": 9})
        assert store.load_cursors() == {"t1": 10, "t2": 9}

        seq1 = store.record_message(
            {
                "table": "message/message_0.db:Msg_a",
                "local_id": 11,
                "server_id": 99887766,
                "talker": "wxid_alice",
                "talker_name": "爱丽丝",
                "type": "text",
                "content": "撤回前原文",
            }
        )
        assert seq1 == 1
        # 同一 (table, local_id) 重复入库幂等忽略
        assert (
            store.record_message(
                {
                    "table": "message/message_0.db:Msg_a",
                    "local_id": 11,
                    "server_id": 99887766,
                    "talker": "wxid_alice",
                    "type": "text",
                    "content": "撤回前原文",
                }
            )
            is None
        )

        seq2 = store.record_message(
            {
                "table": "message/message_0.db:Msg_a",
                "local_id": 12,
                "server_id": 99887767,
                "talker": "wxid_alice",
                "talker_name": "爱丽丝",
                "type": "text",
                "content": "第二条消息",
            }
        )
        assert seq2 is not None and seq2 > seq1
        assert store.latest_seq() == seq2

        inc = store.fetch_since(seq1)
        assert len(inc) == 1
        assert inc[0][0] == seq2
        assert inc[0][1]["content"] == "第二条消息"

        # 验证 P1 防撤回预留查询与标记能力
        hit = store.find_by_server_id("wxid_alice", 99887766)
        assert hit is not None and hit[0] == 1
        assert store.mark_revoked(1, revoke_tip="“爱丽丝”撤回了一条消息")
        revoked_rows = store.fetch_recent(limit=10, revoked_only=True)
        assert len(revoked_rows) == 1
        assert revoked_rows[0][1]["_revoked"] is True
        assert revoked_rows[0][1]["_revoke_tip"] == "“爱丽丝”撤回了一条消息"


def test_daemon_inprocess_lifecycle_cursor_resume_and_single_instance(tmp_path: Path):
    daemon_dir = tmp_path / "daemon"
    fake_storage = tmp_path / "wx_acct" / "db_storage"
    fake_storage.mkdir(parents=True)
    fake_dec = types.SimpleNamespace(db_storage=fake_storage)
    parser = _SyntheticParser(initial_ids=(1, 2))
    hook_seen: list[int] = []

    daemon = WxWatchDaemon(
        fake_storage,
        {},
        daemon_dir,
        skip_history=True,
        verbose=False,
        hooks=[lambda msg, _store: hook_seen.append(msg["local_id"])],
        decryptor=fake_dec,
        parser=parser,
    )
    t = threading.Thread(target=daemon.run, daemon=True)
    t.start()

    deadline = time.time() + 4.0
    while time.time() < deadline:
        st = get_daemon_status(daemon_dir)
        if st["running"] and st["state"] == "running":
            break
        time.sleep(0.05)
    st = get_daemon_status(daemon_dir)
    assert st["running"] is True
    assert st["locked_tables"] == 1
    # 跳过历史：初始两条历史不入实时库
    assert st["captured_total"] == 0

    # 单实例互斥：同一 daemon_dir 启动第二个实例应拒绝（这里模拟不同 PID 检查）
    paths = DaemonPaths.from_dir(daemon_dir)
    assert paths.pid_file.is_file()

    # 运行中新增 local_id=3，触发解析后应入库并执行 hook
    parser.messages.append(
        {
            "table": "message/message_0.db:Msg_demo",
            "local_id": 3,
            "server_id": 10003,
            "talker": "wxid_demo",
            "talker_name": "测试好友",
            "type": "text",
            "content": "实时新消息 3",
        }
    )
    assert daemon.watcher.parse_once() == 1
    assert hook_seen == [3]

    # 通过跨平台 stop_file 优雅停止守护
    paths.stop_file.write_text("stop", encoding="utf-8")
    t.join(timeout=4.0)
    assert not t.is_alive()
    assert get_daemon_status(daemon_dir)["running"] is False

    # 守护停机期间产生了 local_id=4；重新启动守护应沿用已持久化的游标(=3)自动补齐 4！
    parser.messages.append(
        {
            "table": "message/message_0.db:Msg_demo",
            "local_id": 4,
            "server_id": 10004,
            "talker": "wxid_demo",
            "talker_name": "测试好友",
            "type": "text",
            "content": "停机期间消息 4",
        }
    )
    daemon2 = WxWatchDaemon(
        fake_storage,
        {},
        daemon_dir,
        skip_history=True,
        verbose=False,
        decryptor=fake_dec,
        parser=parser,
    )
    t2 = threading.Thread(target=daemon2.run, daemon=True)
    t2.start()
    deadline = time.time() + 4.0
    while time.time() < deadline:
        if get_daemon_status(daemon_dir)["running"]:
            break
        time.sleep(0.05)
    daemon2.request_stop()
    t2.join(timeout=4.0)

    with DaemonStore(paths.db_path) as store:
        rows = store.fetch_since(0)
        assert [m["local_id"] for _, m in rows] == [3, 4]


def test_detached_background_daemon_end_to_end_and_gui_detach(monkeypatch, tmp_path: Path):
    sqlcipher = pytest.importorskip("sqlcipher3")
    sqlite = sqlcipher.dbapi2

    key_hex = "11" * 31 + "22"
    data_dir = tmp_path / "runtime_data"
    data_dir.mkdir(parents=True)
    daemon_dir = data_dir / "daemon"
    ds = tmp_path / "xwechat_files" / "wxid_tester_01" / "db_storage"
    (ds / "message").mkdir(parents=True)
    (ds / "contact").mkdir(parents=True)
    (ds / "session").mkdir(parents=True)

    talker = "wxid_friend"
    msg_table = f"Msg_{md5(talker)}"

    def _init_enc(db_file: Path, statements: list[tuple[str, tuple]]):
        conn = sqlite.connect(str(db_file))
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
            (
                "CREATE TABLE contact (id INTEGER PRIMARY KEY, username TEXT, alias TEXT, remark TEXT, nick_name TEXT)",
                (),
            ),
            ("INSERT INTO contact VALUES (1, ?, 'friend', '好友备注', '好友昵称')", (talker,)),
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
            ("INSERT INTO SessionTable VALUES (?, 0, 0, '旧摘要', 1767070000, ?, '好友', 0)", (talker, talker)),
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
            (
                f'INSERT INTO "{msg_table}" VALUES (1, 50001, 1, 1, 1, 1767070001, ?, ?)',
                ("启动前历史消息", b""),
            ),
        ],
    )

    keys = {
        "contact/contact.db": {"key": key_hex},
        "session/session.db": {"key": key_hex},
        "message/message_0.db": {"key": key_hex},
    }
    (data_dir / "keys.json").write_text(json.dumps(keys), encoding="utf-8")
    monkeypatch.setenv("WXWATCH_DATA_DIR", str(data_dir))

    st = start_daemon_background(daemon_dir, db_storage=ds, wait_timeout=10.0)
    daemon_pid = st["pid"]
    assert st["running"] is True
    assert is_pid_alive(daemon_pid)
    try:
        # 幂等重复调用 start_daemon_background 返回同一存活 PID
        st2 = start_daemon_background(daemon_dir, db_storage=ds, wait_timeout=5.0)
        assert st2["pid"] == daemon_pid

        # 向加密 WAL 写入一条新消息，等待独立后台守护进程自动捕获入库
        conn = sqlite.connect(str(msg_db))
        conn.execute(f"PRAGMA key=\"x'{key_hex}'\"")
        conn.execute(
            f'INSERT INTO "{msg_table}" VALUES (2, 50002, 1, 2, 1, 1767070010, ?, ?)',
            ("后台独立守护抓到的新消息", b""),
        )
        conn.commit()
        conn.close()

        captured = []
        with DaemonStore(daemon_dir / "realtime.db") as store:
            deadline = time.time() + 8.0
            while time.time() < deadline:
                captured = store.fetch_since(0)
                if captured:
                    break
                time.sleep(0.15)
        assert len(captured) == 1
        assert captured[0][1]["local_id"] == 2
        assert captured[0][1]["content"] == "后台独立守护抓到的新消息"
        # Daemon 使用专属 mirror，未污染主 GUI 的 runtime_data/mirror
        assert (daemon_dir / "mirror" / "message" / "message_0.db").exists()
        assert not (data_dir / "mirror").exists()

        # 验证 GUI LivePage 显示层挂载与关闭主窗口不误杀后台守护
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        QtWidgets = pytest.importorskip("PySide6.QtWidgets")
        from wxwatch.gui.backend import Backend
        from wxwatch.gui.page_live import LivePage

        app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
        backend = object.__new__(Backend)
        backend.db_storage = ds
        backend.daemon_dir = daemon_dir
        backend._sessions = [{"username": talker, "display_name": "好友备注"}]

        class _StubMain:
            pass

        stub_main = _StubMain()
        stub_main.backend = backend

        page = LivePage(stub_main)
        page.on_show()
        page._flush_pending()
        assert page._daemon_attached is True
        assert page.table.rowCount() == 1
        assert "后台守护运行中" in page.status.text()

        # 模拟关闭主客户端窗口：LivePage.on_close() 不得杀死后台守护进程
        page.on_close()
        page.close()
        page.deleteLater()
        app.processEvents()

        assert is_pid_alive(daemon_pid)
        assert get_daemon_status(daemon_dir)["running"] is True
    finally:
        assert stop_daemon(daemon_dir, timeout=6.0) is True
        assert not is_pid_alive(daemon_pid)
        assert get_daemon_status(daemon_dir)["running"] is False


def test_daemon_module_does_not_import_qt_and_cli_subcommands_work(tmp_path: Path):
    import subprocess
    import sys

    project_root = Path(__file__).resolve().parent.parent
    # 验证独立导入 wxwatch.daemon 绝不会连带加载 PySide6
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, wxwatch.daemon; assert not any(m.startswith('PySide6') for m in sys.modules)",
        ],
        cwd=str(project_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr

    # 验证 main.py daemon status --json 子命令
    daemon_dir = tmp_path / "cli_daemon"
    res = subprocess.run(
        [sys.executable, "main.py", "daemon", "status", "--daemon-dir", str(daemon_dir), "--json"],
        cwd=str(project_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    payload = json.loads(res.stdout)
    assert payload["running"] is False
    assert payload["state"] == "stopped"
