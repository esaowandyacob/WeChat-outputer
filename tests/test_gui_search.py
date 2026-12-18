from __future__ import annotations

import sqlite3
from pathlib import Path

from wxwatch.gui.backend import Backend


class _Parser:
    def _resolve_msg_tables(self):
        return [("message/message_0.db", "Msg_demo", "demo")]

    def name2id(self, rel, conn):
        return {}

    def _normalize(self, rel, table, talker, row, n2i):
        return {
            "local_id": row[0],
            "server_id": row[1],
            "local_type": row[2],
            "sort_seq": row[3],
            "sender": "demo",
            "sender_name": "示例联系人",
            "talker": talker,
            "talker_name": "示例会话",
            "timestamp": row[5],
            "time": "2026-12-18 12:00:00",
            "type": "text" if row[2] == 1 else ("emoji" if row[2] == 47 else "image"),
            "content": row[6],
        }


def _backend(tmp_path: Path) -> Backend:
    db = tmp_path / "message.db"
    conn = sqlite3.connect(db)
    conn.execute("""
        CREATE TABLE Msg_demo(
            local_id INTEGER, server_id TEXT, local_type INTEGER,
            sort_seq INTEGER, real_sender_id INTEGER, create_time INTEGER,
            message_content TEXT, packed_info_data BLOB
        )
    """)
    conn.executemany("INSERT INTO Msg_demo VALUES (?, ?, ?, ?, ?, ?, ?, ?)", [
        (1, "s1", 1, 1, 0, 100, "项目进度已更新", b""),
        (2, "s2", 1, 2, 0, 200, "午饭时间", b""),
        (3, "s3", 3, 3, 0, 300, "一张图片", b""),
        (4, "s4", 47, 4, 0, 400, "一个表情", b""),
    ])
    conn.commit()
    conn.close()

    backend = object.__new__(Backend)
    backend.parser = _Parser()
    backend.dec = type("Dec", (), {"connect": lambda self, rel: sqlite3.connect(db)})()
    return backend


def test_search_reads_encrypted_shards_without_messages_jsonl(tmp_path: Path):
    backend = _backend(tmp_path)
    rows = list(backend.search("进度"))
    assert len(rows) == 1
    assert rows[0]["content"] == "项目进度已更新"


def test_search_supports_browse_talker_and_type_filter(tmp_path: Path):
    backend = _backend(tmp_path)
    rows = list(backend.search("", talker="demo", type_filter="text", limit=1))
    assert len(rows) == 1
    assert rows[0]["content"] == "午饭时间"


def test_search_matches_emoji_filter(tmp_path: Path):
    backend = _backend(tmp_path)
    rows = list(backend.search("", type_filter="emoji"))
    assert len(rows) == 1 and rows[0]["content"] == "一个表情"


def test_search_cancels_and_reports_progress(tmp_path: Path):
    backend = _backend(tmp_path)
    progress = []
    cancelled = []
    rows = list(backend.search("", progress=progress.append, cancel=lambda: cancelled.append(True) or True))
    assert rows == []
    assert cancelled
