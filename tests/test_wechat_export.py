"""微信导出工具的离线回归测试。"""

from __future__ import annotations

import datetime
import hashlib
import io
import os
import shutil
import sqlite3
import subprocess
import sys
import tkinter as tk
import wave
from pathlib import Path

import pytest

from app import (
    EXPORT_COLORS,
    WeChatExportApp,
    dependency_report,
    install_missing_dependencies,
)
from cccryptor_probe import (
    PROBE_SPEC,
    KeyRecord,
    build_dtrace_program,
    default_key_path,
    ensure_sudo_askpass,
    ensure_sudo_credentials,
    load_key_records,
    mask_key,
    save_key_records,
    sudo_environment,
)
from read_wechat_conversation import (
    Conversation,
    MediaRecord,
    MessageRecord,
    WeChatReader,
    build_memory_model,
    current_wechat_account_key,
    decode_message_content,
    detect_sqlcipher_key_mode,
    discover_message_databases,
    export_html,
    export_model,
    export_sqlite,
    export_text,
    plan_export_concurrency,
    parse_message_row,
    find_sqlcipher_driver,
    local_media_files,
    local_media_path,
    open_database_backend,
    preferred_display_name,
)


# 创建一个浏览器可播放的极小 WAV fixture。
def make_wav() -> bytes:
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as wav_file:
        wav_file.setnchannels(1)
        wav_file.setsampwidth(2)
        wav_file.setframerate(8000)
        wav_file.writeframes(b"\x00\x00" * 16)
    return buffer.getvalue()


# 初始化模拟微信 4.x 目录及明文数据库，供所有导出测试复用。
def make_fixture(tmp_path: Path) -> tuple[WeChatReader, str, bytes]:
    db_root = tmp_path / "xwechat_files" / "wxid_me" / "db_storage"
    message_dir = db_root / "message"
    contact_dir = db_root / "contact"
    session_dir = db_root / "session"
    message_dir.mkdir(parents=True)
    contact_dir.mkdir()
    session_dir.mkdir()
    conversation_id = "wxid_friend"
    table = "Msg_" + hashlib.md5(conversation_id.encode()).hexdigest()
    message_db = message_dir / "message_0.db"
    connection = sqlite3.connect(message_db)
    connection.execute(
        f'CREATE TABLE "{table}" (local_id INTEGER, server_id TEXT, create_time INTEGER, local_type INTEGER, message_content BLOB, real_sender_id INTEGER)'
    )
    connection.executemany(
        f'INSERT INTO "{table}" VALUES (?, ?, ?, ?, ?, ?)',
        [
            (1, "server-1", 1_700_000_000, 1, "你好", 2),
            (2, "server-2", 1_700_000_010, 49, '<appmsg><title>文章标题</title><des>文章说明</des><url>https://example.com/a</url><appname>来源</appname></appmsg>', 3),
            (3, "server-3", 1_700_000_020, 34, "语音", 3),
        ],
    )
    connection.commit()
    connection.close()
    contact_db = contact_dir / "contact.db"
    connection = sqlite3.connect(contact_db)
    connection.execute("CREATE TABLE contact(username TEXT, nick_name TEXT, alias TEXT, remark TEXT)")
    connection.executemany(
        "INSERT INTO contact VALUES (?, ?, ?, ?)",
        [(conversation_id, "好友昵称", "friend_alias", "不应优先"), ("wxid_me", "我的昵称", "me", "")],
    )
    connection.commit()
    connection.close()
    session_db = session_dir / "session.db"
    connection = sqlite3.connect(session_db)
    connection.execute("CREATE TABLE SessionTable(username TEXT, summary TEXT, sort_timestamp INTEGER)")
    connection.execute("INSERT INTO SessionTable VALUES (?, ?, ?)", (conversation_id, "最近摘要", 1_700_000_020))
    connection.commit()
    connection.close()
    media_db = message_dir / "media_0.db"
    voice_data = make_wav()
    connection = sqlite3.connect(media_db)
    connection.execute("CREATE TABLE Name2Id(user_name TEXT)")
    connection.execute("CREATE TABLE VoiceInfo(chat_name_id INTEGER, local_id INTEGER, svr_id TEXT, create_time INTEGER, voice_data BLOB)")
    connection.execute("INSERT INTO Name2Id(rowid, user_name) VALUES (1, ?)", (conversation_id,))
    connection.execute("INSERT INTO VoiceInfo VALUES (1, 3, ?, ?, ?)", ("server-3", 1_700_000_020, voice_data))
    connection.commit()
    connection.close()
    reader = WeChatReader(message_paths=[message_db], key_path=tmp_path / "keys.json")
    return reader, conversation_id, voice_data


# 验证 key 文件原子写入、脱敏显示和 0600 权限。
def test_key_store_is_private(tmp_path: Path) -> None:
    path = tmp_path / "keys.json"
    key = "0123456789abcdef" * 4
    save_key_records([KeyRecord(key, "2026-01-01T00:00:00+00:00", ("message_0.db",))], path)
    assert mask_key(key) == "01234567***89abcdef"
    assert load_key_records(path)[0].hex == key
    if os.name != "nt":
        assert os.stat(path).st_mode & 0o777 == 0o600


# 验证运行时已安装可用的 SQLCipher Python 驱动。
def test_sqlcipher_python_driver_is_available() -> None:
    assert find_sqlcipher_driver() is not None


# 验证 raw key 能通过 HMAC 并打开 SQLCipher 4 加密库。
def test_sqlcipher_raw_key_roundtrip(tmp_path: Path) -> None:
    driver = find_sqlcipher_driver()
    if driver is None:
        pytest.skip("未安装 sqlcipher3")
    key = "11" * 32
    path = tmp_path / "message_0.db"
    connection = driver.connect(str(path))
    connection.execute("PRAGMA cipher_compatibility = 4")
    connection.execute(f'PRAGMA key = "x\'{key}\'"')
    connection.execute('CREATE TABLE "Msg_abc"(local_id INTEGER, message_content TEXT)')
    connection.execute('INSERT INTO "Msg_abc" VALUES (1, "hello")')
    connection.commit()
    connection.close()
    assert detect_sqlcipher_key_mode(path, key) == "raw"
    backend = open_database_backend(path, key)
    try:
        assert backend.validate()
        names = [row["name"] for row in backend.query("SELECT name FROM sqlite_master WHERE type='table'")]
        assert "Msg_abc" in names
    finally:
        backend.close()
    reader = WeChatReader(message_paths=[path], key_path=tmp_path / "keys.json")
    assert reader.validate_key(key) == ("message_0.db",)


# 验证图形密码助手只存在于用户目录，并且不会把密码写进脚本。
def test_sudo_askpass_script_is_private(tmp_path: Path) -> None:
    path = ensure_sudo_askpass(tmp_path)
    text = path.read_text(encoding="utf-8")
    assert path.stat().st_mode & 0o777 == 0o700
    assert "display dialog" in text
    assert "with hidden answer" in text
    assert "password" not in text.lower()
    env = sudo_environment(tmp_path)
    assert env["SUDO_ASKPASS"] == str(path)


# 验证 DTrace 脚本固定输出 32 个字节且包含精确过滤条件。
def test_dtrace_program_is_literal_and_filtered() -> None:
    program = build_dtrace_program()
    description = program.splitlines()[0]
    assert description == PROBE_SPEC
    assert description.count(":") == 3
    assert program.count("%02x") == 32
    assert "arg1 == 0" in program
    assert "arg4 == 32" in program
    assert '"%02x" * 32' not in program


# 验证管理员密码只在 sudo 缓存失效时询问一次。
def test_sudo_credentials_reuse_timestamp(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[list[str]] = []
    cache_ready = {"value": False}

    # 用假的 sudo 记录命令，并在第一次 -v 之后把缓存标记为可用。
    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(list(command))
        if command == ["sudo", "-n", "true"]:
            code = 0 if cache_ready["value"] else 1
            return subprocess.CompletedProcess(command, code, b"", b"" if code == 0 else b"a password is required")
        if command == ["sudo", "-A", "-v"]:
            assert kwargs.get("env", {}).get("SUDO_ASKPASS") == str(tmp_path / "askpass")
            cache_ready["value"] = True
            return subprocess.CompletedProcess(command, 0, b"", b"")
        raise AssertionError(command)

    monkeypatch.setattr("cccryptor_probe.subprocess.run", fake_run)
    monkeypatch.setattr("cccryptor_probe.sudo_environment", lambda directory=None: {"SUDO_ASKPASS": str(tmp_path / "askpass")})
    assert ensure_sudo_credentials() is None
    assert ensure_sudo_credentials() is None
    assert calls == [
        ["sudo", "-n", "true"],
        ["sudo", "-A", "-v"],
        ["sudo", "-n", "true"],
        ["sudo", "-n", "true"],
    ]
    assert calls.count(["sudo", "-A", "-v"]) == 1


# 验证超长的伪路径不会报错，真实媒体按 md5 路径读出。
def test_local_media_path_skips_overlong_names(tmp_path: Path) -> None:
    note = tmp_path / "note.txt"
    note.write_text("hi", encoding="utf-8")
    assert local_media_path({"media_path": "note.txt"}, tmp_path) == note.resolve()
    assert local_media_path({"media_path": "a" * 300}, tmp_path) is None
    assert local_media_path({"message_content": f"<cdnthumburl>{'ab' * 200}</cdnthumburl>"}, tmp_path) is None
    media_md5 = "ab" * 16
    talker = "wxid_friend"
    month = datetime.datetime.fromtimestamp(1_700_000_000).strftime("%Y-%m")
    image = tmp_path / "msg" / "attach" / hashlib.md5(talker.encode()).hexdigest() / month / "Img" / f"{media_md5}.dat"
    image.parent.mkdir(parents=True)
    image.write_bytes(b"\xff\xd8\xff\xd9")
    found = local_media_files(
        {"local_type": 3, "create_time": 1_700_000_000, "packed_info_data": media_md5.encode()},
        tmp_path,
        talker,
    )
    assert found == [image.resolve()]
    media_md5 = "cd" * 16
    month = datetime.datetime.fromtimestamp(1_700_000_000).strftime("%Y-%m")
    video_dir = tmp_path / "msg" / "video" / month
    video_dir.mkdir(parents=True)
    movie = video_dir / f"{media_md5}.mp4"
    thumb = video_dir / f"{media_md5}_thumb.jpg"
    movie.write_bytes(b"mp4")
    thumb.write_bytes(b"jpg")
    videos = local_media_files(
        {"local_type": 43, "create_time": 1_700_000_000, "packed_info_data": media_md5.encode()},
        tmp_path,
        talker,
    )
    assert videos == [movie.resolve()]
    emoji_md5 = "ef" * 16
    emoji = tmp_path / "cache" / "2024-01" / emoji_md5
    emoji.parent.mkdir(parents=True)
    emoji.write_bytes(b"GIF89a")
    emojis = local_media_files(
        {
            "local_type": 47,
            "create_time": 1_700_000_000,
            "message_content": f'<emoji md5="{emoji_md5}"></emoji>',
        },
        tmp_path,
        talker,
    )
    assert emojis == [emoji.resolve()]


# 验证账号自己显示为“我”，对方仍用当前库的 Name2Id，而不是别的库里的同号发送者。
def test_account_owner_is_me_and_peer_uses_local_name2id() -> None:
    contacts = {
        "wxid_eahb9kfz0eaq22": {"nick_name": "夜航星"},
        "wxid_friend": {"nick_name": "BOOK", "remark": "宇文"},
    }
    mine = parse_message_row(
        {"real_sender_id": 3, "local_id": 1, "create_time": 1_700_000_000, "local_type": 1, "message_content": "你好"},
        "wxid_friend",
        contacts=contacts,
        sender_resource={3: "wxid_eahb9kfz0eaq22"},
        self_wxid="wxid_eahb9kfz0eaq22_a9d3",
    )
    peer = parse_message_row(
        {"real_sender_id": 27, "local_id": 2, "create_time": 1_700_000_010, "local_type": 1, "message_content": "在吗"},
        "wxid_friend",
        contacts=contacts,
        sender_resource={27: "wxid_friend"},
        self_wxid="wxid_eahb9kfz0eaq22_a9d3",
    )
    assert mine.sender_name == "我"
    assert peer.sender_name == "BOOK（宇文）"
    # 正文里偶然出现的“名字:”不能把发送者改成别人。
    mistaken = parse_message_row(
        {
            "real_sender_id": 27,
            "local_id": 3,
            "create_time": 1_700_000_020,
            "local_type": 1,
            "message_content": "wxid_other:\n这不是那个人发的",
        },
        "wxid_friend",
        contacts=contacts,
        sender_resource={27: "wxid_friend"},
        self_wxid="wxid_eahb9kfz0eaq22_a9d3",
    )
    assert mistaken.sender_wxid == "wxid_friend"
    assert mistaken.content == "wxid_other:\n这不是那个人发的"


# 验证再次导出 HTML 会换掉目录里上一次的页面和 media。
def test_html_export_overwrites_previous_files(tmp_path: Path) -> None:
    media = tmp_path / "media"
    media.mkdir()
    (media / "old.png").write_bytes(b"old")
    (tmp_path / "index.html").write_text("old", encoding="utf-8")
    conversation = Conversation("wxid_friend", "好友", "", "", "single", "wxid_friend", "好友")
    message = MessageRecord(1, "s1", "2026-01-01 00:00:00", "wxid_friend", "好友", 1, "你好")
    export_html(build_memory_model(conversation, [message]), tmp_path)
    text = (tmp_path / "index.html").read_text(encoding="utf-8")
    assert "你好" in text
    assert not (media / "old.png").exists()


# 验证显示名保留原名，并在有不同备注时追加括号。
def test_display_name_appends_remark() -> None:
    assert preferred_display_name("wxid_a", {"nick_name": "张三", "remark": "同事"}) == "张三（同事）"
    assert preferred_display_name("wxid_a", {"nick_name": "张三", "remark": "张三"}) == "张三"
    assert preferred_display_name("wxid_a", {"nick_name": "张三", "remark": ""}) == "张三"
    assert preferred_display_name(
        "123@chatroom",
        {"nick_name": "项目群", "remark": "工作"},
        {},
    ) == "项目群（工作）"


# 在一个账号目录里放一张只含一条文本的明文消息表。
def _write_account_message(account_dir: Path, conversation_id: str, server_id: str, sent_at: int, text: str) -> None:
    message_dir = account_dir / "db_storage" / "message"
    message_dir.mkdir(parents=True)
    table = "Msg_" + hashlib.md5(conversation_id.encode()).hexdigest()
    connection = sqlite3.connect(message_dir / "message_0.db")
    connection.execute(
        f'CREATE TABLE "{table}" (local_id INTEGER, server_id TEXT, create_time INTEGER, local_type INTEGER, message_content BLOB, real_sender_id INTEGER)'
    )
    connection.execute(
        f'INSERT INTO "{table}" VALUES (1, ?, ?, 1, ?, 1)',
        (server_id, sent_at, text),
    )
    connection.commit()
    connection.close()


# 自动扫描多个微信号时，只读取最近登录的那个号，不把其他号的同群历史拼进来。
def test_reader_keeps_current_account_messages(tmp_path: Path) -> None:
    conversation_id = "44550358316@chatroom"
    files = tmp_path / "xwechat_files"
    current_dir = files / "wxid_current_aa11"
    previous_dir = files / "wxid_previous_bb22"
    _write_account_message(current_dir, conversation_id, "current-only", 1_720_000_000, "当前账号的消息")
    _write_account_message(previous_dir, conversation_id, "previous-only", 1_700_000_000, "其他账号的旧消息")
    home = tmp_path / "home"
    login = home / "Library" / "Containers" / "com.tencent.xinWeChat" / "Data" / "Documents" / "xwechat_files" / "all_users" / "login"
    (login / "wxid_current").mkdir(parents=True)
    (login / "wxid_previous").mkdir(parents=True)
    os.utime(login / "wxid_previous", (1_700_000_000, 1_700_000_000))
    os.utime(login / "wxid_current", (1_720_000_000, 1_720_000_000))
    assert current_wechat_account_key(home) == "wxid_current"
    discovered = discover_message_databases(files, home)
    assert [path.parent.parent.parent.name for path in discovered] == ["wxid_current_aa11"]
    reader = WeChatReader(data_root=files, key_path=tmp_path / "keys.json", home=home)
    model = reader.read_conversation(conversation_id, ["0" * 64], media_mode="serial")
    contents = [item["content"] for item in model["messages"]]
    assert contents == ["当前账号的消息"]
    explicit = WeChatReader(data_root=previous_dir, key_path=tmp_path / "keys.json", home=home)
    previous_model = explicit.read_conversation(conversation_id, ["0" * 64], media_mode="serial")
    assert [item["content"] for item in previous_model["messages"]] == ["其他账号的旧消息"]


# 验证没有联系人库时，会话列表仍能用 Name2Id 显示微信 ID、时间和最新消息。
def test_conversation_list_resolves_name2id_preview(tmp_path: Path) -> None:
    conversation_id = "wxid_friend"
    table = "Msg_" + hashlib.md5(conversation_id.encode()).hexdigest()
    message_dir = tmp_path / "message"
    message_dir.mkdir()
    message_db = message_dir / "message_0.db"
    connection = sqlite3.connect(message_db)
    connection.execute(
        f'CREATE TABLE "{table}" (local_id INTEGER, create_time INTEGER, sort_seq INTEGER, local_type INTEGER, message_content TEXT)'
    )
    connection.execute(f'INSERT INTO "{table}" VALUES (1, 1700000000, 1, 1, ?)', ("第一条",))
    connection.execute(f'INSERT INTO "{table}" VALUES (2, 1700000090, 2, 1, ?)', ("最新一条",))
    connection.execute("CREATE TABLE Name2Id(user_name TEXT)")
    connection.execute("INSERT INTO Name2Id(user_name) VALUES (?)", (conversation_id,))
    connection.commit()
    connection.close()
    reader = WeChatReader(message_paths=[message_db], key_path=tmp_path / "keys.json")
    conversations = reader.list_conversations(["0" * 64])
    assert [item.conversation_id for item in conversations] == [conversation_id]
    assert conversations[0].title == conversation_id
    assert conversations[0].recent_message == "最新一条"
    assert conversations[0].recent_time
    assert reader.names_resolved is False


# 验证读取器发现会话、解析链接卡片和提取 VoiceInfo 音频。
def test_reader_parses_fixture(tmp_path: Path) -> None:
    reader, conversation_id, voice_data = make_fixture(tmp_path)
    conversations = reader.list_conversations(["0" * 64])
    assert len(conversations) == 1
    assert conversations[0].title == "好友昵称（不应优先）"
    model = reader.read_conversation(conversation_id, ["0" * 64])
    assert model["meta"]["message_count"] == 3
    assert model["messages"][1]["link_url"] == "https://example.com/a"
    assert model["media"][0]["data"] == voice_data
    assert model["media"][0]["mime_type"] == "audio/wav"


# 验证 Zstd 压缩正文在依赖存在时可还原，缺少依赖时仍不抛出异常。
def test_zstd_content_decode() -> None:
    zstandard = pytest.importorskip("zstandard")
    compressed = zstandard.ZstdCompressor().compress("压缩正文".encode())
    assert decode_message_content(compressed, 4) == "压缩正文"


# 验证内存模型不在 message 中冗余发送者信息，并正确建立引用用户。
def test_memory_model_shape() -> None:
    conversation = Conversation("wxid_x", "测试会话", "", "", "single", "wxid_x", "测试会话")
    message = MessageRecord(1, "s1", "2026-01-01 00:00:00", "wxid_a", "甲", 1, "正文", "wxid_b", "乙", "引用")
    model = build_memory_model(conversation, [message])
    assert set(model) == {"meta", "users", "messages", "media"}
    assert model["messages"][0]["sender"] == 1
    assert "sender_name" not in model["messages"][0]
    assert model["messages"][0]["quote_sender"] == 2


def test_plan_export_concurrency(monkeypatch: pytest.MonkeyPatch) -> None:
    import read_wechat_conversation as conversation_reader

    monkeypatch.setattr(conversation_reader.os, "cpu_count", lambda: 8)
    assert plan_export_concurrency(1) == (1, 8)
    assert plan_export_concurrency(3) == (3, 2)
    assert plan_export_concurrency(10) == (4, 2)
    monkeypatch.setattr(conversation_reader.os, "cpu_count", lambda: 1)
    assert plan_export_concurrency(5) == (1, 1)
    monkeypatch.setattr(conversation_reader.os, "cpu_count", lambda: None)
    assert plan_export_concurrency(1) == (1, 1)


def _tiny_png() -> bytes:
    import struct
    import zlib

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    raw = b"\x00\xff\x00\x00"
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


# 验证 PDF 带上正文，TXT 仍走原来的纯文本导出。
def test_export_pdf_and_txt(tmp_path: Path) -> None:
    pytest.importorskip("fpdf")
    reader, conversation_id, _voice_data = make_fixture(tmp_path)
    model = reader.read_conversation(conversation_id, ["0" * 64])
    model["media"].append(
        {
            "message_id": model["messages"][0]["local_id"],
            "media_type": "image",
            "mime_type": "image/png",
            "filename": "pic.png",
            "data": _tiny_png(),
        }
    )
    pdf_path = export_model(model, "pdf", tmp_path / "pdf")
    assert pdf_path.name == "chat.pdf"
    assert pdf_path.read_bytes().startswith(b"%PDF")
    text_path = export_model(model, "txt", tmp_path / "txt")
    assert text_path.name == "chat.txt"
    assert "文章标题" in text_path.read_text(encoding="utf-8")
    if shutil.which("pdftotext"):
        extracted = subprocess.run(["pdftotext", str(pdf_path), "-"], capture_output=True, text=True)
        if extracted.returncode == 0:
            assert "文章标题" in extracted.stdout
        assert "2023-11-15 06:13:20" in extracted.stdout


def test_dependency_report_lists_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    import app as app_module

    monkeypatch.setattr(app_module, "missing_python_packages", lambda: ["fpdf2"])
    monkeypatch.setattr(app_module, "ffmpeg_available", lambda: False)
    text, kind = dependency_report()
    assert kind == "idle"
    assert "fpdf2" in text
    assert "ffmpeg" in text
    monkeypatch.setattr(app_module, "missing_python_packages", lambda: [])
    monkeypatch.setattr(app_module, "ffmpeg_available", lambda: True)
    ready_text, ready_kind = dependency_report()
    assert ready_kind == "ok"
    assert ready_text == "依赖已就绪"


def test_install_dependencies_invokes_pip_and_brew(monkeypatch: pytest.MonkeyPatch) -> None:
    import app as app_module

    calls: list[list[str]] = []
    monkeypatch.setattr(app_module, "missing_python_packages", lambda: ["fpdf2"])
    monkeypatch.setattr(app_module, "ffmpeg_available", lambda: False)
    monkeypatch.setattr(app_module, "_find_brew", lambda: "/opt/homebrew/bin/brew")

    def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        if "fpdf2" in cmd:
            monkeypatch.setattr(app_module, "missing_python_packages", lambda: [])
        if cmd[-2:] == ["install", "ffmpeg"]:
            monkeypatch.setattr(app_module, "ffmpeg_available", lambda: True)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(app_module.subprocess, "run", fake_run)
    ok, detail = install_missing_dependencies()
    assert ok, detail
    assert calls[0][0] == sys.executable
    assert "fpdf2" in calls[0]
    assert calls[1] == ["/opt/homebrew/bin/brew", "install", "ffmpeg"]

    monkeypatch.setattr(app_module, "missing_python_packages", lambda: [])
    monkeypatch.setattr(app_module, "ffmpeg_available", lambda: False)
    monkeypatch.setattr(app_module, "_find_brew", lambda: None)
    failed, message = install_missing_dependencies()
    assert not failed
    assert "Homebrew" in message


# 验证 HTML、纯文本和 SQLite 三种导出及 SQLite 外键完整性。
def test_all_exporters_and_media(tmp_path: Path) -> None:
    reader, conversation_id, voice_data = make_fixture(tmp_path)
    model = reader.read_conversation(conversation_id, ["0" * 64])
    html_dir = tmp_path / "html"
    text_dir = tmp_path / "text"
    sqlite_dir = tmp_path / "sqlite"
    html_path = export_html(model, html_dir)
    text_path = export_text(model, text_dir)
    sqlite_path = export_sqlite(model, sqlite_dir)
    html_text = html_path.read_text(encoding="utf-8")
    assert 'data-message-id="1"' in html_text
    assert 'class="link-card"' in html_text
    assert "文章标题" in html_text
    assert "<audio controls" in html_text
    text_output = text_path.read_text(encoding="utf-8")
    assert "[2023-11-15 06:13:20]" in text_output
    assert "文章标题" in text_output
    connection = sqlite3.connect(sqlite_path)
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    row = connection.execute("SELECT data, sha256 FROM media WHERE message_id = 3").fetchone()
    assert row is not None and row[0] == voice_data
    assert row[1] == hashlib.sha256(voice_data).hexdigest()
    connection.close()


# 验证 FlatButton 三种颜色、纵向布局和禁用后颜色恢复。
def test_gui_buttons_create_and_restore() -> None:
    try:
        app = WeChatExportApp(start_hidden=True)
    except tk.TclError as exc:
        pytest.skip(f"当前环境没有图形显示：{exc}")
    try:
        assert list(app.export_buttons) == ["html", "txt", "pdf", "sqlite"]
        assert [button.normal_background for button in app.export_buttons.values()] == [
            EXPORT_COLORS[key][0] for key in ("html", "txt", "pdf", "sqlite")
        ]
        assert app.dependency_button.cget("text") == "一键设置依赖"
        assert not hasattr(app, "media_mode_var")
        assert not hasattr(app, "recent_days_entry")
        assert hasattr(app, "start_time_entry") and hasattr(app, "end_time_entry")
        app.start_time_var.set("2026-01-01")
        app.end_time_var.set("2026-01-31")
        app._clear_time_range()
        assert app.start_time_var.get() == "" and app.end_time_var.get() == ""
        assert "核" in app.concurrency_var.get()
        for key, button in app.export_buttons.items():
            original = button.normal_background
            button.set_enabled(False)
            assert button.cget("bg") == button.disabled_background
            button.set_enabled(True)
            assert button.cget("bg") == original
            assert button.normal_background == EXPORT_COLORS[key][0]
        assert tuple(app.conversation_tree["columns"]) == ("recent_time", "title", "recent_message")
        assert str(app.conversation_tree["selectmode"]) == "extended"
        app._conversations_loaded(
            [
                Conversation("wxid_a", "甲", "t1", "m1"),
                Conversation("wxid_b", "乙", "t2", "m2"),
            ],
            None,
        )
        app._select_all_conversations()
        assert [item.conversation_id for item in app._selected_conversations()] == ["wxid_a", "wxid_b"]
        app._clear_conversation_selection()
        assert app._selected_conversations() == []
        dialog = app._show_copyable_dialog("采集失败", "Overspecified probe description")
        assert dialog.title() == "采集失败"
        assert "Overspecified probe description" in dialog.result_text.get("1.0", "end")
        dialog.copy_button.invoke()
        assert app.clipboard_get() == "Overspecified probe description"
    finally:
        app.destroy()


# 验证密钥文件路径按平台落到各自的用户数据目录。
def test_default_key_path_is_platform_specific(tmp_path: Path) -> None:
    mac = default_key_path(tmp_path, platform="darwin")
    win = default_key_path(tmp_path, platform="win32")
    linux = default_key_path(tmp_path, platform="linux")
    assert mac == tmp_path / "Library" / "Application Support" / "WeChatExport" / "wechat_cccryptor_keys.json"
    assert win == tmp_path / "AppData" / "Roaming" / "WeChatExport" / "wechat_cccryptor_keys.json"
    assert linux == tmp_path / ".config" / "WeChatExport" / "wechat_cccryptor_keys.json"


# 验证媒体模型可以独立承载音频二进制。
def test_media_record_model() -> None:
    data = make_wav()
    model = build_memory_model(
        {"conversation_id": "wxid_x", "title": "x"},
        [MessageRecord(1, "", "", "wxid_x", "x", 34, "[语音通话]", media=[MediaRecord(1, "voice", "audio/wav", "voice.wav", data, playable=True)])],
    )
    assert model["media"][0]["byte_size"] == len(data)
    assert model["media"][0]["data"] == data


# 验证 macOS 主动内存扫描器（C 实现 --file 离线模式）可同时识别掩码、明文与 salt 邻域密钥。
def test_macos_memory_scanner_file_mode(tmp_path: Path) -> None:
    if sys.platform != "darwin":
        pytest.skip("scan_dbkey_mac 仅在 macOS 上编译运行")
    driver = find_sqlcipher_driver()
    if driver is None:
        pytest.skip("未安装 sqlcipher3")
    from cccryptor_probe import MEM_KEY_LINE_RE, build_db_key_scanner
    from wxwatch.keyscan import mask_cipher_blob

    key_masked = "12" * 16 + "34" * 16
    key_plain = "56" * 16 + "78" * 16
    key_neighbor = "9a" * 16 + "bc" * 16

    def make_db(name: str, key_hex: str) -> tuple[Path, bytes]:
        db = tmp_path / name
        conn = driver.connect(str(db))
        conn.execute("PRAGMA cipher_compatibility = 4")
        conn.execute(f'PRAGMA key = "x\'{key_hex}\'"')
        conn.execute('CREATE TABLE t(id INTEGER)')
        conn.execute('INSERT INTO t VALUES (1)')
        conn.commit()
        conn.close()
        return db, db.read_bytes()[:16]

    db1, salt1 = make_db("message_0.db", key_masked)
    db2, salt2 = make_db("contact.db", key_plain)
    db3, salt3 = make_db("session.db", key_neighbor)

    # 模拟进程内存：1) 非零相位掩码记录  2) 明文 x'...'  3) salt 邻域 8 字节对齐 raw key
    dump = bytearray(b"\x00" * 64)
    dump += mask_cipher_blob(f"x'{key_masked}{salt1.hex()}'".encode(), phase=13)
    dump += b"\x00" * 64
    dump += f"x'{key_plain}{salt2.hex()}'".encode()
    dump += b"\x00" * 64
    # 对齐到 8 字节后放 raw key 与 salt（模拟 SQLCipher 内存结构体邻域）
    while len(dump) % 8 != 0:
        dump.append(0)
    dump += bytes.fromhex(key_neighbor)
    dump += b"\x00" * 40
    dump += salt3
    dump += b"\x00" * 64
    dump_path = tmp_path / "mem.bin"
    dump_path.write_bytes(bytes(dump))

    scanner = build_db_key_scanner(binary=tmp_path / "scan_dbkey_mac")
    completed = subprocess.run(
        [str(scanner), "--file", str(dump_path), str(db1), str(db2), str(db3)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    found = {
        match.group(1).lower()
        for line in completed.stdout.splitlines()
        if (match := MEM_KEY_LINE_RE.fullmatch(line.strip()))
    }
    assert found == {key_masked, key_plain, key_neighbor}


# 验证 capture_keys 优先主动内存扫描：全覆盖时跳过 DTrace，部分覆盖时只差量回落 DTrace 并提前结束。
def test_capture_keys_memory_first_and_dtrace_fallback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import cccryptor_probe as probe

    db1 = tmp_path / "message_0.db"
    db2 = tmp_path / "contact.db"
    db1.write_bytes(b"db1")
    db2.write_bytes(b"db2")
    key1 = "aa" * 32
    key2 = "bb" * 32
    key_path = tmp_path / "keys.json"

    monkeypatch.setattr(probe.sys, "platform", "darwin")

    # 场景 1：内存扫描已覆盖全部目标库 -> 不调用 DTrace。
    dtrace_called = {"count": 0}

    def fake_mem_full(pid, validator, **kwargs):
        r1 = probe.save_validated_key(key1, ("message_0.db",), kwargs["key_path"])
        r2 = probe.save_validated_key(key2, ("contact.db",), kwargs["key_path"])
        return probe.CaptureResult((key1, key2), (r1, r2), 0.2, 0)

    def fake_dtrace_fail(*args, **kwargs):
        dtrace_called["count"] += 1
        raise AssertionError("全覆盖后不应再启动 DTrace")

    monkeypatch.setattr(probe, "scan_memory_keys_macos", fake_mem_full)
    monkeypatch.setattr(probe, "_capture_keys_dtrace", fake_dtrace_fail)
    result = probe.capture_keys(
        1234,
        lambda k: (),  # fake_mem_full 直接返回结果
        key_path=key_path,
        target_databases=(db1, db2),
    )
    assert result.error is None
    assert dtrace_called["count"] == 0
    assert {r.hex for r in result.validated_keys} == {key1, key2}
    assert "2/2" in result.report

    # 场景 2：内存扫描仅覆盖 message_0.db -> 回落 DTrace，且透传 required_databases / initial_covered。
    key_path_2 = tmp_path / "keys2.json"
    dtrace_kwargs: dict[str, object] = {}

    def fake_mem_partial(pid, validator, **kwargs):
        r1 = probe.save_validated_key(key1, ("message_0.db",), kwargs["key_path"])
        return probe.CaptureResult((key1,), (r1,), 0.2, 0)

    def fake_dtrace_partial(pid, validator, **kwargs):
        dtrace_kwargs.update(kwargs)
        r2 = probe.save_validated_key(key2, ("contact.db",), kwargs["key_path"])
        return probe.CaptureResult((key2,), (r2,), 0.5, 0)

    monkeypatch.setattr(probe, "scan_memory_keys_macos", fake_mem_partial)
    monkeypatch.setattr(probe, "_capture_keys_dtrace", fake_dtrace_partial)
    result2 = probe.capture_keys(
        1234,
        lambda k: (),
        key_path=key_path_2,
        target_databases=(db1, db2),
    )
    assert result2.error is None
    assert dtrace_kwargs.get("required_databases") == {"message_0.db", "contact.db"}
    assert "message_0.db" in set(dtrace_kwargs.get("initial_covered") or ())
    assert {r.hex for r in result2.validated_keys} == {key1, key2}
    assert "2/2" in result2.report


# 验证时间段解析与过滤：支持留空、起止日期、不存在日期自动跳过与无消息时间段跳过。
def test_time_range_parsing_and_filtering(tmp_path: Path) -> None:
    from read_wechat_conversation import ReaderError, parse_time_range

    assert parse_time_range("", "") == (None, None)
    assert parse_time_range(None, None) == (None, None)

    # 不存在的日期自动跳过：2026-02-30..2026-02-31 形成空区间，2026-04-31..2026-05-02 从 5 月 1 日开始。
    s_empty, e_empty = parse_time_range("2026-02-30", "2026-02-31")
    assert s_empty is not None and e_empty is not None and s_empty > e_empty
    s_skip, e_skip = parse_time_range("2026-04-31", "2026-05-02")
    assert s_skip == datetime.datetime(2026, 5, 1, 0, 0, 0).timestamp()
    assert e_skip == datetime.datetime(2026, 5, 2, 23, 59, 59, 999999).timestamp()

    # 结束落在不存在的日期时收窄到当月最后一天。
    s_feb, e_feb = parse_time_range("2026-02-28", "2026-02-30")
    assert s_feb == datetime.datetime(2026, 2, 28, 0, 0, 0).timestamp()
    assert e_feb == datetime.datetime(2026, 2, 28, 23, 59, 59, 999999).timestamp()

    # 支持只填一端与 YYYY-MM。
    s_only, e_none = parse_time_range("2026-03", "")
    assert s_only == datetime.datetime(2026, 3, 1, 0, 0, 0).timestamp()
    assert e_none is None

    # 开始晚于结束或格式错误应报 ReaderError。
    with pytest.raises(ReaderError):
        parse_time_range("2026-05-10", "2026-05-01")
    with pytest.raises(ReaderError):
        parse_time_range("not-a-date", "")

    # 在真实临时库上按时间段过滤消息。
    talker = "wxid_range"
    table = "Msg_" + hashlib.md5(talker.encode()).hexdigest()
    db = tmp_path / "message_0.db"
    t1 = int(datetime.datetime(2026, 1, 15, 10, 0, 0).timestamp())
    t2 = int(datetime.datetime(2026, 2, 28, 12, 0, 0).timestamp())
    t3 = int(datetime.datetime(2026, 5, 1, 9, 0, 0).timestamp())
    with sqlite3.connect(db) as conn:
        conn.execute(f'CREATE TABLE "{table}" (local_id INTEGER, create_time INTEGER, local_type INTEGER, message_content TEXT)')
        conn.executemany(
            f'INSERT INTO "{table}" VALUES (?, ?, 1, ?)',
            [(1, t1, "一月消息"), (2, t2, "二月底消息"), (3, t3, "五月消息")],
        )
    reader = WeChatReader(message_paths=[db], key_path=tmp_path / "keys.json")
    all_model = reader.read_conversation(talker, ["0" * 64], start_time="", end_time="", media_mode="serial")
    assert [m["content"] for m in all_model["messages"]] == ["一月消息", "二月底消息", "五月消息"]

    mid_model = reader.read_conversation(talker, ["0" * 64], start_time="2026-02-01", end_time="2026-02-30", media_mode="serial")
    assert [m["content"] for m in mid_model["messages"]] == ["二月底消息"]

    skip_nonexistent = reader.read_conversation(talker, ["0" * 64], start_time="2026-04-31", end_time="2026-05-02", media_mode="serial")
    assert [m["content"] for m in skip_nonexistent["messages"]] == ["五月消息"]

    empty_nonexistent = reader.read_conversation(talker, ["0" * 64], start_time="2026-02-30", end_time="2026-02-31", media_mode="serial")
    assert empty_nonexistent["messages"] == []

    empty_future = reader.read_conversation(talker, ["0" * 64], start_time="2099-01-01", end_time="2099-12-31", media_mode="serial")
    assert empty_future["messages"] == []
