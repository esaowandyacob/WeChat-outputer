"""SILK conversion and export tests; no real chats or native tools required."""

from __future__ import annotations

import io
import math
import os
import sqlite3
import struct
import subprocess
import wave
from pathlib import Path
from types import SimpleNamespace

import pytest

from wxwatch import voice

PACKET = b"\x03\x00sil"
SILK = voice.WECHAT_SILK_MAGIC + PACKET
MP3 = b"\xff\xf3" + b"m" * 180


@pytest.mark.parametrize("source", [SILK, voice.SILK_MAGIC + PACKET + b"\xff\xff"])
def test_decoder_input_supports_both_silk_headers(source):
    assert voice._decoder_input(source) == SILK


@pytest.mark.parametrize("payload", [b"", b"\xff\xff", b"\xfe\xff", b"\xff\x7f", b"\x04\x00abc", PACKET + b"x"])
def test_decoder_rejects_malformed_packets(payload):
    assert voice._decoder_input(voice.SILK_MAGIC + payload) is None


def test_transcoder_prefers_lame_and_cleans_temporary_pcm(monkeypatch):
    calls = []
    monkeypatch.setattr(voice, "_decoder_path", lambda: "/test/silk_v3_decoder")
    monkeypatch.setattr(voice, "_tool_path", lambda name: f"/test/{name}")

    def run(args, cwd, cancel):
        calls.append((args, cwd))
        if len(calls) == 1:
            assert args[1:3] == ["in.silk", "out.pcm"]
            assert (cwd / "in.silk").read_bytes() == SILK
            (cwd / "out.pcm").write_bytes(b"\x00\x00" * 480)
        else:
            assert Path(args[0]).name == "lame" and args[-2:] == ["out.pcm", "out.mp3"]
            (cwd / "out.mp3").write_bytes(MP3)
        return True

    monkeypatch.setattr(voice, "_run", run)
    assert voice.VoiceTranscoder().prepare(SILK) == (MP3, "audio/mpeg", ".mp3", True)
    assert len(calls) == 2 and not calls[0][1].exists()


def test_transcoder_falls_back_to_wav_or_original(monkeypatch):
    monkeypatch.setattr(voice, "_decoder_path", lambda: None)
    assert voice.VoiceTranscoder().prepare(SILK) == (SILK, "audio/silk", ".silk", False)
    monkeypatch.setattr(voice, "_decoder_path", lambda: "/test/decoder")
    monkeypatch.setattr(voice, "_tool_path", lambda name: None)

    def run(_args, cwd, _cancel):
        (cwd / "out.pcm").write_bytes(b"\x00\x00" * 480)
        return True

    monkeypatch.setattr(voice, "_run", run)
    wav, mime, ext, playable = voice.VoiceTranscoder().prepare(SILK)
    assert (mime, ext, playable) == ("audio/wav", ".wav", True)
    with wave.open(io.BytesIO(wav), "rb") as decoded:
        assert (decoded.getnchannels(), decoded.getsampwidth(), decoded.getframerate(), decoded.getnframes()) == (1, 2, 24000, 480)


def _create_voice_db(conn):
    conn.executescript("""
        CREATE TABLE VoiceInfo(chat_name_id INTEGER, local_id INTEGER, svr_id INTEGER,
                               create_time INTEGER, voice_data BLOB);
        CREATE TABLE Name2Id(user_name TEXT);
        INSERT INTO Name2Id VALUES ('demo-a'), ('demo-b');
    """)
    conn.executemany("INSERT INTO VoiceInfo VALUES (?, ?, ?, ?, ?)", [
        (1, 12, 9223372036854775804, 1200, SILK),
        (2, 12, 9223372036854775805, 1200, b"other chat"),
        (1, 12, 9223372036854775806, 1300, b"same local id in another time range"),
    ])
    conn.commit()


def test_voiceinfo_server_id_and_chat_scoped_local_id_match():
    with sqlite3.connect(":memory:") as conn:
        _create_voice_db(conn)
        index = voice.VoiceIndex(conn)
        assert index.lookup({"server_id": 9223372036854775804}) == SILK
        assert index.lookup({"talker": "demo-a", "local_id": 12, "timestamp": 1200}) == SILK
        assert index.lookup({"talker": "demo-a", "local_id": 12}) is None
        assert index.lookup({"talker": "unknown", "local_id": 12, "timestamp": 1200}) is None
        assert index.lookup({"talker": "demo-a", "local_id": 12, "server_id": 999}) is None


def test_modern_html_exports_voice_from_db_and_local_file(tmp_path, monkeypatch):
    pytest.importorskip("PySide6")
    from wxwatch.gui.backend import Backend
    from wxwatch.gui.page_export import _export_media_for_messages, write_export_file

    db = tmp_path / "media_0.db"
    with sqlite3.connect(db) as conn:
        _create_voice_db(conn)
    backend = object.__new__(Backend)
    backend.dec = SimpleNamespace(keys={"message/media_0.db": {}}, connect=lambda _rel: sqlite3.connect(db))
    path = tmp_path / "voice.aud"
    path.write_bytes(SILK + PACKET)
    messages = [{"type": "voice", "server_id": 9223372036854775804, "talker": "demo-a"},
                {"type": "voice", "local_id": 13, "talker": "demo-a", "media_files": [str(path)]}]
    monkeypatch.setattr(voice.VoiceTranscoder, "_convert", lambda self, data: MP3)
    out = tmp_path / "mp3"
    mapping, count = _export_media_for_messages(messages, out / "media", "media/", None, None, backend)
    write_export_file(messages, out / "index.html", "html", "语音测试", mapping)
    html = (out / "index.html").read_text(encoding="utf-8")
    assert count == html.count("<audio controls preload='none'") == 2
    assert str(path) not in html
    for rel in mapping.values():
        assert f"src='{rel}'" in html
        assert (out / rel).read_bytes() == MP3

    monkeypatch.setattr(voice.VoiceTranscoder, "_convert", lambda self, data: None)
    out = tmp_path / "fallback"
    mapping, count = _export_media_for_messages(messages, out / "media", "media/", None, None, backend)
    write_export_file(messages, out / "index.html", "html", "语音测试", mapping)
    html = (out / "index.html").read_text(encoding="utf-8")
    assert count == html.count("下载原文件") == 2
    assert "<audio" not in html
    assert {p.read_bytes() for p in (out / "media").glob("*.silk")} == {SILK, SILK + PACKET}


def test_bundled_decoder_discovery(tmp_path, monkeypatch):
    monkeypatch.delenv("WXWATCH_SILK_DECODER", raising=False)
    monkeypatch.setattr(voice.sys, "frozen", True, raising=False)
    monkeypatch.setattr(voice.sys, "_MEIPASS", str(tmp_path), raising=False)
    name = "silk_v3_decoder.exe" if voice.sys.platform == "win32" else "silk_v3_decoder"
    bundled = tmp_path / "wxwatch-tools" / name
    bundled.parent.mkdir()
    bundled.write_bytes(b"fake executable")
    bundled.chmod(0o755)
    assert Path(voice._decoder_path()) == bundled


def test_native_silk_decoder_sound(tmp_path):
    encoder = os.environ.get("WXWATCH_TEST_SILK_ENCODER")
    if not encoder:
        pytest.skip("需要上游 SILK encoder，发布构建会设置 WXWATCH_TEST_SILK_ENCODER")
    samples = [int(8000 * math.sin(2 * math.pi * 440 * i / 24000)) for i in range(24000)]
    (tmp_path / "in.pcm").write_bytes(struct.pack("<24000h", *samples))
    subprocess.run([encoder, "in.pcm", "in.silk", "-tencent", "-quiet"],
                   cwd=tmp_path, check=True, timeout=30, capture_output=True)
    transcoder = voice.VoiceTranscoder()
    transcoder.lame = transcoder.ffmpeg = None
    wav, mime, _, playable = transcoder.prepare((tmp_path / "in.silk").read_bytes())
    assert playable and mime == "audio/wav"
    with wave.open(io.BytesIO(wav), "rb") as decoded:
        assert decoded.getframerate() == 24000 and decoded.getnframes() >= 20000
        assert any(decoded.readframes(decoded.getnframes()))


def test_legacy_html_uses_mp3_for_local_silk(tmp_path: Path, monkeypatch):
    from read_wechat_conversation import Conversation, MessageRecord, build_memory_model, export_html, media_records_from_path

    source = tmp_path / "message.aud"
    source.write_bytes(SILK)
    monkeypatch.setattr(voice.VoiceTranscoder, "_convert", lambda self, data: MP3)
    media = media_records_from_path(1, source)
    assert len(media) == 1 and media[0].mime_type == "audio/mpeg"
    model = build_memory_model(Conversation("demo", "示例会话", "", ""), [
        MessageRecord(1, "1", "2026-12-18 12:00:00", "demo", "示例联系人", 34, "[语音]", media=media)
    ])
    html = export_html(model, tmp_path / "legacy")
    assert '<audio controls preload="none"' in html.read_text(encoding="utf-8")
    assert [p.read_bytes() for p in html.parent.rglob("*.mp3")] == [MP3]
