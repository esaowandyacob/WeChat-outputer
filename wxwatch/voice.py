"""Read local voice payloads and prepare audio for portable HTML exports."""

from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import wave
from pathlib import Path
from typing import Callable

from wxwatch.imagedat import _tool_path

SILK_MAGIC = b"#!SILK_V3"
WECHAT_SILK_MAGIC = b"\x02" + SILK_MAGIC
AUDIO_EXTENSIONS = frozenset({".mp3", ".wav", ".ogg"})
MAX_VOICE_BYTES = 16 * 1024 * 1024
_SAMPLE_RATE = 24000


def normalize_audio_bytes(data: bytes) -> tuple[bytes, str, str, bool]:
    # Keep the original Tencent header for fallback downloads.
    if data.startswith((SILK_MAGIC, WECHAT_SILK_MAGIC)):
        return data, "audio/silk", ".silk", False
    if data.startswith(b"RIFF") and data[8:12] == b"WAVE":
        return data, "audio/wav", ".wav", True
    if data.startswith((b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")):
        return data, "audio/mpeg", ".mp3", True
    if data.startswith(b"OggS"):
        return data, "audio/ogg", ".ogg", True
    return data, "application/octet-stream", ".bin", False


def _decoder_input(data: bytes) -> bytes | None:
    """Check SILK framing before handing input to the native decoder."""
    if data.startswith(WECHAT_SILK_MAGIC):
        pos = len(WECHAT_SILK_MAGIC)
    elif data.startswith(SILK_MAGIC):
        pos = len(SILK_MAGIC)
    else:
        return None
    if len(data) > MAX_VOICE_BYTES:
        return None
    start = pos
    packets = 0
    while pos + 2 <= len(data):
        size = int.from_bytes(data[pos:pos + 2], "little", signed=True)
        if size == -1 and pos + 2 == len(data):
            break  # Skype EOF mark; the Tencent framing uses physical EOF.
        packets += 1
        if packets > 30_000 or not 0 <= size <= 1024 * 5 or pos + 2 + size > len(data):
            return None
        pos += 2 + size
    if pos == start or (pos != len(data) and data[pos:] != b"\xff\xff"):
        return None
    return WECHAT_SILK_MAGIC + data[start:pos]


def _decoder_path() -> str | None:
    configured = os.environ.get("WXWATCH_SILK_DECODER")
    if configured:
        return shutil.which(os.path.expanduser(configured))
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        name = "silk_v3_decoder.exe" if sys.platform == "win32" else "silk_v3_decoder"
        bundled = shutil.which(str(Path(sys._MEIPASS) / "wxwatch-tools" / name))
        if bundled:
            return bundled
    return _tool_path("silk_v3_decoder") or _tool_path("silk-v3-decoder")


def _run(argv: list[str], cwd: Path, cancel: Callable[[], bool] | None) -> bool:
    if cancel and cancel():
        return False
    try:
        with subprocess.Popen(
            argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ) as process:
            try:
                deadline = time.monotonic() + 30
                while (remaining := deadline - time.monotonic()) > 0:
                    if cancel and cancel():
                        break
                    try:
                        return process.wait(timeout=min(remaining, 0.2) if cancel else remaining) == 0
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                if process.poll() is None:
                    process.kill()
    except OSError:
        pass
    return False


def _pcm_to_wav(pcm: Path) -> bytes:
    output = io.BytesIO()
    with wave.open(output, "wb") as wav:
        wav.setparams((1, 2, _SAMPLE_RATE, 0, "NONE", "not compressed"))
        wav.writeframes(pcm.read_bytes())
    return output.getvalue()


class VoiceTranscoder:
    def __init__(self, cancel: Callable[[], bool] | None = None):
        self.cancel = cancel
        self.decoder = _decoder_path()
        self.lame = _tool_path("lame") if self.decoder else None
        self.ffmpeg = _tool_path("ffmpeg") if self.decoder else None

    def _convert(self, data: bytes, *, wav_only: bool = False) -> bytes | None:
        if not self.decoder or (source := _decoder_input(data)) is None:
            return None
        try:
            with tempfile.TemporaryDirectory(prefix="wxwatch-voice-") as directory:
                root = Path(directory)
                (root / "in.silk").write_bytes(source)
                pcm = root / "out.pcm"
                # Upstream uses fixed-size path buffers. Pass short relative names
                # in a private working directory, not paths from chat metadata.
                if not _run([str(Path(self.decoder).absolute()), "in.silk", "out.pcm",
                             "-Fs_API", str(_SAMPLE_RATE), "-quiet"], root, self.cancel):
                    return None
                if not pcm.is_file() or pcm.stat().st_size == 0 or pcm.stat().st_size % 2:
                    return None
                if wav_only:
                    return _pcm_to_wav(pcm)
                mp3 = root / "out.mp3"
                encoders = []
                if self.lame:
                    encoders.append([str(Path(self.lame).absolute()), "--silent", "-r",
                                     "-s", "24", "--bitwidth", "16", "--signed", "--little-endian",
                                     "-m", "m", "-b", "48", "out.pcm", "out.mp3"])
                if self.ffmpeg:
                    encoders.append([str(Path(self.ffmpeg).absolute()), "-nostdin", "-v", "error", "-y",
                                     "-f", "s16le", "-ar", str(_SAMPLE_RATE), "-ac", "1",
                                     "-i", "out.pcm", "-c:a", "libmp3lame", "-b:a", "48k", "out.mp3"])
                for cmd in encoders:
                    mp3.unlink(missing_ok=True)
                    if _run(cmd, root, self.cancel) and mp3.is_file():
                        encoded = mp3.read_bytes()
                        if len(encoded) > 128 and normalize_audio_bytes(encoded)[2] == ".mp3":
                            return encoded
                # The decoder is installed but no usable MP3 encoder: HTML can still play WAV.
                return _pcm_to_wav(pcm)
        except OSError:
            return None

    def prepare(self, data: bytes) -> tuple[bytes, str, str, bool]:
        original = normalize_audio_bytes(data)
        if original[2] == ".silk":
            converted = self._convert(data)
            if converted:
                return normalize_audio_bytes(converted)
        return original

    def decode_wav(self, data: bytes) -> bytes | None:
        return self._convert(data, wav_only=True)


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _columns(conn, table: str) -> dict[str, str]:
    return {row[1].casefold().replace("_", ""): _ident(row[1])
            for row in conn.execute(f"PRAGMA table_info({_ident(table)})")}


class VoiceIndex:
    """Query a VoiceInfo shard without loading every voice BLOB into memory."""

    def __init__(self, conn):
        self.conn = conn
        tables = {row[0].casefold(): row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND lower(name) IN ('voiceinfo', 'name2id')"
        )}
        self.table = _ident(tables["voiceinfo"]) if "voiceinfo" in tables else None
        columns = _columns(conn, tables["voiceinfo"]) if self.table else {}
        self.data = columns.get("voicedata") or columns.get("data")
        self.server = columns.get("svrid") or columns.get("serverid") or columns.get("messvrid")
        self.local = columns.get("localid") or columns.get("msglocalid") or columns.get("meslocalid")
        self.time = columns.get("createtime") or columns.get("timestamp")
        self.chat = columns.get("chatnameid") or columns.get("chatid") or columns.get("nameid")
        self.name_table = tables.get("name2id")
        names = _columns(conn, self.name_table) if self.name_table else {}
        self.username = names.get("username") or names.get("chatname") or names.get("name")
        self.name_id = names.get("id") or names.get("nameid") or names.get("chatnameid") or names.get("localid") or "rowid"
        self.chat_ids: dict[str, tuple] = {}

    def lookup(self, msg: dict) -> bytes | None:
        if not self.data:
            return None
        server_id = msg.get("server_id")
        if self.server and server_id not in (None, "", 0, "0"):
            where, params = f"{self.server} = ?", [server_id]
        elif self.local and self.chat and self.username and msg.get("local_id") and msg.get("talker"):
            talker = msg["talker"]
            if talker not in self.chat_ids:
                self.chat_ids[talker] = tuple(row[0] for row in self.conn.execute(
                    f"SELECT {self.name_id} FROM {_ident(self.name_table)} WHERE {self.username} = ?", (talker,)
                ))
            ids = self.chat_ids[talker]
            if not ids:
                return None
            where = f"{self.local} = ? AND {self.chat} IN ({','.join('?' for _ in ids)})"
            params = [msg['local_id'], *ids]
            if self.time and msg.get("timestamp"):
                where += f" AND {self.time} = ?"
                params.append(msg["timestamp"])
        else:
            return None  # Never bind a local_id to a different chat.
        rows = self.conn.execute(
            f"SELECT {self.data} FROM {self.table} WHERE {where} "
            f"AND length({self.data}) BETWEEN 1 AND ? LIMIT 2", (*params, MAX_VOICE_BYTES),
        ).fetchall()
        if len(rows) != 1 or not isinstance(data := rows[0][0], bytes):
            return None
        if len(data) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", data):
            data = bytes.fromhex(data.decode("ascii"))
        return data
