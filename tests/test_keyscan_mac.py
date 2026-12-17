"""macOS 自动内存密钥提取、旧版密钥迁移与现代 GUI 统一入口单元测试。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from wxwatch import keyscan_mac


def _make_encrypted_db(path: Path, key_hex: str) -> Path:
    sqlcipher3 = pytest.importorskip("sqlcipher3")
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlcipher3.connect(str(path))
    try:
        conn.execute("PRAGMA cipher_compatibility = 4")
        conn.execute(f'PRAGMA key = "x\'{key_hex}\'"')
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
        conn.execute("INSERT INTO t VALUES (1, 'hello')")
        conn.commit()
    finally:
        conn.close()
    return path


def test_find_wechat_pids_prioritizes_main_process(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keyscan_mac.sys, "platform", "darwin")
    fake_ps = "\n".join([
        "  200   100 /Applications/WeChat.app/Contents/MacOS/WeChat --helper",
        "  100     1 /Applications/WeChat.app/Contents/MacOS/WeChat",
        "  300     1 /Applications/WeChat.app/Contents/MacOS/WeChatAppEx.app/Contents/MacOS/WeChatAppEx",
    ])
    monkeypatch.setattr(keyscan_mac.subprocess, "check_output", lambda *a, **kw: fake_ps)
    assert keyscan_mac.find_wechat_pids() == [100, 200]
    assert keyscan_mac.find_wechat_pid() == 100


def test_get_sip_status_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keyscan_mac.sys, "platform", "darwin")
    monkeypatch.setattr(
        keyscan_mac.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "System Integrity Protection status: disabled.\n", ""),
    )
    ok, detail = keyscan_mac.get_sip_status()
    assert ok is True and "disabled" in detail

    monkeypatch.setattr(
        keyscan_mac.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "System Integrity Protection status: enabled.\n", ""),
    )
    ok2, _ = keyscan_mac.get_sip_status()
    assert ok2 is False


def test_import_legacy_keys_and_extract_keys_mac_skip_scan_when_covered(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    ds = tmp_path / "db_storage"
    key1 = "11" * 32
    key2 = "22" * 32
    _make_encrypted_db(ds / "message" / "message_0.db", key1)
    _make_encrypted_db(ds / "contact" / "contact.db", key2)

    legacy = tmp_path / "wechat_cccryptor_keys.json"
    legacy.write_text(
        json.dumps({
            "version": 1,
            "tool": "WeChatExport",
            "keys": [
                {"hex": key1, "captured_at": "2026-12-16T00:00:00Z", "validated_databases": ["message_0.db"]},
                {"hex": key2, "captured_at": "2026-12-16T00:00:00Z", "validated_databases": ["contact.db"]},
            ],
        }),
        encoding="utf-8",
    )
    out_file = tmp_path / "keys.json"

    imported = keyscan_mac.import_legacy_keys_mac(ds, out_file, legacy_path=legacy)
    assert set(imported.keys()) == {"message/message_0.db", "contact/contact.db"}
    assert imported["message/message_0.db"]["key"] == key1
    assert imported["contact/contact.db"]["key"] == key2
    assert out_file.is_file()

    # 全部已覆盖时，extract_keys_mac 不应触发提权或内存扫描
    monkeypatch.setattr(keyscan_mac.sys, "platform", "darwin")
    monkeypatch.setattr(
        keyscan_mac,
        "run_privileged_command",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("全覆盖后不应再扫内存")),
    )
    got = keyscan_mac.extract_keys_mac(ds, out_file, legacy_path=legacy, log=lambda _s: None)
    assert set(got.keys()) == {"message/message_0.db", "contact/contact.db"}


def test_extract_keys_mac_incremental_memory_scan_and_sync(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    ds = tmp_path / "db_storage"
    key1 = "aa" * 32
    key2 = "bb" * 32
    db1 = _make_encrypted_db(ds / "message" / "message_0.db", key1)
    db2 = _make_encrypted_db(ds / "head_image" / "head_image.db", key2)

    legacy = tmp_path / "wechat_cccryptor_keys.json"
    legacy.write_text(
        json.dumps({
            "version": 1,
            "tool": "WeChatExport",
            "keys": [{"hex": key1, "captured_at": "2026-12-16T00:00:00Z", "validated_databases": ["message_0.db"]}],
        }),
        encoding="utf-8",
    )
    out_file = tmp_path / "keys.json"
    captured_cmd: list[str] = []

    monkeypatch.setattr(keyscan_mac.sys, "platform", "darwin")
    monkeypatch.setattr(keyscan_mac, "get_sip_status", lambda: (True, "disabled"))
    monkeypatch.setattr(keyscan_mac, "find_wechat_pids", lambda: [4321])
    monkeypatch.setattr(keyscan_mac, "build_db_key_scanner", lambda: tmp_path / "fake_scanner")

    def fake_priv(argv, *, timeout=180.0, on_line=None, prompt=""):
        captured_cmd.extend(argv)
        if on_line:
            on_line("[scan_dbkey_mac] pass 1 完成")
        return 0, f"WXMEM {key2}\n", ""

    monkeypatch.setattr(keyscan_mac, "run_privileged_command", fake_priv)
    logs: list[str] = []
    got = keyscan_mac.extract_keys_mac(ds, out_file, legacy_path=legacy, log=logs.append)

    assert set(got.keys()) == {"message/message_0.db", "head_image/head_image.db"}
    # 只把尚未覆盖的 head_image.db 传给扫描器，不重复扫描已覆盖的 message_0.db
    assert str(db2) in captured_cmd
    assert str(db1) not in captured_cmd
    # 验证已反向同步到 legacy 文件
    synced = json.loads(legacy.read_text(encoding="utf-8"))["keys"]
    assert {item["hex"] for item in synced} == {key1, key2}


def test_extract_keys_mac_blocks_when_sip_enabled_and_no_keys(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    ds = tmp_path / "db_storage"
    _make_encrypted_db(ds / "message" / "message_0.db", "33" * 32)
    monkeypatch.setattr(keyscan_mac.sys, "platform", "darwin")
    monkeypatch.setattr(keyscan_mac, "get_sip_status", lambda: (False, "enabled"))
    with pytest.raises(RuntimeError, match="csrutil disable"):
        keyscan_mac.extract_keys_mac(ds, tmp_path / "keys.json", use_legacy_seed=False, log=lambda _s: None)


def test_mac_scanner_keeps_mach_vm_recursion_depth() -> None:
    source = Path(keyscan_mac.__file__).with_name("scan_dbkey_mac.c").read_text(encoding="utf-8")
    walker = source.split("static void walk_process_regions(", 1)[1].split("static int run_file_mode(", 1)[0]
    assert "address += size;\n        depth = 0;" not in walker
    assert "re-enters the same parent submap" in walker


def test_run_privileged_command_handles_applescript_cancel(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keyscan_mac.os, "geteuid", lambda: 501)
    monkeypatch.setattr(keyscan_mac, "_sudo_cached", lambda: False)
    monkeypatch.setattr(
        keyscan_mac.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, "", "execution error: User canceled. (-128)"),
    )
    with pytest.raises(PermissionError, match="已取消管理员授权"):
        keyscan_mac.run_privileged_command(["/bin/echo", "hi"])


def test_app_main_prefers_modern_pyside6_gui(monkeypatch: pytest.MonkeyPatch) -> None:
    import app as app_mod
    import wxwatch.gui.app as gui_app_mod

    called = {"modern": 0}
    monkeypatch.setattr(gui_app_mod, "run", lambda: called.__setitem__("modern", called["modern"] + 1))
    app_mod.main([])
    assert called["modern"] == 1


def test_main_filters_macos_psn_arg_and_allows_darwin(monkeypatch: pytest.MonkeyPatch) -> None:
    import main as main_mod

    called = {"gui": 0}
    monkeypatch.setattr(main_mod.sys, "platform", "darwin")
    monkeypatch.setattr(main_mod.sys, "frozen", True, raising=False)
    monkeypatch.setattr(main_mod.sys, "argv", ["WeChatExport", "-psn_0_123456"])
    monkeypatch.setattr(main_mod, "cmd_gui", lambda _args: called.__setitem__("gui", called["gui"] + 1))
    main_mod.main()
    assert called["gui"] == 1
