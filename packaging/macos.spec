# -*- mode: python ; coding: utf-8 -*-
# macOS 双击包（统一现代 PySide6 界面，与 Windows / Linux 功能完全对齐）。
# 在项目根目录执行：
#   pyinstaller --noconfirm packaging/macos.spec

import os
import runpy
import shutil
import subprocess
import tempfile
from pathlib import Path

from PyInstaller.utils.hooks import collect_all

ROOT = Path(SPECPATH).resolve().parent
datas = [
    (str(ROOT / "assets"), "assets"),
    (str(ROOT / "wxwatch" / "scan_dbkey_mac.c"), "wxwatch"),
    (str(ROOT / "wxwatch" / "scan_imgkey_mac.c"), "wxwatch"),
]
binaries = []
if os.environ.get("WXWATCH_BUNDLE_SILK_DECODER"):
    _silk = Path(os.environ["WXWATCH_BUNDLE_SILK_DECODER"]).resolve(strict=True)
    if not _silk.is_file() or _silk.name != "silk_v3_decoder":
        raise ValueError("WXWATCH_BUNDLE_SILK_DECODER must point to silk_v3_decoder")
    binaries.append((str(_silk), "wxwatch-tools"))
    datas.append((str(ROOT / "packaging" / "SILK-LICENSES.txt"), "wxwatch-tools"))

# 构建机有 clang 时顺带预编译内存扫描器打入 .app，目标机免装 Xcode Command Line Tools。
_clang = shutil.which("clang")
if _clang:
    _build_dir = Path(tempfile.gettempdir()) / "wxwatch_mac_spec_bin"
    _build_dir.mkdir(parents=True, exist_ok=True)
    for _src_name, _bin_name in (("scan_dbkey_mac.c", "scan_dbkey_mac"),):
        _src = ROOT / "wxwatch" / _src_name
        _out = _build_dir / _bin_name
        if _src.is_file():
            _res = subprocess.run([_clang, "-O2", "-o", str(_out), str(_src)], check=False)
            if _res.returncode == 0 and _out.is_file():
                binaries.append((str(_out), "wxwatch"))

hiddenimports = [
    "wxwatch",
    "wxwatch.avatar",
    "wxwatch.daemon",
    "wxwatch.dataroot",
    "wxwatch.decryptor",
    "wxwatch.emoji",
    "wxwatch.imagedat",
    "wxwatch.imagekey",
    "wxwatch.keyscan",
    "wxwatch.keyscan_mac",
    "wxwatch.keyscan_win",
    "wxwatch.mediacollect",
    "wxwatch.parser",
    "wxwatch.recall",
    "wxwatch.sns",
    "wxwatch.updater",
    "wxwatch.voice",
    "wxwatch.watcher",
    "wxwatch.gui",
    "wxwatch.gui.app",
    "wxwatch.gui.backend",
    "wxwatch.gui.logbus",
    "wxwatch.gui.main_window",
    "wxwatch.gui.page_conversations",
    "wxwatch.gui.page_export",
    "wxwatch.gui.page_home",
    "wxwatch.gui.page_live",
    "wxwatch.gui.page_log",
    "wxwatch.gui.page_moments",
    "wxwatch.gui.page_revoked",
    "wxwatch.gui.page_search",
    "wxwatch.gui.page_wizard",
    "wxwatch.gui.privilege",
    "wxwatch.gui.style",
    "wxwatch.gui.widgets",
    "cccryptor_probe",
    "read_wechat_conversation",
]
for package in ("sqlcipher3", "zstandard", "Crypto", "PIL", "watchdog"):
    package_datas, package_binaries, package_hidden = collect_all(package)
    datas += package_datas
    binaries += package_binaries
    hiddenimports += package_hidden

a = Analysis(
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "PyQt5", "PyQt6", "PySide2", "tkinter",
        "PySide6.QtWebEngine", "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets",
        "PySide6.Qt3DCore", "PySide6.Qt3DRender", "PySide6.Qt3DInput", "PySide6.Qt3DLogic",
        "PySide6.QtQuick", "PySide6.QtQml", "PySide6.QtCharts", "PySide6.QtMultimedia",
        "PySide6.QtPdf", "PySide6.QtBluetooth", "PySide6.QtNfc", "PySide6.QtSensors",
        "PySide6.QtSerialPort", "PySide6.QtSql", "PySide6.QtTest", "PySide6.QtDesigner",
    ],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="WeChatExport",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ROOT / "assets" / "wechat_export.icns"),
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="WeChatExport",
)
app = BUNDLE(
    coll,
    name="WeChatExport.app",
    icon=str(ROOT / "assets" / "wechat_export.icns"),
    bundle_identifier="local.wechatexport.macos",
    info_plist={
        "CFBundleName": "WeChatExport",
        "CFBundleDisplayName": "wxwatch 微信聊天记录工具",
        "CFBundleShortVersionString": runpy.run_path(str(ROOT / "wxwatch" / "__init__.py"))["__version__"],
        "NSHighResolutionCapable": True,
        "LSMinimumSystemVersion": "12.0",
    },
)
