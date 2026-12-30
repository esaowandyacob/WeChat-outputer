# -*- mode: python ; coding: utf-8 -*-
# PyInstaller 打包配置：单文件 wxwatch 可执行程序（Windows exe / Linux 通用）。
# 构建：pyinstaller --noconfirm wxwatch.spec
# Windows 产物带 UAC 管理员清单（uac_admin），双击自动提权——等价 Linux 的 root 要求。

import os as _os
import sys as _sys
from pathlib import Path as _Path
from PyInstaller.utils.hooks import collect_all as _collect_all

_ROOT = _Path(SPECPATH).resolve()
_datas = []
for _asset in ('wechat_export.png', 'wechat_export.ico'):
    _p = _ROOT / 'assets' / _asset
    if _p.is_file():
        _datas.append((str(_p), 'assets'))
_icons_dir = _ROOT / 'assets' / 'icons'
if _icons_dir.is_dir():
    for _icon_svg in sorted(_icons_dir.glob('*.svg')):
        _datas.append((str(_icon_svg), 'assets/icons'))

_binaries = []
if _os.environ.get('WXWATCH_BUNDLE_SILK_DECODER'):
    _silk = _Path(_os.environ['WXWATCH_BUNDLE_SILK_DECODER']).resolve(strict=True)
    _silk_name = 'silk_v3_decoder.exe' if _sys.platform == 'win32' else 'silk_v3_decoder'
    if not _silk.is_file() or _silk.name != _silk_name:
        raise ValueError(f'WXWATCH_BUNDLE_SILK_DECODER must point to {_silk_name}')
    _binaries.append((str(_silk), 'wxwatch-tools'))
    _datas.append((str(_ROOT / 'packaging' / 'SILK-LICENSES.txt'), 'wxwatch-tools'))

_hiddenimports = [
    'wxwatch',
    'wxwatch.avatar',
    'wxwatch.daemon',
    'wxwatch.dataroot',
    'wxwatch.decryptor',
    'wxwatch.emoji',
    'wxwatch.imagedat',
    'wxwatch.imagekey',
    'wxwatch.keyscan',
    'wxwatch.keyscan_win',
    'wxwatch.mediacollect',
    'wxwatch.parser',
    'wxwatch.recall',
    'wxwatch.sns',
    'wxwatch.updater',
    'wxwatch.voice',
    'wxwatch.watcher',
    'wxwatch.gui',
    'wxwatch.gui.app',
    'wxwatch.gui.backend',
    'wxwatch.gui.logbus',
    'wxwatch.gui.main_window',
    'wxwatch.gui.page_conversations',
    'wxwatch.gui.page_export',
    'wxwatch.gui.page_home',
    'wxwatch.gui.page_live',
    'wxwatch.gui.page_log',
    'wxwatch.gui.page_moments',
    'wxwatch.gui.page_revoked',
    'wxwatch.gui.page_search',
    'wxwatch.gui.page_wizard',
    'wxwatch.gui.privilege',
    'wxwatch.gui.style',
    'wxwatch.gui.widgets',
]
for _pkg in ('sqlcipher3', 'zstandard', 'Crypto', 'watchdog'):
    _pd, _pb, _ph = _collect_all(_pkg)
    _datas += _pd
    _binaries += _pb
    _hiddenimports += _ph

if _sys.platform == 'win32':
    # 兼容旧环境用替换版 sqlite3.dll + libcrypto-3-x64.dll 的构建方式；
    # 使用 sqlcipher3 预编译 wheel 时不需要额外 OpenSSL DLL。
    _pydir = _Path(_sys.executable).parent
    _libcrypto = _pydir / 'libcrypto-3-x64.dll'
    if _libcrypto.is_file():
        _binaries.append((str(_libcrypto), '.'))

_icon_path = _ROOT / 'assets' / 'wechat_export.ico'
_exe_icon = str(_icon_path) if (_sys.platform == 'win32' and _icon_path.is_file()) else None

a = Analysis(
    ['main.py'],
    pathex=[str(_ROOT)],
    binaries=_binaries,
    datas=_datas,
    hiddenimports=_hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=['tkinter', 'PyQt5', 'PyQt6', 'PySide2', 'pytest', 'IPython'],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='wxwatch',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,          # 不用 UPX：杀软误报高、启动还要先解压
    console=False,      # 隐藏启动黑框（GUI 窗口模式；子进程管道仍可正常输出日志）
    uac_admin=True,     # Windows：双击自动请求管理员（读取进程内存必需）
    icon=_exe_icon,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
