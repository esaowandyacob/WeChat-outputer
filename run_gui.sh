#!/usr/bin/env bash
# 统一 PySide6 图形界面启动脚本（macOS / Linux 通用）。
# - macOS：普通用户直启，提取密钥时自动弹出系统管理员/Touch ID 授权。
# - Linux：自动 sudo 提权，并避开系统 Qt 与 PySide6 的库冲突。
set -e

if [ "$(uname -s)" = "Darwin" ]; then
  cd "$(cd "$(dirname "$0")" && pwd)"
  if [ -x ".venv/bin/python" ]; then
    exec .venv/bin/python main.py gui "$@"
  fi
  exec python3 main.py gui "$@"
fi

cd "$(dirname "$(readlink -f "$0")")"
QT_LIB=$(dirname "$(find .venv -name 'libQt6Core.so.6' | head -1)")
export LD_LIBRARY_PATH="$QT_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
if [ "$(id -u)" -ne 0 ]; then
  # 非 root：自动 sudo 提权（终端里输一次密码），并带上 X11 显示授权
  exec sudo env DISPLAY="${DISPLAY:-:0}" \
       XAUTHORITY="${XAUTHORITY:-$HOME/.Xauthority}" \
       LD_LIBRARY_PATH="$LD_LIBRARY_PATH" \
       .venv/bin/python main.py gui "$@"
fi
# 已是 root（sudo 直启）：补真实用户的 X11 授权
if [ -n "$SUDO_USER" ]; then
  export XAUTHORITY="${XAUTHORITY:-/home/$SUDO_USER/.Xauthority}"
fi
exec .venv/bin/python main.py gui "$@"
