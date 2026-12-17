"""GUI 样式：现代精致浅色主题（深墨侧边栏 + 微信绿主色 + 矢量勾选/下拉箭头 + 零截断布局）。"""

from __future__ import annotations

import sys
from pathlib import Path

ACCENT = "#07C160"
ACCENT_DARK = "#06AD56"
ACCENT_PRESSED = "#05964B"
ACCENT_SOFT = "#EBF9F1"
BG = "#F3F5F8"
CARD = "#FFFFFF"
TEXT = "#161B22"
SUBTEXT = "#64748B"
MUTED_LIGHT = "#94A3B8"
BORDER = "#E2E8F0"
DANGER = "#EF4444"
DANGER_DARK = "#DC2626"
WARN = "#D97706"


def assets_dir() -> Path:
    """定位 assets 目录（兼容源码运行与 PyInstaller _MEIPASS 打包）。"""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent.parent))
    return base / "assets"


def icon_path(name: str) -> Path:
    """返回 assets/icons/<name> 路径。"""
    return assets_dir() / "icons" / name


def _qss_url(path: Path) -> str:
    return path.resolve().as_posix()


def build_stylesheet() -> str:
    check_url = _qss_url(icon_path("check.svg"))
    chevron_url = _qss_url(icon_path("chevron_down.svg"))
    check_rule = f'image: url("{check_url}");' if icon_path("check.svg").is_file() else ""
    chevron_rule = f'image: url("{chevron_url}");' if icon_path("chevron_down.svg").is_file() else ""
    if sys.platform == "darwin":
        font_stack = (
            '"PingFang SC", "SF Pro Text", "Helvetica Neue", '
            '"Hiragino Sans GB", "Apple Color Emoji", sans-serif'
        )
    else:
        font_stack = (
            '"Microsoft YaHei UI", "PingFang SC", "Noto Sans CJK SC", '
            '"Segoe UI", "Segoe UI Emoji", "Apple Color Emoji", sans-serif'
        )
    return f"""
* {{
  font-family: {font_stack};
}}
QMainWindow, QWidget {{
  background: {BG};
  color: {TEXT};
  font-size: 13px;
}}

/* ---------- 左侧深墨导航栏 ---------- */
#sidebar {{
  background: #14181F;
  border-right: 1px solid #0D1015;
}}
#brandBox {{
  background: transparent;
}}
#brandLogo {{
  background: {ACCENT};
  color: #FFFFFF;
  border-radius: 10px;
  font-size: 15px;
  font-weight: 700;
}}
#brandTitle {{
  color: #F8FAFC;
  font-size: 15px;
  font-weight: 700;
  background: transparent;
}}
#brandVer {{
  color: #6EE7B7;
  background: rgba(7, 193, 96, 0.16);
  border: 1px solid rgba(7, 193, 96, 0.32);
  border-radius: 8px;
  padding: 1px 7px;
  font-size: 10px;
  font-weight: 600;
}}
#brandSub {{
  color: #8B95A5;
  font-size: 11px;
  background: transparent;
}}
#sideDivider {{
  background: #232934;
  border: none;
}}
#sideFooter {{
  color: #64748B;
  font-size: 11px;
  background: transparent;
}}
QPushButton#sideUpdateBtn {{
  background: #1E242E;
  color: #CBD5E1;
  border: 1px solid #2A3240;
  border-radius: 8px;
  padding: 6px 12px;
  font-size: 12px;
  font-weight: 500;
  min-height: 18px;
  text-align: center;
}}
QPushButton#sideUpdateBtn:hover {{
  background: #27303D;
  color: #FFFFFF;
  border: 1px solid #3B4759;
}}
QPushButton#sideUpdateBtn[hasUpdate="true"] {{
  background: rgba(7, 193, 96, 0.18);
  color: #6EE7B7;
  border: 1px solid rgba(7, 193, 96, 0.45);
  font-weight: 600;
}}
QPushButton#sideUpdateBtn[hasUpdate="true"]:hover {{
  background: rgba(7, 193, 96, 0.28);
  color: #FFFFFF;
}}
#navList {{
  background: transparent;
  border: none;
  outline: 0;
  padding: 6px 10px;
}}
#navList::item {{
  color: #94A3B8;
  padding: 10px 12px;
  margin: 2px 0;
  border-radius: 9px;
  border-left: 3px solid transparent;
  font-size: 13px;
  font-weight: 500;
}}
#navList::item:hover {{
  color: #F1F5F9;
  background: #1E242E;
}}
#navList::item:selected {{
  color: #FFFFFF;
  background: #232A35;
  border-left: 3px solid {ACCENT};
  font-weight: 600;
}}

/* ---------- 顶栏 ---------- */
#header {{
  background: {CARD};
  border-bottom: 1px solid {BORDER};
}}
#headerTitle {{
  font-size: 17px;
  font-weight: 700;
  color: {TEXT};
  background: transparent;
}}
#headerStatus {{
  background: {ACCENT_SOFT};
  color: {ACCENT_DARK};
  border: 1px solid #BFEFD3;
  border-radius: 14px;
  padding: 0 12px;
  min-height: 26px;
  max-height: 26px;
  font-size: 12px;
  font-weight: 600;
}}
#headerStatus[ready="false"] {{
  background: #FEF2F2;
  color: #DC2626;
  border: 1px solid #FECACA;
}}
QPushButton#updatePill {{
  background: #FFFBEB;
  color: #B45309;
  border: 1px solid #FDE68A;
  border-radius: 14px;
  padding: 0 12px;
  min-height: 26px;
  max-height: 26px;
  font-size: 12px;
  font-weight: 600;
}}
QPushButton#updatePill:hover {{
  background: #FEF3C7;
  border: 1px solid #FCD34D;
  color: #92400E;
}}

/* ---------- 表单控件 ---------- */
QLineEdit, QComboBox, QDateEdit {{
  background: {CARD};
  border: 1px solid #D4DCE6;
  border-radius: 8px;
  padding: 5px 10px;
  min-height: 22px;
  selection-background-color: {ACCENT};
  selection-color: white;
}}
QComboBox, QDateEdit {{
  padding-right: 26px;
}}
QLineEdit:hover, QComboBox:hover, QDateEdit:hover {{
  border: 1px solid #B6C2D1;
}}
QLineEdit:focus, QComboBox:focus, QDateEdit:focus {{
  border: 1.5px solid {ACCENT};
}}
QLineEdit:disabled, QComboBox:disabled, QDateEdit:disabled {{
  background: #F1F5F9;
  color: {MUTED_LIGHT};
  border: 1px solid {BORDER};
}}
QComboBox::drop-down, QDateEdit::drop-down {{
  subcontrol-origin: padding;
  subcontrol-position: top right;
  width: 24px;
  border: none;
  background: transparent;
}}
QComboBox::down-arrow, QDateEdit::down-arrow {{
  {chevron_rule}
  width: 14px;
  height: 14px;
}}
QComboBox QAbstractItemView {{
  background: {CARD};
  border: 1px solid {BORDER};
  border-radius: 8px;
  padding: 4px;
  outline: 0;
  selection-background-color: {ACCENT_SOFT};
  selection-color: {TEXT};
}}

/* ---------- 按钮 ---------- */
QPushButton {{
  background: {ACCENT};
  color: #FFFFFF;
  border: none;
  border-radius: 8px;
  padding: 6px 15px;
  font-weight: 600;
  min-height: 22px;
}}
QPushButton:hover {{
  background: {ACCENT_DARK};
}}
QPushButton:pressed {{
  background: {ACCENT_PRESSED};
}}
QPushButton:disabled {{
  background: #CBD5E1;
  color: #F8FAFC;
}}
QPushButton[secondary="true"] {{
  background: {CARD};
  color: {TEXT};
  border: 1px solid #D4DCE6;
  font-weight: 500;
}}
QPushButton[secondary="true"]:hover {{
  background: #F8FAFC;
  border: 1px solid #B6C2D1;
}}
QPushButton[secondary="true"]:pressed {{
  background: #EEF2F6;
}}
QPushButton[chip="true"] {{
  background: #F4F7FA;
  color: #475569;
  border: 1px solid {BORDER};
  border-radius: 13px;
  padding: 3px 11px;
  font-size: 12px;
  font-weight: 500;
  min-height: 18px;
}}
QPushButton[chip="true"]:hover {{
  background: {ACCENT_SOFT};
  color: {ACCENT_DARK};
  border: 1px solid #B5ECC9;
}}
QPushButton[danger="true"] {{
  background: {DANGER};
  color: #FFFFFF;
  border: none;
}}
QPushButton[danger="true"]:hover {{
  background: {DANGER_DARK};
}}

/* ---------- 表格与列表 ---------- */
QTableWidget, QListWidget, QTableView {{
  background: {CARD};
  border: 1px solid {BORDER};
  border-radius: 10px;
  gridline-color: #F1F5F9;
  selection-background-color: {ACCENT_SOFT};
  selection-color: {TEXT};
  alternate-background-color: #FAFBFD;
  outline: 0;
}}
QTableWidget::item, QListWidget::item {{
  padding: 5px 8px;
}}
QTableWidget::item:hover, QListWidget::item:hover {{
  background: #F4F7FB;
}}
QTableWidget::item:selected, QListWidget::item:selected {{
  background: {ACCENT_SOFT};
  color: {TEXT};
}}
QListWidget#sessionList {{
  border: 1px solid {BORDER};
  border-radius: 10px;
  background: {CARD};
  outline: 0;
  padding: 4px 2px;
}}
QListWidget#sessionList::item {{
  border: none;
  padding: 0px;
  margin: 0px;
  background: transparent;
}}
QListWidget#sessionList::item:selected, QListWidget#sessionList::item:hover {{
  background: transparent;
}}
QHeaderView::section {{
  background: #F8FAFC;
  border: none;
  border-bottom: 1px solid {BORDER};
  padding: 8px 10px;
  color: {SUBTEXT};
  font-weight: 600;
  font-size: 12px;
}}
QTableCornerButton::section {{
  background: #F8FAFC;
  border: none;
}}

/* ---------- 卡片与统计 ---------- */
#card {{
  background: {CARD};
  border: 1px solid {BORDER};
  border-radius: 12px;
}}
#statCard {{
  background: {CARD};
  border: 1px solid {BORDER};
  border-radius: 12px;
}}
#statTitle {{
  color: {SUBTEXT};
  font-size: 12px;
  font-weight: 600;
  background: transparent;
}}
#statValue {{
  font-size: 14px;
  font-weight: 700;
  color: {TEXT};
  background: transparent;
}}
#statValue[state="ok"] {{
  color: {ACCENT_DARK};
}}
#statValue[state="warn"] {{
  color: {WARN};
}}
#statValue[state="err"] {{
  color: {DANGER};
}}
#statValue[state="muted"] {{
  color: {SUBTEXT};
}}
#statSub {{
  color: {SUBTEXT};
  font-size: 11px;
  background: transparent;
}}
#stepBadge {{
  background: {ACCENT};
  color: white;
  border-radius: 11px;
  font-size: 12px;
  font-weight: 700;
}}
#summaryPill {{
  background: #F1F5F9;
  color: #334155;
  border: 1px solid {BORDER};
  border-radius: 12px;
  padding: 3px 11px;
  font-size: 12px;
  font-weight: 500;
}}

/* ---------- 进度条与日志框 ---------- */
QProgressBar {{
  background: #E2E8F0;
  border: none;
  border-radius: 5px;
  height: 10px;
  text-align: center;
  font-size: 10px;
  color: {SUBTEXT};
}}
QProgressBar::chunk {{
  background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {ACCENT}, stop:1 #10D472);
  border-radius: 5px;
}}

QPlainTextEdit {{
  background: #F8FAFC;
  color: #1E293B;
  border: 1px solid {BORDER};
  border-radius: 8px;
  padding: 8px 10px;
  font-family: "Cascadia Mono", "Consolas", "SF Mono", "Menlo", monospace;
  font-size: 12px;
}}

/* ---------- 复选框 / 单选框 / 表格勾选 / 滚动条 ---------- */
QRadioButton, QCheckBox {{
  spacing: 7px;
  background: transparent;
}}
QCheckBox::indicator, QTableView::indicator {{
  width: 16px;
  height: 16px;
  border-radius: 4px;
  border: 1.5px solid #C2CCD8;
  background: {CARD};
}}
QCheckBox::indicator:hover, QTableView::indicator:hover {{
  border: 1.5px solid {ACCENT};
}}
QCheckBox::indicator:checked, QTableView::indicator:checked {{
  background: {ACCENT};
  border: 1.5px solid {ACCENT};
  {check_rule}
}}
QRadioButton::indicator {{
  width: 15px;
  height: 15px;
  border-radius: 8px;
  border: 1.5px solid #C2CCD8;
  background: {CARD};
}}
QRadioButton::indicator:hover {{
  border: 1.5px solid {ACCENT};
}}
QRadioButton::indicator:checked {{
  background: {ACCENT};
  border: 3px solid #CCF3DC;
}}

QScrollArea {{
  border: none;
  background: transparent;
}}
QScrollBar:vertical {{
  background: transparent;
  width: 8px;
  margin: 2px;
}}
QScrollBar::handle:vertical {{
  background: #CBD5E1;
  border-radius: 4px;
  min-height: 28px;
}}
QScrollBar::handle:vertical:hover {{
  background: #94A3B8;
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
  background: transparent;
  height: 0px;
}}
QScrollBar:horizontal {{
  background: transparent;
  height: 8px;
  margin: 2px;
}}
QScrollBar::handle:horizontal {{
  background: #CBD5E1;
  border-radius: 4px;
  min-width: 28px;
}}
QScrollBar::handle:horizontal:hover {{
  background: #94A3B8;
}}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
  background: transparent;
  width: 0px;
}}

QSplitter::handle {{
  background: {BORDER};
  width: 1px;
}}
QLabel {{
  background: transparent;
}}
QLabel[muted="true"] {{
  color: {SUBTEXT};
}}
"""


STYLESHEET = build_stylesheet()
