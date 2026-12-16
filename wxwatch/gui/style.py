"""GUI 样式：现代精致浅色主题（深墨侧边栏 + 微信绿主色 + 精致卡片与滚动条）。"""

ACCENT = "#07C160"
ACCENT_DARK = "#06AD56"
ACCENT_PRESSED = "#05964B"
ACCENT_SOFT = "#EBF9F1"
BG = "#F2F4F7"
CARD = "#FFFFFF"
TEXT = "#181C24"
SUBTEXT = "#6B7280"
MUTED_LIGHT = "#9CA3AF"
BORDER = "#E5E8EF"
DANGER = "#EF4444"
DANGER_DARK = "#DC2626"
WARN = "#D97706"

STYLESHEET = f"""
* {{
  font-family: "Microsoft YaHei UI", "PingFang SC", "Noto Sans CJK SC",
               "Segoe UI Emoji", "Apple Color Emoji", "Noto Color Emoji", sans-serif;
}}
QMainWindow, QWidget {{
  background: {BG};
  color: {TEXT};
  font-size: 13px;
}}

/* ---------- 左侧深色导航栏 ---------- */
#sidebar {{
  background: #181B20;
  border-right: 1px solid #101216;
}}
#brandBox {{
  background: transparent;
}}
#brandLogo {{
  background: {ACCENT};
  color: #FFFFFF;
  border-radius: 10px;
  font-size: 16px;
  font-weight: 700;
}}
#brandTitle {{
  color: #F9FAFB;
  font-size: 15px;
  font-weight: 700;
  background: transparent;
}}
#brandVer {{
  color: #86EFAC;
  background: rgba(7, 193, 96, 0.16);
  border: 1px solid rgba(7, 193, 96, 0.30);
  border-radius: 9px;
  padding: 1px 7px;
  font-size: 10px;
  font-weight: 600;
}}
#brandSub {{
  color: #7D8590;
  font-size: 11px;
  background: transparent;
}}
#sideFooter {{
  color: #6E7681;
  font-size: 11px;
  background: transparent;
  padding: 6px 14px;
}}
#navList {{
  background: transparent;
  border: none;
  outline: 0;
  padding: 4px 10px;
}}
#navList::item {{
  color: #B4BCC8;
  padding: 10px 14px;
  margin: 2px 0;
  border-radius: 8px;
  border-left: 3px solid transparent;
  font-size: 13px;
  font-weight: 500;
}}
#navList::item:hover {{
  color: #FFFFFF;
  background: #232830;
}}
#navList::item:selected {{
  color: #FFFFFF;
  background: #272D36;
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
  padding: 14px 20px;
  background: transparent;
}}
#headerStatus {{
  background: {ACCENT_SOFT};
  color: {ACCENT_DARK};
  border: 1px solid #C6F0D8;
  border-radius: 13px;
  padding: 4px 12px;
  font-size: 12px;
  font-weight: 500;
  margin-right: 18px;
}}
#headerStatus[ready="false"] {{
  background: #FEF2F2;
  color: #DC2626;
  border: 1px solid #FECACA;
}}

/* ---------- 表单控件 ---------- */
QLineEdit, QComboBox, QDateEdit {{
  background: {CARD};
  border: 1px solid #D8DDE6;
  border-radius: 8px;
  padding: 6px 11px;
  min-height: 20px;
  selection-background-color: {ACCENT};
  selection-color: white;
}}
QLineEdit:hover, QComboBox:hover, QDateEdit:hover {{
  border: 1px solid #BCC4D0;
}}
QLineEdit:focus, QComboBox:focus, QDateEdit:focus {{
  border: 1.5px solid {ACCENT};
}}
QLineEdit:disabled, QComboBox:disabled, QDateEdit:disabled {{
  background: #F3F5F8;
  color: {MUTED_LIGHT};
  border: 1px solid {BORDER};
}}
QComboBox::drop-down, QDateEdit::drop-down {{
  border: none;
  width: 24px;
}}
QComboBox QAbstractItemView {{
  background: {CARD};
  border: 1px solid {BORDER};
  border-radius: 8px;
  padding: 4px;
  selection-background-color: {ACCENT_SOFT};
  selection-color: {TEXT};
}}

/* ---------- 按钮 ---------- */
QPushButton {{
  background: {ACCENT};
  color: #FFFFFF;
  border: none;
  border-radius: 8px;
  padding: 7px 16px;
  font-weight: 600;
  min-height: 20px;
}}
QPushButton:hover {{
  background: {ACCENT_DARK};
}}
QPushButton:pressed {{
  background: {ACCENT_PRESSED};
}}
QPushButton:disabled {{
  background: #C5CBD4;
  color: #F9FAFB;
}}
QPushButton[secondary="true"] {{
  background: {CARD};
  color: {TEXT};
  border: 1px solid #D8DDE6;
  font-weight: 500;
}}
QPushButton[secondary="true"]:hover {{
  background: #F5F7FA;
  border: 1px solid #C2C9D6;
}}
QPushButton[secondary="true"]:pressed {{
  background: #EBEEF3;
}}
QPushButton[chip="true"] {{
  background: #F4F6F9;
  color: #4B5563;
  border: 1px solid {BORDER};
  border-radius: 14px;
  padding: 4px 12px;
  font-size: 12px;
  font-weight: 500;
  min-height: 16px;
}}
QPushButton[chip="true"]:hover {{
  background: {ACCENT_SOFT};
  color: {ACCENT_DARK};
  border: 1px solid #B7EBC9;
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
  gridline-color: #F1F3F6;
  selection-background-color: {ACCENT_SOFT};
  selection-color: {TEXT};
  alternate-background-color: #FAFBFD;
  outline: 0;
}}
QTableWidget::item, QListWidget::item {{
  padding: 5px 8px;
}}
QTableWidget::item:hover, QListWidget::item:hover {{
  background: #F4F7FA;
}}
QTableWidget::item:selected, QListWidget::item:selected {{
  background: {ACCENT_SOFT};
  color: {TEXT};
}}
QHeaderView::section {{
  background: #F8FAFC;
  border: none;
  border-bottom: 1px solid {BORDER};
  padding: 9px 10px;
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
  font-weight: 500;
  background: transparent;
}}
#statValue {{
  font-size: 15px;
  font-weight: 600;
  color: {TEXT};
  background: transparent;
}}
#statLabel {{
  color: {SUBTEXT};
  font-size: 12px;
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
  background: #F3F6FA;
  color: #374151;
  border: 1px solid {BORDER};
  border-radius: 12px;
  padding: 3px 11px;
  font-size: 12px;
  font-weight: 500;
}}

/* ---------- 进度条与日志框 ---------- */
QProgressBar {{
  background: #E8ECF2;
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

/* ---------- 复选框 / 单选框 / 滚动条 ---------- */
QRadioButton, QCheckBox {{
  spacing: 7px;
  background: transparent;
}}
QCheckBox::indicator {{
  width: 16px;
  height: 16px;
  border-radius: 4px;
  border: 1.5px solid #C5CBD4;
  background: {CARD};
}}
QCheckBox::indicator:hover {{
  border: 1.5px solid {ACCENT};
}}
QCheckBox::indicator:checked {{
  background: {ACCENT};
  border: 1.5px solid {ACCENT};
}}
QRadioButton::indicator {{
  width: 15px;
  height: 15px;
  border-radius: 8px;
  border: 1.5px solid #C5CBD4;
  background: {CARD};
}}
QRadioButton::indicator:checked {{
  background: {ACCENT};
  border: 3px solid #D3F5E1;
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
  background: #D0D6E0;
  border-radius: 4px;
  min-height: 28px;
}}
QScrollBar::handle:vertical:hover {{
  background: #A8B1BF;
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
  background: #D0D6E0;
  border-radius: 4px;
  min-width: 28px;
}}
QScrollBar::handle:horizontal:hover {{
  background: #A8B1BF;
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
