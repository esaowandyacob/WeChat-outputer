"""共享 UI 组件：头像、消息类型徽章、聊天气泡（含动图表情）、步骤标签、表格与按钮。"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSize, Qt, QUrl
from PySide6.QtGui import QDesktopServices, QMovie, QPixmap
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from wxwatch.emoji import emoji_label
from wxwatch.gui.backend import msg_preview

_AVATAR_COLORS = [
    "#07C160", "#3B82F6", "#F59E0B", "#EF4444", "#8B5CF6",
    "#EC4899", "#14B8A6", "#F97316", "#6366F1", "#10B981",
]


class Avatar(QLabel):
    """圆角头像：名字首字符 + 稳定配色。"""

    def __init__(self, name: str, size: int = 36):
        super().__init__()
        self.setFixedSize(size, size)
        ch = (name or "?").strip()
        ch = ch[0].upper() if ch else "?"
        color = _AVATAR_COLORS[abs(hash(name or "?")) % len(_AVATAR_COLORS)]
        self.setText(ch)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        radius = min(size // 2, max(8, size // 3))
        font_px = max(11, size // 2 - 3)
        self.setStyleSheet(
            f"background:{color}; color:white; border-radius:{radius}px;"
            f"font-weight:700; font-size:{font_px}px;"
        )


_TYPE_META = {
    "text": ("文字", "#3B82F6"),
    "image": ("图片", "#F59E0B"),
    "video": ("视频", "#EF4444"),
    "voice": ("语音", "#14B8A6"),
    "emoji": ("表情", "#F97316"),
    "system": ("系统", "#6B7280"),
    "voip": ("通话", "#6B7280"),
    "location": ("位置", "#10B981"),
    "card": ("名片", "#6366F1"),
    "pat": ("拍一拍", "#6B7280"),
}


def type_meta(t: str) -> tuple[str, str]:
    """消息类型 → (中文名, 颜色)。"""
    if not t:
        return ("其他", "#6B7280")
    if t.startswith("appmsg/"):
        sub = t.split("/", 1)[1]
        return {
            "emoji": ("表情", "#F97316"),
            "file": ("文件", "#6366F1"),
            "link": ("链接", "#3B82F6"),
            "quote": ("引用", "#8B5CF6"),
            "miniapp": ("小程序", "#EC4899"),
            "chat_history": ("聊天记录", "#F59E0B"),
            "channels": ("视频号", "#EF4444"),
            "transfer": ("转账", "#F59E0B"),
            "redpacket": ("红包", "#EF4444"),
            "announcement": ("群公告", "#EF4444"),
        }.get(sub, ("分享", "#3B82F6"))
    return _TYPE_META.get(t, (t, "#6B7280"))


class TypeBadge(QLabel):
    """消息类型小圆角标签。"""

    def __init__(self, msg_type: str):
        name, color = type_meta(msg_type)
        super().__init__(name)
        self.setStyleSheet(
            f"color:{color}; background:{color}1A; border-radius:5px;"
            f"padding:2px 7px; font-size:11px; font-weight:600;"
        )
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)


def make_step_badge(num: str) -> QLabel:
    """圆形绿底步骤编号徽章。"""
    lab = QLabel(num, objectName="stepBadge")
    lab.setFixedSize(22, 22)
    lab.setAlignment(Qt.AlignmentFlag.AlignCenter)
    return lab


class BubbleMessage(QWidget):
    """聊天气泡：头像 + 名字 + 时间 + 内容气泡（我方右侧绿色；支持动图表情与图片/视频缩略图）。

    图片/视频/表情消息：若加载线程已把解密/缓存路径放进 msg["_preview_path"]，
    则显示缩略图（GIF 表情支持 QMovie 动图播放，视频带 ▶ 角标），点击用系统程序打开。
    """

    MAX_IMG_W = 240
    MAX_EMOJI_DIM = 148

    def __init__(self, msg: dict, show_sender: bool = True, backend=None):
        super().__init__()
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        self._backend = backend
        self._movie: QMovie | None = None
        sent = msg.get("direction") == "sent"
        name = msg.get("sender_name") or msg.get("talker_name") or "?"
        if sent:
            name = "我"

        outer = QHBoxLayout(self)
        outer.setContentsMargins(14, 5, 14, 5)
        outer.setSpacing(10)

        avatar = Avatar(name, 34)
        box = QVBoxLayout()
        box.setSpacing(3)
        meta = QLabel()
        meta_text = (
            f"{name} · {msg.get('time', '')}" if show_sender else (msg.get("time") or "")
        )
        meta.setText(meta_text)
        meta.setStyleSheet("color:#8A93A2; font-size:11px;")

        content = self._make_content(msg, sent)
        align = Qt.AlignmentFlag.AlignRight if sent else Qt.AlignmentFlag.AlignLeft
        box.addWidget(meta, 0, align)
        box.addWidget(content, 0, align)

        if sent:
            outer.addStretch(1)
            outer.addLayout(box)
            outer.addWidget(avatar, 0, Qt.AlignmentFlag.AlignTop)
        else:
            outer.addWidget(avatar, 0, Qt.AlignmentFlag.AlignTop)
            outer.addLayout(box)
            outer.addStretch(1)

    # ---------- 内容 ----------

    def _make_content(self, msg: dict, sent: bool) -> QWidget:
        preview = msg.get("_preview_path")
        if preview:
            w = self._make_image(msg, preview)
            if w is not None:
                return w
        return self._make_text(msg, sent)

    def _make_text(self, msg: dict, sent: bool) -> QLabel:
        mtype = str(msg.get("type") or "")
        if mtype in ("emoji", "appmsg/emoji"):
            text = emoji_label(msg)
        else:
            text = msg_preview(msg, 400)
        content = QLabel(text)
        content.setWordWrap(True)
        content.setMaximumWidth(560)
        content.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        if sent:
            content.setStyleSheet(
                "background:#95EC69; color:#181C24; border:1px solid #82DC55;"
                "border-radius:12px; border-top-right-radius:3px; padding:9px 13px;"
                "line-height:1.45;"
            )
        else:
            content.setStyleSheet(
                "background:#FFFFFF; color:#181C24; border:1px solid #E5E8EF;"
                "border-radius:12px; border-top-left-radius:3px; padding:9px 13px;"
                "line-height:1.45;"
            )
        content.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Minimum)
        return content

    def _make_image(self, msg: dict, path: str) -> QLabel | None:
        mtype = str(msg.get("type") or "")
        is_emoji = mtype in ("emoji", "appmsg/emoji")
        open_path = msg.get("_open_path") or path
        p = Path(path)

        # GIF 表情优先用 QMovie 播放动图；若无效或仅单帧则退回 QPixmap
        if is_emoji and p.suffix.lower() == ".gif":
            movie = QMovie(path)
            if movie.isValid():
                movie.jumpToFrame(0)
                pm0 = movie.currentPixmap()
                if not pm0.isNull():
                    sz = pm0.size()
                    if sz.width() > self.MAX_EMOJI_DIM or sz.height() > self.MAX_EMOJI_DIM:
                        sz.scale(
                            QSize(self.MAX_EMOJI_DIM, self.MAX_EMOJI_DIM),
                            Qt.AspectRatioMode.KeepAspectRatio,
                        )
                        movie.setScaledSize(sz)
                    lab = QLabel()
                    lab.setFixedSize(sz)
                    lab.setStyleSheet(
                        "background:rgba(255,255,255,0.85); border:1px solid #E5E8EF;"
                        "border-radius:10px; padding:2px;"
                    )
                    lab.setMovie(movie)
                    movie.start()
                    self._movie = movie
                    tip = f"{emoji_label(msg)}\n{open_path}"
                    lab.setToolTip(tip)
                    lab.setCursor(Qt.CursorShape.PointingHandCursor)
                    lab.mousePressEvent = lambda _e, target=open_path: QDesktopServices.openUrl(
                        QUrl.fromLocalFile(target)
                    )
                    return lab

        pm = QPixmap(path)
        if pm.isNull():
            return None
        max_dim = self.MAX_EMOJI_DIM if is_emoji else self.MAX_IMG_W
        if pm.width() > max_dim or pm.height() > max_dim:
            pm = pm.scaled(
                max_dim,
                max_dim,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
        lab = QLabel()
        lab.setPixmap(pm)
        lab.setFixedSize(pm.size())
        if is_emoji:
            lab.setStyleSheet(
                "background:rgba(255,255,255,0.85); border:1px solid #E5E8EF;"
                "border-radius:10px;"
            )
        else:
            lab.setStyleSheet(
                "background:#FFFFFF; border:1px solid #E5E8EF; border-radius:10px;"
            )
        if mtype == "video":
            badge = QLabel("▶ 视频", lab)
            badge.setStyleSheet(
                "color:white; background:rgba(0,0,0,165); border-radius:10px;"
                "padding:2px 8px; font-size:11px; font-weight:600;"
            )
            badge.adjustSize()
            badge.move(pm.width() - badge.width() - 6, pm.height() - badge.height() - 6)
        lab.setToolTip(f"{emoji_label(msg)}\n{open_path}" if is_emoji else open_path)
        lab.setCursor(Qt.CursorShape.PointingHandCursor)
        lab.mousePressEvent = lambda _e, target=open_path: QDesktopServices.openUrl(
            QUrl.fromLocalFile(target)
        )
        return lab


def make_table(headers: list[str]):
    from PySide6.QtWidgets import QHeaderView, QTableWidget

    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    t.verticalHeader().setVisible(False)
    t.verticalHeader().setDefaultSectionSize(38)
    t.setAlternatingRowColors(True)
    t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    t.setShowGrid(False)
    return t


def make_button(text: str, kind: str | None = None):
    """创建按钮，kind: 'secondary' / 'danger' / 'chip' 样式变体。"""
    from PySide6.QtWidgets import QPushButton

    b = QPushButton(text)
    if kind:
        b.setProperty(kind, True)
    return b
