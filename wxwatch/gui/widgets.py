"""共享 UI 组件：真实头像渲染（含圆角裁剪与群聊拼图）、消息类型徽章、聊天气泡（含动图表情）、步骤标签、表格与按钮。"""

from __future__ import annotations

import hashlib
from pathlib import Path

from PySide6.QtCore import QRect, QRectF, QSize, Qt, QUrl
from PySide6.QtGui import (
    QColor,
    QDesktopServices,
    QFont,
    QMovie,
    QPainter,
    QPainterPath,
    QPixmap,
)
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from wxwatch.emoji import emoji_label
from wxwatch.gui.backend import msg_preview
from wxwatch.parser import clean_visible_name

_AVATAR_COLORS = [
    "#07C160", "#3B82F6", "#F59E0B", "#EF4444", "#8B5CF6",
    "#EC4899", "#14B8A6", "#F97316", "#6366F1", "#10B981",
]


def avatar_color(seed: str) -> str:
    """根据名字/ID 生成跨运行稳定的头像底色。"""
    digest = hashlib.md5((seed or "?").encode("utf-8", errors="ignore")).digest()
    return _AVATAR_COLORS[digest[0] % len(_AVATAR_COLORS)]


def _scaled_square(pm: QPixmap, target_px: int) -> QPixmap:
    if pm.width() != pm.height():
        side = min(pm.width(), pm.height())
        x = (pm.width() - side) // 2
        y = (pm.height() - side) // 2
        pm = pm.copy(x, y, side, side)
    if pm.width() != target_px or pm.height() != target_px:
        pm = pm.scaled(
            target_px,
            target_px,
            Qt.AspectRatioMode.IgnoreAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )
    return pm


def render_rounded_avatar(
    image_path: str | Path,
    size: int = 40,
    radius: int | None = None,
    dpr: float = 1.0,
) -> QPixmap | None:
    """将真实图片居中裁剪并绘制为圆角抗锯齿头像 QPixmap。"""
    pm = QPixmap(str(image_path))
    if pm.isNull():
        return None
    dpr = max(1.0, float(dpr))
    px = max(1, int(round(size * dpr)))
    rad = (min(size // 2, max(6, size // 5)) if radius is None else radius) * dpr
    sq = _scaled_square(pm, px)
    out = QPixmap(px, px)
    out.fill(Qt.GlobalColor.transparent)
    painter = QPainter(out)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    clip = QPainterPath()
    clip.addRoundedRect(QRectF(0, 0, px, px), rad, rad)
    painter.setClipPath(clip)
    painter.drawPixmap(0, 0, sq)
    painter.end()
    out.setDevicePixelRatio(dpr)
    return out


def render_group_collage_avatar(
    image_paths: list[str | Path],
    size: int = 40,
    radius: int | None = None,
    dpr: float = 1.0,
) -> QPixmap | None:
    """将 2~4 张群成员头像合成为微信风格的 2×2 圆角群聊头像。"""
    valid: list[QPixmap] = []
    for p in image_paths[:4]:
        pm = QPixmap(str(p))
        if not pm.isNull():
            valid.append(pm)
    if not valid:
        return None
    if len(valid) == 1:
        return render_rounded_avatar(image_paths[0], size=size, radius=radius, dpr=dpr)

    dpr = max(1.0, float(dpr))
    px = max(1, int(round(size * dpr)))
    rad = (min(size // 2, max(6, size // 5)) if radius is None else radius) * dpr
    pad = max(2, int(round(2 * dpr)))
    gap = max(1, int(round(2 * dpr)))
    cell = max(1, (px - pad * 2 - gap) // 2)

    out = QPixmap(px, px)
    out.fill(Qt.GlobalColor.transparent)
    painter = QPainter(out)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    clip = QPainterPath()
    clip.addRoundedRect(QRectF(0, 0, px, px), rad, rad)
    painter.setClipPath(clip)
    painter.fillRect(0, 0, px, px, QColor("#E2E8F0"))

    if len(valid) == 2:
        y = (px - cell) // 2
        positions = [(pad, y), (pad + cell + gap, y)]
    elif len(valid) == 3:
        top_x = (px - cell) // 2
        positions = [(top_x, pad), (pad, pad + cell + gap), (pad + cell + gap, pad + cell + gap)]
    else:
        positions = [
            (pad, pad),
            (pad + cell + gap, pad),
            (pad, pad + cell + gap),
            (pad + cell + gap, pad + cell + gap),
        ]
    for pm, (x, y) in zip(valid, positions):
        tile = _scaled_square(pm, cell)
        painter.drawPixmap(x, y, tile)
    painter.end()
    out.setDevicePixelRatio(dpr)
    return out


def _first_visible_char(name: str, fallback: str = "?") -> str:
    """提取首个真正可见字符，避免 \u3164/\u2800/控制字符导致首字头像空白。"""
    for candidate in (name, fallback):
        cleaned = clean_visible_name(candidate)
        if cleaned:
            for ch in cleaned:
                if not ch.isspace():
                    return ch.upper()
    return "?"


def render_monogram_avatar(
    name: str,
    size: int = 40,
    radius: int | None = None,
    dpr: float = 1.0,
    *,
    color_seed: str | None = None,
) -> QPixmap:
    """无真实图片时的圆角首字占位头像。"""
    dpr = max(1.0, float(dpr))
    px = max(1, int(round(size * dpr)))
    rad = (min(size // 2, max(6, size // 5)) if radius is None else radius) * dpr
    ch = _first_visible_char(name, fallback=color_seed or "?")
    bg = QColor(avatar_color(color_seed or name or "?"))

    out = QPixmap(px, px)
    out.fill(Qt.GlobalColor.transparent)
    painter = QPainter(out)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
    clip = QPainterPath()
    clip.addRoundedRect(QRectF(0, 0, px, px), rad, rad)
    painter.fillPath(clip, bg)
    font = QFont()
    font.setPixelSize(max(11, int(round(size * 0.44 * dpr))))
    font.setWeight(QFont.Weight.Bold)
    painter.setFont(font)
    painter.setPen(QColor("#FFFFFF"))
    painter.drawText(QRect(0, 0, px, px), Qt.AlignmentFlag.AlignCenter, ch)
    painter.end()
    out.setDevicePixelRatio(dpr)
    return out


class Avatar(QLabel):
    """圆角头像：优先显示真实用户/群聊头像，缺失时回退稳定配色首字头像。"""

    def __init__(
        self,
        name: str,
        size: int = 36,
        image_path: str | Path | None = None,
        pixmap: QPixmap | None = None,
        color_seed: str | None = None,
    ):
        super().__init__()
        self._name = name
        self._size = size
        self._color_seed = color_seed or name
        self.setFixedSize(size, size)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setStyleSheet("background: transparent; border: none;")
        if pixmap is not None and not pixmap.isNull():
            self.setPixmap(pixmap)
        elif image_path:
            self.set_avatar_path(image_path)
        else:
            self._apply_monogram()

    def _apply_monogram(self) -> None:
        dpr = float(self.devicePixelRatioF()) if hasattr(self, "devicePixelRatioF") else 1.0
        self.setPixmap(
            render_monogram_avatar(self._name, self._size, dpr=dpr, color_seed=self._color_seed)
        )

    def set_avatar_path(self, image_path: str | Path | None) -> bool:
        if image_path:
            dpr = float(self.devicePixelRatioF()) if hasattr(self, "devicePixelRatioF") else 1.0
            pm = render_rounded_avatar(image_path, self._size, dpr=dpr)
            if pm is not None:
                self.setPixmap(pm)
                return True
        self._apply_monogram()
        return False

    def set_avatar_pixmap(self, pm: QPixmap | None) -> None:
        if pm is not None and not pm.isNull():
            self.setPixmap(pm)
        else:
            self._apply_monogram()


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
    """聊天气泡：真实头像 + 名字 + 时间 + 内容气泡（我方右侧绿色；支持动图表情与图片/视频缩略图）。"""

    MAX_IMG_W = 240
    MAX_EMOJI_DIM = 148

    def __init__(self, msg: dict, show_sender: bool = True, backend=None):
        super().__init__()
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        self._backend = backend
        self._movie: QMovie | None = None

        mtype = str(msg.get("type") or "")
        # 系统提示 / 拍一拍：按微信样式居中灰底胶囊显示，不画空白左侧头像与发言人 ID
        if mtype in ("system", "pat"):
            outer = QHBoxLayout(self)
            outer.setContentsMargins(20, 6, 20, 6)
            outer.addStretch(1)
            time_str = str(msg.get("time") or "")
            notice_txt = msg_preview(msg, 180)
            if time_str:
                notice_txt = f"{time_str}  {notice_txt}"
            pill = QLabel(notice_txt)
            pill.setWordWrap(True)
            pill.setMaximumWidth(520)
            pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
            pill.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            pill.setStyleSheet(
                "background:rgba(148,163,184,0.18); color:#64748B;"
                "border-radius:10px; padding:4px 12px; font-size:11px;"
            )
            outer.addWidget(pill)
            outer.addStretch(1)
            return

        sent = msg.get("direction") == "sent"
        sender_id = (
            getattr(getattr(backend, "parser", None), "self_username", None)
            if sent
            else (msg.get("sender") or msg.get("talker"))
        )
        if sent:
            name = "我"
        else:
            name = (
                clean_visible_name(msg.get("sender_name"))
                or clean_visible_name(msg.get("sender"))
                or clean_visible_name(msg.get("talker_name"))
                or clean_visible_name(msg.get("talker"))
                or "?"
            )

        avatar_path = msg.get("_avatar_path")
        if not avatar_path and backend is not None and sender_id and hasattr(backend, "avatar_path"):
            try:
                avatar_path = backend.avatar_path(sender_id, allow_network=False)
            except Exception:
                avatar_path = None

        outer = QHBoxLayout(self)
        outer.setContentsMargins(14, 5, 14, 5)
        outer.setSpacing(10)

        avatar = Avatar(name, 36, image_path=avatar_path, color_seed=str(sender_id or name))
        box = QVBoxLayout()
        box.setSpacing(3)
        meta = QLabel()
        meta_text = (
            f"{name} · {msg.get('time', '')}" if show_sender else (msg.get("time") or "")
        )
        meta.setText(meta_text)
        meta.setStyleSheet("color:#8A93A2; font-size:11px; background:transparent;")

        content = self._make_content(msg, sent)
        align = Qt.AlignmentFlag.AlignRight if sent else Qt.AlignmentFlag.AlignLeft
        box.addWidget(meta, 0, align)
        if msg.get("_revoked"):
            tip_txt = str(msg.get("_revoke_tip") or "已撤回")
            rev_badge = QLabel(f"已拦截撤回 · {tip_txt}")
            rev_badge.setStyleSheet(
                "color:#DC2626; background:#FEF2F2; border:1px solid #FECACA;"
                "border-radius:6px; padding:2px 8px; font-size:11px; font-weight:600;"
            )
            box.addWidget(rev_badge, 0, align)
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
        open_target: str | None = None
        if mtype == "voice" and msg.get("_revoked_voice_path") and Path(str(msg["_revoked_voice_path"])).is_file():
            open_target = str(msg["_revoked_voice_path"])
            text = "▶ [语音] 点击播放已备份的撤回语音"
        elif isinstance(msg.get("file"), dict) and msg["file"].get("path") and Path(str(msg["file"]["path"])).is_file():
            open_target = str(msg["file"]["path"])
            text = f"[文件] {msg['file'].get('name') or Path(open_target).name}（点击打开）"
        elif mtype in ("emoji", "appmsg/emoji"):
            text = emoji_label(msg)
        else:
            text = msg_preview(msg, 400)
        content = QLabel(text)
        if open_target:
            content.setCursor(Qt.CursorShape.PointingHandCursor)
            content.setToolTip(open_target)
            content.mousePressEvent = lambda _e, target=open_target: QDesktopServices.openUrl(
                QUrl.fromLocalFile(target)
            )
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
