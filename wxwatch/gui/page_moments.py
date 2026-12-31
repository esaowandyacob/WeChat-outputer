"""朋友圈浏览与导出页：真实微信朋友圈时间线卡片流 + 按日期与好友筛选 + 并发联网图片/视频解密 + 进度条与结果弹窗。"""

from __future__ import annotations

import concurrent.futures
import html
import os
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QDate, QRectF, Qt, QThread, QUrl, Signal
from PySide6.QtGui import (
    QColor,
    QDesktopServices,
    QPainter,
    QPainterPath,
    QPixmap,
)
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QMenu,
    QDateEdit,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from wxwatch.emoji import render_wechat_text_html
from wxwatch.gui import logbus
from wxwatch.gui.backend import OUTPUT_DIR
from wxwatch.gui.widgets import Avatar, make_button, make_step_badge

_ROLE_USERNAME = Qt.ItemDataRole.UserRole
_ROLE_DISPLAY = Qt.ItemDataRole.UserRole + 1
_PAGE_STEP = 40


def _rounded_cover_pixmap(
    path: str,
    width: int,
    height: int,
    *,
    crop_square: bool = True,
    radius: int = 5,
    overlay_badge: str | None = None,
    dpr: float = 2.0,
) -> tuple[QPixmap, int, int] | None:
    """加载图片并按高分屏 DPR 裁剪/缩放为高清圆角缩略图，返回 (pixmap, logical_w, logical_h)。"""
    pm = QPixmap(str(path))
    if pm.isNull():
        return None
    dpr = max(1.0, float(dpr))
    target_pw = max(1, int(round(width * dpr)))
    target_ph = max(1, int(round(height * dpr)))
    if crop_square:
        side = min(pm.width(), pm.height())
        pm = pm.copy((pm.width() - side) // 2, (pm.height() - side) // 2, side, side)
        scaled = pm.scaled(
            target_pw,
            target_ph,
            Qt.AspectRatioMode.IgnoreAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )
    else:
        scaled = pm.scaled(
            target_pw,
            target_ph,
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )

    pw, ph = max(1, scaled.width()), max(1, scaled.height())
    lw = max(1, int(round(pw / dpr)))
    lh = max(1, int(round(ph / dpr)))
    out = QPixmap(pw, ph)
    out.fill(Qt.GlobalColor.transparent)
    painter = QPainter(out)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    clip = QPainterPath()
    r_px = radius * dpr
    clip.addRoundedRect(QRectF(0, 0, pw, ph), r_px, r_px)
    painter.setClipPath(clip)
    painter.drawPixmap(0, 0, scaled)

    if overlay_badge:
        font = painter.font()
        font.setPixelSize(int(round(11 * dpr)))
        font.setBold(True)
        painter.setFont(font)
        fm = painter.fontMetrics()
        bw = fm.horizontalAdvance(overlay_badge) + int(round(12 * dpr))
        bh = int(round(20 * dpr))
        margin = int(round(6 * dpr))
        bx = max(4.0, pw - bw - margin)
        by = max(4.0, ph - bh - margin)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(0, 0, 0, 168))
        painter.drawRoundedRect(QRectF(bx, by, bw, bh), 9 * dpr, 9 * dpr)
        painter.setPen(QColor("#FFFFFF"))
        painter.drawText(QRectF(bx, by, bw, bh), Qt.AlignmentFlag.AlignCenter, overlay_badge)

    painter.end()
    out.setDevicePixelRatio(dpr)
    return out, lw, lh


class _ClickableMediaTile(QLabel):
    """朋友圈卡片中的单个图片/视频缩略图格子（支持左键点击与右键实况菜单）。"""

    clicked = Signal()
    right_clicked = Signal(object)  # QPoint globalPos

    def __init__(
        self,
        width: int,
        height: int,
        *,
        crop_square: bool = True,
        radius: int = 6,
        badge: str | None = None,
        placeholder: str = "加载中…",
    ):
        super().__init__(placeholder)
        self._tile_w = width
        self._tile_h = height
        self._crop_square = crop_square
        self._radius = radius
        self._badge = badge
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        if crop_square:
            self.setFixedSize(width, height)
        else:
            self.setMinimumSize(min(110, width), min(90, height))
            self.setMaximumSize(width, height)
        self.setStyleSheet(
            f"background:#F1F5F9; color:#94A3B8; border:1px solid #E2E8F0;"
            f"border-radius:{radius}px; font-size:11px;"
        )

    def set_image_file(self, path: str | None) -> bool:
        if not path or not Path(path).is_file():
            self.setText("未缓存")
            return False
        dpr = float(self.devicePixelRatioF()) if hasattr(self, "devicePixelRatioF") else 2.0
        rendered = _rounded_cover_pixmap(
            path,
            self._tile_w,
            self._tile_h,
            crop_square=self._crop_square,
            radius=self._radius,
            overlay_badge=self._badge,
            dpr=max(2.0, dpr),
        )
        if rendered is None:
            self.setText("无法预览")
            return False
        pm, lw, lh = rendered
        self.setText("")
        self.setPixmap(pm)
        self.setFixedSize(lw, lh)
        self.setStyleSheet("background:transparent; border:none;")
        return True

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
            event.accept()
            return
        if event.button() == Qt.MouseButton.RightButton:
            gpos = event.globalPosition().toPoint() if hasattr(event, "globalPosition") else event.globalPos()
            self.right_clicked.emit(gpos)
            event.accept()
            return
        super().mousePressEvent(event)


class MomentCardWidget(QFrame):
    """单条真实微信朋友圈动态卡片：头像 + 微信蓝昵称 + 正文 + 九宫格/视频 + 分享条 + 时间地点 + 点赞评论盒。"""

    def __init__(self, feed: dict, on_open_media, parent: QWidget | None = None):
        super().__init__(parent)
        self.feed = feed
        self._on_open_media = on_open_media
        self.media_tiles: dict[int, _ClickableMediaTile] = {}

        self.setStyleSheet(
            "MomentCardWidget { background:#FFFFFF; border:none; border-bottom:1px solid #EEF1F5; }"
        )
        outer = QHBoxLayout(self)
        outer.setContentsMargins(18, 16, 18, 16)
        outer.setSpacing(13)

        display_name = str(feed.get("display_name") or feed.get("username") or "?")
        username = str(feed.get("username") or display_name)
        avatar = Avatar(
            display_name,
            size=42,
            image_path=feed.get("_avatar_path"),
            color_seed=username,
        )
        outer.addWidget(avatar, 0, Qt.AlignmentFlag.AlignTop)

        body_col = QVBoxLayout()
        body_col.setContentsMargins(0, 0, 0, 0)
        body_col.setSpacing(7)

        # 1. 昵称 + 特殊类型标签
        hdr = QHBoxLayout()
        hdr.setContentsMargins(0, 0, 0, 0)
        hdr.setSpacing(8)
        name_lab = QLabel(display_name)
        name_lab.setStyleSheet("color:#576B95; font-size:15px; font-weight:700; background:transparent;")
        name_lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        hdr.addWidget(name_lab)

        t_label = str(feed.get("type_label") or "")
        if t_label and t_label not in ("图文", "纯文字", "链接分享"):
            tag_lab = QLabel(t_label)
            tag_lab.setStyleSheet(
                "color:#64748B; background:#F1F5F9; border-radius:4px;"
                "padding:1px 6px; font-size:11px; font-weight:600;"
            )
            hdr.addWidget(tag_lab)
        hdr.addStretch(1)
        body_col.addLayout(hdr)

        # 2. 朋友圈正文（原生渲染微信 [烟花]/[旺柴]/[破涕为笑] 等高清表情贴图）
        content_txt = str(feed.get("content") or "").strip()
        if content_txt:
            text_lab = QLabel(render_wechat_text_html(content_txt, size_px=18))
            text_lab.setTextFormat(Qt.TextFormat.RichText)
            text_lab.setWordWrap(True)
            text_lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            text_lab.setStyleSheet(
                "color:#191919; font-size:14px; line-height:1.55; background:transparent;"
            )
            body_col.addWidget(text_lab)

        card_kind = str(feed.get("card_kind") or "timeline_media")
        raw_media: list[dict] = list(feed.get("media") or [])
        feed_id_str = str(feed.get("feed_id") or "0")

        if card_kind == "link_card":
            # 3A. 公众号文章 / 网页链接 / 音乐 / 小程序：原版微信「左 46x46 缩略图 + 右标题摘要」一体式可点击横卡
            share_title = str(feed.get("title") or "").strip()
            share_url = str(feed.get("link_url") or "").strip()
            share_bar = QFrame()
            share_bar.setMaximumWidth(470)
            share_bar.setStyleSheet(
                "QFrame { background:#F7F7F7; border:1px solid #ECEEF2; border-radius:5px; }"
                "QFrame:hover { background:#EFEFEF; }"
            )
            sh_row = QHBoxLayout(share_bar)
            sh_row.setContentsMargins(8, 7, 11, 7)
            sh_row.setSpacing(10)

            def _open_link():
                if share_url.startswith(("http://", "https://")):
                    QDesktopServices.openUrl(QUrl(share_url))
                elif raw_media:
                    self._on_open_media(feed_id_str, 0, raw_media[0])

            if raw_media:
                cover_tile = _ClickableMediaTile(
                    46, 46, crop_square=True, radius=4, badge=None, placeholder="🔗"
                )
                if raw_media[0].get("_preview_path"):
                    cover_tile.set_image_file(raw_media[0].get("_preview_path"))
                cover_tile.clicked.connect(_open_link)
                self.media_tiles[0] = cover_tile
                sh_row.addWidget(cover_tile, 0, Qt.AlignmentFlag.AlignVCenter)
            else:
                icon_box = QLabel("🔗")
                icon_box.setFixedSize(44, 44)
                icon_box.setAlignment(Qt.AlignmentFlag.AlignCenter)
                icon_box.setStyleSheet(
                    "background:#E2E8F0; color:#64748B; border-radius:4px; font-size:18px; border:none;"
                )
                sh_row.addWidget(icon_box, 0, Qt.AlignmentFlag.AlignVCenter)

            txt_col = QVBoxLayout()
            txt_col.setContentsMargins(0, 0, 0, 0)
            txt_col.setSpacing(2)
            st_lab = QLabel(render_wechat_text_html(share_title or share_url or "分享链接", preserve_newlines=False))
            st_lab.setTextFormat(Qt.TextFormat.RichText)
            st_lab.setWordWrap(True)
            st_lab.setStyleSheet(
                "color:#191919; font-size:13.5px; font-weight:500; border:none; background:transparent;"
            )
            txt_col.addWidget(st_lab)
            if feed.get("desc"):
                sd_lab = QLabel(str(feed["desc"])[:90])
                sd_lab.setWordWrap(False)
                sd_lab.setStyleSheet("color:#888888; font-size:11.5px; border:none; background:transparent;")
                txt_col.addWidget(sd_lab)
            sh_row.addLayout(txt_col, 1)

            if share_url.startswith(("http://", "https://")):
                share_bar.setCursor(Qt.CursorShape.PointingHandCursor)
                share_bar.setToolTip(share_url)
                share_bar.mousePressEvent = lambda _e: _open_link()
            body_col.addWidget(share_bar)

        elif card_kind == "finder_card":
            # 3B. 视频号专属封面卡片（高清封面 + 视频号作者与简介）
            finfo = feed.get("finder") or {}
            fnick = str(finfo.get("nickname") or feed.get("title") or "视频号").strip()
            fdesc = str(finfo.get("desc") or feed.get("desc") or "").strip()
            playable = bool(finfo.get("playable_video"))

            f_wrap = QFrame()
            f_wrap.setMaximumWidth(236)
            f_wrap.setStyleSheet(
                "QFrame { background:#F7F7F7; border:1px solid #ECEEF2; border-radius:8px; }"
            )
            fwl = QVBoxLayout(f_wrap)
            fwl.setContentsMargins(7, 7, 7, 8)
            fwl.setSpacing(6)

            if raw_media:
                badge = "▶ 视频号" if playable else "视频号封面"
                ftile = _ClickableMediaTile(
                    220, 240, crop_square=False, radius=6, badge=badge, placeholder="加载视频号封面…"
                )
                if raw_media[0].get("_preview_path"):
                    ftile.set_image_file(raw_media[0].get("_preview_path"))
                ftile.setToolTip(
                    "点击播放视频号" if playable else "点击查看高清封面（视频号正文采用微信在线一次性密钥流）"
                )
                ftile.clicked.connect(
                    lambda f_id=feed_id_str, m=raw_media[0]: self._on_open_media(f_id, 0, m)
                )
                self.media_tiles[0] = ftile
                fwl.addWidget(ftile, 0, Qt.AlignmentFlag.AlignLeft)

            ftag = QLabel(f"🎬 视频号 · {fnick}")
            ftag.setWordWrap(True)
            ftag.setStyleSheet("color:#EA580C; font-size:12px; font-weight:700; border:none; background:transparent;")
            fwl.addWidget(ftag)
            if fdesc:
                fd_lab = QLabel(render_wechat_text_html(fdesc[:80], size_px=15, preserve_newlines=False))
                fd_lab.setTextFormat(Qt.TextFormat.RichText)
                fd_lab.setWordWrap(True)
                fd_lab.setStyleSheet("color:#475569; font-size:12px; border:none; background:transparent;")
                fwl.addWidget(fd_lab)
            body_col.addWidget(f_wrap)

        else:
            # 3C. 普通图文九宫格 / 短视频 / 实况照片（左键点击播放实况动态，右键可选查看高清静态原图）
            live_video_by_idx: dict[int, tuple[int, dict]] = {}
            display_entries: list[tuple[int, dict]] = []
            for idx, med in enumerate(raw_media):
                if med.get("is_live_photo") and display_entries:
                    prev_idx, _ = display_entries[-1]
                    live_video_by_idx[prev_idx] = (idx, med)
                    continue
                display_entries.append((idx, med))

            if display_entries:
                grid_wrap = QWidget()
                grid_wrap.setStyleSheet("background:transparent;")
                grid = QGridLayout(grid_wrap)
                grid.setContentsMargins(0, 2, 0, 2)
                grid.setHorizontalSpacing(5)
                grid.setVerticalSpacing(5)

                n_items = len(display_entries)
                cols = 1 if n_items == 1 else (2 if n_items == 4 else 3)

                for pos_i, (orig_idx, med) in enumerate(display_entries[:9]):
                    is_vid = med.get("media_type") == "video"
                    has_live = orig_idx in live_video_by_idx
                    badge = "▶ 视频" if is_vid else ("● LIVE" if has_live else None)
                    if n_items == 1:
                        tile = _ClickableMediaTile(
                            230,
                            230,
                            crop_square=False,
                            badge=badge,
                            placeholder="▶ 点击播放视频" if is_vid else "加载图片…",
                        )
                    else:
                        tile = _ClickableMediaTile(
                            104,
                            104,
                            crop_square=True,
                            badge=badge,
                            placeholder="▶ 视频" if is_vid else "加载中…",
                        )
                    if med.get("_preview_path"):
                        tile.set_image_file(med.get("_preview_path"))

                    if has_live:
                        live_idx, live_med = live_video_by_idx[orig_idx]
                        tile.setToolTip("左键点击播放实况动态视频 · 右键可选择查看高清静态原图")
                        tile.clicked.connect(
                            lambda f_id=feed_id_str, li=live_idx, lm=live_med, si=orig_idx, sm=med: self._on_open_media(
                                f_id, li, lm, fallback=(si, sm)
                            )
                        )
                        tile.right_clicked.connect(
                            lambda gpos, f_id=feed_id_str, si=orig_idx, sm=med, li=live_idx, lm=live_med: self._show_live_menu(
                                gpos, f_id, si, sm, li, lm
                            )
                        )
                    else:
                        tile.setToolTip("点击播放短视频" if is_vid else "点击查看全尺寸高清原图")
                        tile.clicked.connect(
                            lambda f_id=feed_id_str, i=orig_idx, m=med: self._on_open_media(
                                f_id, i, m
                            )
                        )
                    self.media_tiles[orig_idx] = tile
                    grid.addWidget(tile, pos_i // cols, pos_i % cols, Qt.AlignmentFlag.AlignLeft)

                grid.setColumnStretch(cols, 1)
                body_col.addWidget(grid_wrap)

        # 5. 地理位置 + 发布时间底栏
        meta_row = QHBoxLayout()
        meta_row.setContentsMargins(0, 2, 0, 0)
        meta_row.setSpacing(10)
        if feed.get("location"):
            loc_lab = QLabel(f"📍 {feed['location']}")
            loc_lab.setStyleSheet("color:#576B95; font-size:12px; background:transparent;")
            meta_row.addWidget(loc_lab)
        time_lab = QLabel(str(feed.get("time") or ""))
        time_lab.setStyleSheet("color:#94A3B8; font-size:12px; background:transparent;")
        meta_row.addWidget(time_lab)
        if feed.get("source_app"):
            app_lab = QLabel(str(feed["source_app"]))
            app_lab.setStyleSheet("color:#94A3B8; font-size:12px; background:transparent;")
            meta_row.addWidget(app_lab)
        meta_row.addStretch(1)
        body_col.addLayout(meta_row)

        # 6. 微信灰底点赞 & 评论互动区
        likes = feed.get("likes") or []
        comments = feed.get("comments") or []
        if likes or comments:
            social_box = QFrame()
            social_box.setStyleSheet(
                "QFrame { background:#F7F7F7; border-radius:6px; border:none; }"
            )
            sbl = QVBoxLayout(social_box)
            sbl.setContentsMargins(11, 7, 11, 7)
            sbl.setSpacing(4)

            if likes:
                like_names = "，".join(
                    str(lk.get("display_name") or lk.get("username") or "")
                    for lk in likes
                    if (lk.get("display_name") or lk.get("username"))
                )
                like_lab = QLabel(f"❤️  {like_names}")
                like_lab.setWordWrap(True)
                like_lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                like_lab.setStyleSheet(
                    "color:#576B95; font-size:12.5px; font-weight:600; background:transparent;"
                )
                sbl.addWidget(like_lab)

            if likes and comments:
                sep_line = QFrame()
                sep_line.setFixedHeight(1)
                sep_line.setStyleSheet("background:#E6E8EC;")
                sbl.addWidget(sep_line)

            for cm in comments:
                who = html.escape(str(cm.get("display_name") or cm.get("username") or "?"))
                reply_to = str(cm.get("reply_to_name") or "").strip()
                body = render_wechat_text_html(str(cm.get("content") or ""), size_px=16, preserve_newlines=False)
                if reply_to:
                    rich = (
                        f"<span style='color:#576B95;font-weight:600;'>{who}</span>"
                        f" 回复 <span style='color:#576B95;font-weight:600;'>{html.escape(reply_to)}</span>"
                        f"：{body}"
                    )
                else:
                    rich = f"<span style='color:#576B95;font-weight:600;'>{who}</span>：{body}"
                cm_lab = QLabel(rich)
                cm_lab.setTextFormat(Qt.TextFormat.RichText)
                cm_lab.setWordWrap(True)
                cm_lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                cm_lab.setStyleSheet("color:#191919; font-size:12.5px; background:transparent;")
                sbl.addWidget(cm_lab)

            body_col.addWidget(social_box)

        outer.addLayout(body_col, 1)

    def _show_live_menu(
        self,
        global_pos,
        feed_id: str,
        still_idx: int,
        still_med: dict,
        live_idx: int,
        live_med: dict,
    ):
        menu = QMenu(self)
        act_live = menu.addAction("▶ 播放实况动态视频（LivePhoto）")
        act_still = menu.addAction("🖼 查看全尺寸高清静态原图")
        chosen = menu.exec(global_pos)
        if chosen == act_live:
            self._on_open_media(feed_id, live_idx, live_med)
        elif chosen == act_still:
            self._on_open_media(feed_id, still_idx, still_med)


# ---------- 后台工作线程 ----------


class _AuthorsWorker(QThread):
    loaded = Signal(object)
    failed = Signal(str)

    def __init__(self, backend, refresh: bool = False):
        super().__init__()
        self.backend = backend
        self.refresh = refresh

    def run(self):
        try:
            self.loaded.emit(self.backend.sns_authors(refresh=self.refresh))
        except Exception as exc:
            self.failed.emit(str(exc))


class _MomentsFeedWorker(QThread):
    """两阶段流式加载：先秒级交付动态卡片列表，再并发联网下载/解密未缓存的九宫格缩略图逐张上屏。"""

    # 必须使用 object 传递 Python 原生列表引用，避免 C++ QVariantMap 将 uint64 溢出篡改为 -1
    feeds_ready = Signal(int, object)            # generation, items
    thumb_ready = Signal(int, str, int, str)     # generation, feed_id, media_idx, path
    progressed = Signal(int, int, int)           # generation, scanned, matched
    failed = Signal(int, str)                    # generation, err

    def __init__(
        self,
        backend,
        generation: int,
        usernames: list[str] | None,
        start_ts: int | None,
        end_ts: int | None,
        keyword: str,
        limit: int,
        allow_network: bool = True,
    ):
        super().__init__()
        self.backend = backend
        self.generation = generation
        self.usernames = usernames
        self.start_ts = start_ts
        self.end_ts = end_ts
        self.keyword = keyword
        self.limit = limit
        self.allow_network = allow_network
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        try:
            # 阶段 1：仅查本地库与已有缓存，不等待网络，确保界面瞬间渲染出朋友圈卡片
            items = list(
                self.backend.iter_moments(
                    usernames=self.usernames,
                    start_ts=self.start_ts,
                    end_ts=self.end_ts,
                    keyword=self.keyword,
                    limit=self.limit,
                    prepare_preview=True,
                    allow_network=False,
                    cancel=lambda: self._cancel,
                    progress=lambda sc, yd: self.progressed.emit(self.generation, sc, yd),
                )
            )
            if self._cancel:
                return
            self.feeds_ready.emit(self.generation, items)

            if not self.allow_network or os.environ.get("WECHAT_EXPORT_OFFLINE", "").strip() == "1":
                return

            # 阶段 2：收集缺失本地预览的媒体格子，并发联网拉取 + ISAAC64 解密并实时逐格补图
            missing: list[tuple[str, int, dict]] = []
            for it in items:
                fid = str(it.get("feed_id") or "0")
                for idx, med in enumerate(it.get("media") or []):
                    if med.get("is_live_photo") or med.get("_preview_path"):
                        continue
                    missing.append((fid, idx, med))

            if not missing or self._cancel:
                return

            def _fetch_thumb(job: tuple[str, int, dict]) -> tuple[str, int, str | None]:
                fid, idx, med = job
                if self._cancel:
                    return fid, idx, None
                path = self.backend.fetch_sns_media(fid, idx, med, kind="thumb", allow_network=True)
                return fid, idx, path

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                futures = [pool.submit(_fetch_thumb, jb) for jb in missing]
                for fut in concurrent.futures.as_completed(futures):
                    if self._cancel:
                        break
                    try:
                        fid, idx, path = fut.result()
                    except Exception:
                        continue
                    if not self._cancel:
                        self.thumb_ready.emit(self.generation, fid, idx, path or "")
        except Exception as exc:
            if not self._cancel:
                self.failed.emit(self.generation, str(exc))


class _MediaOpenWorker(QThread):
    ready = Signal(str, str)  # path, note_kind ('hd' | 'finder_cover' | 'fallback_still' | 'fallback_thumb')
    failed = Signal(str)

    def __init__(
        self,
        backend,
        feed_id: str,
        idx: int,
        med: dict,
        fallback: tuple[int, dict] | None = None,
    ):
        super().__init__()
        self.backend = backend
        self.feed_id = feed_id
        self.idx = idx
        self.med = med
        self.fallback = fallback

    def run(self):
        try:
            path = self.backend.fetch_sns_media(
                self.feed_id, self.idx, self.med, kind="full", allow_network=True
            )
            if path and Path(path).is_file():
                if self.med.get("is_finder_cover"):
                    note = "finder_cover"
                elif Path(path).name.startswith("thm_") and self.med.get("role") != "link_cover":
                    note = "fallback_thumb"
                else:
                    note = "hd"
                self.ready.emit(path, note)
                return

            # 实况视频已在微信 CDN 过期时，自动回退打开对应的静态照片
            if self.fallback is not None:
                fb_idx, fb_med = self.fallback
                fb_path = self.backend.fetch_sns_media(
                    self.feed_id, fb_idx, fb_med, kind="full", allow_network=True
                )
                if fb_path and Path(fb_path).is_file():
                    self.ready.emit(fb_path, "fallback_still")
                    return

            # 普通短视频 MP4 已在微信 CDN 过期时，尝试回退打开保留的视频封面图
            if self.med.get("media_type") == "video":
                cov_path = self.backend.fetch_sns_media(
                    self.feed_id, self.idx, self.med, kind="thumb", allow_network=True
                )
                if cov_path and Path(cov_path).is_file():
                    self.ready.emit(cov_path, "fallback_thumb")
                    return

            self.failed.emit("该媒体已被原作者删除或已在微信服务器彻底过期清理 (HTTP 404)")
        except Exception as exc:
            self.failed.emit(str(exc))


class _MomentsExportWorker(QThread):
    done = Signal(object)
    scan_progressed = Signal(int, int)
    media_progressed = Signal(int, int)
    failed = Signal(str)

    def __init__(
        self,
        backend,
        out_dir: Path,
        fmt: str,
        usernames: list[str] | None,
        start_ts: int | None,
        end_ts: int | None,
        keyword: str,
        time_label: str,
        user_label: str,
        include_media: bool,
    ):
        super().__init__()
        self.backend = backend
        self.out_dir = out_dir
        self.fmt = fmt
        self.usernames = usernames
        self.start_ts = start_ts
        self.end_ts = end_ts
        self.keyword = keyword
        self.time_label = time_label
        self.user_label = user_label
        self.include_media = include_media
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        try:
            res = self.backend.export_moments(
                out_dir=self.out_dir,
                fmt=self.fmt,
                usernames=self.usernames,
                start_ts=self.start_ts,
                end_ts=self.end_ts,
                keyword=self.keyword,
                time_label=self.time_label,
                user_label=self.user_label,
                include_media=self.include_media,
                allow_network=True,
                cancel=lambda: self._cancel,
                progress=lambda sc, yd: self.scan_progressed.emit(sc, yd),
                on_media_progress=lambda d, t: self.media_progressed.emit(d, t),
            )
            if not self._cancel:
                self.done.emit(res)
        except Exception as exc:
            if not self._cancel:
                self.failed.emit(str(exc))


# ---------- 朋友圈主页面 ----------


class MomentsPage(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        self._authors: list[dict] = []
        self._selected_users: set[str] = set()
        self._workers: set[QThread] = set()
        self._preview_worker: _MomentsFeedWorker | None = None
        self._export_worker: _MomentsExportWorker | None = None
        self._generation = 0
        self._display_limit = _PAGE_STEP
        self._rendered_feeds: list[dict] = []
        self._cards_by_feed: dict[str, MomentCardWidget] = {}
        self._last_export_dialog: dict | None = None

        root = QHBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(14)

        # ---------- 左侧：好友多选卡片 ----------
        left_card = QFrame(objectName="card")
        left_card.setFixedWidth(258)
        ll = QVBoxLayout(left_card)
        ll.setContentsMargins(14, 14, 14, 14)
        ll.setSpacing(8)

        lhdr = QHBoxLayout()
        lhdr.setSpacing(8)
        lhdr.addWidget(make_step_badge("1"))
        ltitle = QLabel("选择好友（不勾=全部）")
        ltitle.setStyleSheet("font-weight:700; font-size:14px;")
        lhdr.addWidget(ltitle)
        lhdr.addStretch(1)
        ll.addLayout(lhdr)

        self.user_filter = QLineEdit(placeholderText="搜索备注 / 昵称 / 微信号…")
        self.user_filter.setClearButtonEnabled(True)
        self.user_filter.textChanged.connect(self._render_author_list)
        ll.addWidget(self.user_filter)

        act_row = QHBoxLayout()
        act_row.setSpacing(6)
        self.btn_sel_visible = make_button("全选当前", "chip")
        self.btn_sel_visible.clicked.connect(self._select_all_visible)
        self.btn_clear_sel = make_button("清空", "chip")
        self.btn_clear_sel.clicked.connect(self._clear_user_selection)
        self.sel_summary = QLabel("全部好友")
        self.sel_summary.setProperty("muted", True)
        act_row.addWidget(self.btn_sel_visible)
        act_row.addWidget(self.btn_clear_sel)
        act_row.addStretch(1)
        act_row.addWidget(self.sel_summary)
        ll.addLayout(act_row)

        self.author_list = QListWidget()
        self.author_list.itemChanged.connect(self._on_author_checked)
        ll.addWidget(self.author_list, 1)
        root.addWidget(left_card)

        # ---------- 右侧：舒展多行筛选导出面板 + 真实朋友圈信息流 ----------
        right = QVBoxLayout()
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(12)

        top_card = QFrame(objectName="card")
        tl = QVBoxLayout(top_card)
        tl.setContentsMargins(16, 14, 16, 14)
        tl.setSpacing(10)

        rhdr = QHBoxLayout()
        rhdr.setSpacing(8)
        rhdr.addWidget(make_step_badge("2"))
        rtitle = QLabel("日期范围与朋友圈导出")
        rtitle.setStyleSheet("font-weight:700; font-size:15px;")
        self.count_pill = QLabel("未加载", objectName="summaryPill")
        rhdr.addWidget(rtitle)
        rhdr.addStretch(1)
        rhdr.addWidget(self.count_pill)
        tl.addLayout(rhdr)

        # 第 1 行：日期选择（固定充裕宽度，绝不遮挡）+ 快捷胶囊
        date_row = QHBoxLayout()
        date_row.setSpacing(8)
        self.start_check = QCheckBox("开始日期")
        self.start_date = QDateEdit(QDate.currentDate().addMonths(-1))
        self.start_date.setDisplayFormat("yyyy-MM-dd")
        self.start_date.setCalendarPopup(True)
        self.start_date.setFixedWidth(136)
        self.start_date.setMinimumHeight(32)
        self.start_date.setEnabled(False)
        self.start_check.toggled.connect(self.start_date.setEnabled)

        sep = QLabel("至")
        sep.setProperty("muted", True)
        self.end_check = QCheckBox("结束日期")
        self.end_date = QDateEdit(QDate.currentDate())
        self.end_date.setDisplayFormat("yyyy-MM-dd")
        self.end_date.setCalendarPopup(True)
        self.end_date.setFixedWidth(136)
        self.end_date.setMinimumHeight(32)
        self.end_date.setEnabled(False)
        self.end_check.toggled.connect(self.end_date.setEnabled)

        date_row.addWidget(self.start_check)
        date_row.addWidget(self.start_date)
        date_row.addWidget(sep)
        date_row.addWidget(self.end_check)
        date_row.addWidget(self.end_date)
        date_row.addSpacing(8)
        for label, days in (("近30天", 30), ("近半年", 180), ("近1年", 365), ("全部", 0)):
            chip = make_button(label, "chip")
            chip.clicked.connect(lambda _c=False, d=days: self._apply_quick_range(d))
            date_row.addWidget(chip)
        date_row.addStretch(1)
        tl.addLayout(date_row)

        # 第 2 行：关键词搜索 + 刷新时间线
        kw_row = QHBoxLayout()
        kw_row.setSpacing(8)
        self.kw_edit = QLineEdit(placeholderText="搜索朋友圈正文、分享标题、地点或评论内容…")
        self.kw_edit.setClearButtonEnabled(True)
        self.kw_edit.returnPressed.connect(self._reset_and_refresh)
        self.btn_preview = make_button("刷新时间线", "secondary")
        self.btn_preview.clicked.connect(self._reset_and_refresh)
        kw_row.addWidget(self.kw_edit, 1)
        kw_row.addWidget(self.btn_preview)
        tl.addLayout(kw_row)

        # 第 3 行：导出目录独立专行（完整展示长路径，不再被压缩截断）
        dir_row = QHBoxLayout()
        dir_row.setSpacing(8)
        lbl_dir = QLabel("导出目录")
        lbl_dir.setProperty("muted", True)
        default_out = OUTPUT_DIR / "moments_export"
        self.out_edit = QLineEdit(str(default_out))
        self.out_edit.setMinimumWidth(280)
        self.out_edit.setToolTip(str(default_out))
        self.out_edit.textChanged.connect(self.out_edit.setToolTip)
        self.btn_browse = make_button("选择目录", "secondary")
        self.btn_browse.clicked.connect(self._choose_out_dir)
        self.btn_open_out = make_button("打开目录", "secondary")
        self.btn_open_out.clicked.connect(self._open_out_dir)
        dir_row.addWidget(lbl_dir)
        dir_row.addWidget(self.out_edit, 1)
        dir_row.addWidget(self.btn_browse)
        dir_row.addWidget(self.btn_open_out)
        tl.addLayout(dir_row)

        # 第 4 行：导出格式 + 联网媒体选项 + 停止/导出主按钮
        exp_row = QHBoxLayout()
        exp_row.setSpacing(10)
        lbl_fmt = QLabel("导出格式")
        lbl_fmt.setProperty("muted", True)
        self.fmt_combo = QComboBox()
        self.fmt_combo.setMinimumWidth(196)
        self.fmt_combo.addItem("HTML 朋友圈画册（推荐）", "html")
        self.fmt_combo.addItem("JSON 结构化数据", "json")
        self.fmt_combo.addItem("TXT 纯文本", "txt")
        self.media_check = QCheckBox("包含图片与视频（自动联网获取并解密）")
        self.media_check.setChecked(True)

        self.btn_cancel_export = make_button("停止", "danger")
        self.btn_cancel_export.setVisible(False)
        self.btn_cancel_export.clicked.connect(self._cancel_export)
        self.btn_export = QPushButton("导出朋友圈")
        self.btn_export.clicked.connect(self.start_export)

        exp_row.addWidget(lbl_fmt)
        exp_row.addWidget(self.fmt_combo)
        exp_row.addWidget(self.media_check)
        exp_row.addStretch(1)
        exp_row.addWidget(self.btn_cancel_export)
        exp_row.addWidget(self.btn_export)
        tl.addLayout(exp_row)

        # 第 5 行：导出进度条 + 状态文本
        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedHeight(16)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setVisible(False)
        tl.addWidget(self.progress_bar)

        self.status = QLabel("左侧勾选指定好友（不勾则显示全部好友），点击图片可直接查看高清大图或播放视频。")
        self.status.setProperty("muted", True)
        self.status.setWordWrap(True)
        tl.addWidget(self.status)
        right.addWidget(top_card)

        # ---------- 真实朋友圈滚动信息流容器 ----------
        feed_frame = QFrame(objectName="card")
        ffl = QVBoxLayout(feed_frame)
        ffl.setContentsMargins(0, 0, 0, 0)
        ffl.setSpacing(0)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setStyleSheet("QScrollArea { background:#FFFFFF; border-radius:12px; }")

        self.feed_container = QWidget()
        self.feed_container.setStyleSheet("background:#FFFFFF;")
        self.feed_layout = QVBoxLayout(self.feed_container)
        self.feed_layout.setContentsMargins(0, 4, 0, 16)
        self.feed_layout.setSpacing(0)

        self.empty_label = QLabel("暂无匹配的朋友圈动态")
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_label.setStyleSheet("color:#94A3B8; font-size:14px; padding:48px 16px;")
        self.feed_layout.addWidget(self.empty_label)

        self.btn_more = make_button("加载更多朋友圈动态…", "secondary")
        self.btn_more.setVisible(False)
        self.btn_more.clicked.connect(self._load_more)
        more_wrap = QHBoxLayout()
        more_wrap.setContentsMargins(16, 12, 16, 4)
        more_wrap.addStretch(1)
        more_wrap.addWidget(self.btn_more)
        more_wrap.addStretch(1)
        self.feed_layout.addLayout(more_wrap)
        self.feed_layout.addStretch(1)

        self.scroll.setWidget(self.feed_container)
        ffl.addWidget(self.scroll, 1)
        right.addWidget(feed_frame, 1)
        root.addLayout(right, 1)

    @property
    def card_count(self) -> int:
        return len(self._rendered_feeds)

    def _retain_worker(self, worker: QThread):
        self._workers.add(worker)

        def _on_finished(w=worker):
            self._workers.discard(w)
            if self._preview_worker is w:
                self._preview_worker = None
            if self._export_worker is w:
                self._export_worker = None

        worker.finished.connect(_on_finished)

    # ---------- 生命周期与好友列表 ----------

    def on_show(self):
        if not self._authors:
            self._load_authors(refresh=False)
            self._reset_and_refresh()

    def on_backend_changed(self):
        self._authors = []
        self._load_authors(refresh=True)
        self._reset_and_refresh()

    def _load_authors(self, *, refresh: bool):
        b = self.main.backend
        if not b:
            return
        w = _AuthorsWorker(b, refresh=refresh)
        self._retain_worker(w)
        w.loaded.connect(self._on_authors_loaded)
        w.failed.connect(lambda err: self.status.setText(f"读取朋友圈好友列表失败：{err}"))
        w.start()

    def _on_authors_loaded(self, authors: list[dict]):
        self._authors = authors
        self._render_author_list()

    def _render_author_list(self):
        kw = self.user_filter.text().strip().casefold()
        self.author_list.blockSignals(True)
        self.author_list.setUpdatesEnabled(False)
        try:
            self.author_list.clear()
            for a in self._authors:
                uname = a["username"]
                dname = a.get("display_name") or uname
                cnt = a.get("feed_count") or 0
                if kw and kw not in dname.casefold() and kw not in uname.casefold():
                    continue
                item = QListWidgetItem(f"{dname}  ({cnt})")
                item.setData(_ROLE_USERNAME, uname)
                item.setData(_ROLE_DISPLAY, dname)
                item.setToolTip(f"{dname}\n动态条数：{cnt} 条")
                item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                item.setCheckState(
                    Qt.CheckState.Checked if uname in self._selected_users else Qt.CheckState.Unchecked
                )
                self.author_list.addItem(item)
        finally:
            self.author_list.setUpdatesEnabled(True)
            self.author_list.blockSignals(False)
        self._update_sel_summary()

    def _on_author_checked(self, item: QListWidgetItem):
        uname = item.data(_ROLE_USERNAME)
        if not uname:
            return
        if item.checkState() == Qt.CheckState.Checked:
            self._selected_users.add(uname)
        else:
            self._selected_users.discard(uname)
        self._update_sel_summary()
        self._reset_and_refresh()

    def _select_all_visible(self):
        self.author_list.blockSignals(True)
        for i in range(self.author_list.count()):
            it = self.author_list.item(i)
            it.setCheckState(Qt.CheckState.Checked)
            u = it.data(_ROLE_USERNAME)
            if u:
                self._selected_users.add(u)
        self.author_list.blockSignals(False)
        self._update_sel_summary()
        self._reset_and_refresh()

    def _clear_user_selection(self):
        self._selected_users.clear()
        self.author_list.blockSignals(True)
        for i in range(self.author_list.count()):
            self.author_list.item(i).setCheckState(Qt.CheckState.Unchecked)
        self.author_list.blockSignals(False)
        self._update_sel_summary()
        self._reset_and_refresh()

    def _update_sel_summary(self):
        n = len(self._selected_users)
        self.sel_summary.setText(f"已选 {n} 人" if n else "全部好友")

    # ---------- 日期与筛选参数收集 ----------

    def _apply_quick_range(self, days: int):
        if days <= 0:
            self.start_check.setChecked(False)
            self.end_check.setChecked(False)
        else:
            today = QDate.currentDate()
            self.start_date.setDate(today.addDays(-days + 1))
            self.end_date.setDate(today)
            self.start_check.setChecked(True)
            self.end_check.setChecked(True)
        self._reset_and_refresh()

    def _collect_filter_params(self) -> tuple[list[str] | None, int | None, int | None, str, str, str]:
        from wxwatch.sns import format_fallback_username

        start_ts: int | None = None
        end_ts: int | None = None
        s_str = "最早"
        e_str = "最新"
        if self.start_check.isChecked():
            qd = self.start_date.date()
            dt = datetime(qd.year(), qd.month(), qd.day(), 0, 0, 0)
            start_ts = int(dt.timestamp())
            s_str = qd.toString("yyyy-MM-dd")
        if self.end_check.isChecked():
            qd = self.end_date.date()
            dt = datetime(qd.year(), qd.month(), qd.day(), 23, 59, 59)
            end_ts = int(dt.timestamp())
            e_str = qd.toString("yyyy-MM-dd")
        time_label = f"{s_str} ~ {e_str}" if (start_ts is not None or end_ts is not None) else "全部时间"

        usernames = sorted(self._selected_users) if self._selected_users else None
        if usernames:
            name_map = {a["username"]: a.get("display_name") or format_fallback_username(a["username"]) for a in self._authors}
            names = [name_map.get(u) or format_fallback_username(u) for u in usernames]
            user_label = "、".join(names[:4]) + (f" 等 {len(names)} 人" if len(names) > 4 else "")
        else:
            user_label = "全部好友"

        kw = self.kw_edit.text().strip()
        return usernames, start_ts, end_ts, kw, time_label, user_label

    # ---------- 时间线流式渲染与图片异步上屏 ----------

    def _reset_and_refresh(self):
        self._display_limit = _PAGE_STEP
        self.refresh_preview()

    def _load_more(self):
        self._display_limit += _PAGE_STEP
        self.refresh_preview()

    def refresh_preview(self):
        b = self.main.backend
        if not b:
            self.status.setText("后端未就绪（请先在 主页 提取密钥）")
            return
        if not b.sns_parser().available():
            self.status.setText("未找到已提取密钥的 sns/sns.db，请先在微信打开过朋友圈后重新提取一次密钥。")
            return
        if self._preview_worker and self._preview_worker.isRunning():
            self._preview_worker.cancel()
            self._preview_worker.wait(8000)

        usernames, start_ts, end_ts, kw, time_label, user_label = self._collect_filter_params()
        if start_ts is not None and end_ts is not None and start_ts > end_ts:
            self.status.setText("开始日期不能晚于结束日期")
            return

        self._generation += 1
        gen = self._generation
        self.btn_preview.setEnabled(False)
        self.status.setText(f"正在加载朋友圈（{time_label} · {user_label}）…")

        w = _MomentsFeedWorker(
            b,
            gen,
            usernames,
            start_ts,
            end_ts,
            kw,
            limit=self._display_limit,
            allow_network=True,
        )
        self._preview_worker = w
        self._retain_worker(w)
        w.progressed.connect(self._on_feed_scan_progress)
        w.feeds_ready.connect(self._on_feeds_ready)
        w.thumb_ready.connect(self._on_thumb_ready)
        w.failed.connect(self._on_preview_failed)
        w.start()

    def _on_feed_scan_progress(self, gen: int, sc: int, yd: int):
        if gen == self._generation:
            self.status.setText(f"正在读取朋友圈：已扫描 {sc} 条，匹配 {yd} 条…")

    def _on_preview_failed(self, gen: int, err: str):
        if gen != self._generation:
            return
        self.btn_preview.setEnabled(True)
        self.status.setText(f"加载失败：{err}")

    def _clear_feed_cards(self):
        for card in self._cards_by_feed.values():
            card.hide()
            self.feed_layout.removeWidget(card)
            card.setParent(None)
            card.deleteLater()
        self._cards_by_feed.clear()
        self._rendered_feeds.clear()

    def _on_feeds_ready(self, gen: int, items: list[dict]):
        if gen != self._generation:
            return
        self.btn_preview.setEnabled(True)
        self.feed_container.setUpdatesEnabled(False)
        try:
            self._clear_feed_cards()
            self._rendered_feeds = items
            self.empty_label.setVisible(len(items) == 0)
            insert_pos = 0
            for idx, feed in enumerate(items):
                fid = str(feed.get("feed_id") or f"idx_{idx}")
                card = MomentCardWidget(feed, self._open_media_item, self.feed_container)
                self._cards_by_feed[fid] = card
                self.feed_layout.insertWidget(insert_pos, card)
                insert_pos += 1
            self.btn_more.setVisible(len(items) >= self._display_limit)
        finally:
            self.feed_container.setUpdatesEnabled(True)

        self.count_pill.setText(f"已展示 {len(items)} 条")
        more_hint = "（滑到底部可加载更多，导出时将包含全部匹配动态）" if len(items) >= self._display_limit else ""
        self.status.setText(f"时间线已就绪：展示 {len(items)} 条朋友圈{more_hint}")

    def _on_thumb_ready(self, gen: int, feed_id: str, media_idx: int, path: str):
        if gen != self._generation:
            return
        card = self._cards_by_feed.get(feed_id)
        if card is None:
            return
        tile = card.media_tiles.get(media_idx)
        if tile is not None:
            if path:
                tile.set_image_file(path)
            else:
                tile.setText("已过期")

    def _open_media_item(
        self,
        feed_id: str,
        media_idx: int,
        med: dict,
        *,
        fallback: tuple[int, dict] | None = None,
    ):
        b = self.main.backend
        if not b:
            return
        if med.get("is_live_photo"):
            self.status.setText("正在下载并解密实况动态视频（LivePhoto）…")
        elif med.get("media_type") == "video":
            self.status.setText("正在下载并解密朋友圈视频…")
        else:
            self.status.setText("正在下载并解密全尺寸高清原图…")
        w = _MediaOpenWorker(b, feed_id, media_idx, med, fallback=fallback)
        self._retain_worker(w)
        w.ready.connect(self._on_media_ready_to_open)
        w.failed.connect(lambda err: self.status.setText(f"提示：{err}"))
        w.start()

    def _on_media_ready_to_open(self, path: str, note_kind: str = "hd"):
        if note_kind == "finder_cover":
            self.status.setText(
                f"已打开视频号高清封面（微信视频号正文流使用在线一次性密钥，仅支持在微信内播放）：{path}"
            )
        elif note_kind == "fallback_still":
            self.status.setText(
                f"该实况动态视频在微信服务器已过期，已自动为您打开保留的静态图片：{path}"
            )
        elif note_kind == "fallback_thumb":
            self.status.setText(
                f"该动态超清原文件在微信服务器已过期清理，已为您打开保留图片：{path}"
            )
        else:
            self.status.setText(f"已打开高清媒体：{path}")
        QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    # ---------- 导出与进度条 + 成功/失败弹窗 ----------

    def _choose_out_dir(self):
        d = QFileDialog.getExistingDirectory(
            self,
            "选择朋友圈导出目录",
            self.out_edit.text().strip() or str(OUTPUT_DIR),
        )
        if d:
            self.out_edit.setText(d)

    def _open_out_dir(self):
        p = Path(self.out_edit.text().strip() or str(OUTPUT_DIR / "moments_export"))
        p.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(p)))

    def _cancel_export(self):
        if self._export_worker and self._export_worker.isRunning():
            self._export_worker.cancel()
            self.status.setText("正在取消导出…")

    def start_export(self):
        b = self.main.backend
        if not b:
            self._notify_export_result(success=False, error="后端未就绪，请先在主页提取密钥。")
            return
        if self._export_worker and self._export_worker.isRunning():
            return
        usernames, start_ts, end_ts, kw, time_label, user_label = self._collect_filter_params()
        if start_ts is not None and end_ts is not None and start_ts > end_ts:
            self._notify_export_result(success=False, error="开始日期不能晚于结束日期。")
            return
        out_dir = Path(self.out_edit.text().strip() or str(OUTPUT_DIR / "moments_export"))
        fmt = str(self.fmt_combo.currentData() or "html")

        self.btn_export.setEnabled(False)
        self.btn_export.setText("导出中…")
        self.btn_cancel_export.setVisible(True)
        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setFormat("正在扫描朋友圈动态…")
        self.status.setText(f"正在导出朋友圈（{time_label} · {user_label}）到 {out_dir} …")
        logbus.log(f"开始导出朋友圈：时间={time_label}，用户={user_label}，格式={fmt}")

        w = _MomentsExportWorker(
            b,
            out_dir,
            fmt,
            usernames,
            start_ts,
            end_ts,
            kw,
            time_label,
            user_label,
            self.media_check.isChecked(),
        )
        self._export_worker = w
        self._retain_worker(w)
        w.scan_progressed.connect(self._on_export_scan_progress)
        w.media_progressed.connect(self._on_export_media_progress)
        w.done.connect(self._on_export_done)
        w.failed.connect(self._on_export_failed)
        w.start()

    def _on_export_scan_progress(self, sc: int, yd: int):
        self.progress_bar.setRange(0, 0)
        self.status.setText(f"正在扫描朋友圈数据库：已扫描 {sc} 条，命中 {yd} 条…")

    def _on_export_media_progress(self, done: int, total: int):
        if total > 0:
            self.progress_bar.setRange(0, total)
            self.progress_bar.setValue(done)
            pct = int(done * 100 / total)
            self.progress_bar.setFormat(f"下载并解密媒体 {done}/{total} ({pct}%)")
            self.status.setText(f"正在获取并解密朋友圈图片/视频：{done} / {total} ({pct}%)…")

    def _reset_export_controls(self):
        self.btn_export.setEnabled(True)
        self.btn_export.setText("导出朋友圈")
        self.btn_cancel_export.setVisible(False)

    def _notify_export_result(self, *, success: bool, res: dict | None = None, error: str = ""):
        self._last_export_dialog = {"success": success, "result": res, "error": error}
        # 无头自动化测试环境下避免模态阻塞事件循环
        if os.environ.get("QT_QPA_PLATFORM") == "offscreen":
            return
        if success and res is not None:
            out_file = Path(res["out_file"])
            cnt = res.get("feed_count", 0)
            mcnt = res.get("media_count", 0)
            box = QMessageBox(self)
            box.setIcon(QMessageBox.Icon.Information)
            box.setWindowTitle("朋友圈导出成功")
            box.setText(
                f"成功导出 {cnt:,} 条朋友圈动态（含图片/视频媒体 {mcnt:,} 个）。\n\n"
                f"导出文件：\n{out_file}"
            )
            btn_open_file = box.addButton("打开导出文件", QMessageBox.ButtonRole.AcceptRole)
            btn_open_folder = box.addButton("打开所在目录", QMessageBox.ButtonRole.ActionRole)
            box.addButton("完成", QMessageBox.ButtonRole.RejectRole)
            box.exec()
            clicked = box.clickedButton()
            if clicked == btn_open_file and out_file.exists():
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(out_file)))
            elif clicked == btn_open_folder:
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(out_file.parent)))
        else:
            QMessageBox.critical(
                self,
                "朋友圈导出失败",
                f"导出朋友圈时遇到问题：\n{error}",
            )

    def _on_export_done(self, res: dict):
        self._reset_export_controls()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100)
        self.progress_bar.setFormat("导出完成 (100%)")
        out_file = res.get("out_file")
        cnt = res.get("feed_count", 0)
        mcnt = res.get("media_count", 0)
        msg = f"朋友圈导出完成：共 {cnt} 条动态（导出图片/视频 {mcnt} 个） → {out_file}"
        self.status.setText(msg)
        logbus.log(msg)
        self._notify_export_result(success=True, res=res)

    def _on_export_failed(self, err: str):
        self._reset_export_controls()
        self.progress_bar.setVisible(False)
        self.status.setText(f"导出失败：{err}")
        logbus.log(f"朋友圈导出失败：{err}")
        self._notify_export_result(success=False, error=err)

    def on_close(self):
        if self._preview_worker and self._preview_worker.isRunning():
            self._preview_worker.cancel()
            self._preview_worker.wait(8000)
        if self._export_worker and self._export_worker.isRunning():
            self._export_worker.cancel()
            self._export_worker.wait(10000)
        for w in list(self._workers):
            if w.isRunning():
                if hasattr(w, "cancel"):
                    w.cancel()
                w.wait(10000)
        self._workers.clear()
