"""会话页：左侧会话列表（真实头像 + 自绘零错位行 + 实时搜索），右侧聊天气泡视图。"""

from __future__ import annotations

import sys

from PySide6.QtCore import QRect, QRectF, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPainterPath, QPixmap
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QStyle,
    QStyledItemDelegate,
    QVBoxLayout,
    QWidget,
)

from wxwatch.gui.backend import msg_preview
from wxwatch.parser import clean_visible_name
from wxwatch.gui.widgets import (
    BubbleMessage,
    make_button,
    render_group_collage_avatar,
    render_monogram_avatar,
    render_rounded_avatar,
)

_ROLE_USERNAME = Qt.ItemDataRole.UserRole
_ROLE_SESSION = Qt.ItemDataRole.UserRole + 1


class _ElideLabel(QLabel):
    """单行自动省略号标题标签：窄窗口下避免硬裁切，悬浮显示完整文本。"""

    def __init__(self, text: str = "", parent=None):
        super().__init__(text, parent)
        self._full_text = text
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

    def setText(self, text: str) -> None:
        self._full_text = text or ""
        self.setToolTip(self._full_text)
        self._apply_elide()

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._apply_elide()

    def _apply_elide(self) -> None:
        avail = max(40, self.contentsRect().width())
        elided = QFontMetrics(self.font()).elidedText(
            self._full_text, Qt.TextElideMode.ElideRight, avail
        )
        super().setText(elided)


class _SessionItemDelegate(QStyledItemDelegate):
    """自绘会话行：像素级对齐真实头像、标题、时间、摘要与群徽章，彻底消除错位与裁切。"""

    ROW_HEIGHT = 64
    AVATAR_SIZE = 42

    def __init__(self, page: "ConversationsPage", parent=None):
        super().__init__(parent)
        self._page = page
        self._pm_cache: dict[tuple[str, int], QPixmap] = {}
        self._version = 0

    def invalidate_avatars(self, usernames: list[str] | None = None) -> None:
        if not usernames:
            self._pm_cache.clear()
            self._version += 1
            return
        targets = set(usernames)
        for key in [k for k in self._pm_cache if k[0] in targets]:
            self._pm_cache.pop(key, None)

    def sizeHint(self, option, index) -> QSize:
        return QSize(0, self.ROW_HEIGHT)

    def _avatar_pixmap(self, username: str, display_name: str, is_group: bool, dpr: float) -> QPixmap:
        dpr_key = int(round(max(1.0, dpr) * 100))
        cache_key = (username, dpr_key)
        cached = self._pm_cache.get(cache_key)
        if cached is not None:
            return cached

        pm: QPixmap | None = None
        backend = self._page.main.backend
        if backend is not None and hasattr(backend, "avatar_path"):
            path = backend.avatar_path(username, allow_network=False)
            if path:
                pm = render_rounded_avatar(path, self.AVATAR_SIZE, radius=9, dpr=dpr)
            elif is_group and hasattr(backend, "group_member_avatar_paths"):
                member_paths = backend.group_member_avatar_paths(username, limit=4, allow_network=False)
                if member_paths:
                    pm = render_group_collage_avatar(member_paths, self.AVATAR_SIZE, radius=9, dpr=dpr)
        if pm is None:
            pm = render_monogram_avatar(
                display_name,
                self.AVATAR_SIZE,
                radius=9,
                dpr=dpr,
                color_seed=username or display_name,
            )
        self._pm_cache[cache_key] = pm
        return pm

    def paint(self, painter: QPainter, option, index) -> None:
        session = index.data(_ROLE_SESSION)
        if not isinstance(session, dict):
            super().paint(painter, option, index)
            return

        username = str(session.get("username") or "")
        name = (
            clean_visible_name(session.get("display_name"))
            or clean_visible_name(username)
            or "?"
        )
        is_group = session.get("type") == "group" or username.endswith("@chatroom")
        time_str = str(session.get("last_time") or "")[5:16]
        preview = msg_preview({"content": session.get("last_msg_preview")}, 60)

        rect: QRect = option.rect
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)

        # 1. 圆角行背景（选中为柔和微信绿 + 左侧强调条，悬浮为浅灰）
        card_rect = QRectF(rect.left() + 4, rect.top() + 2, rect.width() - 8, rect.height() - 4)
        if selected:
            bg_path = QPainterPath()
            bg_path.addRoundedRect(card_rect, 8.0, 8.0)
            painter.fillPath(bg_path, QColor("#EBF9F1"))
            painter.setPen(QColor("#C6EED8"))
            painter.drawPath(bg_path)
            bar_rect = QRectF(card_rect.left() + 1, card_rect.top() + 10, 3.0, card_rect.height() - 20)
            bar_path = QPainterPath()
            bar_path.addRoundedRect(bar_rect, 1.5, 1.5)
            painter.fillPath(bar_path, QColor("#07C160"))
        elif hovered:
            bg_path = QPainterPath()
            bg_path.addRoundedRect(card_rect, 8.0, 8.0)
            painter.fillPath(bg_path, QColor("#F4F6F9"))

        # 2. 真实头像（固定 42×42，严格垂直居中）
        av_x = rect.left() + 14
        av_y = rect.top() + (rect.height() - self.AVATAR_SIZE) // 2
        dev = painter.device()
        dpr = float(dev.devicePixelRatioF()) if dev and hasattr(dev, "devicePixelRatioF") else 1.0
        pm = self._avatar_pixmap(username, name, is_group, dpr)
        painter.drawPixmap(av_x, av_y, pm)

        # 3. 文本区域（头像右侧至行右内边距）
        text_left = av_x + self.AVATAR_SIZE + 10
        text_right = rect.right() - 12
        text_w = max(20, text_right - text_left)
        top_y = rect.top() + 11
        top_h = 20
        bot_y = rect.top() + 34
        bot_h = 19

        # 第 1 行右侧：时间
        time_font = QFont(option.font)
        time_font.setPixelSize(11)
        time_font.setWeight(QFont.Weight.Normal)
        time_fm = QFontMetrics(time_font)
        time_w = time_fm.horizontalAdvance(time_str) if time_str else 0
        if time_str:
            painter.setFont(time_font)
            painter.setPen(QColor("#94A3B8"))
            painter.drawText(
                QRect(text_right - time_w, top_y, time_w, top_h),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                time_str,
            )

        # 第 1 行左侧：会话标题（自动右侧省略号，绝不与时间重叠）
        title_font = QFont(option.font)
        title_font.setPixelSize(13)
        title_font.setWeight(QFont.Weight.DemiBold)
        title_fm = QFontMetrics(title_font)
        title_avail = max(20, text_w - (time_w + 8 if time_w else 0))
        title_elided = title_fm.elidedText(name, Qt.TextElideMode.ElideRight, title_avail)
        painter.setFont(title_font)
        painter.setPen(QColor("#161B22"))
        painter.drawText(
            QRect(text_left, top_y, title_avail, top_h),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            title_elided,
        )

        # 第 2 行右侧：群聊微徽章（20×16 圆角胶囊，绝不裁切）
        badge_reserve = 0
        if is_group:
            bw, bh = 20, 16
            bx = text_right - bw
            by = bot_y + (bot_h - bh) // 2
            badge_rect = QRectF(bx, by, bw, bh)
            badge_path = QPainterPath()
            badge_path.addRoundedRect(badge_rect, 4.0, 4.0)
            painter.fillPath(badge_path, QColor("#DCFCE7" if selected else "#EBF9F1"))
            badge_font = QFont(option.font)
            badge_font.setPixelSize(10)
            badge_font.setWeight(QFont.Weight.DemiBold)
            painter.setFont(badge_font)
            painter.setPen(QColor("#05964B"))
            painter.drawText(QRect(bx, by, bw, bh), Qt.AlignmentFlag.AlignCenter, "群")
            badge_reserve = bw + 6

        # 第 2 行左侧：最近消息预览（自动省略号）
        prev_font = QFont(option.font)
        prev_font.setPixelSize(12)
        prev_font.setWeight(QFont.Weight.Normal)
        prev_fm = QFontMetrics(prev_font)
        prev_avail = max(20, text_w - badge_reserve)
        prev_elided = prev_fm.elidedText(preview, Qt.TextElideMode.ElideRight, prev_avail)
        painter.setFont(prev_font)
        painter.setPen(QColor("#64748B"))
        painter.drawText(
            QRect(text_left, bot_y, prev_avail, bot_h),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            prev_elided,
        )

        # 4. 非选中行底部分隔线（与文字左对齐）
        if not selected and not hovered:
            painter.setPen(QColor("#F1F5F9"))
            painter.drawLine(text_left, rect.bottom(), text_right, rect.bottom())

        painter.restore()


class _AvatarFetchWorker(QThread):
    """后台按需下载本地 head_image.db 未覆盖的微信官方头像，分批通知列表重绘。"""

    batch_ready = Signal(list)  # list[str] updated usernames

    def __init__(self, backend, usernames: list[str], limit: int | None = None):
        super().__init__()
        self.backend = backend
        self.usernames = usernames if limit is None else usernames[:limit]
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        if not hasattr(self.backend, "avatar_path"):
            return
        updated: list[str] = []
        for u in self.usernames:
            if self._cancel:
                return
            try:
                p = self.backend.avatar_path(u, allow_network=True)
                if not p and u.endswith("@chatroom") and hasattr(self.backend, "group_member_avatar_paths"):
                    mp = self.backend.group_member_avatar_paths(u, limit=4, allow_network=True)
                    if mp:
                        p = mp[0]
                if p:
                    updated.append(u)
                    if len(updated) >= 6:
                        self.batch_ready.emit(updated)
                        updated = []
            except Exception:
                continue
        if updated and not self._cancel:
            self.batch_ready.emit(updated)


class _LoadWorker(QThread):
    done = Signal(str, list)  # talker, messages

    def __init__(self, backend, talker, limit):
        super().__init__()
        self.backend, self.talker, self.limit = backend, talker, limit
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        try:
            msgs = self.backend.messages_for(self.talker, limit=self.limit)
        except Exception:
            msgs = []
        if self._cancel:
            return
        self._resolve_media_and_avatars(msgs)
        if not self._cancel:
            self.done.emit(self.talker, msgs)

    def _resolve_media_and_avatars(self, msgs: list[dict]):
        """在 worker 线程里解析媒体/表情预览路径与发言人真实头像（不阻塞 UI）。"""
        avatar_cache: dict[str, str | None] = {}
        has_avatar = hasattr(self.backend, "avatar_path")
        self_u = getattr(getattr(self.backend, "parser", None), "self_username", None)

        for m in msgs:
            if self._cancel:
                return
            if has_avatar:
                sender_u = self_u if m.get("direction") == "sent" else (m.get("sender") or m.get("talker"))
                if sender_u:
                    if sender_u not in avatar_cache:
                        try:
                            # Never perform network I/O in a per-chat worker: a slow
                            # proxy/CDN request used to keep QThread alive for minutes.
                            avatar_cache[sender_u] = self.backend.avatar_path(
                                sender_u, allow_network=False
                            )
                        except Exception:
                            avatar_cache[sender_u] = None
                    ap = avatar_cache.get(sender_u)
                    if ap:
                        m["_avatar_path"] = ap

            if m.get("type") not in ("image", "video", "emoji", "appmsg/emoji"):
                continue
            try:
                preview, open_path = self.backend.media_preview_for(m)
                if preview:
                    m["_preview_path"] = preview
                if open_path:
                    m["_open_path"] = open_path
            except Exception:
                continue


class _SessionsWorker(QThread):
    """后台加载会话列表 + 本地头像库提取 + 有消息会话集合（不能卡 UI）。"""

    done = Signal(list, object)  # sessions, present（None=探测失败不筛）

    def __init__(self, backend):
        super().__init__()
        self.backend = backend
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        try:
            sessions = self.backend.sessions(refresh=True)
        except Exception:
            sessions = []
        if self._cancel:
            return
        # 提前从 head_image.db 批量提取本地头像（约十余毫秒），让首屏立即可见真实头像
        try:
            if hasattr(self.backend, "avatar_store"):
                self.backend.avatar_store().ensure_local_db()
        except Exception:
            pass
        if self._cancel:
            return
        try:
            present = self.backend.session_msg_present()
        except Exception:
            present = None
        if not self._cancel:
            self.done.emit(sessions, present)


class ConversationsPage(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        self._sessions: list[dict] = []
        self._worker: _LoadWorker | None = None
        self._sess_worker: _SessionsWorker | None = None
        self._avatar_worker: _AvatarFetchWorker | None = None
        # Keep replaced/cancelled workers strongly referenced until Qt reports
        # QThread.finished; dropping the last Python ref while run() is active
        # aborts the entire process from QThread::~QThread().
        self._workers: set[QThread] = set()
        self._current: str | None = None
        self._limit = 100
        self._load_generation = 0

        lay = QHBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 18)
        split = QSplitter()
        split.setChildrenCollapsible(False)
        split.setHandleWidth(10)
        lay.addWidget(split)

        # 左：会话列表卡片
        left = QFrame(objectName="card")
        left.setMinimumWidth(280)
        ll = QVBoxLayout(left)
        ll.setContentsMargins(12, 12, 12, 12)
        ll.setSpacing(10)
        row = QHBoxLayout()
        row.setSpacing(8)
        self.filter_edit = QLineEdit(placeholderText="搜索会话名称或微信号…")
        self.filter_edit.setClearButtonEnabled(True)
        self.filter_edit.textChanged.connect(self._render_list)
        btn_refresh = make_button("刷新", "secondary")
        btn_refresh.clicked.connect(self.refresh)
        row.addWidget(self.filter_edit, 1)
        row.addWidget(btn_refresh)
        ll.addLayout(row)

        self.list = QListWidget(objectName="sessionList")
        self.list.setUniformItemSizes(True)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.list.setVerticalScrollMode(QListWidget.ScrollMode.ScrollPerPixel)
        self.list.setMouseTracking(True)
        self._delegate = _SessionItemDelegate(self, self.list)
        self.list.setItemDelegate(self._delegate)
        self.list.currentRowChanged.connect(self._on_select)
        ll.addWidget(self.list, 1)
        split.addWidget(left)

        # 右：消息视图卡片
        right = QFrame(objectName="card")
        right.setMinimumWidth(360)
        rl = QVBoxLayout(right)
        rl.setContentsMargins(14, 12, 14, 12)
        rl.setSpacing(10)
        top = QHBoxLayout()
        top.setSpacing(8)
        self.chat_title = _ElideLabel("选择左侧会话查看消息")
        self.chat_title.setStyleSheet("font-size:15px; font-weight:700;")
        self.btn_more = make_button("加载更早", "secondary")
        self.btn_more.setVisible(False)
        self.btn_more.clicked.connect(self._load_more)
        top.addWidget(self.chat_title, 1)
        top.addWidget(self.btn_more)
        rl.addLayout(top)
        self.msg_area = QScrollArea(widgetResizable=True)
        self.msg_area.setStyleSheet(
            "QScrollArea{background:#EEF1F5; border:1px solid #E2E8F0; border-radius:10px;}"
        )
        self.msg_box = QWidget()
        self.msg_box.setStyleSheet("background:#EEF1F5;")
        self.msg_lay = QVBoxLayout(self.msg_box)
        self.msg_lay.setContentsMargins(10, 12, 10, 12)
        self.msg_lay.setSpacing(4)
        self.msg_lay.addStretch(1)
        self.msg_area.setWidget(self.msg_box)
        rl.addWidget(self.msg_area, 1)
        split.addWidget(right)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([324, 676])

    # ---------- 数据 ----------

    def on_show(self):
        if not self._sessions:
            self.refresh()

    def on_backend_changed(self):
        self._sessions = []
        self._delegate.invalidate_avatars()
        self.refresh()

    def refresh(self):
        b = self.main.backend
        if not b:
            return
        if self._sess_worker and self._sess_worker.isRunning():
            return
        self.filter_edit.setPlaceholderText("正在加载会话…")
        self._sess_worker = _SessionsWorker(b)
        self._retain_worker(self._sess_worker)
        self._sess_worker.done.connect(self._on_sessions)
        self._sess_worker.start()

    def _retain_worker(self, worker: QThread) -> None:
        self._workers.add(worker)
        worker.finished.connect(lambda w=worker: self._workers.discard(w))

    def _on_sessions(self, sessions: list, present):
        # 隐藏 0 消息会话（session 表里有很多从未聊过的联系人）；探测失败则不筛
        if present is not None:
            sessions = [s for s in sessions if s["username"] in present]
        self._sessions = sessions
        self._delegate.invalidate_avatars()
        self.filter_edit.setPlaceholderText("搜索会话名称或微信号…")
        self._render_list()
        self._start_missing_avatar_fetch()

    def _start_missing_avatar_fetch(self):
        # macOS network proxy resolution can block inside SystemConfiguration
        # and keep Qt's worker alive during application shutdown. Local
        # head_image.db avatars remain available without this optional fetch.
        if sys.platform == "darwin":
            return
        b = self.main.backend
        if not b or not hasattr(b, "avatar_path"):
            return
        if self._avatar_worker and self._avatar_worker.isRunning():
            self._avatar_worker.cancel()
            self._avatar_worker.wait(10000)
        missing = [
            s["username"]
            for s in self._sessions
            if not b.avatar_path(s["username"], allow_network=False)
        ]
        if not missing:
            return
        # Avatar CDN lookup is optional; cap the background batch so closing or
        # switching pages never leaves hundreds of proxy requests in flight.
        self._avatar_worker = _AvatarFetchWorker(b, missing, limit=8)
        self._retain_worker(self._avatar_worker)
        self._avatar_worker.batch_ready.connect(self._on_avatars_ready)
        self._avatar_worker.start()

    def _on_avatars_ready(self, usernames: list[str]):
        self._delegate.invalidate_avatars(usernames)
        self.list.viewport().update()

    def _render_list(self):
        self.list.setUpdatesEnabled(False)
        prev_current = self._current
        self.list.blockSignals(True)
        self.list.clear()
        kw = self.filter_edit.text().strip().lower()
        restore_row = -1
        try:
            for s in self._sessions:
                username = s["username"]
                name = s.get("display_name") or username
                if kw and kw not in name.lower() and kw not in username.lower():
                    continue
                item = QListWidgetItem()
                item.setData(_ROLE_USERNAME, username)
                item.setData(_ROLE_SESSION, s)
                item.setToolTip(f"{name}\n{username}")
                self.list.addItem(item)
                if prev_current and username == prev_current:
                    restore_row = self.list.count() - 1
            if restore_row >= 0:
                self.list.setCurrentRow(restore_row)
        finally:
            self.list.blockSignals(False)
            self.list.setUpdatesEnabled(True)

    def _on_select(self, row: int):
        if row < 0:
            return
        item = self.list.item(row)
        if item is None:
            return
        talker = item.data(_ROLE_USERNAME)
        self._current = talker
        self._limit = 100
        self._load()

    def _load_more(self):
        self._limit += 300
        self._load()

    def _load(self):
        b = self.main.backend
        if not b or not self._current:
            return
        self.chat_title.setText("加载中…")
        if self._worker and self._worker.isRunning():
            self._worker.cancel()
            # The old worker must finish before its Python wrapper can be
            # replaced. This also prevents stale results from racing a new
            # message view during rapid conversation switching.
            self._worker.wait(15000)
        self._load_generation += 1
        generation = self._load_generation
        talker = self._current
        self._worker = _LoadWorker(b, talker, self._limit)
        self._retain_worker(self._worker)
        self._worker.done.connect(
            lambda loaded_talker, msgs, g=generation: self._render_msgs_if_current(
                g, loaded_talker, msgs
            )
        )
        self._worker.start()

    def _render_msgs_if_current(self, generation: int, talker: str, msgs: list[dict]):
        if generation != self._load_generation:
            return
        self._render_msgs(talker, msgs)

    def _render_msgs(self, talker: str, msgs: list[dict]):
        if talker != self._current:
            return
        name = None
        for s in self._sessions:
            if s["username"] == talker:
                name = s.get("display_name")
                break
        self.chat_title.setText(f"{name or talker}（{len(msgs)} 条）")
        self.btn_more.setVisible(len(msgs) >= self._limit)
        # 清空旧气泡：先隐藏并脱离父控件，避免 deleteLater() 尚未执行时旧气泡残影重叠
        self.msg_box.setUpdatesEnabled(False)
        try:
            while self.msg_lay.count() > 1:
                item = self.msg_lay.takeAt(0)
                w = item.widget()
                if w is not None:
                    movie = getattr(w, "_movie", None)
                    if movie is not None:
                        movie.stop()
                    w.hide()
                    w.setParent(None)
                    w.deleteLater()
            is_group = talker.endswith("@chatroom")
            for m in msgs:
                self.msg_lay.insertWidget(
                    self.msg_lay.count() - 1,
                    BubbleMessage(m, show_sender=is_group, backend=self.main.backend),
                )
            self.msg_lay.invalidate()
            self.msg_lay.activate()
            # 显式设定内容最小高度，触发 ScrollArea 滚动（布局压缩的已知问题）
            self.msg_box.setMinimumHeight(0)
            self.msg_box.setMinimumHeight(self.msg_lay.sizeHint().height())
        finally:
            self.msg_box.setUpdatesEnabled(True)
        # 滚到底部（等布局完成后再滚，否则停在旧位置）
        QTimer.singleShot(0, self._scroll_bottom)

    def _scroll_bottom(self):
        sb = self.msg_area.verticalScrollBar()
        sb.setValue(sb.maximum())

    def on_close(self):
        if self._worker and self._worker.isRunning():
            self._worker.cancel()
            self._worker.wait(10000)
        if self._avatar_worker and self._avatar_worker.isRunning():
            self._avatar_worker.cancel()
            self._avatar_worker.wait(15000)
        if self._sess_worker and self._sess_worker.isRunning():
            self._sess_worker.cancel()
            self._sess_worker.wait(10000)
        # Ensure no Python-owned QThread wrapper is destroyed while its native
        # thread is still executing. _LoadWorker is local-only now; avatar
        # requests have a strict small cap and are also cancellation-aware.
        for worker in list(self._workers):
            if worker.isRunning():
                worker.wait(10000)
