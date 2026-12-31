"""防撤回拦截记录页：独立后台防撤回守护控制 + 已拦截撤回消息与备份媒体的多维检索与预览。"""

from __future__ import annotations

import time
from pathlib import Path

from PySide6.QtCore import Qt, QThread, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QPixmap
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from wxwatch.daemon import DaemonPaths
from wxwatch.gui import logbus
from wxwatch.gui.backend import msg_preview
from wxwatch.gui.widgets import TypeBadge, make_button, make_table

_TYPES = [
    "全部",
    "text",
    "image",
    "voice",
    "video",
    "emoji",
    "appmsg/file",
    "appmsg/link",
    "appmsg/quote",
]
_TYPE_NAMES = {
    "全部": "全部类型",
    "text": "文字",
    "image": "图片",
    "voice": "语音",
    "video": "视频",
    "emoji": "表情",
    "appmsg/file": "文件",
    "appmsg/link": "链接",
    "appmsg/quote": "引用",
}


class _DaemonToggleWorker(QThread):
    done = Signal(str, object)
    failed = Signal(str, str)

    def __init__(self, backend, action: str):
        super().__init__()
        self.backend = backend
        self.action = action

    def run(self):
        try:
            res = self.backend.start_daemon() if self.action == "start" else self.backend.stop_daemon()
            self.done.emit(self.action, res)
        except Exception as exc:
            self.failed.emit(self.action, str(exc))


class _RevokedQueryWorker(QThread):
    loaded = Signal(object)
    failed = Signal(str)

    def __init__(self, backend, keyword: str, talker: str | None, type_filter: str | None):
        super().__init__()
        self.backend = backend
        self.keyword = keyword
        self.talker = talker
        self.type_filter = type_filter

    def run(self):
        try:
            items = self.backend.revoked_messages(
                talker=self.talker,
                type_filter=self.type_filter,
                keyword=self.keyword,
                limit=300,
                prepare_preview=True,
            )
            self.loaded.emit(items)
        except Exception as exc:
            self.failed.emit(str(exc))


class RevokedPage(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        self._workers: set[QThread] = set()
        self._query_worker: _RevokedQueryWorker | None = None
        self._last_known_rseq = -1

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(1500)
        self._poll_timer.timeout.connect(self._auto_check_updates)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 18, 24, 18)
        lay.setSpacing(14)

        # 1. 顶部守护状态与筛选卡片
        card = QFrame(objectName="card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(16, 14, 16, 14)
        cl.setSpacing(10)

        daemon_bar = QHBoxLayout()
        daemon_bar.setSpacing(8)
        self.dot = QLabel("●")
        self.dot.setStyleSheet("color:#94A3B8; font-size:15px;")
        self.daemon_label = QLabel("后台防撤回守护未开启")
        self.daemon_label.setStyleSheet("font-weight:700; font-size:14px;")
        self.summary_pill = QLabel("0 条拦截记录", objectName="summaryPill")
        self.btn_open_dir = make_button("打开备份目录", "secondary")
        self.btn_open_dir.clicked.connect(self.open_backup_dir)
        self.btn_daemon = QPushButton("开启后台防撤回")
        self.btn_daemon.setToolTip("启动独立无 GUI 后台守护，关闭主客户端后仍持续拦截撤回并备份图片/语音/附件")
        self.btn_daemon.clicked.connect(self.toggle_daemon)
        daemon_bar.addWidget(self.dot)
        daemon_bar.addWidget(self.daemon_label)
        daemon_bar.addStretch(1)
        daemon_bar.addWidget(self.summary_pill)
        daemon_bar.addWidget(self.btn_open_dir)
        daemon_bar.addWidget(self.btn_daemon)
        cl.addLayout(daemon_bar)

        row1 = QHBoxLayout()
        row1.setSpacing(8)
        self.kw_edit = QLineEdit(placeholderText="搜索撤回原文、发送人、文件名或撤回提示…")
        self.kw_edit.setClearButtonEnabled(True)
        self.kw_edit.returnPressed.connect(self.start_query)
        self.btn_refresh = QPushButton("刷新列表")
        self.btn_refresh.clicked.connect(self.start_query)
        row1.addWidget(self.kw_edit, 1)
        row1.addWidget(self.btn_refresh)
        cl.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(10)
        lbl_chat = QLabel("会话")
        lbl_chat.setProperty("muted", True)
        self.chat_combo = QComboBox()
        self.chat_combo.setMinimumWidth(180)
        self.chat_combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.chat_combo.setMinimumContentsLength(10)
        self.chat_combo.currentIndexChanged.connect(lambda _i: self.start_query())
        lbl_type = QLabel("原类型")
        lbl_type.setProperty("muted", True)
        self.type_combo = QComboBox()
        self.type_combo.setMinimumWidth(116)
        for t in _TYPES:
            self.type_combo.addItem(_TYPE_NAMES[t], None if t == "全部" else t)
        self.type_combo.currentIndexChanged.connect(lambda _i: self.start_query())
        row2.addWidget(lbl_chat)
        row2.addWidget(self.chat_combo, 1)
        row2.addSpacing(4)
        row2.addWidget(lbl_type)
        row2.addWidget(self.type_combo)
        cl.addLayout(row2)

        self.tip_label = QLabel(
            "开启后台防撤回守护后，可完全关闭本窗口独立挂载运行；新收到的文字、图片、语音、视频与附件一旦被撤回将自动拦截并永久备份。"
        )
        self.tip_label.setProperty("muted", True)
        self.tip_label.setWordWrap(True)
        cl.addWidget(self.tip_label)
        lay.addWidget(card)

        # 2. 拦截结果表
        self.table = make_table(["撤回时间 / 原时间", "会话", "撤回人", "原类型", "已拦截原内容（点击媒体可打开备份）"])
        self.table.setColumnWidth(0, 155)
        self.table.setColumnWidth(3, 86)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        lay.addWidget(self.table, 1)

    @staticmethod
    def _repolish(widget: QWidget):
        st = widget.style()
        if st:
            st.unpolish(widget)
            st.polish(widget)

    def _retain_worker(self, worker: QThread):
        self._workers.add(worker)

        def _on_finished(w=worker):
            self._workers.discard(w)
            if self._query_worker is w:
                self._query_worker = None

        worker.finished.connect(_on_finished)

    def on_show(self):
        if self.chat_combo.count() == 0:
            self._fill_chats()
        self.sync_daemon_status()
        self.start_query()
        if not self._poll_timer.isActive():
            self._poll_timer.start()

    def on_backend_changed(self):
        cur = self.chat_combo.currentData()
        self.chat_combo.blockSignals(True)
        self.chat_combo.clear()
        self._fill_chats()
        idx = self.chat_combo.findData(cur)
        if idx >= 0:
            self.chat_combo.setCurrentIndex(idx)
        self.chat_combo.blockSignals(False)
        self.sync_daemon_status()
        self.start_query()

    def _fill_chats(self):
        self.chat_combo.blockSignals(True)
        self.chat_combo.addItem("全部会话", None)
        b = self.main.backend
        if b:
            try:
                for s in b.sessions()[:500]:
                    self.chat_combo.addItem(s.get("display_name") or s["username"], s["username"])
            except Exception:
                pass
        self.chat_combo.blockSignals(False)

    # ---------- 后台守护状态与控制 ----------

    def sync_daemon_status(self) -> dict | None:
        b = self.main.backend
        if not b:
            self.dot.setStyleSheet("color:#94A3B8; font-size:15px;")
            self.daemon_label.setText("后端未就绪（请先在 主页 提取密钥）")
            return None
        try:
            st = b.daemon_status()
        except Exception:
            return None
        if st.get("running"):
            pid = st.get("pid") or "?"
            tables = st.get("locked_tables") or 0
            total = st.get("revoked_total") or 0
            self.dot.setStyleSheet("color:#07C160; font-size:15px;")
            self.daemon_label.setText(
                f"后台防撤回守护运行中（PID {pid} · 锁定 {tables} 表 · 关闭窗口仍继续拦截）"
            )
            self.btn_daemon.setEnabled(True)
            self.btn_daemon.setText("停止后台守护")
            self.btn_daemon.setProperty("danger", True)
            self._repolish(self.btn_daemon)
            self.summary_pill.setText(f"累计拦截 {total} 条")
        else:
            self.dot.setStyleSheet("color:#94A3B8; font-size:15px;")
            self.daemon_label.setText("后台防撤回守护未开启")
            self.btn_daemon.setEnabled(True)
            self.btn_daemon.setText("开启后台防撤回")
            self.btn_daemon.setProperty("danger", False)
            self._repolish(self.btn_daemon)
        return st

    def _auto_check_updates(self):
        if not self.isVisible():
            return
        st = self.sync_daemon_status()
        if st is None:
            return
        rseq = int(st.get("latest_revoke_seq") or 0)
        if self._last_known_rseq >= 0 and rseq > self._last_known_rseq:
            self._last_known_rseq = rseq
            self.start_query()
        elif self._last_known_rseq < 0:
            self._last_known_rseq = rseq

    def toggle_daemon(self):
        b = self.main.backend
        if not b:
            return
        if any(isinstance(w, _DaemonToggleWorker) and w.isRunning() for w in self._workers):
            return
        running = bool(b.daemon_status().get("running"))
        action = "stop" if running else "start"
        self.btn_daemon.setEnabled(False)
        self.btn_daemon.setText("启动中…" if action == "start" else "停止中…")
        worker = _DaemonToggleWorker(b, action)
        self._retain_worker(worker)
        worker.done.connect(self._on_toggle_done)
        worker.failed.connect(self._on_toggle_failed)
        worker.start()

    def _on_toggle_done(self, action: str, res: object):
        if action == "start" and isinstance(res, dict):
            logbus.log(f"后台防撤回守护已开启（PID {res.get('pid')}）")
        else:
            logbus.log("后台防撤回守护已停止")
        self.sync_daemon_status()
        self.start_query()

    def _on_toggle_failed(self, action: str, err: str):
        logbus.log(f"后台防撤回守护{('启动' if action == 'start' else '停止')}失败：{err}")
        self.sync_daemon_status()
        self.tip_label.setText(f"守护操作失败：{err}")

    def open_backup_dir(self):
        b = self.main.backend
        paths = DaemonPaths.from_dir(b.daemon_dir if b else None)
        paths.revoked_media_dir.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(paths.revoked_media_dir)))

    # ---------- 列表加载与渲染 ----------

    def start_query(self):
        b = self.main.backend
        if not b:
            return
        if self._query_worker and self._query_worker.isRunning():
            self._query_worker.wait(5000)
        worker = _RevokedQueryWorker(
            b,
            self.kw_edit.text().strip(),
            self.chat_combo.currentData(),
            self.type_combo.currentData(),
        )
        self._query_worker = worker
        self._retain_worker(worker)
        self.btn_refresh.setEnabled(False)
        worker.loaded.connect(self._render_rows)
        worker.failed.connect(self._on_query_failed)
        worker.start()

    def _on_query_failed(self, err: str):
        self.btn_refresh.setEnabled(True)
        self.tip_label.setText(f"读取拦截记录出错：{err}")

    def _render_rows(self, items: list[dict]):
        self.btn_refresh.setEnabled(True)
        self.summary_pill.setText(f"当前显示 {len(items)} 条")
        if items:
            max_rseq = max(int(m.get("_revoke_seq") or 0) for m in items)
            self._last_known_rseq = max(self._last_known_rseq, max_rseq)
        self.table.setUpdatesEnabled(False)
        try:
            self.table.setRowCount(0)
            for m in items:
                self._append_row(m)
        finally:
            self.table.setUpdatesEnabled(True)

    def _append_row(self, m: dict):
        r = self.table.rowCount()
        self.table.insertRow(r)

        rev_ts = m.get("_revoked_at")
        rev_str = time.strftime("%m-%d %H:%M:%S", time.localtime(rev_ts)) if rev_ts else "-"
        orig_time = (m.get("time") or "")[5:]
        time_cell = f"{rev_str}\n(发于 {orig_time})" if orig_time else rev_str
        t_item = QTableWidgetItem(time_cell)
        self.table.setItem(r, 0, t_item)
        self.table.setRowHeight(r, 48)

        self.table.setItem(r, 1, QTableWidgetItem(m.get("talker_name") or m.get("talker") or ""))
        who = m.get("sender_name") or m.get("sender") or ("我" if m.get("direction") == "sent" else "")
        self.table.setItem(r, 2, QTableWidgetItem(who))

        badge_box = QWidget()
        hb = QHBoxLayout(badge_box)
        hb.setContentsMargins(6, 2, 6, 2)
        hb.addWidget(TypeBadge(m.get("type") or ""))
        hb.addStretch(1)
        self.table.setCellWidget(r, 3, badge_box)

        content_widget = self._build_content_widget(r, m)
        if isinstance(content_widget, QWidget):
            self.table.setCellWidget(r, 4, content_widget)
        else:
            self.table.setItem(r, 4, QTableWidgetItem(str(content_widget)))

    def _build_content_widget(self, row: int, m: dict):
        tip = m.get("_revoke_tip") or "已撤回"
        mtype = str(m.get("type") or "")

        # 1. 图片 / 视频 / 表情缩略图 + 原文案
        preview = m.get("_preview_path")
        open_target = m.get("_open_path") or preview
        if preview and Path(str(preview)).is_file():
            pm = QPixmap(str(preview))
            if not pm.isNull():
                pm = pm.scaledToHeight(60, Qt.TransformationMode.SmoothTransformation)
                w = QWidget()
                h = QHBoxLayout(w)
                h.setContentsMargins(6, 4, 6, 4)
                h.setSpacing(10)
                thumb = QLabel()
                thumb.setPixmap(pm)
                thumb.setFixedSize(pm.size())
                thumb.setCursor(Qt.CursorShape.PointingHandCursor)
                thumb.setToolTip(f"点击打开已备份文件：\n{open_target}")
                thumb.mousePressEvent = lambda _e, p=str(open_target): QDesktopServices.openUrl(
                    QUrl.fromLocalFile(p)
                )
                desc = QLabel(f"{msg_preview(m, 90)}\n({tip})")
                desc.setWordWrap(True)
                h.addWidget(thumb)
                h.addWidget(desc, 1)
                self.table.setRowHeight(row, 70)
                return w

        # 2. 语音 / 附件文件点击打开备份
        voice_path = m.get("_revoked_voice_path")
        file_path = (m.get("file") or {}).get("path") if isinstance(m.get("file"), dict) else None
        backup_list = m.get("_backup_media") or m.get("media_files") or []
        clickable = next(
            (str(p) for p in (voice_path, file_path, *backup_list) if p and Path(str(p)).is_file()),
            None,
        )
        if clickable and mtype in ("voice", "video", "appmsg/file", "image"):
            w = QWidget()
            h = QHBoxLayout(w)
            h.setContentsMargins(6, 4, 6, 4)
            h.setSpacing(8)
            btn_label = "▶ 播放备份语音" if mtype == "voice" else "打开备份文件"
            open_btn = make_button(btn_label, "secondary")
            open_btn.setToolTip(clickable)
            open_btn.clicked.connect(lambda _c=False, p=clickable: QDesktopServices.openUrl(QUrl.fromLocalFile(p)))
            txt = QLabel(f"{msg_preview(m, 90)}  ·  {tip}")
            txt.setWordWrap(True)
            h.addWidget(open_btn)
            h.addWidget(txt, 1)
            return w

        return f"{msg_preview(m, 140)}  （{tip}）"

    def on_close(self):
        # 关闭主窗口绝不停止后台防撤回守护进程，仅清理界面轮询与异步读取线程
        self._poll_timer.stop()
        for worker in list(self._workers):
            if worker.isRunning():
                worker.wait(10000)
        self._workers.clear()
        self._query_worker = None
