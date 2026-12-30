"""实时监听页：嵌入式 watcher，跳过历史消息、仅捕获启动后的新消息并限流上屏，避免卡死。"""

from __future__ import annotations

from collections import deque

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QPixmap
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

from wxwatch.gui import logbus
from wxwatch.gui.backend import msg_preview
from wxwatch.gui.widgets import TypeBadge, make_table

MAX_ROWS = 500
_FLUSH_INTERVAL_MS = 50
_FLUSH_BATCH_SIZE = 25
_DAEMON_POLL_MS = 400


class _DaemonControlWorker(QThread):
    done = Signal(str, object)  # action ('start' | 'stop'), result dict | bool
    failed = Signal(str, str)   # action, error_msg

    def __init__(self, backend, action: str):
        super().__init__()
        self.backend = backend
        self.action = action

    def run(self):
        try:
            if self.action == "start":
                res = self.backend.start_daemon()
            else:
                res = self.backend.stop_daemon()
            self.done.emit(self.action, res)
        except Exception as exc:
            self.failed.emit(self.action, str(exc))


class _LiveWorker(QThread):
    new_msg = Signal(dict)
    ready = Signal(int)  # 锁定的会话表数量
    error = Signal(str)

    def __init__(self, backend):
        super().__init__()
        self.backend = backend
        self.watcher = None
        self._stopping = False

    def _on_message(self, m: dict):
        if self._stopping:
            return
        # 图片/表情缩略图解析放在后台监听线程完成，绝不阻塞 Qt 主线程
        if m.get("type") in ("image", "emoji", "appmsg/emoji"):
            try:
                preview, open_path = self.backend.media_preview_for(m)
                if preview:
                    m = dict(m)
                    m["_preview_path"] = preview
                if open_path:
                    m = dict(m)
                    m["_open_path"] = open_path
            except Exception:
                pass
        if not self._stopping:
            self.new_msg.emit(m)

    def _on_ready(self, table_count: int):
        if not self._stopping:
            self.ready.emit(table_count)

    def run(self):
        try:
            self.watcher = self.backend.make_watcher(
                on_message=self._on_message,
                skip_history=True,
                on_ready=self._on_ready,
            )
            self.watcher.start()  # 阻塞循环，直到 stop()
        except Exception as e:
            if not self._stopping:
                self.error.emit(str(e))

    def stop(self):
        self._stopping = True
        if self.watcher:
            self.watcher.stop()


class LivePage(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        self._worker: _LiveWorker | None = None
        self._ctl_workers: list[_DaemonControlWorker] = []
        self._daemon_store = None
        self._daemon_attached = False
        self._daemon_seq = 0
        self._daemon_revoke_seq = 0
        self._daemon_poll_ticks = 0
        self._pending: deque[dict] = deque(maxlen=MAX_ROWS)
        self._flush_timer = QTimer(self)
        self._flush_timer.setInterval(_FLUSH_INTERVAL_MS)
        self._flush_timer.timeout.connect(self._flush_pending)
        self._daemon_timer = QTimer(self)
        self._daemon_timer.setInterval(_DAEMON_POLL_MS)
        self._daemon_timer.timeout.connect(self._poll_daemon)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 18, 24, 18)
        lay.setSpacing(14)

        card = QFrame(objectName="card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(16, 14, 16, 14)
        cl.setSpacing(10)

        top = QHBoxLayout()
        top.setSpacing(8)
        self.dot = QLabel("●")
        self.dot.setStyleSheet("color:#94A3B8; font-size:15px;")
        self.status = QLabel("未启动")
        self.status.setStyleSheet("font-weight:700; font-size:14px;")
        self.count_label = QLabel("0 条新消息", objectName="summaryPill")
        self.daemon_btn = QPushButton("开启后台守护")
        self.daemon_btn.setToolTip("启动独立无 GUI 守护进程，关闭本窗口后仍在后台持续监听入库")
        self.daemon_btn.clicked.connect(self.toggle_daemon)
        self.btn = QPushButton("窗口内监听")
        self.btn.setToolTip("仅在当前主窗口运行期间临时监听，关闭窗口自动停止")
        self.btn.clicked.connect(self.toggle)
        top.addWidget(self.dot)
        top.addWidget(self.status)
        top.addStretch(1)
        top.addWidget(self.count_label)
        top.addWidget(self.daemon_btn)
        top.addWidget(self.btn)
        cl.addLayout(top)

        # 过滤条：按会话或发言人过滤（默认全部；只影响上屏，不影响底层监听）
        frow = QHBoxLayout()
        frow.setSpacing(10)
        lbl_chat = QLabel("会话")
        lbl_chat.setProperty("muted", True)
        frow.addWidget(lbl_chat)
        self.chat_combo = QComboBox()
        self.chat_combo.setMinimumWidth(180)
        self.chat_combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.chat_combo.setMinimumContentsLength(10)
        frow.addWidget(self.chat_combo, 1)
        lbl_sender = QLabel("发言人")
        lbl_sender.setProperty("muted", True)
        frow.addWidget(lbl_sender)
        self.sender_edit = QLineEdit(placeholderText="留空 = 全部（按昵称/微信号模糊匹配）")
        self.sender_edit.setClearButtonEnabled(True)
        frow.addWidget(self.sender_edit, 1)
        cl.addLayout(frow)

        tip = QLabel(
            "支持「开启后台守护」脱离主窗口独立常驻运行（关闭主客户端后继续监听入库，为防撤回等后台能力提供实时流），"
            "也可使用「窗口内监听」仅在当前界面临时预览。"
        )
        tip.setProperty("muted", True)
        tip.setWordWrap(True)
        cl.addWidget(tip)
        lay.addWidget(card)

        self.table = make_table(["时间", "会话", "发言人", "类型", "内容"])
        self.table.setColumnWidth(3, 106)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        lay.addWidget(self.table, 1)
        self._count = 0
        self._filtered = 0

    # ---------- 会话下拉 ----------

    def on_show(self):
        if self.chat_combo.count() == 0:
            self._fill_chats()
        self.sync_daemon_state()

    def on_backend_changed(self):
        cur = self.chat_combo.currentData()
        self.chat_combo.clear()
        self._fill_chats()
        i = self.chat_combo.findData(cur)
        if i >= 0:
            self.chat_combo.setCurrentIndex(i)
        self.sync_daemon_state()

    def _fill_chats(self):
        self.chat_combo.addItem("全部会话", None)
        b = self.main.backend
        if not b:
            return
        try:
            for s in b.sessions()[:500]:
                self.chat_combo.addItem(
                    s.get("display_name") or s["username"],
                    s["username"],
                )
        except Exception:
            pass

    # ---------- 监听控制 ----------

    @staticmethod
    def _repolish_widget(widget: QWidget):
        st = widget.style()
        if st:
            st.unpolish(widget)
            st.polish(widget)

    def _repolish_btn(self):
        self._repolish_widget(self.btn)

    # ---------- 独立后台守护连接与启停 ----------

    def _close_daemon_store(self):
        if self._daemon_store is not None:
            try:
                self._daemon_store.close()
            except Exception:
                pass
            self._daemon_store = None

    def _detach_daemon_view(self, *, update_ui: bool = True):
        self._daemon_timer.stop()
        self._daemon_attached = False
        self._close_daemon_store()
        if update_ui:
            self.daemon_btn.setEnabled(True)
            self.daemon_btn.setText("开启后台守护")
            self.daemon_btn.setProperty("danger", False)
            self._repolish_widget(self.daemon_btn)
            self.btn.setEnabled(True)
            if not (self._worker and self._worker.isRunning()):
                self.dot.setStyleSheet("color:#94A3B8; font-size:15px;")
                self.status.setText("未启动")

    def _attach_daemon_view(self, st: dict):
        b = self.main.backend
        if not b:
            return
        if self._worker and self._worker.isRunning():
            self.stop()
        if self._daemon_store is None:
            self._daemon_store = b.open_daemon_store()
        # 首次挂载时回填后台最近捕获的消息，之后仅按 _daemon_seq 增量拉取
        if self._daemon_seq == 0:
            self._daemon_revoke_seq = self._daemon_store.latest_revoke_seq()
            recent = self._daemon_store.fetch_recent(limit=100)
            for seq, msg in recent:
                self._daemon_seq = max(self._daemon_seq, seq)
                self._enqueue(msg)
            if not recent:
                self._daemon_seq = self._daemon_store.latest_seq()
        self._daemon_attached = True
        if not self._flush_timer.isActive():
            self._flush_timer.start()
        if not self._daemon_timer.isActive():
            self._daemon_timer.start()
        self._apply_daemon_status_label(st)
        self.daemon_btn.setEnabled(True)
        self.daemon_btn.setText("停止后台守护")
        self.daemon_btn.setProperty("danger", True)
        self._repolish_widget(self.daemon_btn)
        self.btn.setEnabled(False)

    def _apply_daemon_status_label(self, st: dict):
        pid = st.get("pid") or "?"
        tables = st.get("locked_tables") or 0
        revoked = st.get("revoked_total") or 0
        self.dot.setStyleSheet("color:#07C160; font-size:15px;")
        self.status.setText(
            f"后台守护运行中（PID {pid} · 锁定 {tables} 表 · 已拦截撤回 {revoked} 条 · 关闭窗口继续运行）"
        )

    def sync_daemon_state(self):
        b = self.main.backend
        if not b:
            return
        try:
            st = b.daemon_status()
        except Exception:
            return
        if st.get("running"):
            if not self._daemon_attached:
                logbus.log(f"已连接到运行中的后台守护（PID {st.get('pid')}）")
            self._attach_daemon_view(st)
        elif self._daemon_attached:
            self._detach_daemon_view(update_ui=True)

    def _poll_daemon(self):
        b = self.main.backend
        if not b or not self._daemon_attached:
            return
        if self._daemon_store is None:
            try:
                self._daemon_store = b.open_daemon_store()
            except Exception:
                return
        try:
            rows = self._daemon_store.fetch_since(self._daemon_seq, limit=100)
            rev_rows = self._daemon_store.fetch_revoked_since(self._daemon_revoke_seq, limit=50)
        except Exception:
            return
        newly_seen_revoked_seqs: set[int] = set()
        for seq, msg in rows:
            self._daemon_seq = max(self._daemon_seq, seq)
            if msg.get("_revoked"):
                newly_seen_revoked_seqs.add(seq)
            self._enqueue(msg)
        for rseq, rmsg in rev_rows:
            self._daemon_revoke_seq = max(self._daemon_revoke_seq, rseq)
            if rmsg.get("_seq") not in newly_seen_revoked_seqs:
                self._enqueue(rmsg)
        self._daemon_poll_ticks += 1
        if self._daemon_poll_ticks % 5 == 0:
            try:
                st = b.daemon_status()
            except Exception:
                return
            if st.get("running"):
                self._apply_daemon_status_label(st)
            else:
                logbus.log("检测到后台守护进程已停止")
                self._detach_daemon_view(update_ui=True)

    def toggle_daemon(self):
        b = self.main.backend
        if not b:
            self.status.setText("后端未就绪（先到 主页 检查密钥）")
            return
        if any(w.isRunning() for w in self._ctl_workers):
            return
        action = "stop" if self._daemon_attached or b.daemon_status().get("running") else "start"
        self.daemon_btn.setEnabled(False)
        if action == "start":
            self.dot.setStyleSheet("color:#F59E0B; font-size:15px;")
            self.status.setText("正在挂载独立后台守护进程…")
            self.daemon_btn.setText("启动中…")
        else:
            self.status.setText("正在停止后台守护进程…")
            self.daemon_btn.setText("停止中…")
        worker = _DaemonControlWorker(b, action)
        self._ctl_workers.append(worker)
        worker.done.connect(self._on_daemon_ctl_done)
        worker.failed.connect(self._on_daemon_ctl_failed)
        worker.finished.connect(lambda w=worker: self._cleanup_ctl_worker(w))
        worker.start()

    def _cleanup_ctl_worker(self, worker: _DaemonControlWorker):
        if worker in self._ctl_workers:
            self._ctl_workers.remove(worker)
        worker.deleteLater()

    def _on_daemon_ctl_done(self, action: str, res: object):
        if action == "start" and isinstance(res, dict):
            logbus.log(f"独立后台守护已启动（PID {res.get('pid')}，锁定 {res.get('locked_tables')} 张表）")
            self._attach_daemon_view(res)
        else:
            logbus.log("独立后台守护已停止")
            self._detach_daemon_view(update_ui=True)

    def _on_daemon_ctl_failed(self, action: str, err: str):
        self.daemon_btn.setEnabled(True)
        logbus.log(f"后台守护{('启动' if action == 'start' else '停止')}失败：{err}")
        self.sync_daemon_state()
        if not self._daemon_attached:
            self.daemon_btn.setText("开启后台守护")
            self.daemon_btn.setProperty("danger", False)
            self._repolish_widget(self.daemon_btn)
            self.dot.setStyleSheet("color:#EF4444; font-size:15px;")
            self.status.setText(f"后台守护出错: {err}")

    def toggle(self):
        if self._worker and self._worker.isRunning():
            self.stop()
        else:
            self.start()

    def start(self):
        b = self.main.backend
        if not b:
            self.status.setText("后端未就绪（先到 主页 检查密钥）")
            return
        self._pending.clear()
        self._worker = _LiveWorker(b)
        self._worker.new_msg.connect(self._enqueue)
        self._worker.ready.connect(self._on_ready)
        self._worker.error.connect(self._on_error)
        self._worker.start()
        self._flush_timer.start()
        self.dot.setStyleSheet("color:#F59E0B; font-size:15px;")
        self.status.setText("正在初始化游标（跳过历史消息）…")
        self.btn.setText("停止监听")
        self.btn.setProperty("danger", True)
        self._repolish_btn()
        logbus.log("实时监听启动中（正在锁定当前消息游标）")

    def _on_ready(self, table_count: int):
        if not (self._worker and self._worker.isRunning()):
            return
        self.dot.setStyleSheet("color:#07C160; font-size:15px;")
        self.status.setText(f"监听中（已锁定 {table_count} 个会话，仅接收新消息）")
        logbus.log(f"实时监听已就绪（已跳过历史记录，锁定 {table_count} 张消息表）")

    def stop(self):
        self._flush_timer.stop()
        self._pending.clear()
        if self._worker:
            self._worker.stop()
            self._worker.wait(5000)
            self._worker = None
        self.dot.setStyleSheet("color:#94A3B8; font-size:15px;")
        self.status.setText("已停止")
        self.btn.setText("窗口内监听")
        self.btn.setProperty("danger", False)
        self._repolish_btn()
        logbus.log(f"实时监听已停止（本次上屏 {self._count} 条）")

    def _match(self, m: dict) -> bool:
        """会话/发言人过滤；都在变化时立即生效，无需重启监听。"""
        talker = self.chat_combo.currentData()
        if talker and m.get("talker") != talker:
            return False
        kw = self.sender_edit.text().strip().lower()
        if kw:
            sender = (m.get("sender_name") or m.get("sender") or "").lower()
            if kw not in sender:
                return False
        return True

    def _enqueue(self, m: dict):
        if not self._match(m):
            self._filtered += 1
            self._sync_count()
            return
        self._pending.append(m)
        if not self._flush_timer.isActive():
            self._flush_pending()

    def _flush_pending(self):
        if not self._pending:
            return
        processed = 0
        self.table.setUpdatesEnabled(False)
        try:
            while self._pending and processed < _FLUSH_BATCH_SIZE:
                m = self._pending.popleft()
                self._insert_row(m)
                processed += 1
        finally:
            self.table.setUpdatesEnabled(True)
        if processed:
            self._sync_count()

    def _add(self, m: dict):
        """单条直接上屏入口（便于单元测试直接调用）。"""
        if not self._match(m):
            self._filtered += 1
            self._sync_count()
            return
        self._insert_row(m)
        self._sync_count()

    def _insert_row(self, m: dict):
        self.table.insertRow(0)

        def cell(c, w):
            if isinstance(w, QWidget):
                self.table.setCellWidget(0, c, w)
            else:
                self.table.setItem(0, c, QTableWidgetItem(w))

        cell(0, (m.get("time") or "")[5:])
        cell(1, m.get("talker_name") or m.get("talker") or "")
        cell(2, m.get("sender_name") or m.get("sender") or "")
        badge_cell = QWidget()
        h = QHBoxLayout(badge_cell)
        h.setContentsMargins(6, 2, 6, 2)
        h.setSpacing(4)
        h.addWidget(TypeBadge(m.get("type") or ""))
        if m.get("_revoked"):
            rev_lab = QLabel("撤回")
            rev_lab.setStyleSheet(
                "color:#DC2626; background:#FEE2E2; border-radius:5px;"
                "padding:2px 5px; font-size:10px; font-weight:700;"
            )
            h.addWidget(rev_lab)
        h.addStretch(1)
        cell(3, badge_cell)
        cell(4, self._content_cell(m))
        while self.table.rowCount() > MAX_ROWS:
            self.table.removeRow(self.table.rowCount() - 1)
        self._count += 1

    def _sync_count(self):
        txt = f"{self._count} 条新消息"
        if self._filtered:
            txt += f"（已过滤 {self._filtered} 条）"
        self.count_label.setText(txt)

    def _content_cell(self, m: dict):
        """图片/表情消息尽量显示缩略图 + 文字预览；仅使用后台已解析路径，绝不在主线程阻塞 IO。"""
        prefix = f"[已拦截撤回 · {m.get('_revoke_tip') or '撤回'}] " if m.get("_revoked") else ""
        if m.get("type") in ("image", "emoji", "appmsg/emoji"):
            try:
                preview = m.get("_preview_path")
                pm = QPixmap(preview) if preview else QPixmap()
                if not pm.isNull():
                    if pm.height() > 56:
                        pm = pm.scaledToHeight(56, Qt.TransformationMode.SmoothTransformation)
                    thumb = QLabel()
                    thumb.setPixmap(pm)
                    w = QWidget()
                    h = QHBoxLayout(w)
                    h.setContentsMargins(6, 2, 6, 2)
                    h.addWidget(thumb)
                    h.addWidget(QLabel(prefix + msg_preview(m, 100)))
                    h.addStretch(1)
                    self.table.setRowHeight(0, 64)
                    return w
            except Exception:
                pass
        return prefix + msg_preview(m, 100)

    def _on_error(self, e: str):
        self.status.setText(f"出错: {e}")
        logbus.log(f"实时监听出错：{e}")
        self.stop()

    def on_close(self):
        # 关闭主窗口时仅断开显示层轮询与窗口内临时线程，绝不终止独立后台守护进程
        self._detach_daemon_view(update_ui=False)
        for w in list(self._ctl_workers):
            if w.isRunning():
                w.wait(5000)
        self._ctl_workers.clear()
        self.stop()
