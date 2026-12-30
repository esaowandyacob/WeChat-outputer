"""朋友圈浏览与导出页：支持按起止日期 + 指定一位或多位好友筛选、流式预览与 HTML/JSON/TXT 导出。"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QDate, Qt, QThread, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QPixmap
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDateEdit,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from wxwatch.gui import logbus
from wxwatch.gui.backend import OUTPUT_DIR
from wxwatch.gui.widgets import make_button, make_step_badge, make_table

_ROLE_USERNAME = Qt.ItemDataRole.UserRole
_ROLE_DISPLAY = Qt.ItemDataRole.UserRole + 1


class _AuthorsWorker(QThread):
    loaded = Signal(list)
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


class _MomentsPreviewWorker(QThread):
    loaded = Signal(list)
    progressed = Signal(int, int)
    failed = Signal(str)

    def __init__(
        self,
        backend,
        usernames: list[str] | None,
        start_ts: int | None,
        end_ts: int | None,
        keyword: str,
        limit: int = 200,
    ):
        super().__init__()
        self.backend = backend
        self.usernames = usernames
        self.start_ts = start_ts
        self.end_ts = end_ts
        self.keyword = keyword
        self.limit = limit
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        try:
            items = list(
                self.backend.iter_moments(
                    usernames=self.usernames,
                    start_ts=self.start_ts,
                    end_ts=self.end_ts,
                    keyword=self.keyword,
                    limit=self.limit,
                    prepare_preview=True,
                    cancel=lambda: self._cancel,
                    progress=lambda sc, yd: self.progressed.emit(sc, yd),
                )
            )
            if not self._cancel:
                self.loaded.emit(items)
        except Exception as exc:
            if not self._cancel:
                self.failed.emit(str(exc))


class _MomentsExportWorker(QThread):
    done = Signal(dict)
    progressed = Signal(int, int)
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
                cancel=lambda: self._cancel,
                progress=lambda sc, yd: self.progressed.emit(sc, yd),
            )
            if not self._cancel:
                self.done.emit(res)
        except Exception as exc:
            if not self._cancel:
                self.failed.emit(str(exc))


class MomentsPage(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        self._authors: list[dict] = []
        self._selected_users: set[str] = set()
        self._workers: set[QThread] = set()
        self._preview_worker: _MomentsPreviewWorker | None = None
        self._export_worker: _MomentsExportWorker | None = None

        root = QHBoxLayout(self)
        root.setContentsMargins(24, 18, 24, 18)
        root.setSpacing(14)

        # ---------- 左侧：好友多选卡片 ----------
        left_card = QFrame(objectName="card")
        left_card.setFixedWidth(286)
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
        self.btn_clear_sel = make_button("清空选择", "chip")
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

        # ---------- 右侧：日期筛选 + 导出控制 + 预览表 ----------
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

        # 日期行
        date_row = QHBoxLayout()
        date_row.setSpacing(8)
        self.start_check = QCheckBox("开始日期")
        self.start_date = QDateEdit(QDate.currentDate().addMonths(-1))
        self.start_date.setDisplayFormat("yyyy-MM-dd")
        self.start_date.setCalendarPopup(True)
        self.start_date.setMinimumWidth(126)
        self.start_date.setEnabled(False)
        self.start_check.toggled.connect(self.start_date.setEnabled)

        sep = QLabel("至")
        sep.setProperty("muted", True)
        self.end_check = QCheckBox("结束日期")
        self.end_date = QDateEdit(QDate.currentDate())
        self.end_date.setDisplayFormat("yyyy-MM-dd")
        self.end_date.setCalendarPopup(True)
        self.end_date.setMinimumWidth(126)
        self.end_date.setEnabled(False)
        self.end_check.toggled.connect(self.end_date.setEnabled)

        date_row.addWidget(self.start_check)
        date_row.addWidget(self.start_date)
        date_row.addWidget(sep)
        date_row.addWidget(self.end_check)
        date_row.addWidget(self.end_date)
        date_row.addSpacing(6)
        for label, days in (("近30天", 30), ("近半年", 180), ("近1年", 365), ("全部时间", 0)):
            chip = make_button(label, "chip")
            chip.clicked.connect(lambda _c=False, d=days: self._apply_quick_range(d))
            date_row.addWidget(chip)
        date_row.addStretch(1)
        tl.addLayout(date_row)

        # 关键词 + 预览按钮
        kw_row = QHBoxLayout()
        kw_row.setSpacing(8)
        self.kw_edit = QLineEdit(placeholderText="可选关键词（匹配朋友圈正文、分享标题、地点或评论）…")
        self.kw_edit.setClearButtonEnabled(True)
        self.kw_edit.returnPressed.connect(self.refresh_preview)
        self.btn_preview = make_button("预览筛选结果", "secondary")
        self.btn_preview.clicked.connect(self.refresh_preview)
        kw_row.addWidget(self.kw_edit, 1)
        kw_row.addWidget(self.btn_preview)
        tl.addLayout(kw_row)

        # 导出行
        exp_row = QHBoxLayout()
        exp_row.setSpacing(8)
        lbl_fmt = QLabel("格式")
        lbl_fmt.setProperty("muted", True)
        self.fmt_combo = QComboBox()
        self.fmt_combo.addItem("HTML 时间线画册（推荐）", "html")
        self.fmt_combo.addItem("JSON 结构化数据", "json")
        self.fmt_combo.addItem("TXT 纯文本", "txt")
        self.media_check = QCheckBox("导出本地缓存图片/视频")
        self.media_check.setChecked(True)

        default_out = OUTPUT_DIR / "moments_export"
        self.out_edit = QLineEdit(str(default_out))
        self.btn_browse = make_button("选择目录", "secondary")
        self.btn_browse.clicked.connect(self._choose_out_dir)
        self.btn_open_out = make_button("打开目录", "secondary")
        self.btn_open_out.clicked.connect(self._open_out_dir)
        self.btn_export = QPushButton("导出朋友圈")
        self.btn_export.clicked.connect(self.start_export)

        exp_row.addWidget(lbl_fmt)
        exp_row.addWidget(self.fmt_combo)
        exp_row.addWidget(self.media_check)
        exp_row.addWidget(self.out_edit, 1)
        exp_row.addWidget(self.btn_browse)
        exp_row.addWidget(self.btn_open_out)
        exp_row.addWidget(self.btn_export)
        tl.addLayout(exp_row)

        self.status = QLabel("从左侧勾选指定好友（不勾则导出全部好友），可选起止日期后点击「预览筛选结果」或「导出朋友圈」。")
        self.status.setProperty("muted", True)
        self.status.setWordWrap(True)
        tl.addWidget(self.status)
        right.addWidget(top_card)

        self.table = make_table(["发布时间", "发布人", "类型", "朋友圈内容 / 媒体 / 点赞评论"])
        self.table.setColumnWidth(0, 148)
        self.table.setColumnWidth(1, 130)
        self.table.setColumnWidth(2, 82)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        right.addWidget(self.table, 1)
        root.addLayout(right, 1)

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
            self.refresh_preview()

    def on_backend_changed(self):
        self._authors = []
        self._load_authors(refresh=True)
        self.refresh_preview()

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
                item.setToolTip(f"{dname}\n{uname}\n本地缓存动态：{cnt} 条")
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

    def _clear_user_selection(self):
        self._selected_users.clear()
        self.author_list.blockSignals(True)
        for i in range(self.author_list.count()):
            self.author_list.item(i).setCheckState(Qt.CheckState.Unchecked)
        self.author_list.blockSignals(False)
        self._update_sel_summary()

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
        self.refresh_preview()

    def _collect_filter_params(self) -> tuple[list[str] | None, int | None, int | None, str, str, str]:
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
            name_map = {a["username"]: a.get("display_name") or a["username"] for a in self._authors}
            names = [name_map.get(u, u) for u in usernames]
            user_label = "、".join(names[:4]) + (f" 等 {len(names)} 人" if len(names) > 4 else "")
        else:
            user_label = "全部好友"

        kw = self.kw_edit.text().strip()
        return usernames, start_ts, end_ts, kw, time_label, user_label

    # ---------- 预览与导出 ----------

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

        self.btn_preview.setEnabled(False)
        self.status.setText(f"正在加载朋友圈预览（{time_label} · {user_label}）…")
        w = _MomentsPreviewWorker(b, usernames, start_ts, end_ts, kw, limit=200)
        self._preview_worker = w
        self._retain_worker(w)
        w.progressed.connect(lambda sc, yd: self.status.setText(f"流式扫描中：已扫 {sc} 条，匹配 {yd} 条…"))
        w.loaded.connect(self._render_preview)
        w.failed.connect(self._on_preview_failed)
        w.start()

    def _on_preview_failed(self, err: str):
        self.btn_preview.setEnabled(True)
        self.status.setText(f"预览失败：{err}")

    def _render_preview(self, items: list[dict]):
        self.btn_preview.setEnabled(True)
        suffix = "（预览前 200 条，导出时包含全部匹配项）" if len(items) >= 200 else ""
        self.count_pill.setText(f"预览 {len(items)} 条")
        self.status.setText(f"预览就绪：显示 {len(items)} 条朋友圈{suffix}")

        self.table.setUpdatesEnabled(False)
        try:
            self.table.setRowCount(0)
            for it in items:
                self._append_feed_row(it)
        finally:
            self.table.setUpdatesEnabled(True)

    def _append_feed_row(self, it: dict):
        r = self.table.rowCount()
        self.table.insertRow(r)
        self.table.setItem(r, 0, QTableWidgetItem(it.get("time") or ""))
        self.table.setItem(r, 1, QTableWidgetItem(it.get("display_name") or it.get("username") or ""))
        self.table.setItem(r, 2, QTableWidgetItem(it.get("type_label") or "动态"))

        summary_lines: list[str] = []
        if it.get("content"):
            summary_lines.append(" ".join(str(it["content"]).split())[:140])
        if it.get("title"):
            summary_lines.append(f"🔗 {it['title']}")
        media = it.get("media") or []
        if media:
            cached_n = sum(1 for m in media if m.get("local_path"))
            summary_lines.append(f"[共 {len(media)} 项媒体，本地已缓存 {cached_n} 项]")
        social_bits: list[str] = []
        if it.get("location"):
            social_bits.append(f"📍{it['location']}")
        if it.get("likes"):
            social_bits.append(f"❤️ {len(it['likes'])}赞")
        if it.get("comments"):
            social_bits.append(f"💬 {len(it['comments'])}评")
        if social_bits:
            summary_lines.append("  ".join(social_bits))
        summary_txt = "\n".join(summary_lines) or "(无文字)"

        first_prev = next((m.get("_preview_path") for m in media if m.get("_preview_path")), None)
        if first_prev and Path(str(first_prev)).is_file():
            pm = QPixmap(str(first_prev))
            if not pm.isNull():
                pm = pm.scaledToHeight(56, Qt.TransformationMode.SmoothTransformation)
                w = QWidget()
                h = QHBoxLayout(w)
                h.setContentsMargins(6, 4, 6, 4)
                h.setSpacing(10)
                img_lab = QLabel()
                img_lab.setPixmap(pm)
                img_lab.setFixedSize(pm.size())
                txt_lab = QLabel(summary_txt)
                txt_lab.setWordWrap(True)
                h.addWidget(img_lab)
                h.addWidget(txt_lab, 1)
                self.table.setCellWidget(r, 3, w)
                self.table.setRowHeight(r, 66)
                return

        self.table.setItem(r, 3, QTableWidgetItem(summary_txt.replace("\n", "  |  ")))

    def _choose_out_dir(self):
        d = QFileDialog.getExistingDirectory(self, "选择朋友圈导出目录", self.out_edit.text().strip() or str(OUTPUT_DIR))
        if d:
            self.out_edit.setText(d)

    def _open_out_dir(self):
        p = Path(self.out_edit.text().strip() or str(OUTPUT_DIR / "moments_export"))
        p.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(p)))

    def start_export(self):
        b = self.main.backend
        if not b:
            return
        if self._export_worker and self._export_worker.isRunning():
            return
        usernames, start_ts, end_ts, kw, time_label, user_label = self._collect_filter_params()
        if start_ts is not None and end_ts is not None and start_ts > end_ts:
            QMessageBox.warning(self, "日期范围无效", "开始日期不能晚于结束日期。")
            return
        out_dir = Path(self.out_edit.text().strip() or str(OUTPUT_DIR / "moments_export"))
        fmt = str(self.fmt_combo.currentData() or "html")

        self.btn_export.setEnabled(False)
        self.btn_export.setText("导出中…")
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
        w.progressed.connect(lambda sc, yd: self.status.setText(f"正在导出：已扫描 {sc} 条，收集 {yd} 条…"))
        w.done.connect(self._on_export_done)
        w.failed.connect(self._on_export_failed)
        w.start()

    def _on_export_done(self, res: dict):
        self.btn_export.setEnabled(True)
        self.btn_export.setText("导出朋友圈")
        out_file = res.get("out_file")
        cnt = res.get("feed_count", 0)
        mcnt = res.get("media_count", 0)
        msg = f"朋友圈导出完成：共 {cnt} 条动态（本地媒体 {mcnt} 个） → {out_file}"
        self.status.setText(msg)
        logbus.log(msg)

    def _on_export_failed(self, err: str):
        self.btn_export.setEnabled(True)
        self.btn_export.setText("导出朋友圈")
        self.status.setText(f"导出失败：{err}")
        logbus.log(f"朋友圈导出失败：{err}")

    def on_close(self):
        if self._preview_worker and self._preview_worker.isRunning():
            self._preview_worker.cancel()
            self._preview_worker.wait(8000)
        if self._export_worker and self._export_worker.isRunning():
            self._export_worker.cancel()
            self._export_worker.wait(10000)
        for w in list(self._workers):
            if w.isRunning():
                w.wait(10000)
        self._workers.clear()
