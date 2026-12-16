"""批量导出页：多选可导出会话、按起止日期筛选时间范围、支持 JSON/CSV/HTML/TXT 导出。"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import html
import json
import re
import shutil
from pathlib import Path

from PySide6.QtCore import QDate, Qt, QThread, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDateEdit,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from wxwatch.gui import logbus
from wxwatch.gui.backend import msg_preview
from wxwatch.gui.style import ACCENT
from wxwatch.gui.widgets import make_button

_ILLEGAL_FILENAME_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_SYSTEM_TALKERS = frozenset({
    "filehelper",
    "fmessage",
    "newsapp",
    "notification_messages",
    "notification_center",
    "floatbottle",
    "lbsapp",
    "qqmail",
    "mphelper",
    "brandsession",
    "brandsessionholder",
    "weixin",
})


def safe_export_name(name: str, fallback: str = "chat", max_len: int = 60) -> str:
    """清理 Windows/POSIX 非法文件名字符并限制长度。"""
    cleaned = _ILLEGAL_FILENAME_RE.sub("_", (name or "").strip())
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" ._")
    if not cleaned:
        cleaned = fallback
    return cleaned[:max_len].rstrip(" ._") or fallback


def date_bounds_to_timestamps(
    start_date: dt.date | None,
    end_date: dt.date | None,
) -> tuple[int | None, int | None]:
    """把本地起止日期转换为闭区间 Unix 秒级时间戳 [start_ts, end_ts]。"""
    if start_date and end_date and start_date > end_date:
        raise ValueError("开始日期不能晚于结束日期")
    start_ts: int | None = None
    end_ts: int | None = None
    if start_date is not None:
        start_ts = int(dt.datetime(start_date.year, start_date.month, start_date.day, 0, 0, 0).timestamp())
    if end_date is not None:
        end_ts = int(dt.datetime(end_date.year, end_date.month, end_date.day, 23, 59, 59).timestamp())
    return start_ts, end_ts


def _detect_image_ext(raw: bytes) -> str:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if raw.startswith(b"GIF8"):
        return ".gif"
    if raw.startswith(b"RIFF"):
        return ".webp"
    if raw.startswith(b"BM"):
        return ".bmp"
    return ".jpg"


def _format_date_span(first_time: str | None, last_time: str | None) -> str:
    f = (first_time or "")[:10]
    l = (last_time or "")[:10]
    if f and l:
        return f if f == l else f"{f} ~ {l}"
    return l or f or "-"


def _export_rows(msgs: list[dict], media_rel_map: dict[str, str] | None = None):
    media_rel_map = media_rel_map or {}
    for m in msgs:
        rel_medias: list[str] = []
        for p in m.get("media_files") or []:
            rel_medias.append(media_rel_map.get(p, p))
        finfo = m.get("file") or {}
        fpath = finfo.get("path")
        if fpath and fpath in media_rel_map:
            rel_medias.append(media_rel_map[fpath])
        yield {
            "time": m.get("time") or "",
            "chat": m.get("talker_name") or m.get("talker") or "",
            "sender": m.get("sender_name") or m.get("sender") or "",
            "type": m.get("type") or "",
            "content": m.get("content") or m.get("title") or "",
            "file": finfo.get("name") or "",
            "media": "; ".join(rel_medias),
            "media_list": rel_medias,
            "raw": m,
        }


def write_export_file(
    msgs: list[dict],
    out_path: Path,
    fmt: str,
    title: str,
    media_rel_map: dict[str, str] | None = None,
) -> None:
    """按指定格式写出单个会话的聊天记录。"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        rows = [r["raw"] for r in _export_rows(msgs, media_rel_map)]
        out_path.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    elif fmt == "csv":
        with open(out_path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["时间", "会话", "发言人", "类型", "内容", "文件名", "媒体路径"])
            for r in _export_rows(msgs, media_rel_map):
                w.writerow([
                    r["time"], r["chat"], r["sender"], r["type"],
                    r["content"], r["file"], r["media"],
                ])
    elif fmt == "txt":
        lines = [f"=== {title}（共 {len(msgs)} 条消息）===", ""]
        for r in _export_rows(msgs, media_rel_map):
            who = r["sender"] or r["chat"] or "?"
            body = r["content"] or r["file"] or f"[{r['type']}]"
            line = f"[{r['time']}] {who}: {body}"
            if r["media"]:
                line += f"  (媒体: {r['media']})"
            lines.append(line)
        out_path.write_text("\n".join(lines), encoding="utf-8")
    elif fmt == "html":
        parts = [
            "<!doctype html><meta charset='utf-8'>",
            f"<title>{html.escape(title)}</title>",
            "<style>body{font-family:sans-serif;max-width:860px;margin:24px auto;"
            "background:#f5f6f7;color:#1f2329}h1{font-size:20px}"
            ".m{background:#fff;border-radius:10px;padding:10px 14px;margin:8px 0;"
            "box-shadow:0 1px 2px rgba(0,0,0,.06)}.meta{color:#8a8f99;font-size:12px;"
            "margin-bottom:4px}.t{color:#07c160;font-size:12px;margin-top:4px}"
            ".img{max-width:320px;max-height:320px;border-radius:6px;margin-top:6px;display:block}</style>",
            f"<h1>{html.escape(title)}（{len(msgs)} 条）</h1>",
        ]
        img_exts = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp")
        for r in _export_rows(msgs, media_rel_map):
            body = html.escape(str(r["content"] or r["file"] or "")).replace("\n", "<br>")
            media_html = ""
            for mp in r["media_list"]:
                low = mp.lower()
                esc = html.escape(mp)
                if low.endswith(img_exts) and not Path(mp).is_absolute():
                    media_html += f"<a href='{esc}' target='_blank'><img class='img' src='{esc}'></a>"
                else:
                    media_html += f"<div class='t'>📎 {esc}</div>"
            parts.append(
                f"<div class='m'><div class='meta'>{html.escape(str(r['time']))} · "
                f"{html.escape(str(r['sender'] or r['chat'] or ''))} · {html.escape(str(r['type']))}</div>"
                f"<div>{body}</div>{media_html}</div>"
            )
        out_path.write_text("\n".join(parts), encoding="utf-8")
    else:
        raise ValueError(f"不支持的导出格式: {fmt}")


def _write_html_index(out_dir: Path, exported: list[tuple[str, str, int]], time_label: str) -> Path:
    parts = [
        "<!doctype html><meta charset='utf-8'><title>微信聊天记录导出索引</title>",
        "<style>body{font-family:sans-serif;max-width:860px;margin:24px auto;"
        "background:#f5f6f7;color:#1f2329}h1{font-size:20px}.sub{color:#8a8f99;font-size:13px;margin-bottom:16px}"
        ".item{background:#fff;border-radius:8px;padding:10px 14px;margin:8px 0;display:flex;"
        "justify-content:space-between;align-items:center;box-shadow:0 1px 2px rgba(0,0,0,.05)}"
        "a{color:#07c160;text-decoration:none;font-weight:600}a:hover{text-decoration:underline}"
        ".cnt{color:#8a8f99;font-size:12px}</style>",
        f"<h1>微信聊天记录导出索引（共 {len(exported)} 个会话）</h1>",
        f"<div class='sub'>时间范围：{html.escape(time_label)}</div>",
    ]
    for title, rel_href, count in exported:
        parts.append(
            f"<div class='item'><a href='{html.escape(rel_href)}'>{html.escape(title)}</a>"
            f"<span class='cnt'>{count} 条消息</span></div>"
        )
    idx = out_dir / "index.html"
    idx.write_text("\n".join(parts), encoding="utf-8")
    return idx


def _export_media_for_messages(
    msgs: list[dict],
    media_dir: Path,
    rel_prefix: str,
    image_key: bytes | None,
    xor_key: int | None,
) -> tuple[dict[str, str], int]:
    """把消息关联的图片/视频/文件导出到 media_dir；.dat 图片尽量自动解密为明文图片。"""
    from wxwatch.imagedat import decode_dat

    rel_map: dict[str, str] = {}
    count = 0
    for m in msgs:
        for p in list(m.get("media_files") or []):
            if p in rel_map:
                continue
            fp = Path(p)
            if not fp.exists():
                continue
            media_dir.mkdir(parents=True, exist_ok=True)
            if fp.suffix.lower() == ".dat":
                raw = decode_dat(fp, image_key, xor_key)
                if raw is not None:
                    ext = _detect_image_ext(raw)
                    dst = media_dir / f"{fp.stem}{ext}"
                    if not dst.exists():
                        dst.write_bytes(raw)
                        count += 1
                    rel_map[p] = f"{rel_prefix}{dst.name}"
                    continue
            dst = media_dir / fp.name
            if not dst.exists():
                shutil.copy2(fp, dst)
                count += 1
            rel_map[p] = f"{rel_prefix}{dst.name}"
        finfo = m.get("file") or {}
        fpath = finfo.get("path")
        if fpath and fpath not in rel_map:
            fp = Path(fpath)
            if fp.exists():
                media_dir.mkdir(parents=True, exist_ok=True)
                dst = media_dir / fp.name
                if not dst.exists():
                    shutil.copy2(fp, dst)
                    count += 1
                rel_map[fpath] = f"{rel_prefix}{dst.name}"
    return rel_map, count


class _ExportSessionsWorker(QThread):
    done = Signal(list, str)  # sessions, error

    def __init__(self, backend, refresh: bool = False):
        super().__init__()
        self.backend = backend
        self.refresh = refresh
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        try:
            try:
                items = self.backend.exportable_sessions(
                    refresh=self.refresh,
                    cancel=lambda: self._cancel,
                )
            except TypeError:
                items = self.backend.exportable_sessions(refresh=self.refresh)
            if not self._cancel:
                self.done.emit(items, "")
        except Exception as e:
            if not self._cancel:
                self.done.emit([], str(e))


class _BatchExportWorker(QThread):
    progressed = Signal(int, int, str)  # done_count, total, current_title
    finished_batch = Signal(dict)

    def __init__(
        self,
        backend,
        targets: list[dict],
        fmt: str,
        out_dir: Path,
        copy_media: bool,
        start_ts: int | None,
        end_ts: int | None,
        time_label: str,
    ):
        super().__init__()
        self.backend = backend
        self.targets = targets
        self.fmt = fmt
        self.out_dir = out_dir
        self.copy_media = copy_media
        self.start_ts = start_ts
        self.end_ts = end_ts
        self.time_label = time_label
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        total = len(self.targets)
        exported_files: list[str] = []
        html_entries: list[tuple[str, str, int]] = []
        skipped: list[str] = []
        errors: list[str] = []
        total_msgs = 0
        total_media = 0
        multiple = total > 1
        has_time_filter = self.start_ts is not None or self.end_ts is not None
        used_names: set[str] = set()

        image_key: bytes | None = None
        xor_key: int | None = None
        if self.copy_media:
            try:
                image_key, xor_key = self.backend.image_keys()
            except Exception:
                image_key, xor_key = None, None

        self.out_dir.mkdir(parents=True, exist_ok=True)

        for idx, session in enumerate(self.targets, 1):
            if self._cancel:
                break
            talker = session["username"]
            title = session.get("display_name") or talker
            self.progressed.emit(idx - 1, total, title)
            try:
                msgs = self.backend.messages_for(
                    talker,
                    limit=None,
                    start_ts=self.start_ts,
                    end_ts=self.end_ts,
                )
                if not msgs:
                    if has_time_filter:
                        skipped.append(title)
                        continue
                    skipped.append(title)
                    continue

                base = safe_export_name(title, fallback=safe_export_name(talker, "chat"))
                key_name = base.casefold()
                if key_name in used_names:
                    short_id = hashlib.md5(talker.encode("utf-8")).hexdigest()[:8]
                    base = f"{base}_{short_id}"
                used_names.add(base.casefold())

                if multiple:
                    chat_dir = self.out_dir / base
                    out_path = chat_dir / ("index.html" if self.fmt == "html" else f"{base}.{self.fmt}")
                    media_dir = chat_dir / "media"
                    rel_prefix = "media/"
                else:
                    out_path = self.out_dir / f"{base}.{self.fmt}"
                    media_dir = self.out_dir / "media"
                    rel_prefix = "media/"

                media_rel_map: dict[str, str] = {}
                if self.copy_media:
                    media_rel_map, n_media = _export_media_for_messages(
                        msgs, media_dir, rel_prefix, image_key, xor_key
                    )
                    total_media += n_media

                write_export_file(msgs, out_path, self.fmt, title, media_rel_map=media_rel_map)
                exported_files.append(str(out_path))
                total_msgs += len(msgs)
                if self.fmt == "html":
                    rel_href = out_path.relative_to(self.out_dir).as_posix()
                    html_entries.append((title, rel_href, len(msgs)))
            except Exception as e:
                errors.append(f"{title}: {e}")
            self.progressed.emit(idx, total, title)

        index_path = ""
        if self.fmt == "html" and len(html_entries) > 1:
            try:
                index_path = str(_write_html_index(self.out_dir, html_entries, self.time_label))
            except Exception:
                index_path = ""

        self.finished_batch.emit({
            "cancelled": self._cancel,
            "exported_count": len(exported_files),
            "exported_files": exported_files,
            "index_path": index_path,
            "total_msgs": total_msgs,
            "total_media": total_media,
            "skipped": skipped,
            "errors": errors,
            "out_dir": str(self.out_dir),
        })


class ExportPage(QWidget):
    """批量导出页：勾选任意/全部可导出会话 + 设置起止时间范围 + 导出。"""

    def __init__(self, main):
        super().__init__()
        self.main = main
        self._sessions: list[dict] = []
        self._selected: set[str] = set()
        self._updating_table = False
        self._sess_worker: _ExportSessionsWorker | None = None
        self._export_worker: _BatchExportWorker | None = None

        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 18, 24, 18)
        lay.setSpacing(12)

        lay.addWidget(self._build_sessions_card(), 1)
        lay.addWidget(self._build_options_card())

    # ---------- 界面构建 ----------

    def _build_sessions_card(self) -> QFrame:
        card = QFrame(objectName="card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(16, 14, 16, 14)
        cl.setSpacing(10)

        header = QHBoxLayout()
        title = QLabel("① 选择要导出的聊天记录")
        title.setStyleSheet("font-weight:600; font-size:14px;")
        self.sel_summary = QLabel("尚未加载会话")
        self.sel_summary.setProperty("muted", True)
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.sel_summary)
        cl.addLayout(header)

        # 筛选 + 快捷选择栏
        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.filter_edit = QLineEdit(placeholderText="搜索会话名称或微信号…")
        self.filter_edit.textChanged.connect(self._render_table)
        self.type_combo = QComboBox()
        self.type_combo.addItem("全部类型", "all")
        self.type_combo.addItem("仅私聊", "single")
        self.type_combo.addItem("仅群聊", "group")
        self.type_combo.currentIndexChanged.connect(self._render_table)
        self.hide_sys_check = QCheckBox("隐藏系统/服务号")
        self.hide_sys_check.setChecked(True)
        self.hide_sys_check.toggled.connect(self._render_table)

        btn_all = make_button("全选", "secondary")
        btn_all.clicked.connect(self.select_all_visible)
        btn_invert = make_button("反选", "secondary")
        btn_invert.clicked.connect(self.invert_visible)
        btn_clear = make_button("清空选择", "secondary")
        btn_clear.clicked.connect(self.clear_selection)
        self.btn_refresh = make_button("刷新", "secondary")
        self.btn_refresh.clicked.connect(lambda: self.refresh_sessions(force=True))

        bar.addWidget(self.filter_edit, 2)
        bar.addWidget(self.type_combo)
        bar.addWidget(self.hide_sys_check)
        bar.addWidget(btn_all)
        bar.addWidget(btn_invert)
        bar.addWidget(btn_clear)
        bar.addWidget(self.btn_refresh)
        cl.addLayout(bar)

        # 会话表格
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["会话", "类型", "消息数", "消息时间范围", "最近消息"])
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 220)
        self.table.setColumnWidth(1, 64)
        self.table.setColumnWidth(2, 84)
        self.table.setColumnWidth(3, 190)
        self.table.itemChanged.connect(self._on_item_changed)
        self.table.cellDoubleClicked.connect(self._on_row_double_clicked)
        cl.addWidget(self.table, 1)
        return card

    def _build_options_card(self) -> QFrame:
        card = QFrame(objectName="card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(16, 14, 16, 14)
        cl.setSpacing(10)

        title = QLabel("② 时间范围与导出设置")
        title.setStyleSheet("font-weight:600; font-size:14px;")
        cl.addWidget(title)

        # 时间范围行
        time_row = QHBoxLayout()
        time_row.setSpacing(8)
        self.start_check = QCheckBox("开始日期")
        self.start_date = QDateEdit(QDate.currentDate().addMonths(-1))
        self.start_date.setDisplayFormat("yyyy-MM-dd")
        self.start_date.setCalendarPopup(True)
        self.start_date.setEnabled(False)
        self.start_check.toggled.connect(self.start_date.setEnabled)

        self.end_check = QCheckBox("结束日期")
        self.end_date = QDateEdit(QDate.currentDate())
        self.end_date.setDisplayFormat("yyyy-MM-dd")
        self.end_date.setCalendarPopup(True)
        self.end_date.setEnabled(False)
        self.end_check.toggled.connect(self.end_date.setEnabled)

        time_row.addWidget(self.start_check)
        time_row.addWidget(self.start_date)
        time_row.addWidget(QLabel("至"))
        time_row.addWidget(self.end_check)
        time_row.addWidget(self.end_date)

        for label, days in (("全部时间", None), ("近 7 天", 7), ("近 30 天", 30), ("近 1 年", 365), ("今年", 0)):
            btn = make_button(label, "secondary")
            btn.clicked.connect(lambda _=False, d=days: self.apply_time_preset(d))
            time_row.addWidget(btn)
        time_row.addStretch(1)
        cl.addLayout(time_row)

        # 格式 + 媒体行
        fmt_row = QHBoxLayout()
        fmt_row.setSpacing(12)
        fmt_row.addWidget(QLabel("导出格式"))
        self.fmt_group = QButtonGroup(self)
        self.fmts: dict[QRadioButton, str] = {}
        for fmt, label in (
            ("html", "HTML（可读页面）"),
            ("json", "JSON（完整结构）"),
            ("csv", "CSV（表格）"),
            ("txt", "TXT（纯文本）"),
        ):
            rb = QRadioButton(label)
            self.fmt_group.addButton(rb)
            self.fmts[rb] = fmt
            fmt_row.addWidget(rb)
        self.fmt_group.buttons()[0].setChecked(True)
        self.media_check = QCheckBox("同时导出图片/视频/文件（V2 图片自动解密）")
        fmt_row.addSpacing(12)
        fmt_row.addWidget(self.media_check)
        fmt_row.addStretch(1)
        cl.addLayout(fmt_row)

        # 输出目录 + 执行按钮
        out_row = QHBoxLayout()
        out_row.setSpacing(8)
        out_row.addWidget(QLabel("输出目录"))
        default_dir = Path.home() / "Desktop" / "WeChatExport"
        self.out_dir_edit = QLineEdit(str(default_dir))
        btn_browse = make_button("浏览…", "secondary")
        btn_browse.clicked.connect(self._browse_out_dir)
        self.btn_open_dir = make_button("打开目录", "secondary")
        self.btn_open_dir.clicked.connect(self._open_out_dir)
        self.btn_export = QPushButton("导出已选会话")
        self.btn_export.clicked.connect(self.start_export)
        self.btn_cancel = make_button("停止", "danger")
        self.btn_cancel.setVisible(False)
        self.btn_cancel.clicked.connect(self.cancel_export)

        out_row.addWidget(self.out_dir_edit, 1)
        out_row.addWidget(btn_browse)
        out_row.addWidget(self.btn_open_dir)
        out_row.addWidget(self.btn_export)
        out_row.addWidget(self.btn_cancel)
        cl.addLayout(out_row)

        # 进度条 + 状态
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        cl.addWidget(self.progress)

        self.status = QLabel("提示：不勾选起止日期即导出全部时间；勾选多个或全选会话时，每个会话会自动独立保存到子目录。")
        self.status.setProperty("muted", True)
        self.status.setWordWrap(True)
        cl.addWidget(self.status)
        return card

    # ---------- 会话加载与筛选 ----------

    def refresh_sessions(self, force: bool = False):
        b = self.main.backend
        if not b:
            self.sel_summary.setText("后端未就绪（请先在主页提取密钥）")
            return
        if self._sess_worker and self._sess_worker.isRunning():
            return
        self.btn_refresh.setEnabled(False)
        self.sel_summary.setText("正在统计可导出会话…")
        self._sess_worker = _ExportSessionsWorker(b, refresh=force)
        self._sess_worker.done.connect(self._on_sessions_loaded)
        self._sess_worker.start()

    def _on_sessions_loaded(self, sessions: list, error: str):
        self.btn_refresh.setEnabled(True)
        if error:
            self.sel_summary.setText(f"加载失败：{error}")
            return
        self._sessions = sessions
        valid = {s["username"] for s in sessions}
        self._selected &= valid
        self._render_table()

    def _visible_sessions(self) -> list[dict]:
        kw = self.filter_edit.text().strip().lower()
        kind = self.type_combo.currentData()
        hide_sys = self.hide_sys_check.isChecked()
        out: list[dict] = []
        for s in self._sessions:
            user = s["username"]
            if hide_sys and (user in _SYSTEM_TALKERS or user.startswith("gh_")):
                continue
            if kind != "all" and s.get("type") != kind:
                continue
            if kw:
                name = (s.get("display_name") or "").lower()
                if kw not in name and kw not in user.lower():
                    continue
            out.append(s)
        return out

    def _render_table(self):
        visible = self._visible_sessions()
        self._updating_table = True
        self.table.setUpdatesEnabled(False)
        try:
            self.table.setRowCount(len(visible))
            for row, s in enumerate(visible):
                user = s["username"]
                name = s.get("display_name") or user
                c0 = QTableWidgetItem(name)
                c0.setData(Qt.ItemDataRole.UserRole, user)
                c0.setFlags(
                    Qt.ItemFlag.ItemIsEnabled
                    | Qt.ItemFlag.ItemIsSelectable
                    | Qt.ItemFlag.ItemIsUserCheckable
                )
                c0.setCheckState(
                    Qt.CheckState.Checked if user in self._selected else Qt.CheckState.Unchecked
                )
                c0.setToolTip(user)
                self.table.setItem(row, 0, c0)

                kind_txt = "群聊" if s.get("type") == "group" else "私聊"
                self.table.setItem(row, 1, QTableWidgetItem(kind_txt))

                cnt_item = QTableWidgetItem(f"{s.get('msg_count', 0):,}")
                cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self.table.setItem(row, 2, cnt_item)

                span = _format_date_span(s.get("first_time"), s.get("last_time"))
                self.table.setItem(row, 3, QTableWidgetItem(span))

                preview = msg_preview({"content": s.get("last_msg_preview")}, 48)
                self.table.setItem(row, 4, QTableWidgetItem(preview))
        finally:
            self.table.setUpdatesEnabled(True)
            self._updating_table = False
        self._sync_summary()

    def _on_item_changed(self, item: QTableWidgetItem):
        if self._updating_table or item.column() != 0:
            return
        user = item.data(Qt.ItemDataRole.UserRole)
        if not user:
            return
        if item.checkState() == Qt.CheckState.Checked:
            self._selected.add(user)
        else:
            self._selected.discard(user)
        self._sync_summary()

    def _on_row_double_clicked(self, row: int, _col: int):
        item = self.table.item(row, 0)
        if not item:
            return
        item.setCheckState(
            Qt.CheckState.Unchecked
            if item.checkState() == Qt.CheckState.Checked
            else Qt.CheckState.Checked
        )

    def select_all_visible(self):
        self._updating_table = True
        try:
            for row in range(self.table.rowCount()):
                item = self.table.item(row, 0)
                if item:
                    item.setCheckState(Qt.CheckState.Checked)
                    user = item.data(Qt.ItemDataRole.UserRole)
                    if user:
                        self._selected.add(user)
        finally:
            self._updating_table = False
        self._sync_summary()

    def invert_visible(self):
        self._updating_table = True
        try:
            for row in range(self.table.rowCount()):
                item = self.table.item(row, 0)
                if not item:
                    continue
                user = item.data(Qt.ItemDataRole.UserRole)
                if item.checkState() == Qt.CheckState.Checked:
                    item.setCheckState(Qt.CheckState.Unchecked)
                    if user:
                        self._selected.discard(user)
                else:
                    item.setCheckState(Qt.CheckState.Checked)
                    if user:
                        self._selected.add(user)
        finally:
            self._updating_table = False
        self._sync_summary()

    def clear_selection(self):
        self._selected.clear()
        self._updating_table = True
        try:
            for row in range(self.table.rowCount()):
                item = self.table.item(row, 0)
                if item:
                    item.setCheckState(Qt.CheckState.Unchecked)
        finally:
            self._updating_table = False
        self._sync_summary()

    def _sync_summary(self):
        total = len(self._sessions)
        shown = self.table.rowCount()
        sel_sessions = [s for s in self._sessions if s["username"] in self._selected]
        sel_msgs = sum(s.get("msg_count", 0) for s in sel_sessions)
        extra = f"（当前筛选显示 {shown} 个）" if shown != total else ""
        self.sel_summary.setText(
            f"已选 {len(sel_sessions)} / {total} 个会话{extra} · 约 {sel_msgs:,} 条消息"
        )

    # ---------- 时间范围预设 ----------

    def apply_time_preset(self, days: int | None):
        today = QDate.currentDate()
        if days is None:
            self.start_check.setChecked(False)
            self.end_check.setChecked(False)
            return
        self.start_check.setChecked(True)
        self.end_check.setChecked(True)
        if days == 0:
            self.start_date.setDate(QDate(today.year(), 1, 1))
        else:
            self.start_date.setDate(today.addDays(-(days - 1)))
        self.end_date.setDate(today)

    def selected_time_bounds(self) -> tuple[int | None, int | None, str]:
        s_date: dt.date | None = None
        e_date: dt.date | None = None
        if self.start_check.isChecked():
            qd = self.start_date.date()
            s_date = dt.date(qd.year(), qd.month(), qd.day())
        if self.end_check.isChecked():
            qd = self.end_date.date()
            e_date = dt.date(qd.year(), qd.month(), qd.day())
        start_ts, end_ts = date_bounds_to_timestamps(s_date, e_date)
        if s_date and e_date:
            label = f"{s_date.isoformat()} 至 {e_date.isoformat()}"
        elif s_date:
            label = f"{s_date.isoformat()} 至今"
        elif e_date:
            label = f"截至 {e_date.isoformat()}"
        else:
            label = "全部时间"
        return start_ts, end_ts, label

    # ---------- 导出执行 ----------

    def _browse_out_dir(self):
        d = QFileDialog.getExistingDirectory(self, "选择输出目录", self.out_dir_edit.text())
        if d:
            self.out_dir_edit.setText(d)

    def _open_out_dir(self):
        p = Path(self.out_dir_edit.text().strip())
        if p.exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(p)))
        else:
            QMessageBox.information(self, "提示", f"目录尚未创建：{p}")

    def start_export(self):
        b = self.main.backend
        if not b:
            self.status.setText("❌ 后端未就绪，请先在主页提取密钥")
            return
        if self._export_worker and self._export_worker.isRunning():
            return
        targets = [s for s in self._sessions if s["username"] in self._selected]
        if not targets:
            QMessageBox.information(self, "提示", "请先勾选至少一个要导出的会话（可点「全选」一键选中全部）。")
            return
        try:
            start_ts, end_ts, time_label = self.selected_time_bounds()
        except ValueError as e:
            QMessageBox.warning(self, "时间范围无效", str(e))
            return
        out_text = self.out_dir_edit.text().strip()
        if not out_text:
            QMessageBox.warning(self, "提示", "请选择输出目录")
            return
        out_dir = Path(out_text).expanduser()
        fmt = self.fmts[self.fmt_group.checkedButton()]
        copy_media = self.media_check.isChecked()

        self.btn_export.setEnabled(False)
        self.btn_cancel.setVisible(True)
        self.progress.setVisible(True)
        self.progress.setRange(0, len(targets))
        self.progress.setValue(0)
        self.status.setStyleSheet("")
        self.status.setText(f"正在导出 {len(targets)} 个会话（{time_label}）…")
        logbus.log(f"开始批量导出：{len(targets)} 个会话，格式 {fmt}，时间范围 {time_label}")

        self._export_worker = _BatchExportWorker(
            b, targets, fmt, out_dir, copy_media, start_ts, end_ts, time_label
        )
        self._export_worker.progressed.connect(self._on_progress)
        self._export_worker.finished_batch.connect(self._on_export_done)
        self._export_worker.start()

    def cancel_export(self):
        if self._export_worker and self._export_worker.isRunning():
            self._export_worker.cancel()
            self.status.setText("正在停止导出…")

    def _on_progress(self, done: int, total: int, title: str):
        self.progress.setRange(0, max(1, total))
        self.progress.setValue(done)
        self.status.setText(f"导出中（{done}/{total}）：{title}")

    def _on_export_done(self, result: dict):
        self.btn_export.setEnabled(True)
        self.btn_cancel.setVisible(False)
        self.progress.setVisible(False)
        exported_count = result["exported_count"]
        total_msgs = result["total_msgs"]
        total_media = result["total_media"]
        skipped = result["skipped"]
        errors = result["errors"]
        out_dir = result["out_dir"]
        index_path = result["index_path"]

        parts = [f"导出 {exported_count} 个会话，共 {total_msgs:,} 条消息"]
        if total_media:
            parts.append(f"导出媒体 {total_media} 个")
        if skipped:
            parts.append(f"跳过 {len(skipped)} 个该时间段无消息的会话")
        if errors:
            parts.append(f"失败 {len(errors)} 个")
        prefix = "⚠️ 已停止：" if result["cancelled"] else ("✅ 完成：" if not errors else "⚠️ 部分完成：")
        target_show = index_path or (result["exported_files"][0] if len(result["exported_files"]) == 1 else out_dir)
        msg = f"{prefix}{'，'.join(parts)}\n→ {target_show}"
        if errors:
            msg += "\n失败明细：" + "；".join(errors[:5])
        self.status.setText(msg)
        self.status.setStyleSheet(f"color:{ACCENT};" if not errors and not result["cancelled"] else "color:#E6A23C;")
        logbus.log(f"批量导出结束：{'，'.join(parts)} → {target_show}")

    # ---------- 页面生命周期 ----------

    def on_show(self):
        if not self._sessions:
            self.refresh_sessions(force=False)

    def on_backend_changed(self):
        self._sessions = []
        self._selected.clear()
        self.table.setRowCount(0)
        self.refresh_sessions(force=True)

    def on_close(self):
        if self._export_worker and self._export_worker.isRunning():
            self._export_worker.cancel()
            self._export_worker.wait(5000)
        if self._sess_worker and self._sess_worker.isRunning():
            self._sess_worker.cancel()
            self._sess_worker.wait(5000)
