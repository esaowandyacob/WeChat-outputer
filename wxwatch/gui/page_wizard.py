"""入口向导：无有效密钥时的一页式首次设置。

流程：确认/手动选择微信数据目录 → 开始扫描（extract-keys → extract-image-key → parse）→ 进入主界面。
- macOS：自动扫描微信内存（无需手动点开会话），按需弹出一次系统管理员/Touch ID 授权。
- Windows：右键以管理员身份运行后直接扫内存。
- Linux：./run_gui.sh 自动提权后扫内存。
"""

import sys
from pathlib import Path

from PySide6.QtCore import QProcess, QProcessEnvironment, Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (QFileDialog, QFrame, QHBoxLayout, QLabel,
                               QLineEdit, QPlainTextEdit, QProgressBar,
                               QVBoxLayout, QWidget)

from wxwatch import __version__
from wxwatch.gui.backend import cli_invocation
from wxwatch.gui.page_home import check_db_storage, detect_db_storage
from wxwatch.gui.privilege import mac_sip_status_safe
from wxwatch.gui.widgets import make_button, make_step_badge


class WizardPage(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        self._proc: QProcess | None = None
        self._queue: list[list[str]] = []

        outer = QVBoxLayout(self)
        outer.addStretch(1)
        mid = QHBoxLayout()
        mid.addStretch(1)
        card = QFrame(objectName="card")
        card.setMinimumWidth(480)
        card.setMaximumWidth(620)
        mid.addWidget(card, 1)
        mid.addStretch(1)
        outer.addLayout(mid)
        outer.addStretch(2)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(32, 28, 32, 28)
        lay.setSpacing(12)

        top = QHBoxLayout()
        top.setSpacing(10)
        icon_base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent.parent))
        icon_path = icon_base / "assets" / "wechat_export.png"
        if icon_path.is_file():
            pm = QPixmap(str(icon_path))
            if not pm.isNull():
                logo = QLabel()
                logo.setFixedSize(36, 36)
                logo.setPixmap(pm.scaled(36, 36, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
                top.addWidget(logo)
        title = QLabel("欢迎使用 wxwatch")
        title.setStyleSheet("font-size:20px; font-weight:700;")
        ver = QLabel(f"v{__version__}", objectName="summaryPill")
        top.addWidget(title)
        top.addWidget(ver)
        top.addStretch(1)
        lay.addLayout(top)
        if sys.platform == "darwin":
            sub_text = (
                "未检测到有效密钥。将自动扫描运行中的微信进程内存提取数据库密钥"
                "（无需手动点开会话，按需弹出一次系统管理员/Touch ID 授权），"
                "并离线推导图片密钥、解析全部聊天记录。"
            )
        else:
            sub_text = "未检测到有效密钥。将自动从运行中的微信进程提取数据库与图片密钥并解析聊天记录。"
        sub = QLabel(sub_text)
        sub.setProperty("muted", True)
        sub.setWordWrap(True)
        lay.addWidget(sub)

        if sys.platform == "darwin":
            sip_disabled, _ = mac_sip_status_safe()
            if sip_disabled is False:
                sip_warn = QLabel(
                    "⚠️ 检测到 macOS SIP 当前处于开启状态，系统会阻止读取微信进程内存。"
                    "请在恢复模式终端执行 csrutil disable 并重启后再点击「开始扫描」。"
                )
                sip_warn.setStyleSheet("color:#D97706; font-size:12px;")
                sip_warn.setWordWrap(True)
                lay.addWidget(sip_warn)

        # ① 数据目录
        s1 = QHBoxLayout()
        s1.setSpacing(8)
        s1.addWidget(make_step_badge("1"))
        s1_lab = QLabel("微信数据目录")
        s1_lab.setStyleSheet("font-weight:600;")
        s1.addWidget(s1_lab)
        s1.addStretch(1)
        lay.addLayout(s1)
        self.dir_label = QLabel("检测中…")
        self.dir_label.setWordWrap(True)
        lay.addWidget(self.dir_label)
        self.dir_row = QWidget()
        dr = QHBoxLayout(self.dir_row)
        dr.setContentsMargins(0, 0, 0, 0)
        self.dir_edit = QLineEdit()
        placeholder = (
            "db_storage 目录，如 ~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid_xxx/db_storage"
            if sys.platform == "darwin"
            else "db_storage 目录，如 ~/Documents/xwechat_files/wxid_xxx/db_storage"
        )
        self.dir_edit.setPlaceholderText(placeholder)
        btn_browse = make_button("浏览…", "secondary")
        btn_browse.clicked.connect(self._browse)
        dr.addWidget(self.dir_edit, 1)
        dr.addWidget(btn_browse)
        lay.addWidget(self.dir_row)

        # ③ 开始扫描
        row = QHBoxLayout()
        self.btn_start = make_button("开始扫描")
        self.btn_start.clicked.connect(self._start)
        self.bar = QProgressBar()
        self.bar.setRange(0, 0)  # 不确定进度
        self.bar.setVisible(False)
        row.addWidget(self.btn_start)
        row.addWidget(self.bar, 1)
        lay.addLayout(row)

        self.status = QLabel("")
        self.status.setWordWrap(True)
        lay.addWidget(self.status)
        self.log = QPlainTextEdit(readOnly=True)
        self.log.setMaximumBlockCount(500)
        self.log.setFixedHeight(6 * (self.log.fontMetrics().lineSpacing() + 3))
        self.log.setVisible(False)
        lay.addWidget(self.log)

        self._detect_dir()

    # ---------- 目录检测 ----------

    def _detect_dir(self):
        p = detect_db_storage()
        if p:
            ok, detail = check_db_storage(p)
            if ok:
                self._dir = str(p)
                self.dir_label.setText(f"✅ 已自动检测到：{p}（{detail}）")
                self.dir_label.setStyleSheet("color:#07C160;")
                self.dir_row.setVisible(False)
                return
            # 检测到目录但文件读不到 → 降级为手动选择
            self._dir = ""
            self.dir_label.setText(f"⚠️ 检测到 {p}，但{detail}。请手动选择：")
        else:
            self._dir = ""
            self.dir_label.setText("⚠️ 未自动检测到微信数据目录，请手动选择：")
        self.dir_label.setStyleSheet("color:#E6A23C;")
        self.dir_row.setVisible(True)

    def _browse(self):
        if sys.platform == "darwin":
            default_root = (
                Path.home() / "Library" / "Containers" / "com.tencent.xinWeChat"
                / "Data" / "Documents" / "xwechat_files"
            )
            if not default_root.exists():
                default_root = Path.home() / "Documents"
        else:
            default_root = Path.home() / "Documents" / "xwechat_files"
        d = QFileDialog.getExistingDirectory(
            self, "选择 db_storage 目录", str(default_root))
        if d:
            self.dir_edit.setText(d)

    # ---------- 扫描流程 ----------

    def _set_busy(self, busy: bool):
        self.btn_start.setEnabled(not busy)
        self.dir_edit.setEnabled(not busy)
        self.bar.setVisible(busy)

    def _start(self):
        ds = self._dir or self.dir_edit.text().strip()
        ok, detail = check_db_storage(ds) if ds else (False, "未选择目录")
        if not ok:
            self.status.setText(f"❌ 微信数据目录不可用：{detail}")
            self.status.setStyleSheet("color:#E64545;")
            return
        self._queue = [["extract-keys", "--db-storage", ds],
                       ["extract-image-key"],  # 可选（失败不影响主流程）
                       ["parse"]]
        from wxwatch.gui import logbus
        logbus.log("开始首次扫描（提取密钥 → 解析）")
        self.log.clear()
        self.log.setVisible(True)
        self.status.setText("")
        self._set_busy(True)
        self._run_next()

    def _run_next(self):
        if not self._queue:
            self._finish()
            return
        args = self._queue.pop(0)
        self._current = args[0]
        if self._current == "extract-image-key":
            self.log.appendPlainText(
                "[*] 图片密钥（可选）：先从本机 kvcomm 离线推导，未命中再尝试扫描内存…")
        self.log.appendPlainText(f"$ wxwatch {' '.join(args)}")
        exe, argv = cli_invocation(args)
        self._proc = QProcess(self)
        env = QProcessEnvironment.systemEnvironment()
        env.insert("PYTHONUNBUFFERED", "1")
        env.insert("PYTHONIOENCODING", "utf-8")
        self._proc.setProcessEnvironment(env)
        self._proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self._proc.readyReadStandardOutput.connect(self._on_output)
        self._proc.finished.connect(self._on_finished)
        self._proc.errorOccurred.connect(self._on_error)
        self._proc.start(exe, argv)

    def _on_output(self):
        if not self._proc:
            return
        data = bytes(self._proc.readAllStandardOutput()).decode(errors="replace")
        for line in data.rstrip().splitlines():
            if line:
                self.log.appendPlainText(line)

    def _on_error(self, err):
        if err != QProcess.ProcessError.FailedToStart:
            return
        proc = self._proc
        self._proc = None
        detail = proc.errorString() if proc else str(err)
        prog = proc.program() if proc else ""
        msg = f"[ERR] 无法启动子进程（{prog}）：{detail}"
        self.log.appendPlainText(msg)
        from wxwatch.gui import logbus
        logbus.log(msg)
        if getattr(self, "_current", "") == "extract-image-key":
            self.log.appendPlainText(
                "[i] 图片密钥未提取（不影响使用），可稍后在 设置/密钥 页重试")
            self._run_next()
            return
        self._queue.clear()
        self._set_busy(False)
        self.status.setText(f"❌ 无法启动后台进程：{detail}")
        self.status.setStyleSheet("color:#E64545;")

    def _on_finished(self, code, status):
        self._proc = None
        if code != 0 or status != QProcess.ExitStatus.NormalExit:
            if getattr(self, "_current", "") == "extract-image-key":
                # 图片密钥可选：失败后随时可在 设置页 重试
                self.log.appendPlainText(
                    "[i] 图片密钥未提取（不影响使用），可稍后在 设置/密钥 页重试")
                self._run_next()
                return
            self._queue.clear()
            self._set_busy(False)
            if sys.platform == "win32":
                priv = "以管理员身份运行"
            elif sys.platform == "darwin":
                priv = "已关闭 SIP 并通过管理员授权"
            else:
                priv = "以 root 运行"
            self.status.setText(
                f"❌ 执行失败（退出码 {code}）。请确认{priv}、微信已登录。")
            self.status.setStyleSheet("color:#E64545;")
            return
        self._run_next()

    def _finish(self):
        self._set_busy(False)
        self.main.reload_backend()
        from wxwatch.gui import logbus
        if self.main.backend:
            self.status.setText("✅ 完成")
            logbus.log("首次扫描完成，进入主界面")
            self.main.show_main()
        else:
            err = self.main.backend_error or "未知错误"
            logbus.log(f"首次扫描失败：{err}")
            self.status.setText(f"❌ 密钥仍不可用：{err}")
            self.status.setStyleSheet("color:#E64545;")
