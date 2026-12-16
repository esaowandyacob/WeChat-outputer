"""主页：设置 / 密钥（进程、数据目录、密钥状态与提取）+ 批量导出快捷入口。"""

import json
import sys
from pathlib import Path

from PySide6.QtCore import QProcess, QProcessEnvironment, QThread, Signal
from PySide6.QtWidgets import (QFileDialog, QFormLayout, QFrame, QHBoxLayout,
                               QLabel, QLineEdit, QMessageBox, QPlainTextEdit,
                               QPushButton, QScrollArea, QVBoxLayout, QWidget)

from wxwatch.gui.backend import KEYS_FILE, PROJECT, cli_invocation
from wxwatch.gui.privilege import extract_keys_gui, find_wechat_pid_safe
from wxwatch.gui.style import ACCENT
from wxwatch.gui.widgets import make_button


def detect_db_storage() -> Path | None:
    """自动检测当前账号的 db_storage（macOS 容器目录与 Windows 配置目录都认）。"""
    from wxwatch.dataroot import locate_db_storage

    return locate_db_storage()


def check_db_storage(path: str | Path) -> tuple[bool, str]:
    """校验 db_storage 目录：存在、含微信消息数据库、且文件实际可读取。

    返回 (是否可用, 描述信息)。检测到目录但读不到文件时同样判失败。"""
    p = Path(path).expanduser()
    if not p.is_dir():
        return False, "目录不存在"
    # 必须以微信的 message/ 子库为准，避免误选普通目录（里面恰好有 .db 也算不出消息）
    dbs = sorted(p.glob("message/*.db"))
    if not dbs:
        return False, "未找到微信消息数据库 message/*.db（应选择 db_storage 目录）"
    for db in dbs[:3]:  # 抽查前几个，确认真能读
        try:
            with open(db, "rb") as f:
                if not f.read(16):
                    return False, f"{db.name} 是空文件"
        except OSError as e:
            return False, f"{db.name} 读取失败: {e.strerror or e}"
    total = sum(1 for _ in p.rglob("*.db"))
    return True, f"消息库 {len(dbs)} 个（共 {total} 个数据库文件），可读取"


def detect_wechat_pid() -> int | None:
    """平台分发在 wxwatch.gui.privilege（Windows 走 Weixin.exe 枚举）。"""
    return find_wechat_pid_safe()


class _KeyCheckWorker(QThread):
    """后台校验密钥（含镜像拷贝 + 解密探测，大库耗时数秒，不能卡 UI）。"""
    done = Signal(str, str)  # 显示文本, 状态类别 ok|warn|err

    def __init__(self, db_storage: str):
        super().__init__()
        self.db_storage = db_storage

    def run(self):
        self.done.emit(*self._check())

    def _check(self) -> tuple[str, str]:
        if not KEYS_FILE.exists():
            return "❌ keys.json 不存在，请先提取密钥", "err"
        try:
            keys = json.loads(KEYS_FILE.read_text())
        except Exception as e:
            return f"❌ keys.json 损坏: {e}", "err"
        if not self.db_storage:
            return "❌ 未选择数据目录", "err"
        # 实际打开验证一个库
        try:
            from wxwatch.decryptor import Decryptor
            dec = Decryptor(Path(self.db_storage), keys, PROJECT / "mirror")
            probe = next((r for r in keys if r.startswith("message/message_")),
                         next(iter(keys)))
            ok = dec.sanity_check(probe)
        except Exception as e:
            return f"⚠️ 校验出错: {e}", "warn"
        if ok:
            return f"✅ {len(keys)} 个密钥，校验通过", "ok"
        return f"⚠️ {len(keys)} 个密钥但校验失败（微信可能已重启，需重新提取）", "warn"


class HomePage(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        self._proc: QProcess | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea(widgetResizable=True)
        outer.addWidget(scroll)
        body = QWidget()
        scroll.setWidget(body)
        lay = QVBoxLayout(body)
        lay.setContentsMargins(24, 20, 24, 20)
        lay.setSpacing(16)

        lay.addLayout(self._build_overview_strip())
        lay.addWidget(self._build_setup_card())
        lay.addWidget(self._build_export_card())
        lay.addStretch(1)

        self._key_worker: _KeyCheckWorker | None = None
        self.refresh_pid()
        self.refresh_dir()
        self.check_keys()
        self.check_image_key()

    # ---------- 界面构建 ----------

    @staticmethod
    def _make_stat_card(heading: str, value_label: QLabel) -> QFrame:
        card = QFrame(objectName="statCard")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(16, 14, 16, 14)
        cl.setSpacing(6)
        t = QLabel(heading, objectName="statTitle")
        value_label.setObjectName("statValue")
        value_label.setWordWrap(True)
        cl.addWidget(t)
        cl.addWidget(value_label)
        return card

    def _build_overview_strip(self) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(14)
        self.pid_label = QLabel("检测中…")
        self.keys_label = QLabel("检测中…")
        self.imgkey_label = QLabel("检测中…")
        row.addWidget(self._make_stat_card("微信客户端进程", self.pid_label), 1)
        row.addWidget(self._make_stat_card("数据库密钥（SQLCipher）", self.keys_label), 1)
        row.addWidget(self._make_stat_card("V2 图片与表情支持", self.imgkey_label), 1)
        return row

    def _build_setup_card(self) -> QFrame:
        card = QFrame(objectName="card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(14)

        title = QLabel("环境配置与密钥管理")
        title.setStyleSheet("font-size:15px; font-weight:700;")
        lay.addWidget(title)

        form = QFormLayout()
        form.setSpacing(12)

        # 数据目录
        row = QHBoxLayout()
        row.setSpacing(8)
        self.dir_edit = QLineEdit()
        self.dir_edit.setPlaceholderText("db_storage 目录，如 ~/Documents/xwechat_files/wxid_xxx/db_storage")
        btn_dir = make_button("浏览…", "secondary")
        btn_dir.clicked.connect(self._browse_db_dir)
        row.addWidget(self.dir_edit, 1)
        row.addWidget(btn_dir)
        form.addRow("数据目录", row)

        lay.addLayout(form)

        # 操作按钮
        row = QHBoxLayout()
        self.btn_extract = QPushButton("重新提取密钥")
        self.btn_extract.clicked.connect(self.extract_keys)
        btn_imgkey = make_button("自动抓取图片密钥", "secondary")
        btn_imgkey.clicked.connect(self.extract_image_key)
        btn_parse = make_button("全量解析", "secondary")
        btn_parse.clicked.connect(self.run_parse)
        btn_reload = make_button("重新加载", "secondary")
        btn_reload.clicked.connect(self.main.reload_backend)
        row.addWidget(self.btn_extract)
        row.addWidget(btn_imgkey)
        row.addWidget(btn_parse)
        row.addWidget(btn_reload)
        row.addStretch(1)
        lay.addLayout(row)

        self.log = QPlainTextEdit(readOnly=True)
        self.log.setMaximumBlockCount(2000)
        self.log.setFixedHeight(6 * (self.log.fontMetrics().lineSpacing() + 3))
        self.log.setVisible(False)  # 默认隐藏，有日志输出时才显示
        lay.addWidget(self.log)

        if sys.platform == "win32":
            tip_text = ("提示：提取数据库密钥需要读取微信进程内存（ReadProcessMemory），"
                        "Windows 下必须右键「以管理员身份运行」本程序后再点击提取。"
                        "微信重启后密钥会变化，需要重新提取。"
                        "\n图片密钥（V2）支持从本机微信配置（kvcomm / cdncomm）离线自动推导，无需手动打开图片。")
        else:
            tip_text = ("提示：当前以 root 运行，提取密钥/自动抓取均无需密码。"
                        "微信重启后密钥会变化，需要重新提取。"
                        "\n图片密钥（V2）优先从本机微信配置（kvcomm / cdncomm）离线自动推导；"
                        "未命中时再由后台守护监听解码缓存自动捕获。")
        tip = QLabel(tip_text)
        tip.setProperty("muted", True)
        tip.setWordWrap(True)
        lay.addWidget(tip)
        return card

    def _build_export_card(self) -> QFrame:
        card = QFrame(objectName="card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(10)

        title = QLabel("批量导出聊天记录")
        title.setStyleSheet("font-size:15px; font-weight:700;")
        lay.addWidget(title)

        desc = QLabel(
            "在「导出记录」页面可按关键字或类型筛选并勾选单个、多个或全部可导出会话，"
            "自定义起止时间范围，导出为 HTML / JSON / CSV / TXT，"
            "并自动解密 V2 图片与解析微信表情贴纸（支持动图 GIF）。"
        )
        desc.setProperty("muted", True)
        desc.setWordWrap(True)
        lay.addWidget(desc)

        row = QHBoxLayout()
        row.setSpacing(10)
        btn_go = QPushButton("📦 前往导出记录页面")
        btn_go.clicked.connect(lambda: self.main.switch_to_page("导出记录"))
        btn_chat = make_button("💬 浏览会话气泡", "secondary")
        btn_chat.clicked.connect(lambda: self.main.switch_to_page("会话"))
        row.addWidget(btn_go)
        row.addWidget(btn_chat)
        row.addStretch(1)
        lay.addLayout(row)
        return card

    # ---------- 设置 / 密钥：检测 ----------

    def refresh_pid(self):
        pid = detect_wechat_pid()
        if pid:
            self.pid_label.setText(f"✅ 运行中 (pid={pid})")
            self.pid_label.setStyleSheet(f"color:{ACCENT};")
        else:
            self.pid_label.setText("❌ 未检测到微信进程，请先启动并登录微信")
            self.pid_label.setStyleSheet("color:#E64545;")

    def refresh_dir(self):
        p = detect_db_storage()
        if p:
            self.dir_edit.setText(str(p))

    def _browse_db_dir(self):
        d = QFileDialog.getExistingDirectory(self, "选择 db_storage 目录",
                                             str(Path.home() / "Documents" / "xwechat_files"))
        if d:
            self.dir_edit.setText(d)

    def check_keys(self):
        if self._key_worker and self._key_worker.isRunning():
            return
        self.keys_label.setText("检测中…")
        self.keys_label.setStyleSheet("")
        self._key_worker = _KeyCheckWorker(self.dir_edit.text().strip())
        self._key_worker.done.connect(self._on_keys_checked)
        self._key_worker.start()

    def _on_keys_checked(self, text: str, kind: str):
        colors = {"ok": ACCENT, "warn": "#E6A23C", "err": "#E64545"}
        self.keys_label.setText(text)
        self.keys_label.setStyleSheet(f"color:{colors.get(kind, ACCENT)};")

    # ---------- 设置 / 密钥：提权执行 ----------

    def _sudo_run(self, args: list[str]):
        """需要 root 的子进程统一入口（GUI 入口已保证 root，这里直接执行）。"""
        if self._proc is not None:
            QMessageBox.information(self, "提示", "已有任务在运行")
            return
        self._direct_run(args)

    def _log(self, line: str):
        self.log.setVisible(True)
        self.log.appendPlainText(line)

    def _on_output(self):
        if not self._proc:
            return
        data = bytes(self._proc.readAllStandardOutput()).decode(errors="replace")
        for line in data.rstrip().splitlines():
            self._log(line)

    def _on_error(self, err):
        if err != QProcess.ProcessError.FailedToStart:
            return
        proc = self._proc
        self._proc = None
        detail = proc.errorString() if proc else str(err)
        prog = proc.program() if proc else ""
        msg = f"[ERR] 无法启动子进程（{prog}）：{detail}"
        self._log(msg)
        from wxwatch.gui import logbus
        logbus.log(msg)

    def _on_finished(self, code, _status):
        self._log(f"[退出码 {code}]")
        from wxwatch.gui import logbus
        logbus.log(f"执行结束（退出码 {code}）：wxwatch {' '.join(getattr(self, '_proc_args', []))}")
        self._proc = None
        self.check_keys()
        self.check_image_key()
        if code == 0:
            self.main.reload_backend()

    def extract_keys(self):
        ds = self.dir_edit.text().strip()
        if sys.platform == "win32":
            # Windows 无 sudo：权限检测与提取逻辑在 wxwatch.gui.privilege
            target = Path(ds) if ds else detect_db_storage()
            if target is None:
                QMessageBox.warning(self, "提示", "请先选择 db_storage 目录")
                return
            self._log("[*] Windows 进程内提取（需以管理员身份运行本程序）…")
            if extract_keys_gui(target, KEYS_FILE, self._log):
                self.check_keys()
                self.main.reload_backend()
            return
        args = ["extract-keys"]
        if ds:
            args += ["--db-storage", ds]
        self._sudo_run(args)

    def run_parse(self):
        self._direct_run(["parse"])  # parse 纯磁盘分析（GUI 入口已保证 root）

    def _direct_run(self, args: list[str]):
        if self._proc is not None:
            return
        from wxwatch.gui import logbus
        self._proc_args = args
        logbus.log(f"开始执行：wxwatch {' '.join(args)}")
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

    def check_image_key(self):
        from wxwatch.gui.backend import CONFIG_FILE
        has = False
        try:
            has = bool(json.loads(CONFIG_FILE.read_text(encoding="utf-8")).get("image_key"))
        except Exception:
            pass
        if not has and self.main.backend:
            try:
                has = bool(self.main.backend.image_key())
            except Exception:
                has = False
        if has:
            self.imgkey_label.setText("✅ 已提取（V2 图片可显示缩略图）")
            self.imgkey_label.setStyleSheet(f"color:{ACCENT};")
        elif self.main.imgkey_watch_running():
            self.imgkey_label.setText("🔄 自动抓取监听中（微信里看图时自动捕获，无需操作）")
            self.imgkey_label.setStyleSheet(f"color:{ACCENT};")
        else:
            self.imgkey_label.setText("❌ 未提取（看过的图走缓存可显示；未看过的需密钥）")
            self.imgkey_label.setStyleSheet("color:#E6A23C;")

    def extract_image_key(self):
        if self.main.backend and self.main.backend.image_key():
            self.check_image_key()
            QMessageBox.information(self, "提示", "图片密钥已获取，无需再次抓取")
            return
        ds = self.dir_edit.text().strip()
        target = Path(ds) if ds else detect_db_storage()
        if target is not None:
            from wxwatch.imagekey import ensure_image_key_offline
            if ensure_image_key_offline(target.parent, log=self._log):
                self.check_image_key()
                self.main.reload_backend()
                return
        if sys.platform == "win32":
            QMessageBox.information(
                self,
                "提示",
                "未能从本机微信配置（kvcomm / cdncomm）离线推导出图片密钥（请确认账号目录下已有 V2 图片 .dat 文件）。",
            )
            return
        if self.main.imgkey_watch_running():
            QMessageBox.information(self, "提示", "自动抓取已在后台监听中，正常使用微信看图即可")
            return
        if self.main.start_imgkey_watch():
            self.check_image_key()
            self._log("[*] 离线推导未命中，已启动图片密钥自动抓取守护（监听解码缓存，零操作）")
        else:
            self._log("[!] 守护启动失败（本功能仅 Linux 可用）")

    # ---------- 页面生命周期 ----------

    def on_show(self):
        self.refresh_pid()
        self.check_keys()
        self.check_image_key()

    def on_backend_changed(self):
        self.check_keys()
        self.check_image_key()

    def on_close(self):
        if self._key_worker and self._key_worker.isRunning():
            self._key_worker.wait(5000)
