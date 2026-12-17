"""主页：状态总览 + 环境与密钥管理 + 快捷入口。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from PySide6.QtCore import QProcess, QProcessEnvironment, QThread, Signal
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from wxwatch.gui.backend import KEYS_FILE, PROJECT, cli_invocation
from wxwatch.gui.privilege import extract_keys_gui, find_wechat_pid_safe, mac_sip_status_safe
from wxwatch.gui.widgets import make_button

detect_wechat_pid = find_wechat_pid_safe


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
    dbs = sorted(p.glob("message/*.db"))
    if not dbs:
        return False, "未找到微信消息数据库 message/*.db（应选择 db_storage 目录）"
    for db in dbs[:3]:
        try:
            with open(db, "rb") as f:
                f.read(16)
        except OSError as e:
            return False, f"权限不足，无法读取 {db.name}（{e.strerror or e}）"
    return True, f"共找到 {len(dbs)} 个消息分片库"


def _set_label_state(label: QLabel, text: str, state: str) -> None:
    label.setText(text)
    label.setProperty("state", state)
    label.style().unpolish(label)
    label.style().polish(label)


class _KeyCheckWorker(QThread):
    """后台校验密钥（含镜像拷贝 + 解密探测，大库耗时数秒，不能卡 UI）。"""

    done = Signal(str, str, str)  # 主文案, 副说明, 状态类别 ok|warn|err

    def __init__(self, db_storage: str):
        super().__init__()
        self.db_storage = db_storage

    def run(self):
        self.done.emit(*self._check())

    def _check(self) -> tuple[str, str, str]:
        ds = Path(self.db_storage) if self.db_storage else None
        if not KEYS_FILE.exists() and sys.platform == "darwin" and ds and ds.is_dir():
            try:
                from wxwatch.keyscan_mac import import_legacy_keys_mac

                import_legacy_keys_mac(ds, KEYS_FILE)
            except Exception:
                pass
        if not KEYS_FILE.exists():
            return "未提取密钥", "尚未生成 keys.json，请点击下方「重新提取密钥」", "err"
        try:
            keys = json.loads(KEYS_FILE.read_text(encoding="utf-8"))
        except Exception as e:
            return "密钥文件损坏", str(e), "err"
        if not ds or not ds.exists():
            return f"已载入 {len(keys)} 个密钥", "但当前数据目录无效，请重新选择", "warn"
        from wxwatch.decryptor import Decryptor
        from wxwatch.gui.backend import MIRROR_DIR

        dec = Decryptor(ds, keys, MIRROR_DIR)
        ok = bad = 0
        for rel in ("session/session.db", "contact/contact.db", "message/message_0.db"):
            if rel in keys and (ds / rel).exists():
                if dec.sanity_check(rel):
                    ok += 1
                else:
                    bad += 1
        if bad == 0 and ok > 0:
            return f"密钥有效（{len(keys)} 个库）", f"核心库抽检 {ok}/{ok} 通过，可直接浏览与导出", "ok"
        return "密钥可能已失效", "微信重启后密钥会变化，请重新提取", "warn"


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
        lay.setContentsMargins(24, 18, 24, 20)
        lay.setSpacing(14)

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
    def _make_stat_card(heading: str, value_label: QLabel, sub_label: QLabel) -> QFrame:
        card = QFrame(objectName="statCard")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(16, 14, 16, 14)
        cl.setSpacing(5)
        t = QLabel(heading, objectName="statTitle")
        value_label.setObjectName("statValue")
        value_label.setWordWrap(True)
        sub_label.setObjectName("statSub")
        sub_label.setWordWrap(True)
        cl.addWidget(t)
        cl.addWidget(value_label)
        cl.addWidget(sub_label)
        cl.addStretch(1)
        return card

    def _build_overview_strip(self) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(14)
        self.pid_label = QLabel("检测中…")
        self.pid_sub = QLabel("正在扫描运行中的微信客户端")
        self.keys_label = QLabel("检测中…")
        self.keys_sub = QLabel("正在校验 SQLCipher 数据库密钥")
        self.imgkey_label = QLabel("检测中…")
        self.imgkey_sub = QLabel("用于解密新版 V2 图片与显示贴纸")
        row.addWidget(self._make_stat_card("微信客户端进程", self.pid_label, self.pid_sub), 1)
        row.addWidget(self._make_stat_card("数据库密钥（SQLCipher）", self.keys_label, self.keys_sub), 1)
        row.addWidget(self._make_stat_card("V2 图片与表情支持", self.imgkey_label, self.imgkey_sub), 1)
        return row

    def _build_setup_card(self) -> QFrame:
        card = QFrame(objectName="card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(12)

        title = QLabel("环境配置与密钥管理")
        title.setStyleSheet("font-size:15px; font-weight:700;")
        lay.addWidget(title)

        dir_row = QHBoxLayout()
        dir_row.setSpacing(10)
        dir_lab = QLabel("数据目录")
        dir_lab.setProperty("muted", True)
        dir_lab.setFixedWidth(60)
        self.dir_edit = QLineEdit()
        self.dir_edit.setPlaceholderText("db_storage 目录，如 ~/Documents/xwechat_files/wxid_xxx/db_storage")
        btn_dir = make_button("浏览…", "secondary")
        btn_dir.clicked.connect(self._browse_db_dir)
        dir_row.addWidget(dir_lab)
        dir_row.addWidget(self.dir_edit, 1)
        dir_row.addWidget(btn_dir)
        lay.addLayout(dir_row)

        btns = QHBoxLayout()
        btns.setSpacing(10)
        self.btn_extract = QPushButton("重新提取密钥")
        self.btn_extract.clicked.connect(self.extract_keys)
        btn_imgkey = make_button("获取图片密钥", "secondary")
        btn_imgkey.clicked.connect(self.extract_image_key)
        btn_parse = make_button("全量解析", "secondary")
        btn_parse.clicked.connect(self.run_parse)
        btn_refresh = make_button("刷新状态", "secondary")
        btn_refresh.clicked.connect(self.on_show)
        btns.addWidget(self.btn_extract)
        btns.addWidget(btn_imgkey)
        btns.addWidget(btn_parse)
        btns.addWidget(btn_refresh)
        btns.addStretch(1)
        lay.addLayout(btns)

        self.log = QPlainTextEdit(readOnly=True)
        self.log.setMaximumBlockCount(1000)
        self.log.setFixedHeight(112)
        self.log.setPlaceholderText("执行提取或解析时，实时日志将显示在这里…")
        lay.addWidget(self.log)

        if sys.platform == "win32":
            tip_text = (
                "提示：提取数据库密钥需以管理员权限读取微信进程内存，微信重启后密钥变化需重新提取；"
                "V2 图片密钥支持从本机微信配置（kvcomm / cdncomm）离线自动推导。"
            )
        elif sys.platform == "darwin":
            tip_text = (
                "提示：macOS 会自动扫描微信进程内存提取全部数据库密钥（无需手动点开会话），"
                "仅在提取时弹出一次系统管理员授权（支持 Touch ID / 密码；需先在恢复模式关闭 SIP）。"
                "V2 图片密钥直接从本机 kvcomm 配置离线自动推导。"
            )
        else:
            tip_text = (
                "提示：当前以 root 运行，提取密钥与自动抓取均无需密码；"
                "V2 图片密钥优先离线推导，未命中时由后台守护自动捕获。"
            )
        tip = QLabel(tip_text)
        tip.setProperty("muted", True)
        tip.setWordWrap(True)
        lay.addWidget(tip)
        return card

    def _build_export_card(self) -> QFrame:
        card = QFrame(objectName="card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        head = QHBoxLayout()
        head.setSpacing(12)
        text_col = QVBoxLayout()
        text_col.setSpacing(4)
        title = QLabel("批量导出与浏览")
        title.setStyleSheet("font-size:15px; font-weight:700;")
        desc = QLabel(
            "支持多选或全选可导出会话、按起止日期筛选时间范围，导出为 HTML / JSON / CSV / TXT，"
            "并自动解密 V2 图片与解析微信表情贴纸（支持动图 GIF）。"
        )
        desc.setProperty("muted", True)
        desc.setWordWrap(True)
        text_col.addWidget(title)
        text_col.addWidget(desc)
        head.addLayout(text_col, 1)
        lay.addLayout(head)

        row = QHBoxLayout()
        row.setSpacing(10)
        btn_go = QPushButton("前往导出记录")
        btn_go.clicked.connect(lambda: self.main.switch_to_page("导出记录"))
        btn_chat = make_button("浏览会话气泡", "secondary")
        btn_chat.clicked.connect(lambda: self.main.switch_to_page("会话"))
        btn_search = make_button("全文消息查询", "secondary")
        btn_search.clicked.connect(lambda: self.main.switch_to_page("消息查询"))
        row.addWidget(btn_go)
        row.addWidget(btn_chat)
        row.addWidget(btn_search)
        row.addStretch(1)
        lay.addLayout(row)
        return card

    # ---------- 检测 ----------

    def refresh_pid(self):
        pid = detect_wechat_pid()
        sip_disabled, _ = mac_sip_status_safe()
        if pid:
            if sys.platform == "darwin" and sip_disabled is False:
                _set_label_state(self.pid_label, f"运行中（PID {pid} · SIP 开启）", "warn")
                self.pid_sub.setText("SIP 未关闭时无法扫描新密钥，请在恢复模式执行 csrutil disable 后重启")
            else:
                _set_label_state(self.pid_label, f"运行中（PID {pid}）", "ok")
                self.pid_sub.setText(
                    "微信 4.x 客户端在线，可一键自动扫描内存提取密钥（无需手动操作微信）"
                    if sys.platform == "darwin"
                    else "微信 4.x 客户端在线，可随时提取最新密钥"
                )
        else:
            _set_label_state(self.pid_label, "未检测到进程", "warn")
            self.pid_sub.setText("请先打开并登录微信 4.x（已有有效密钥仍可离线浏览）")

    def refresh_dir(self):
        p = detect_db_storage()
        if p:
            text = str(p)
            self.dir_edit.setText(text)
            self.dir_edit.setToolTip(text)
            self.dir_edit.setCursorPosition(0)

    def _browse_db_dir(self):
        default_dir = self.dir_edit.text().strip()
        if not default_dir:
            if sys.platform == "darwin":
                container = (
                    Path.home() / "Library" / "Containers" / "com.tencent.xinWeChat"
                    / "Data" / "Documents" / "xwechat_files"
                )
                default_dir = str(container if container.exists() else Path.home())
            else:
                default_dir = str(Path.home())
        d = QFileDialog.getExistingDirectory(
            self,
            "选择微信 db_storage 目录",
            default_dir,
        )
        if d:
            self.dir_edit.setText(d)
            self.dir_edit.setToolTip(d)
            self.dir_edit.setCursorPosition(0)
            self.check_keys()

    def check_keys(self):
        if self._key_worker and self._key_worker.isRunning():
            return
        _set_label_state(self.keys_label, "校验中…", "muted")
        self.keys_sub.setText("正在检查 keys.json 与核心分片库")
        self._key_worker = _KeyCheckWorker(self.dir_edit.text().strip())
        self._key_worker.done.connect(self._on_keys_checked)
        self._key_worker.start()

    def _on_keys_checked(self, title: str, detail: str, kind: str):
        _set_label_state(self.keys_label, title, kind)
        self.keys_sub.setText(detail)

    # ---------- 动作 ----------

    def _log(self, line: str):
        self.log.appendPlainText(line)

    def extract_keys(self):
        ds = self.dir_edit.text().strip()
        if ds:
            ok, detail = check_db_storage(ds)
            if not ok:
                QMessageBox.warning(self, "数据目录无效", detail)
                return
        if sys.platform == "win32":
            target = Path(ds) if ds else detect_db_storage()
            if target is None:
                QMessageBox.warning(self, "未找到数据目录", "请先选择微信 db_storage 目录")
                return
            if extract_keys_gui(target, KEYS_FILE, self._log):
                self.check_keys()
                self.main.reload_backend()
            return
        args = ["extract-keys"]
        if ds:
            args += ["--db-storage", ds]
        self._sudo_run(args)

    def run_parse(self):
        self._direct_run(["parse"])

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
        self._proc.setProcessEnvironment(env)
        self._proc.setWorkingDirectory(str(PROJECT))
        self._proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self._proc.readyReadStandardOutput.connect(self._on_output)
        self._proc.finished.connect(self._on_finished)
        self._proc.errorOccurred.connect(self._on_error)
        self._proc.start(exe, argv)

    def _sudo_run(self, args: list[str]):
        if self._proc is not None:
            self._log("[!] 已有任务在运行")
            return
        self._direct_run(args)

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
        from wxwatch.gui import logbus

        args = getattr(self, "_proc_args", [])
        self._proc = None
        if code == 0:
            self._log("[完成] 成功")
            logbus.log(f"执行完成：wxwatch {' '.join(args)}")
            self.check_keys()
            self.main.reload_backend()
        else:
            if sys.platform == "win32":
                extra = "（可能微信未登录）"
            elif sys.platform == "darwin":
                extra = "（请确认微信已登录、已关闭 SIP 且已通过管理员授权）"
            else:
                extra = "（可能微信未登录或未使用 root 运行）"
            self._log(f"[失败] 退出码 {code}{extra}")
            logbus.log(f"执行失败：wxwatch {' '.join(args)} 退出码 {code} {extra}")

    # ---------- 图片密钥 ----------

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
            _set_label_state(self.imgkey_label, "已就绪", "ok")
            self.imgkey_sub.setText("V2 图片可自动解密显示，表情贴纸支持动图渲染")
        elif self.main.imgkey_watch_running():
            _set_label_state(self.imgkey_label, "后台抓取中", "ok")
            self.imgkey_sub.setText("在微信中打开图片时会自动捕获并写入配置")
        else:
            _set_label_state(self.imgkey_label, "未提取", "warn")
            self.imgkey_sub.setText("可点击「获取图片密钥」尝试离线推导")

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
        if sys.platform in ("win32", "darwin"):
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
            self._key_worker.wait(15000)
