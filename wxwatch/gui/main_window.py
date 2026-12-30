"""主窗口：左侧矢量图标导航 + 顶栏状态与更新提示 + 页面堆栈。"""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtCore import QSize, Qt, QThread, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QIcon, QPixmap
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from wxwatch import __version__
from wxwatch.gui import logbus
from wxwatch.gui.backend import Backend
from wxwatch.gui.style import assets_dir, build_stylesheet, icon_path
from wxwatch.updater import RELEASES_PAGE_URL, UpdateInfo, check_for_updates

_NAV_ICON_STEMS = {
    "主页": "nav_home",
    "会话": "nav_chat",
    "导出记录": "nav_export",
    "朋友圈": "nav_moments",
    "消息查询": "nav_search",
    "防撤回": "nav_revoke",
    "实时监听": "nav_live",
    "运行日志": "nav_log",
}


def _nav_icon(name: str) -> QIcon:
    stem = _NAV_ICON_STEMS.get(name)
    if not stem:
        return QIcon()
    ic = QIcon()
    normal = icon_path(f"{stem}.svg")
    active = icon_path(f"{stem}_active.svg")
    if normal.is_file():
        ic.addFile(str(normal), QSize(18, 18), QIcon.Mode.Normal, QIcon.State.Off)
    if active.is_file():
        ic.addFile(str(active), QSize(18, 18), QIcon.Mode.Selected, QIcon.State.Off)
        ic.addFile(str(active), QSize(18, 18), QIcon.Mode.Active, QIcon.State.Off)
    return ic


class _UpdateCheckWorker(QThread):
    checked = Signal(object, bool)  # UpdateInfo | None, manual

    def __init__(self, manual: bool = False):
        super().__init__()
        self.manual = manual

    def run(self):
        info = check_for_updates(ignore_offline_env=self.manual)
        self.checked.emit(info, self.manual)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"wxwatch v{__version__} · 微信聊天记录工具")
        self.resize(1320, 840)
        self.setMinimumSize(980, 660)
        self.setStyleSheet(build_stylesheet())

        self._icon_file: Path | None = None
        for icon_name in ("wechat_export.png", "wechat_export.ico"):
            candidate = assets_dir() / icon_name
            if candidate.is_file():
                self._icon_file = candidate
                self.setWindowIcon(QIcon(str(candidate)))
                break

        self._backend: Backend | None = None
        self._backend_error: str | None = None
        self._latest_update: UpdateInfo | None = None
        self._update_worker: _UpdateCheckWorker | None = None
        try:
            self._backend = Backend()
        except Exception as e:
            self._backend_error = str(e)
        if self._backend:
            logbus.log(f"后端就绪：{self._backend.db_storage.parent.name}")
        else:
            logbus.log(f"后端未就绪：{self._backend_error}")

        # 中央堆栈：第 0 页入口向导（无有效密钥时），第 1 页主界面
        self._root_stack = QStackedWidget()
        self.setCentralWidget(self._root_stack)

        main_ui = QWidget()
        lay = QHBoxLayout(main_ui)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        # 侧边栏：品牌头 + 矢量图标导航 + 底部检查更新
        side = QFrame(objectName="sidebar")
        side.setFixedWidth(226)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(0, 16, 0, 14)
        sl.setSpacing(6)

        brand = QWidget(objectName="brandBox")
        bl = QHBoxLayout(brand)
        bl.setContentsMargins(16, 2, 16, 10)
        bl.setSpacing(11)
        logo = QLabel(objectName="brandLogo")
        logo.setFixedSize(36, 36)
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        pm = QPixmap(str(self._icon_file)) if self._icon_file else QPixmap()
        if not pm.isNull():
            logo.setPixmap(
                pm.scaled(
                    36,
                    36,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
            )
            logo.setStyleSheet("background: transparent; border: none;")
        else:
            logo.setText("W")
        btext = QVBoxLayout()
        btext.setContentsMargins(0, 0, 0, 0)
        btext.setSpacing(3)
        top_brand = QHBoxLayout()
        top_brand.setContentsMargins(0, 0, 0, 0)
        top_brand.setSpacing(6)
        btitle = QLabel("wxwatch", objectName="brandTitle")
        bver = QLabel(f"v{__version__}", objectName="brandVer")
        top_brand.addWidget(btitle)
        top_brand.addWidget(bver)
        top_brand.addStretch(1)
        bsub = QLabel("微信 4.x 本地聊天工具", objectName="brandSub")
        btext.addLayout(top_brand)
        btext.addWidget(bsub)
        bl.addWidget(logo, 0, Qt.AlignmentFlag.AlignVCenter)
        bl.addLayout(btext, 1)
        sl.addWidget(brand)

        div1 = QFrame(objectName="sideDivider")
        div1.setFixedHeight(1)
        sl.addWidget(div1)

        nav = QListWidget(objectName="navList")
        nav.setIconSize(QSize(18, 18))
        nav.setSpacing(3)
        sl.addWidget(nav, 1)
        self._nav = nav

        div2 = QFrame(objectName="sideDivider")
        div2.setFixedHeight(1)
        sl.addWidget(div2)

        foot_box = QVBoxLayout()
        foot_box.setContentsMargins(14, 8, 14, 0)
        foot_box.setSpacing(8)
        self._btn_check_update = QPushButton("检查更新", objectName="sideUpdateBtn")
        self._btn_check_update.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_check_update.clicked.connect(self._on_update_button_clicked)
        footer = QLabel("仅本机处理 · 不上传聊天数据", objectName="sideFooter")
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        foot_box.addWidget(self._btn_check_update)
        foot_box.addWidget(footer)
        sl.addLayout(foot_box)

        # 右侧内容区
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(0)
        header = QFrame(objectName="header")
        header.setFixedHeight(56)
        hl = QHBoxLayout(header)
        hl.setContentsMargins(24, 0, 20, 0)
        hl.setSpacing(10)
        self._title = QLabel("主页", objectName="headerTitle")
        self._update_pill = QPushButton("", objectName="updatePill")
        self._update_pill.setCursor(Qt.CursorShape.PointingHandCursor)
        self._update_pill.setFixedHeight(28)
        self._update_pill.setVisible(False)
        self._update_pill.clicked.connect(self._show_update_dialog)
        self._status = QLabel("", objectName="headerStatus")
        self._status.setFixedHeight(28)
        self._status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hl.addWidget(self._title, 1, Qt.AlignmentFlag.AlignVCenter)
        hl.addWidget(self._update_pill, 0, Qt.AlignmentFlag.AlignVCenter)
        hl.addWidget(self._status, 0, Qt.AlignmentFlag.AlignVCenter)
        rl.addWidget(header)
        self._stack = QStackedWidget()
        rl.addWidget(self._stack, 1)
        lay.addWidget(side)
        lay.addWidget(right, 1)

        # 页面
        from wxwatch.gui.page_conversations import ConversationsPage
        from wxwatch.gui.page_export import ExportPage
        from wxwatch.gui.page_home import HomePage
        from wxwatch.gui.page_live import LivePage
        from wxwatch.gui.page_log import LogPage
        from wxwatch.gui.page_moments import MomentsPage
        from wxwatch.gui.page_revoked import RevokedPage
        from wxwatch.gui.page_search import SearchPage

        self._imgkey_proc = None  # 需在页面前初始化：HomePage 构建时会查询守护状态
        self._pages = [
            ("主页", HomePage(self)),
            ("会话", ConversationsPage(self)),
            ("导出记录", ExportPage(self)),
            ("朋友圈", MomentsPage(self)),
            ("消息查询", SearchPage(self)),
            ("防撤回", RevokedPage(self)),
            ("实时监听", LivePage(self)),
            ("运行日志", LogPage(self)),
        ]
        for name, page in self._pages:
            item = QListWidgetItem(_nav_icon(name), f"  {name}", nav)
            item.setSizeHint(QSize(196, 40))
            self._stack.addWidget(page)
        nav.currentRowChanged.connect(self._on_nav)
        nav.setCurrentRow(0)

        from wxwatch.gui.page_wizard import WizardPage
        self._wizard = WizardPage(self)
        self._root_stack.addWidget(self._wizard)  # 0：向导
        self._root_stack.addWidget(main_ui)       # 1：主界面
        self._root_stack.setCurrentIndex(1 if self._backend else 0)

        self._update_status()
        self._maybe_autostart_imgkey_watch()
        self._sync_image_key_status()

        # 启动后静默检查一次 GitHub 最新 Release（不阻塞界面，离线自动跳过）
        QTimer.singleShot(1500, lambda: self.check_updates(manual=False))

    def show_main(self):
        self._root_stack.setCurrentIndex(1)
        self._nav.setCurrentRow(0)

    # ---------- 后台图片密钥抓取守护 ----------

    def imgkey_watch_running(self) -> bool:
        return self._imgkey_proc is not None

    def _maybe_autostart_imgkey_watch(self):
        """无图片密钥时：全平台先离线推导，未命中在 Linux 上启动后台抓取守护。"""
        if not self._backend or self._backend.image_key():
            return
        if sys.platform != "linux":
            return
        self.start_imgkey_watch()

    def start_imgkey_watch(self) -> bool:
        """启动 watch-image-key 守护进程。返回是否启动成功。"""
        if self._imgkey_proc is not None or sys.platform != "linux":
            return False
        from PySide6.QtCore import QProcess
        from wxwatch.gui.backend import cli_invocation, PROJECT

        exe, argv = cli_invocation(["watch-image-key"])
        self._imgkey_proc = QProcess(self)
        self._imgkey_proc.setWorkingDirectory(str(PROJECT))
        self._imgkey_proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self._imgkey_proc.readyReadStandardOutput.connect(self._on_imgkey_out)
        self._imgkey_proc.finished.connect(self._on_imgkey_done)
        self._imgkey_proc.start(exe, argv)
        if not self._imgkey_proc.waitForStarted(3000):
            err = self._imgkey_proc.errorString()
            self._imgkey_proc = None
            logbus.log(f"图片密钥自动抓取守护启动失败：{err}")
            self._update_status()
            return False
        logbus.log("图片密钥自动抓取守护已启动（微信里看图时自动捕获）")
        self._update_status()
        return True

    def _on_imgkey_out(self):
        if not self._imgkey_proc:
            return
        data = bytes(self._imgkey_proc.readAllStandardOutput()).decode(errors="replace")
        for line in data.rstrip().splitlines():
            if line:
                logbus.log(f"[imgkey] {line}")

    def _on_imgkey_done(self, code, _status):
        self._imgkey_proc = None
        logbus.log(f"图片密钥守护结束（退出码 {code}）")
        if code == 0 and self._backend:
            self._backend.image_key(refresh=True)
            self._update_status()
            self._sync_image_key_status()
            for _, page in self._pages:
                if hasattr(page, "on_backend_changed"):
                    page.on_backend_changed()
        else:
            self._update_status()

    # ---------- 应用内更新检查 ----------

    def check_updates(self, manual: bool = False):
        if self._update_worker and self._update_worker.isRunning():
            return
        if manual:
            self._btn_check_update.setEnabled(False)
            self._btn_check_update.setText("检查中…")
        self._update_worker = _UpdateCheckWorker(manual=manual)
        self._update_worker.checked.connect(self._on_update_checked)
        self._update_worker.start()

    def _on_update_checked(self, info: UpdateInfo | None, manual: bool):
        self._btn_check_update.setEnabled(True)
        if info is None:
            self._btn_check_update.setText("检查更新")
            if manual:
                QMessageBox.information(
                    self,
                    "检查更新",
                    "暂时无法连接 GitHub 获取最新版本，请检查网络或代理设置后重试。",
                )
            return
        self._latest_update = info
        if info.has_update:
            self._update_pill.setText(f"发现新版 {info.tag_name}")
            self._update_pill.setToolTip(f"点击查看 {info.release_name} 并前往下载")
            self._update_pill.setVisible(True)
            self._btn_check_update.setText(f"有新版本 {info.tag_name}")
            self._btn_check_update.setProperty("hasUpdate", True)
            self._btn_check_update.style().unpolish(self._btn_check_update)
            self._btn_check_update.style().polish(self._btn_check_update)
            logbus.log(f"发现新版本 {info.tag_name}（当前 v{info.current_version}）：{info.html_url}")
            if manual:
                self._show_update_dialog()
        else:
            self._update_pill.setVisible(False)
            self._btn_check_update.setText("检查更新")
            self._btn_check_update.setProperty("hasUpdate", False)
            self._btn_check_update.style().unpolish(self._btn_check_update)
            self._btn_check_update.style().polish(self._btn_check_update)
            if manual:
                QMessageBox.information(
                    self,
                    "已是最新版本",
                    f"当前版本 v{info.current_version} 已经是最新版本（最新 Release：{info.tag_name}）。",
                )

    def _on_update_button_clicked(self):
        if self._latest_update and self._latest_update.has_update:
            self._show_update_dialog()
        else:
            self.check_updates(manual=True)

    def _show_update_dialog(self):
        info = self._latest_update
        if not info:
            QDesktopServices.openUrl(QUrl(RELEASES_PAGE_URL))
            return
        preview = info.body[:600].strip()
        if len(info.body) > 600:
            preview += "\n…"
        text = (
            f"发现新版本：{info.release_name}\n"
            f"当前版本：v{info.current_version}  →  最新版本：{info.tag_name}\n\n"
            f"{preview or '前往 GitHub Releases 页面下载最新安装包。'}"
        )
        box = QMessageBox(self)
        box.setWindowTitle("发现新版本")
        box.setText(text)
        btn_open = box.addButton("前往下载页面", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("稍后提醒", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() == btn_open:
            QDesktopServices.openUrl(QUrl(info.html_url or RELEASES_PAGE_URL))

    @property
    def backend(self) -> Backend | None:
        return self._backend

    @property
    def backend_error(self) -> str | None:
        return self._backend_error

    def _sync_image_key_status(self):
        for _, page in self._pages:
            if hasattr(page, "check_image_key"):
                page.check_image_key()

    def switch_to_page(self, name: str):
        for idx, (page_name, _page) in enumerate(self._pages):
            if page_name == name:
                self._nav.setCurrentRow(idx)
                return

    def reload_backend(self):
        try:
            self._backend = Backend()
            self._backend_error = None
        except Exception as e:
            self._backend = None
            self._backend_error = str(e)
        logbus.log("后端已重新加载" if self._backend
                   else f"后端重载失败：{self._backend_error}")
        self._update_status()
        self._maybe_autostart_imgkey_watch()
        self._sync_image_key_status()
        for _, page in self._pages:
            hook = getattr(page, "on_backend_changed", None)
            if hook:
                hook()

    def backend_or_warn(self) -> Backend | None:
        return self._backend

    def _update_status(self):
        if self._backend:
            acct = self._backend.db_storage.parent.name
            if self._backend.image_key():
                txt = "● 已就绪 · 图片密钥已获取"
            elif self._imgkey_proc is not None:
                txt = "● 已就绪 · 图片密钥抓取中"
            else:
                txt = "● 已就绪"
            self._status.setText(txt)
            self._status.setToolTip(f"当前账号目录：{acct}")
            self._status.setProperty("ready", True)
        else:
            self._status.setText("● 未就绪")
            self._status.setToolTip(self._backend_error or "未检测到有效密钥")
            self._status.setProperty("ready", False)
        self._status.style().unpolish(self._status)
        self._status.style().polish(self._status)

    def _on_nav(self, idx: int):
        if idx < 0 or idx >= len(self._pages):
            return
        name, page = self._pages[idx]
        self._title.setText(name)
        self._stack.setCurrentIndex(idx)
        hook = getattr(page, "on_show", None)
        if hook:
            hook()

    def closeEvent(self, event):
        if self._update_worker and self._update_worker.isRunning():
            self._update_worker.wait(15000)
        if self._imgkey_proc is not None:
            self._imgkey_proc.terminate()
            self._imgkey_proc.waitForFinished(1500)
            self._imgkey_proc = None
        for _, page in self._pages:
            hook = getattr(page, "on_close", None)
            if hook:
                hook()
        super().closeEvent(event)
