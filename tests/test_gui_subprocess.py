"""GUI 子进程调用与启动失败恢复测试。

覆盖：
- cli_invocation 在源码模式下优先复用当前 sys.executable（兼容 conda / 非 .venv 环境）
- sys.executable 不可用时回退到项目内 .venv；frozen 模式下直接调用 exe 自身
- WizardPage / HomePage 在 QProcess 无法启动（FailedToStart）时能解除卡死并记录错误
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wxwatch.gui import backend


def test_cli_invocation_prefers_current_interpreter(monkeypatch, tmp_path: Path) -> None:
    fake_py = tmp_path / "python_custom.exe"
    fake_py.write_text("", encoding="utf-8")
    monkeypatch.setattr(sys, "executable", str(fake_py))
    monkeypatch.delattr(sys, "frozen", raising=False)

    exe, argv = backend.cli_invocation(["extract-keys", "--db-storage", "/tmp/db"])
    assert exe == str(fake_py)
    assert argv == [str(backend.PROJECT / "main.py"), "extract-keys", "--db-storage", "/tmp/db"]


def test_cli_invocation_falls_back_to_venv_when_executable_missing(monkeypatch, tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist_python"
    monkeypatch.setattr(sys, "executable", str(missing))
    monkeypatch.delattr(sys, "frozen", raising=False)

    exe, argv = backend.cli_invocation(["parse"])
    expected = (
        backend.PROJECT / ".venv" / "Scripts" / "python.exe"
        if sys.platform == "win32"
        else backend.PROJECT / ".venv" / "bin" / "python"
    )
    assert exe == str(expected)
    assert argv == [str(backend.PROJECT / "main.py"), "parse"]


def test_cli_invocation_frozen_mode(monkeypatch) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", "/opt/wxwatch/wxwatch.exe")

    exe, argv = backend.cli_invocation(["extract-keys"])
    assert exe == "/opt/wxwatch/wxwatch.exe"
    assert argv == ["extract-keys"]


def _ensure_qapp():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    QtWidgets = pytest.importorskip("PySide6.QtWidgets")
    app = QtWidgets.QApplication.instance()
    if app is None:
        app = QtWidgets.QApplication([])
    return app


def test_wizard_page_recovers_on_qprocess_failed_to_start(monkeypatch, tmp_path: Path) -> None:
    app = _ensure_qapp()
    QtCore = pytest.importorskip("PySide6.QtCore")
    from wxwatch.gui import page_wizard

    missing_exe = str(tmp_path / "no_such_python_binary")
    monkeypatch.setattr(page_wizard, "detect_db_storage", lambda: None)
    monkeypatch.setattr(page_wizard, "cli_invocation", lambda args: (missing_exe, list(args)))

    class DummyMain:
        backend = None
        backend_error = None

        def reload_backend(self):
            pass

        def show_main(self):
            pass

    page = page_wizard.WizardPage(DummyMain())
    page._queue = [["extract-keys"], ["parse"]]
    page._set_busy(True)
    page._run_next()

    # 等待事件循环派发 QProcess.errorOccurred(FailedToStart)
    deadline = QtCore.QElapsedTimer()
    deadline.start()
    while page._proc is not None and deadline.elapsed() < 3000:
        app.processEvents()

    assert page._proc is None
    assert page._queue == []
    assert page.btn_start.isEnabled()
    assert not page.bar.isVisible()
    assert "无法启动" in page.status.text()
    assert "[ERR] 无法启动子进程" in page.log.toPlainText()
    page.close()
    page.deleteLater()
    app.processEvents()


def test_home_page_recovers_on_qprocess_failed_to_start(monkeypatch, tmp_path: Path) -> None:
    app = _ensure_qapp()
    QtCore = pytest.importorskip("PySide6.QtCore")
    from wxwatch.gui import page_home

    missing_exe = str(tmp_path / "no_such_python_binary")
    monkeypatch.setattr(page_home, "detect_db_storage", lambda: None)
    monkeypatch.setattr(page_home, "detect_wechat_pid", lambda: None)
    monkeypatch.setattr(page_home, "cli_invocation", lambda args: (missing_exe, list(args)))
    monkeypatch.setattr(page_home.HomePage, "check_keys", lambda self: None)

    class DummyMain:
        backend = None
        backend_error = None

        def imgkey_watch_running(self) -> bool:
            return False

        def reload_backend(self):
            pass

    page = page_home.HomePage(DummyMain())
    page._direct_run(["parse"])

    deadline = QtCore.QElapsedTimer()
    deadline.start()
    while page._proc is not None and deadline.elapsed() < 3000:
        app.processEvents()

    assert page._proc is None
    assert "[ERR] 无法启动子进程" in page.log.toPlainText()
    page.on_close()
    page.close()
    page.deleteLater()
    app.processEvents()
