"""Window guard. Does not start a connection. Uses the offscreen platform."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["CASCADE_SKIP_UPDATE"] = "1"


def expect(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"fail: {msg}")


def main() -> int:
    from PySide6.QtWidgets import QApplication

    import session

    called = {"popen": 0, "write": 0}

    def fail_popen(*_args, **_kwargs):
        called["popen"] += 1
        raise SystemExit("fail: Popen was called")

    def fail_write(*_args, **_kwargs):
        called["write"] += 1
        raise SystemExit("fail: runtime config was written")

    subprocess.Popen = fail_popen
    session.subprocess.Popen = fail_popen
    session.write_runtime_config = fail_write

    with TemporaryDirectory(prefix="cascade-linux-ui-") as raw:
        os.environ["CASCADE_LINUX_SETTINGS_DIR"] = raw
        app = QApplication.instance() or QApplication(sys.argv)
        from app import MainWindow

        window = MainWindow()
        link = window.findChild(type(window.link_edit), "linkEdit")
        expect(link is window.link_edit, "link field")
        expect(window.save_button.text() == "Сохранить", "save label")
        expect(window.connect_button.text() == "Подключить", "connect label")
        expect(window.disconnect_button.text() == "Отключить", "disconnect label")
        expect(window.status.text() == "Не подключено", "idle status")
        window.link_edit.setText(
            "vless://00000000-0000-0000-0000-000000000000@192.0.2.1:443?security=none&type=tcp#t"
        )
        window.save_button.click()
        expect(window.status.text() == "Строка сохранена", "saved")
        expect((Path(raw) / "settings.json").is_file(), "settings written outside install")
        window.connect_button.click()
        expect(window.status.text() == session.BLOCKED_STATUS, "connect blocked")
        window.disconnect_button.click()
        expect(window.status.text() == "Отключено", "disconnect")
        expect(called["popen"] == 0 and called["write"] == 0, "no engine and no runtime config")
        window.close()
        app.processEvents()
    print("ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
