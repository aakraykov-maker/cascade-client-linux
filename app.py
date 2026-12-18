"""Minimal window. Connect cannot start a connection unless this is Linux."""

from __future__ import annotations

import os
import sys

from PySide6.QtCore import QThread, Qt, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from session import Session
from store import load_link
from update_flow import UPDATE_QUESTION, UpdateOffer, apply_offer, check_for_update, running_from_source
from updater import default_install_root

WINDOW_QSS = """
QWidget#cascadeRoot {
    background: #f4f0e6;
    color: #1c1915;
}
QLabel#titleLabel {
    font-size: 22px;
    font-weight: 600;
    color: #1c1915;
}
QLabel#fieldLabel, QLabel#statusLine {
    color: #3f3a34;
    font-size: 14px;
}
QLineEdit#linkEdit {
    background: #fffcf7;
    color: #1c1915;
    border: 1px solid #cfc6b8;
    border-radius: 8px;
    padding: 8px 12px;
    min-height: 28px;
    selection-background-color: #1f4d3a;
    selection-color: #f4f0e6;
}
QLineEdit#linkEdit:focus {
    border: 2px solid #1f4d3a;
}
QPushButton {
    min-height: 44px;
    padding: 0 16px;
    border-radius: 8px;
    font-size: 14px;
}
QPushButton#saveButton, QPushButton#disconnectButton {
    background: #efeae0;
    color: #1c1915;
    border: 1px solid #cfc6b8;
}
QPushButton#saveButton:pressed, QPushButton#disconnectButton:pressed {
    background: #e2dacb;
}
QPushButton#connectButton {
    background: #1f4d3a;
    color: #f4f0e6;
    border: 1px solid #1f4d3a;
}
QPushButton#connectButton:pressed {
    background: #173c2d;
}
QPushButton:disabled {
    background: #e7e1d6;
    color: #6b645b;
    border: 1px solid #ddd4c6;
}
QPushButton:focus {
    outline: none;
    border: 2px solid #1f4d3a;
}
"""


class UpdateProbe(QThread):
    found = Signal(object)

    def run(self) -> None:
        offer = check_for_update()
        if offer is not None:
            self.found.emit(offer)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.session = Session()
        self._probe: UpdateProbe | None = None
        self.setWindowTitle("Каскад")
        self.setFixedSize(440, 332)
        root = QWidget()
        root.setObjectName("cascadeRoot")
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        layout.setContentsMargins(24, 24, 24, 20)
        layout.setSpacing(12)

        title = QLabel("Каскад")
        title.setObjectName("titleLabel")
        layout.addWidget(title)

        field = QLabel("Строка подключения")
        field.setObjectName("fieldLabel")
        layout.addWidget(field)

        self.link_edit = QLineEdit()
        self.link_edit.setObjectName("linkEdit")
        self.link_edit.setPlaceholderText("Вставьте строку")
        self.link_edit.setClearButtonEnabled(True)
        self.link_edit.setText(load_link())
        self.link_edit.returnPressed.connect(self._save)
        layout.addWidget(self.link_edit)

        row = QHBoxLayout()
        row.setSpacing(8)
        self.save_button = QPushButton("Сохранить")
        self.save_button.setObjectName("saveButton")
        self.connect_button = QPushButton("Подключить")
        self.connect_button.setObjectName("connectButton")
        self.disconnect_button = QPushButton("Отключить")
        self.disconnect_button.setObjectName("disconnectButton")
        for button in (self.save_button, self.connect_button, self.disconnect_button):
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setMinimumHeight(44)
            row.addWidget(button)
        layout.addLayout(row)

        self.status = QLabel("Не подключено")
        self.status.setObjectName("statusLine")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        layout.addStretch(1)

        self.save_button.clicked.connect(self._save)
        self.connect_button.clicked.connect(self._connect)
        self.disconnect_button.clicked.connect(self._disconnect)
        self.setStyleSheet(WINDOW_QSS)
        self.setTabOrder(self.link_edit, self.save_button)
        self.setTabOrder(self.save_button, self.connect_button)
        self.setTabOrder(self.connect_button, self.disconnect_button)

    def _save(self) -> None:
        self.status.setText(self.session.save_pasted(self.link_edit.text()))

    def _connect(self) -> None:
        self.status.setText(self.session.connect_saved())

    def _disconnect(self) -> None:
        self.status.setText(self.session.disconnect())

    def start_update_probe(self) -> None:
        if os.environ.get("CASCADE_SKIP_UPDATE", "").strip().lower() in {"1", "true", "yes"}:
            return
        if running_from_source():
            return
        self._probe = UpdateProbe()
        self._probe.found.connect(self._offer_update)
        self._probe.start()

    def _offer_update(self, offer: object) -> None:
        if not isinstance(offer, UpdateOffer):
            return
        box = QMessageBox(self)
        box.setWindowTitle("Каскад")
        box.setText(UPDATE_QUESTION)
        yes = box.addButton("Да", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Не сейчас", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() is not yes:
            return
        self.session.disconnect()
        try:
            apply_offer(offer, default_install_root())
        except Exception:
            self.status.setText("Не удалось проверить обновления")
            return
        self.status.setText("Обновление установлено. Откройте программу снова.")


def main() -> int:
    app = QApplication(sys.argv)
    font = QFont()
    font.setFamilies(["Segoe UI", "Noto Sans", "Liberation Sans", "DejaVu Sans"])
    font.setPointSize(11)
    app.setFont(font)
    window = MainWindow()
    window.show()
    window.start_update_probe()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
