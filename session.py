"""Connect and disconnect. This Windows session cannot start the connection."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from config_build import write_runtime_config
from engine_pin import ENGINE_NAME
from profile import ProfileError, VlessProfile, parse_profile_text
from store import load_link, save_link

BLOCKED_STATUS = "Подключение с этого сеанса не запускается"


class TunnelRefused(RuntimeError):
    pass


def tunnel_block_reason() -> str | None:
    """Return a reason when this process must not start the connection."""
    if sys.platform != "linux":
        return "not-linux"
    if os.environ.get("CASCADE_LINUX_REFUSE_TUNNEL", "").strip() == "1":
        return "refused"
    return None


def engine_path(app_dir: Path | None = None) -> Path:
    root = Path(app_dir) if app_dir is not None else Path(__file__).resolve().parent
    return root / "bin" / ENGINE_NAME


def _assert_spawn_allowed(executable: Path) -> None:
    reason = tunnel_block_reason()
    if reason:
        raise TunnelRefused(reason)
    if executable.name != ENGINE_NAME:
        raise TunnelRefused("engine-name")
    if not executable.is_file():
        raise TunnelRefused("engine-missing")


def spawn_engine(executable: Path, config_path: Path) -> subprocess.Popen:
    """Linux only. Callers on other platforms never reach Popen."""
    _assert_spawn_allowed(executable)
    return subprocess.Popen(
        [str(executable), "run", "-c", str(config_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


class Session:
    def __init__(self) -> None:
        self.profile: VlessProfile | None = None
        self.process: subprocess.Popen | None = None
        self.connected = False

    def save_pasted(self, raw: str) -> str:
        try:
            save_link(raw)
        except ProfileError as exc:
            self.profile = None
            return str(exc)
        self.profile = parse_profile_text(raw.strip())
        return "Строка сохранена"

    def connect_saved(self, *, app_dir: Path | None = None, runtime_dir: Path | None = None) -> str:
        raw = load_link()
        if not raw.strip():
            return "Нет сохранённой строки"
        try:
            profile = parse_profile_text(raw)
        except ProfileError as exc:
            return str(exc)
        self.profile = profile
        if tunnel_block_reason():
            return BLOCKED_STATUS
        return self._start_linux(profile, app_dir=app_dir, runtime_dir=runtime_dir)

    def _start_linux(
        self,
        profile: VlessProfile,
        *,
        app_dir: Path | None,
        runtime_dir: Path | None,
    ) -> str:
        if tunnel_block_reason():
            return BLOCKED_STATUS
        executable = engine_path(app_dir)
        work = runtime_dir if runtime_dir is not None else Path.home() / ".local" / "share" / "cascade-linux" / "run"
        config_path = work / "run.json"
        write_runtime_config(profile, config_path, steal_default=True, lan_direct=False)
        try:
            self.process = spawn_engine(executable, config_path)
        except TunnelRefused:
            return "Не найден компонент запуска" if not executable.is_file() else BLOCKED_STATUS
        self.connected = self.process.poll() is None
        if not self.connected:
            self.process = None
            return "Не удалось запустить"
        return "Подключено"

    def disconnect(self) -> str:
        proc = self.process
        self.process = None
        self.connected = False
        if proc is not None and proc.poll() is None:
            proc.terminate()
        return "Отключено"
