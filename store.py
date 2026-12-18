"""Save the pasted line outside the install directory. Atomic replace."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from profile import parse_profile_text
from updater import settings_dir


def settings_path() -> Path:
    return settings_dir() / "settings.json"


def _read() -> dict:
    path = settings_path()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def load_link() -> str:
    return str(_read().get("link") or "")


def _file_is_good_json(path: Path) -> bool:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(data, dict)


def save_link(raw: str) -> None:
    text = raw.strip()
    parse_profile_text(text)
    payload = {"link": text, "language": "ru"}
    path = settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    bak = path.with_name("settings.json.bak")
    if path.is_file():
        if _file_is_good_json(path):
            try:
                shutil.copy2(path, bak)
            except OSError:
                pass
        else:
            aside = path.with_name("settings.json.bad")
            try:
                os.replace(path, aside)
            except OSError:
                tmp.unlink(missing_ok=True)
                raise
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def clear_link() -> None:
    path = settings_path()
    if path.is_file():
        path.unlink()
