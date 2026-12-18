"""Unpack a verified payload into the install directory.

Does not read the saved connection line and does not start a connection.
"""

from __future__ import annotations

import os
import shutil
import sys
import zipfile
from pathlib import Path

from payload_security import PayloadError, zip_entry_unsafe
from version import VERSION_FILENAME, write_program_version


def settings_dir() -> Path:
    override = os.environ.get("CASCADE_LINUX_SETTINGS_DIR", "").strip()
    if override:
        return Path(override)
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    root = Path(xdg) if xdg else Path.home() / ".config"
    return root / "cascade-linux"


def default_install_root() -> Path:
    override = os.environ.get("CASCADE_LINUX_INSTALL_DIR", "").strip()
    if override:
        return Path(override)
    return Path.home() / ".local" / "share" / "cascade-linux" / "app"


def install_root_for(install_dir: Path | None) -> Path:
    return Path(install_dir) if install_dir is not None else default_install_root()


def _is_inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def refuse_settings_target(install_dir: Path) -> None:
    settings = settings_dir()
    if _is_inside(Path(install_dir), settings) or _is_inside(settings, Path(install_dir)):
        raise SystemExit("refusing to write into the settings directory")


def _safe_members(archive: zipfile.ZipFile, dest: Path) -> list[zipfile.ZipInfo]:
    dest_resolved = dest.resolve()
    members: list[zipfile.ZipInfo] = []
    for info in archive.infolist():
        if zip_entry_unsafe(info.filename):
            raise PayloadError(f"unsafe zip path: {info.filename}")
        name = info.filename.replace("\\", "/")
        if not name or name.endswith("/"):
            continue
        target = (dest / name).resolve()
        if not _is_inside(target, dest_resolved) and target != dest_resolved:
            raise PayloadError(f"unsafe zip path: {info.filename}")
        members.append(info)
    return members


def extract_zip(zip_path: Path, dest: Path) -> None:
    refuse_settings_target(dest)
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path) as archive:
        members = _safe_members(archive, dest)
        for info in members:
            name = info.filename.replace("\\", "/")
            target = dest / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as src, target.open("wb") as out:
                shutil.copyfileobj(src, out)


def replace_app_files(source: Path, dest: Path) -> None:
    """Replace install files. Leaves the settings directory alone."""
    refuse_settings_target(dest)
    if (dest / ".git").exists():
        raise SystemExit("refusing to update a source checkout")
    dest.mkdir(parents=True, exist_ok=True)
    for path in source.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(source)
        if rel.name.lower() in {"settings.json", ".env", "update-signing.key"}:
            raise SystemExit(f"refusing to install {rel.as_posix()}")
        target = dest / rel
        if _is_inside(target, settings_dir()):
            raise SystemExit("refusing to write into the settings directory")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
    version_file = dest / VERSION_FILENAME
    if version_file.is_file():
        text = version_file.read_text(encoding="utf-8").strip()
        if text:
            write_program_version(dest, text)
    if sys.platform == "linux":
        bin_dir = dest / "bin"
        if bin_dir.is_dir():
            for item in bin_dir.iterdir():
                if item.is_file():
                    mode = item.stat().st_mode
                    item.chmod(mode | 0o111)
