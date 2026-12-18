"""Zip the Linux app tree. Never packs settings, secrets, or the private key."""

from __future__ import annotations

import hashlib
import re
import tarfile
import zipfile
from pathlib import Path

from engine_pin import ENGINE_NAME, LIBRARY_NAME, RELEASE_SHA256
from version import APP_VERSION, VERSION_FILENAME

SOURCE_FILES = (
    "app.py",
    "bypass_rules.py",
    "config_build.py",
    "engine_pin.py",
    "github_release.py",
    "payload_security.py",
    "profile.py",
    "requirements.txt",
    "session.py",
    "store.py",
    "update_flow.py",
    "updater.py",
    "version.py",
)

FORBIDDEN_NAMES = {
    "settings.json",
    "run.json",
    ".env",
    "update-signing.key",
    "github_token.txt",
}
PROFILE_MARK = re.compile(rb"vless://[0-9a-fA-F]{8}-")
DUMMY_VLESS = b"vless://00000000-0000-0000-0000-000000000000@"


def is_forbidden_name(name: str) -> bool:
    lowered = name.lower()
    if lowered in FORBIDDEN_NAMES:
        return True
    if lowered.endswith(".key") or lowered.endswith(".env"):
        return True
    return False


def assert_clean_bytes(rel: str, data: bytes) -> None:
    cleaned = data.replace(DUMMY_VLESS, b"")
    if PROFILE_MARK.search(cleaned):
        raise SystemExit(f"refusing to pack a profile line in {rel}")


def archive_members(archive_path: Path) -> dict[str, bytes]:
    digest = hashlib.sha256()
    with archive_path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    if digest.hexdigest() != RELEASE_SHA256:
        raise SystemExit("engine archive hash mismatch")
    found: dict[str, bytes] = {}
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            name = member.name.replace("\\", "/")
            if ".." in name.split("/"):
                raise SystemExit("unsafe archive entry")
            base = name.rsplit("/", 1)[-1]
            if base not in {ENGINE_NAME, LIBRARY_NAME}:
                continue
            extracted = archive.extractfile(member)
            if extracted is None:
                raise SystemExit("missing archive member")
            found[base] = extracted.read()
    if ENGINE_NAME not in found or LIBRARY_NAME not in found:
        raise SystemExit("official archive is missing the engine files")
    blob = found[ENGINE_NAME]
    if not blob.startswith(b"\x7fELF"):
        raise SystemExit("engine is not a linux binary")
    assert_clean_bytes(f"bin/{ENGINE_NAME}", blob)
    assert_clean_bytes(f"bin/{LIBRARY_NAME}", found[LIBRARY_NAME])
    return found


def pack_tree(src: Path, dest: Path, extra: dict[str, bytes] | None = None) -> Path:
    src = src.resolve()
    dest = dest.resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    files: list[tuple[str, bytes]] = []
    for name in SOURCE_FILES:
        path = src / name
        if not path.is_file():
            raise SystemExit(f"missing {name}")
        if is_forbidden_name(name):
            raise SystemExit(f"refusing to pack {name}")
        data = path.read_bytes()
        assert_clean_bytes(name, data)
        files.append((name, data))
    files.append((VERSION_FILENAME, (APP_VERSION + "\n").encode("utf-8")))
    for rel, data in (extra or {}).items():
        if is_forbidden_name(Path(rel).name):
            raise SystemExit(f"refusing to pack {rel}")
        assert_clean_bytes(rel, data)
        files.append((rel, data))
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for rel, data in files:
            archive.writestr(rel, data)
    return dest


def pack_release(src: Path, archive_path: Path, dest: Path) -> Path:
    members = archive_members(archive_path)
    extra = {f"bin/{name}": blob for name, blob in members.items()}
    return pack_tree(src, dest, extra)
