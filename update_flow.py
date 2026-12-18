"""GitHub latest-release check. Never touches the saved connection line."""

from __future__ import annotations

import json
import os
import shutil
import urllib.error
from dataclasses import dataclass
from pathlib import Path

from github_release import list_releases
from payload_security import (
    ASSET_NAME,
    GITHUB_OWNER,
    GITHUB_REPO,
    PayloadError,
    SIG_NAME,
    asset_download_url,
    download_to_file,
    find_named_asset,
    sibling_sig_path,
    verify_files,
)
from updater import extract_zip, install_root_for, replace_app_files
from version import APP_VERSION, is_newer, is_test_version

REPO = f"{GITHUB_OWNER}/{GITHUB_REPO}"
LATEST_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
UPDATE_QUESTION = "Вам доступно обновление клиента. Хотите обновиться сейчас?"


@dataclass
class UpdateOffer:
    version: str
    asset_name: str
    download_url: str
    signature_url: str


def offer_from_release(payload: object, local_version: str) -> UpdateOffer | None:
    if not isinstance(payload, dict):
        return None
    if payload.get("draft") or payload.get("prerelease"):
        return None
    tag = str(payload.get("tag_name") or "").strip()
    if not tag or is_test_version(tag):
        return None
    try:
        if not is_newer(tag, local_version):
            return None
    except (TypeError, ValueError):
        return None
    zip_asset = find_named_asset(payload, ASSET_NAME)
    sig_asset = find_named_asset(payload, SIG_NAME)
    if zip_asset is None or sig_asset is None:
        return None
    try:
        zip_url = asset_download_url(zip_asset)
        sig_url = asset_download_url(sig_asset)
    except PayloadError:
        return None
    return UpdateOffer(
        version=tag,
        asset_name=ASSET_NAME,
        download_url=zip_url,
        signature_url=sig_url,
    )


def github_latest_payload(releases: list[object]) -> dict | None:
    """Same selection /releases/latest gives: newest non-draft, non-prerelease."""
    best: dict | None = None
    best_created = ""
    for item in releases:
        if not isinstance(item, dict):
            continue
        if item.get("draft") or item.get("prerelease"):
            continue
        created = str(item.get("published_at") or item.get("created_at") or "")
        if best is None or created > best_created:
            best = item
            best_created = created
    return best


def check_for_update(local_version: str | None = None) -> UpdateOffer | None:
    version = APP_VERSION if local_version is None else local_version
    try:
        releases = list_releases()
    except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError, TypeError, PayloadError):
        return None
    latest = github_latest_payload(releases)
    if latest is None:
        return None
    return offer_from_release(latest, version)


def apply_offer(offer: UpdateOffer, install_dir: Path | None = None) -> Path:
    """Download, verify, unpack. Does not start a connection or relaunch here."""
    dest = install_root_for(install_dir)
    if (dest / ".git").exists() or (dest.parent / ".git").exists():
        raise SystemExit("refusing to update a source checkout")
    staging = dest.parent / "cascade-linux-update"
    staging.mkdir(parents=True, exist_ok=True)
    zip_path = staging / ASSET_NAME
    sig_path = sibling_sig_path(zip_path)
    download_to_file(offer.download_url, zip_path)
    download_to_file(offer.signature_url, sig_path)
    verify_files(zip_path, sig_path)
    unpacked = staging / "unpacked"
    if unpacked.exists():
        shutil.rmtree(unpacked)
    extract_zip(zip_path, unpacked)
    replace_app_files(unpacked, dest)
    return dest


def skip_update_check() -> bool:
    if os.environ.get("CASCADE_SKIP_UPDATE", "").strip() in {"1", "true", "yes"}:
        return True
    return bool(os.environ.get("CASCADE_LINUX_SETTINGS_DIR")) and "PYTEST" in os.environ.get(
        "CASCADE_SKIP_UPDATE", ""
    )


def running_from_source() -> bool:
    here = Path(__file__).resolve().parent
    return (here / ".git").exists()
