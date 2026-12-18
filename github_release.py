"""Public GitHub release JSON. No tokens."""

from __future__ import annotations

from payload_security import (
    ASSET_NAME,
    GITHUB_OWNER,
    GITHUB_REPO,
    SIG_NAME,
    api_json,
    find_named_asset,
)
from version import is_newer, is_test_version

API_BASE = f"https://api.github.com/repos/{GITHUB_OWNER}/{GITHUB_REPO}"


def list_releases() -> list[dict]:
    data = api_json(f"{API_BASE}/releases?per_page=30")
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def release_version(item: dict) -> str:
    tag = str(item.get("tag_name") or "")
    return tag[1:] if tag[:1] in "vV" else tag


def find_asset(item: dict, name: str = ASSET_NAME) -> dict | None:
    return find_named_asset(item, name)


def newest_release(current: str) -> dict | None:
    best: dict | None = None
    best_ver = current
    for item in list_releases():
        if item.get("draft") or item.get("prerelease"):
            continue
        ver = release_version(item)
        if is_test_version(ver):
            continue
        if not ver or find_asset(item) is None or find_asset(item, SIG_NAME) is None:
            continue
        if is_newer(ver, current) and (best is None or is_newer(ver, best_ver)):
            best = item
            best_ver = ver
    return best
