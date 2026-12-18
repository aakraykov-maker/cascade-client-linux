"""Pinned official Linux engine archive. The binary is not committed."""

from __future__ import annotations

RELEASE_TAG = "v1.14.7"
RELEASE_ARCHIVE = "sing-box-1.14.7-linux-amd64.tar.gz"
RELEASE_URL = (
    "https://github.com/SagerNet/sing-box/releases/download/"
    f"{RELEASE_TAG}/{RELEASE_ARCHIVE}"
)
RELEASE_SHA256 = "f75e976ec0159c7d4734708d66247303a3f5c923614aa37c5764bfd82e57b97a"
ENGINE_NAME = "sing-box"
LIBRARY_NAME = "libcronet.so"
