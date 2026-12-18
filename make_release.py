"""Build the three release files. Does not start a connection. Never prints the signing key."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from engine_pin import RELEASE_ARCHIVE
from pack_payload import pack_release
from payload_security import ASSET_NAME, SETUP_NAME, SIG_NAME, verify_files
from sign_payload import sign_file

ROOT = Path(__file__).resolve().parent


def main() -> int:
    archive = Path(os.environ.get("TEMP", "/tmp")) / "cascade-linux-singbox" / RELEASE_ARCHIVE
    if not archive.is_file():
        print("official archive missing", file=sys.stderr)
        return 2
    out = ROOT / "release-out"
    out.mkdir(parents=True, exist_ok=True)
    zip_path = out / ASSET_NAME
    pack_release(ROOT, archive, zip_path)
    sig_path = sign_file(zip_path, out / SIG_NAME)
    setup_path = out / SETUP_NAME
    shutil.copyfile(ROOT / "installer" / "CascadeLinuxSetup.sh", setup_path)
    verify_files(zip_path, sig_path)
    print(zip_path.name, zip_path.stat().st_size)
    print(sig_path.name, sig_path.stat().st_size)
    print(setup_path.name, setup_path.stat().st_size)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
