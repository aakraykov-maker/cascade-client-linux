"""Signature, zip-slip, and release-asset checks. Does not start a connection."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path

from nacl.signing import SigningKey

import payload_security as sec
from pack_payload import assert_clean_bytes, pack_tree
from payload_security import (
    PayloadError,
    assert_https_url,
    assert_safe_zip,
    release_assets_exact,
    verify_detached_signature,
    zip_entry_unsafe,
)
from update_flow import github_latest_payload, offer_from_release
from updater import extract_zip
from version import is_test_version

ROOT = Path(__file__).resolve().parent
FORBIDDEN = re.compile(r"\b(vpn|proxy|vless|sing-box|tunnel|bypass)\b", re.IGNORECASE)


def expect(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"fail: {msg}")


def _tiny_zip(path: Path, name: str = "hello.txt", data: bytes = b"ok") -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(name, data)


def _asset(name: str) -> dict:
    return {
        "name": name,
        "browser_download_url": (
            "https://github.com/aakraykov-maker/cascade-client-linux/releases/download/v0.2.0/"
            + name
        ),
    }


def test_signature() -> None:
    key = SigningKey.generate()
    original = sec.UPDATE_PUBLIC_KEY_HEX
    sec.UPDATE_PUBLIC_KEY_HEX = key.verify_key.encode().hex()
    try:
        payload = b"cascade-linux-payload"
        signature = key.sign(payload).signature
        verify_detached_signature(payload, signature)
        flipped = bytearray(payload)
        flipped[0] ^= 0x01
        try:
            verify_detached_signature(bytes(flipped), signature)
        except PayloadError:
            pass
        else:
            raise SystemExit("fail: flipped payload must be rejected")
    finally:
        sec.UPDATE_PUBLIC_KEY_HEX = original


def test_zip_slip() -> None:
    expect(zip_entry_unsafe("../evil.txt"), "dotdot")
    expect(zip_entry_unsafe("foo/../../x"), "nested dotdot")
    expect(zip_entry_unsafe("C:/Windows/notepad.exe"), "drive")
    expect(not zip_entry_unsafe("nested/a.txt"), "normal entry")
    with tempfile.TemporaryDirectory(prefix="cascade-linux-zip-") as raw:
        td = Path(raw)
        bad = td / "bad.zip"
        _tiny_zip(bad, "../escape.txt", b"nope")
        try:
            assert_safe_zip(bad)
        except PayloadError:
            pass
        else:
            raise SystemExit("fail: zip with .. must be rejected")
        try:
            extract_zip(bad, td / "out")
        except PayloadError:
            pass
        else:
            raise SystemExit("fail: extract must reject zip-slip")
        expect(not (td / "escape.txt").exists(), "slip file was not written")


def test_urls_and_latest() -> None:
    assert_https_url(
        "https://api.github.com/repos/aakraykov-maker/cascade-client-linux/releases/latest",
        require_pinned_repo=True,
    )
    try:
        assert_https_url("https://evil.example/x", require_pinned_repo=False)
    except PayloadError:
        pass
    else:
        raise SystemExit("fail: foreign host must be refused")
    try:
        assert_https_url("http://github.com/aakraykov-maker/cascade-client-linux/x", require_pinned_repo=True)
    except PayloadError:
        pass
    else:
        raise SystemExit("fail: http must be refused")
    releases = [
        {
            "tag_name": "v9.0.0test",
            "prerelease": True,
            "draft": False,
            "published_at": "2026-12-19T00:00:02Z",
            "assets": [_asset(sec.ASSET_NAME), _asset(sec.SIG_NAME)],
        },
        {
            "tag_name": "v0.2.0",
            "prerelease": False,
            "draft": False,
            "published_at": "2026-12-19T00:00:01Z",
            "assets": [_asset(sec.ASSET_NAME), _asset(sec.SIG_NAME), _asset(sec.SETUP_NAME)],
        },
    ]
    latest = github_latest_payload(releases)
    expect(latest is not None and latest["tag_name"] == "v0.2.0", "latest ignores prerelease")
    offer = offer_from_release(latest, "0.1.0")
    expect(offer is not None and offer.asset_name == sec.ASSET_NAME, "offer uses payload")
    expect(offer_from_release(releases[0], "0.1.0") is None, "prerelease is not an offer")
    expect(is_test_version("0.1.0test"), "test suffix")
    expect(not is_test_version("0.1.0"), "stable suffix")
    expect(
        release_assets_exact([sec.ASSET_NAME, sec.SIG_NAME, sec.SETUP_NAME]),
        "exact three assets",
    )
    expect(not release_assets_exact([sec.ASSET_NAME, sec.SIG_NAME]), "missing setup is not exact")


def test_public_text_and_setup_verifier() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    script = (ROOT / "installer" / "CascadeLinuxSetup.sh").read_text(encoding="utf-8")
    expect(FORBIDDEN.search(readme) is None, "readme wording")
    expect(FORBIDDEN.search(script) is None, "setup wording")
    expect("CascadeLinuxSetup.sh" in readme, "install line names the setup script")
    expect(sec.UPDATE_PUBLIC_KEY_HEX in script, "setup pins the public key")
    start = script.index("import os")
    end = script.index('if __name__ == "__main__":')
    ns: dict = {"__name__": "setup_body"}
    exec(script[start:end], ns)
    expect(ns["zip_entry_unsafe"]("../evil.txt"), "setup rejects dotdot")
    key = SigningKey.generate()
    ns["PUB"] = key.verify_key.encode().hex()
    payload = b"setup-check"
    ns["verify"](payload, key.sign(payload).signature)
    try:
        ns["verify"](b"other", key.sign(payload).signature)
    except ns["SetupError"]:
        pass
    else:
        raise SystemExit("fail: setup verifier accepted a different payload")


def test_pack_rejects_profile() -> None:
    try:
        assert_clean_bytes("note.txt", b"vless://11111111-1111-1111-1111-111111111111@")
    except SystemExit:
        pass
    else:
        raise SystemExit("fail: profile line must not pack")
    with tempfile.TemporaryDirectory(prefix="cascade-linux-pack-") as raw:
        dest = Path(raw) / "out.zip"
        pack_tree(ROOT, dest)
        with zipfile.ZipFile(dest) as archive:
            names = set(archive.namelist())
        expect("app.py" in names, "app packed")
        expect("settings.json" not in names, "settings not packed")
        expect("update-signing.key" not in names, "key not packed")
        expect(all(not name.endswith(".sig") for name in names), "sig not packed")


def test_spawn_guard() -> None:
    import session

    def fail_popen(*_args, **_kwargs):
        raise SystemExit("fail: Popen was called")

    original = subprocess.Popen
    subprocess.Popen = fail_popen
    session.subprocess.Popen = fail_popen
    try:
        try:
            session.spawn_engine(Path("sing-box"), Path("run.json"))
        except session.TunnelRefused:
            pass
        else:
            raise SystemExit("fail: spawn must refuse off Linux")
    finally:
        subprocess.Popen = original
        session.subprocess.Popen = original


def main() -> int:
    os.environ["CASCADE_SKIP_UPDATE"] = "1"
    test_signature()
    test_zip_slip()
    test_urls_and_latest()
    test_public_text_and_setup_verifier()
    test_pack_rejects_profile()
    test_spawn_guard()
    print("ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
