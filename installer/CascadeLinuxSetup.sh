#!/bin/bash
# Installs the Linux client from the latest signed GitHub release.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Запустите установку через sudo."
  exit 1
fi

user="${CASCADE_SETUP_USER:-${SUDO_USER:-}}"
if [[ -z "$user" || "$user" == "root" ]]; then
  if [[ -n "${PKEXEC_UID:-}" ]]; then
    user="$(getent passwd "$PKEXEC_UID" | cut -d: -f1 || true)"
  fi
fi
if [[ -z "$user" || "$user" == "root" ]]; then
  echo "Запустите установку через sudo от обычного пользователя."
  exit 1
fi

home="$(getent passwd "$user" | cut -d: -f6)"
if [[ -z "$home" || ! -d "$home" ]]; then
  echo "Не найден домашний каталог."
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Нужен python3."
  exit 1
fi

dest="$home/.local/share/cascade-linux"
# Keep ~/.config/cascade-linux/settings.json (saved line). Never delete it.
install -d -m 0755 "$dest"
if ! python3 -m venv "$dest/venv"; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y python3-venv python3-pip libcap2-bin
    python3 -m venv "$dest/venv"
  else
    echo "Не удалось создать среду Python."
    exit 1
  fi
fi

"$dest/venv/bin/pip" install --disable-pip-version-check -q "PyNaCl==1.6.2"

desk="$(sudo -u "$user" env HOME="$home" xdg-user-dir DESKTOP 2>/dev/null || true)"
if [[ -z "${desk:-}" || ! -d "$desk" ]]; then
  if [[ -d "$home/Desktop" ]]; then
    desk="$home/Desktop"
  elif [[ -d "$home/Рабочий стол" ]]; then
    desk="$home/Рабочий стол"
  else
    install -d -m 0755 -o "$user" -g "$(id -gn "$user")" "$home/Desktop"
    desk="$home/Desktop"
  fi
fi
export CASCADE_SETUP_DEST="$dest"
export CASCADE_SETUP_HOME="$home"
export CASCADE_SETUP_DESKTOP="$desk"
"$dest/venv/bin/python" - <<'PY'
from __future__ import annotations

import os
import shutil
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

OWNER = "aakraykov-maker"
REPO = "cascade-client-linux"
ASSET = "CascadeLinux-payload.zip"
SIG = "CascadeLinux-payload.zip.sig"
PUB = "31f56fbd78896fed9b9defc9ce87a30fad3cccfbc9daf92d5750982c8654b93f"
ALLOWED_HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "codeload.github.com",
    }
)
REPO_PATH_HOSTS = frozenset({"api.github.com", "github.com", "codeload.github.com"})
CTX = ssl.create_default_context()


class SetupError(RuntimeError):
    pass


def zip_entry_unsafe(filename: str) -> bool:
    name = filename.replace("\\", "/")
    if not name or "\x00" in name:
        return True
    if name.startswith("/") or name.startswith("//"):
        return True
    if len(name) >= 2 and name[0].isalpha() and name[1] == ":":
        return True
    for part in name.split("/"):
        if part == "..":
            return True
    return False


def assert_https_url(url: str, *, require_pinned_repo: bool) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise SetupError("refusing non-HTTPS URL")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise SetupError("refusing untrusted host")
    if require_pinned_repo or host in REPO_PATH_HOSTS:
        path = parsed.path.replace("\\", "/").lower()
        needle = f"/{OWNER.lower()}/{REPO.lower()}"
        api_needle = f"/repos/{OWNER.lower()}/{REPO.lower()}"
        if needle not in path and api_needle not in path:
            raise SetupError("refusing URL outside pinned repo")


class _Guard(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        assert_https_url(newurl, require_pinned_repo=False)
        return urllib.request.HTTPRedirectHandler.redirect_request(
            self, req, fp, code, msg, headers, newurl
        )


def download(url: str, dest: Path) -> None:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    assert_https_url(url, require_pinned_repo=host in REPO_PATH_HOSTS)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "DarkM-cascade-linux/0.1.4", "Accept": "application/octet-stream"},
    )
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), _Guard)
    partial = dest.with_name(dest.name + ".partial")
    try:
        with opener.open(request, timeout=120) as response:
            assert_https_url(response.geturl(), require_pinned_repo=False)
            with partial.open("wb") as out:
                while True:
                    piece = response.read(64 * 1024)
                    if not piece:
                        break
                    out.write(piece)
        partial.replace(dest)
    except urllib.error.URLError as exc:
        raise SetupError("download failed") from exc


def verify(payload: bytes, signature: bytes) -> None:
    if len(signature) != 64:
        raise SetupError("invalid signature")
    try:
        VerifyKey(bytes.fromhex(PUB)).verify(payload, signature)
    except BadSignatureError as exc:
        raise SetupError("invalid signature") from exc


def extract(zip_path: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    with zipfile.ZipFile(zip_path) as archive:
        for info in archive.infolist():
            if zip_entry_unsafe(info.filename):
                raise SetupError("unsafe zip entry")
            name = info.filename.replace("\\", "/")
            if not name or name.endswith("/"):
                continue
            target = (dest / name).resolve()
            if target != root and root not in target.parents:
                raise SetupError("unsafe zip entry")
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as src, target.open("wb") as out:
                shutil.copyfileobj(src, out)
    bin_dir = dest / "bin"
    if bin_dir.is_dir():
        for item in bin_dir.iterdir():
            if item.is_file():
                item.chmod(item.stat().st_mode | 0o755)


def main() -> int:
    dest = Path(os.environ["CASCADE_SETUP_DEST"])
    home = Path(os.environ["CASCADE_SETUP_HOME"])
    settings = home / ".config" / "cascade-linux"
    dest_resolved = dest.resolve()
    settings_resolved = settings.resolve()
    if dest_resolved == settings_resolved or settings_resolved in dest_resolved.parents:
        raise SetupError("refusing settings path")
    if dest_resolved in settings_resolved.parents:
        raise SetupError("refusing settings path")
    work = dest / "setup-tmp"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    zip_path = work / ASSET
    sig_path = work / SIG
    base = f"https://github.com/{OWNER}/{REPO}/releases/latest/download"
    download(f"{base}/{ASSET}", zip_path)
    download(f"{base}/{SIG}", sig_path)
    verify(zip_path.read_bytes(), sig_path.read_bytes())
    app_dir = dest / "app"
    if app_dir.exists():
        shutil.rmtree(app_dir)
    extract(zip_path, app_dir)
    pip = dest / "venv" / "bin" / "pip"
    python = dest / "venv" / "bin" / "python"
    subprocess.check_call(
        [str(pip), "install", "--disable-pip-version-check", "-q", "-r", str(app_dir / "requirements.txt")]
    )
    local_bin = home / ".local" / "bin"
    local_bin.mkdir(parents=True, exist_ok=True)
    launcher = local_bin / "cascade-linux"
    launcher.write_text(
        "#!/bin/sh\nexec " + str(python) + " " + str(app_dir / "app.py") + "\n",
        encoding="utf-8",
    )
    launcher.chmod(0o755)
    share = Path("/usr/local/bin")
    share.mkdir(parents=True, exist_ok=True)
    system_launcher = share / "cascade-linux"
    system_launcher.write_text(launcher.read_text(encoding="utf-8"), encoding="utf-8")
    system_launcher.chmod(0o755)
    desktop_text = "\n".join(
        [
            "[Desktop Entry]",
            "Type=Application",
            "Name=Cascade",
            "Comment=Cascade client",
            f"Exec={launcher}",
            "Terminal=false",
            "Categories=Utility;",
            "",
        ]
    )

    def write_desktop(path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(desktop_text, encoding="utf-8")
        path.chmod(0o755)

    apps = home / ".local" / "share" / "applications"
    write_desktop(apps / "cascade-linux.desktop")
    desk_raw = os.environ.get("CASCADE_SETUP_DESKTOP", "").strip()
    if desk_raw:
        write_desktop(Path(desk_raw) / "cascade-linux.desktop")
    shutil.rmtree(work, ignore_errors=True)
    print("Готово.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SetupError as exc:
        if str(exc) == "invalid signature":
            print("Подпись не подтвердилась. Установка остановлена.")
        else:
            print("Не удалось установить.")
        raise SystemExit(1)
PY

group="$(id -gn "$user")"
chown -R "$user:$group" "$dest"
chown -R "$user:$group" "$home/.local/bin/cascade-linux" "$home/.local/share/applications/cascade-linux.desktop"
if [[ -n "${desk:-}" && -f "$desk/cascade-linux.desktop" ]]; then
  chown "$user:$group" "$desk/cascade-linux.desktop"
  chmod 0755 "$desk/cascade-linux.desktop"
  uid="$(id -u "$user")"
  if [[ -S "/run/user/$uid/bus" ]]; then
    sudo -u "$user" env DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
      gio set "$desk/cascade-linux.desktop" "metadata::trusted" true >/dev/null 2>&1 || true
  fi
fi

if ! command -v setcap >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y libcap2-bin
  fi
fi
engine_src="$(find "$dest/app/bin" -maxdepth 1 -type f ! -name '*.so' -print -quit)"
if [[ -z "$engine_src" || ! -f "$engine_src" ]]; then
  echo "Не найден компонент запуска."
  exit 1
fi
install -d -m 0755 /usr/lib/cascade-linux
install -m 0755 "$engine_src" "/usr/lib/cascade-linux/$(basename "$engine_src")"
if ! command -v setcap >/dev/null 2>&1; then
  echo "Не удалось выдать права движку."
  exit 1
fi
if ! setcap cap_net_admin,cap_net_raw+ep "/usr/lib/cascade-linux/$(basename "$engine_src")"; then
  echo "Не удалось выдать права движку."
  exit 1
fi
