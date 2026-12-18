# cascade-client-linux

Linux desktop client for the same cascade as `cascade-client`. Stage 1 only: one window and the Windows-style signed update.

## Decisions

- Public GitHub: `aakraykov-maker/cascade-client-linux` (public so the install line needs no token).
- Python, minimal PySide6 window, Russian labels. No tray, no bypass editor, no Windows motion system.
- Does not import `cascade-client/engine.py`.
- Config policy matches the current Windows `build_singbox_config`: plain VLESS TCP, `packet_encoding` `xudp`, no `network` key, TUN IPv4 `/30` only, IPv6 reject, `::/0` not routed, DNS hijack, `strict_route` false. `auto_redirect` is not set.
- Program-name bypass is not in this version; path lists are ignored.
- Update: GitHub only, no token, hosts pinned to GitHub, Ed25519 signature checked before unpack, zip-slip rejected, `/releases/latest` ignores prereleases. Payload has no settings, pasted line, or private key.
- Release assets, exactly three: `CascadeLinux-payload.zip`, `CascadeLinux-payload.zip.sig`, `CascadeLinuxSetup.sh`.
- Signing key: `%LOCALAPPDATA%\CascadeClient\update-signing.key`. Not in git. Same key as the Windows client.
- Official engine archive pin is `engine_pin.py` (1.14.7 linux-amd64). The binary and `libcronet.so` are packed into the payload only, not committed.
- Install lands in the invoking user's `~/.local/share/cascade-linux`. The saved line is `~/.config/cascade-linux/settings.json`.
- On any platform other than Linux, Connect refuses before writing a runtime config or starting a process.

## Where work stopped

Stage 1 is on public GitHub `aakraykov-maker/cascade-client-linux`, source commit `6c16384`. Stable release `v0.1.0` is Latest: `CascadeLinux-payload.zip`, `CascadeLinux-payload.zip.sig`, `CascadeLinuxSetup.sh`. Linux connect was not run from this PC. Do not start the connection here.
