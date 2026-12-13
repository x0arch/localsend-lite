# localsend-lite

Minimal pure C11 daemon and CLI implementing the [LocalSend](https://localsend.org/) v2.1 HTTPS/mTLS LAN transfer protocol, combined into a single `send` binary.

> [!WARNING]
> **Unofficial implementation:** This project is an independent implementation of the LocalSend v2.1 protocol and is not affiliated with or endorsed by the LocalSend project. It has not undergone a formal security audit; review the source code before relying on it in untrusted networks.

## Footprint

Measured on Linux x86_64 with OpenSSL 3 (`-O2 -flto=auto -Wl,--gc-sections -s`):

| Metric | Value | Source |
|---|---|---|
| Stripped binary (`send`) | `118,320 B` (`115.5 KiB`) | `wc -c send` |
| Idle daemon PSS | `~1.9 MB` (`1,888 kB`) | `/proc/<pid>/smaps_rollup` |
| Idle daemon `Private_Dirty` | `~704 kB` | `/proc/<pid>/smaps_rollup` |

## Security Model

- **Stealth discovery by default:** The daemon does not broadcast UDP multicast announcements on startup and only exposes its endpoint after mutual TLS certificate verification.
- **Zero-Trust mTLS whitelist:** Only client TLS certificates whose SHA-256 fingerprints are listed in `~/.config/localsend-lite/trusted.conf` can `/register`, query `/info`, or send files/clipboard text.
- **Explicit pairing (`send pair`):** Opens a 3-minute pairing window during which a new peer is added to `trusted.conf` on first handshake/transfer.
- **Temporary guest mode (`send guest [min]`):** Opens untrusted access for 3 minutes (up to 15 minutes) without adding the peer to `trusted.conf`. Text messages received from guests are written to `$LOCALSEND_DIR/message.txt` (default `~/Downloads`) instead of touching the system clipboard.
- **Transfer & filesystem hardening:** Incoming paths are sanitized against traversal (`..`, backslashes, control characters); destination directories are traversed using `openat(..., O_NOFOLLOW | O_DIRECTORY)` so symlinks cannot escape the target folder; `.part` uploads are created with `0600` (`O_CREAT | O_EXCL | O_NOFOLLOW`); declared per-file `expected_size` and session caps (`LS_MAX_UPLOAD_BYTES`) are enforced live with `413 Payload Too Large`; file commits preserve existing files via `renameat2(..., RENAME_NOREPLACE)` / `linkat`; tokens are compared via `CRYPTO_memcmp`; TLS session tickets and server-side TLS session caches are disabled (`SSL_OP_NO_TICKET`, `SSL_SESS_CACHE_OFF`).
- **Local control socket hardening:** Daemon starts with `umask(0077)`, refuses non-socket/symlink paths before `bind()`, binds the Unix socket with `0600`, and verifies `SO_PEERCRED` peer UID on every `accept()`.

## Dependencies

**Build:**
- C11 compiler (`gcc` or `clang`), `make`, and OpenSSL development headers (`libssl-dev` / `openssl`)

**Optional runtime:**
- `wl-clipboard` (`wl-copy`, `wl-paste`) on Wayland or `xclip` / `xsel` on X11 for clipboard send (`send -c`) and receive
- `libnotify` (`notify-send`) for desktop notifications (`--notify` and daemon transfer alerts; disable daemon notifications with `--no-desktop`)

## Build and Install

```bash
make
make test
make install PREFIX=~/.local
```

This installs the `send` binary to `~/.local/bin/send` (default `PREFIX=/usr/local`).

### systemd User Service

An example user unit is included at [`packaging/systemd/localsend-lite.service`](packaging/systemd/localsend-lite.service):

```bash
install -Dm644 packaging/systemd/localsend-lite.service ~/.config/systemd/user/localsend-lite.service
systemctl --user daemon-reload
systemctl --user enable --now localsend-lite.service
```

## Usage

```text
send <path...> [--to <alias|ip>] [--wait <sec>] [--guest] [--notify]
send -t 'text' [--to <alias|ip>] [--wait <sec>] [--guest] [--notify]
send -c             send clipboard contents (text, URI list, or PNG image)
send peers          list online trusted devices (sorted by usage count)
send status         daemon status, mode, and /proc/<pid>/smaps_rollup memory
send trust          list trusted certificate fingerprints (trusted.conf)
send pair           pair a new device (3-minute window)
send guest [min]    toggle temporary untrusted receive (3 min default, 15 max)
send untrust <name> remove matching entries from trusted.conf
send daemon         run background receiver (--port N --dir DIR --sock PATH --alias NAME --bind-loopback --no-desktop)
```

Use `--guest` when sending once to an unpaired device.

## Environment Variables

- `LOCALSEND_DIR`: Override default download directory (defaults to `$XDG_DOWNLOAD_DIR` or `~/Downloads`).
- `LS_MAX_UPLOAD_BYTES`: Override maximum accepted upload bytes per session/file (defaults to `16 GiB`).
- `LOCALSEND_ALIAS`: Override the device alias advertised on the network (defaults to the system hostname).
- `LOCALSEND_LITE_CONFIG`: Override config directory (defaults to `$XDG_CONFIG_HOME/localsend-lite` or `~/.config/localsend-lite`).
- `LOCALSEND_LITE_FLUTTER_PREFS`: Override path to the official LocalSend `shared_preferences.json` if you want to reuse its existing TLS certificate/key on initial startup.

## License

[MIT](LICENSE)
