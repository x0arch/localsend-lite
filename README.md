<h1 align="center">LocalSend Lite</h1>

<p align="center">
  Send files from the Linux terminal to a nearby LocalSend device.
</p>

<p align="center">
  <a href="https://github.com/x0arch/localsend-lite/releases/latest/download/localsend-lite-x86_64.pkg.tar.zst"><b>Arch Linux</b></a> ·
  <a href="https://github.com/x0arch/localsend-lite/releases/latest/download/localsend-lite-amd64.deb"><b>Debian 13 / Ubuntu 24.04</b></a> ·
  <a href="https://github.com/x0arch/localsend-lite/releases/latest/download/localsend-lite-fedora-44-x86_64.rpm"><b>Fedora 44</b></a><br>
  <a href="https://github.com/x0arch/localsend-lite/releases/latest/download/localsend-lite-linux-x86_64.tar.gz">Linux x86_64 (.tar.gz)</a> ·
  <a href="https://github.com/x0arch/localsend-lite/releases">All&nbsp;downloads</a>
</p>

<p align="center">
  <a href="#install-the-linux-binary">Install</a> ·
  <a href="#compatibility">Compatibility</a> ·
  <a href="LICENSE">License</a> ·
  <a href="https://github.com/x0arch/localsend-lite/issues">Issues</a>
</p>

> [!WARNING]
> **Unofficial implementation:** This independent LocalSend v2.1 client has no affiliation with the LocalSend project and has not undergone a formal security audit. Use a trusted network.

## Send a file to a phone

After [installation](#install-the-linux-binary), open LocalSend on the phone and keep its receive screen visible. Put both devices on the same trusted Wi-Fi network. For a one-time transfer, replace the example IP with the phone’s local IP and run the following in a scratch directory.

```bash
printf 'Hello from Linux\n' > hello.txt
send hello.txt --to 192.168.1.42 --guest
```

Check the sender and file name on the phone, accept the transfer and open `hello.txt`. It should contain one line reading `Hello from Linux`. The `--guest` flag here applies to sending. There is no need to enable guest reception on the Linux machine.

## Install the Linux binary

Download the package for your x86_64 system. Run one command in the download directory.

| Distribution | Install |
| --- | --- |
| Arch Linux | `sudo pacman -U ./localsend-lite-x86_64.pkg.tar.zst` |
| Debian 13 or Ubuntu 24.04 | `sudo apt install ./localsend-lite-amd64.deb` |
| Fedora 44 | `sudo dnf install ./localsend-lite-fedora-44-x86_64.rpm` |

Packages install `/usr/bin/send` and an optional user service. Run `send --help` to check the installation. A previous `~/.local/bin/send` can take priority in your PATH.

### Manual installation

The x86_64 archive is built on Ubuntu 24.04 and uses glibc and OpenSSL 3. It includes the executable, this guide, the license and an optional systemd user unit.

```bash
tar -xzf localsend-lite-linux-x86_64.tar.gz
install -Dm755 localsend-lite/send ~/.local/bin/send
~/.local/bin/send --help
```

Put `~/.local/bin` on your PATH to run `send` from any directory. For other environments, [build locally](#build-and-install).

## Compatibility

| Sender | Receiver | Verified |
| --- | --- | --- |
| `localsend-lite` | [Official CLI 1.19.1](https://github.com/localsend/localsend/releases/tag/v1.19.1) | File sent with `--guest` and accepted in the official CLI |
| Official CLI 1.19.1 | `localsend-lite` | File received by `send daemon` with temporary guest reception |
| `localsend-lite` | `localsend-lite` | Loopback tests cover uploads and duplicate filenames (`make test`) |

The cross-client test used two isolated Linux network namespaces connected by a virtual Ethernet pair. Each sender targeted the other endpoint by IP. Both received files matched the original 64 KiB binary file byte for byte.

This test covers Linux file transfers. Android, iOS, pairing and clipboard exchange were outside this test.

<details>
<summary>Binary size and idle memory usage</summary>

Measured on Linux x86_64 with OpenSSL 3 (`-O2 -flto=auto -Wl,--gc-sections -s`):

| Metric | Value | Source |
|---|---|---|
| Stripped binary (`send`) | `118,320 B` (`115.5 KiB`) | `wc -c send` |
| Idle daemon PSS | `~1.9 MB` (`1,888 kB`) | `/proc/<pid>/smaps_rollup` |
| Idle daemon `Private_Dirty` | `~704 kB` | `/proc/<pid>/smaps_rollup` |

</details>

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

Distribution packages already include the unit. To start it, run `systemctl --user daemon-reload` and `systemctl --user enable --now localsend-lite.service`.

For manual installation under `~/.local`, an example user unit is included at [`packaging/systemd/localsend-lite.service`](packaging/systemd/localsend-lite.service):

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

## Community

Shared with the [LINUX DO](https://linux.do/) open-source community.

## License

[MIT](LICENSE)
