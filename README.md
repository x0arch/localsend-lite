<h1 align="center">LocalSend Lite</h1>

<p align="center">
  Lightweight C11 + OpenSSL terminal client and background receiver for the LocalSend v2.1 protocol on <b>Linux</b>, <b>macOS</b>, and <b>Windows</b>.
</p>

<p align="center">
  <a href="https://github.com/x0arch/localsend-lite/releases/latest/download/localsend-lite-x86_64.pkg.tar.zst"><b>Arch Linux</b></a> ·
  <a href="https://github.com/x0arch/localsend-lite/releases/latest/download/localsend-lite-amd64.deb"><b>Debian 13 / Ubuntu 24.04</b></a> ·
  <a href="https://github.com/x0arch/localsend-lite/releases/latest/download/localsend-lite-fedora-44-x86_64.rpm"><b>Fedora 44</b></a><br>
  <a href="https://github.com/x0arch/localsend-lite/releases/latest/download/localsend-lite-linux-x86_64.tar.gz">Linux x86_64 (.tar.gz)</a> ·
  <a href="https://github.com/x0arch/localsend-lite/releases/latest/download/localsend-lite-macos-arm64.tar.gz">macOS arm64 (.tar.gz)</a> ·
  <a href="https://github.com/x0arch/localsend-lite/releases/latest/download/localsend-lite-macos-x86_64.tar.gz">macOS x86_64 (.tar.gz)</a> ·
  <a href="https://github.com/x0arch/localsend-lite/releases/latest/download/localsend-lite-windows-x86_64.zip">Windows x86_64 (.zip)</a> ·
  <a href="https://github.com/x0arch/localsend-lite/releases">All&nbsp;downloads</a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#autostart-and-background-receiver">Autostart</a> ·
  <a href="#compatibility">Compatibility</a> ·
  <a href="#security-model">Security</a> ·
  <a href="LICENSE">License</a> ·
  <a href="https://github.com/x0arch/localsend-lite/issues">Issues</a>
</p>

> [!WARNING]
> **Unofficial implementation:** This independent LocalSend v2.1 client has no affiliation with the LocalSend project and has not undergone a formal security audit. Use a trusted network.

## Send a file to a phone

After [installation](#install), open LocalSend on the phone and keep its receive screen visible. Put both devices on the same trusted Wi-Fi network. For a one-time transfer, replace the example IP with the phone’s local IP and run the following in a scratch directory.

```bash
printf 'Hello from LocalSend Lite\n' > hello.txt
send hello.txt --to 192.168.1.42 --guest
```

Check the sender and file name on the phone, accept the transfer and open `hello.txt`. It should contain one line reading `Hello from LocalSend Lite`. The `--guest` flag here applies to sending — there is no need to enable guest reception on your machine.

To pair your own devices permanently (Zero-Trust mutual TLS) and view transfer logs:

```bash
send pair              # opens a 3-minute pairing window on the receiver
send report.pdf        # subsequent sends auto-discover and rank trusted devices
send history           # inspect recent sent & received transfers
```

## Install

### Linux Packages (x86_64)

Download the package for your x86_64 system and run one command in the download directory.

| Distribution | Install |
| --- | --- |
| Arch Linux | `sudo pacman -U ./localsend-lite-x86_64.pkg.tar.zst` |
| Debian 13 or Ubuntu 24.04 | `sudo apt install ./localsend-lite-amd64.deb` |
| Fedora 44 | `sudo dnf install ./localsend-lite-fedora-44-x86_64.rpm` |

Packages install `/usr/bin/send` and an optional user service (`/usr/lib/systemd/user/localsend-lite.service`). Run `send --help` to check the installation. A previous `~/.local/bin/send` can take priority in your `PATH`.

#### Manual installation (Linux `.tar.gz`)

The Linux x86_64 archive is built on Ubuntu 24.04 and uses glibc and OpenSSL 3. It includes the executable, this guide, the license, and an optional systemd user unit.

```bash
tar -xzf localsend-lite-linux-x86_64.tar.gz
install -Dm755 localsend-lite/send ~/.local/bin/send
~/.local/bin/send --help
```

Put `~/.local/bin` on your `PATH` to run `send` from any directory. For other environments, [build locally](#build-and-install).

### macOS (Apple Silicon & Intel)

Extract the macOS archive (`arm64` or `x86_64`) and install `send`:

```bash
tar -xzf localsend-lite-macos-arm64.tar.gz
sudo install -m755 localsend-lite/send /usr/local/bin/send
send --help
send autostart on
```

To build from source on macOS, see [Build and Install](#build-and-install).

### Windows (x86_64)

Extract `localsend-lite-windows-x86_64.zip`. `send.exe` is a single native Win32 executable (statically linked with OpenSSL 3 — zero extra runtime DLLs), with full UTF-8 console output via `WriteConsoleW`, Win32 clipboard (`CF_UNICODETEXT`/`CF_HDROP`/`PNG`), and tray notifications that open the received file/folder in Explorer on click.

Either **double-click `send.exe`** and press `1` in the launcher menu, or run from PowerShell / `cmd.exe`:

```powershell
.\send.exe install           # copies to %LOCALAPPDATA%\Programs\localsend-lite, adds to PATH, enables autostart & starts receiver
```

After installation you can delete the downloaded zip/folder and run `send` (`send status`, `send pair`, `send file.txt`, `send uninstall`) from any new terminal window. An optional helper script is also included at [`packaging/windows/install-autostart.ps1`](packaging/windows/install-autostart.ps1).

## Autostart and Background Receiver

`send autostart` configures per-user login startup without administrator privileges on every OS:

| Platform | Mechanism | Enable / Disable |
| --- | --- | --- |
| **Linux** | `systemd --user` (`~/.config/systemd/user/localsend-lite.service`) | `send autostart on` / `send autostart off` |
| **macOS** | `launchd` LaunchAgent (`~/Library/LaunchAgents/com.localsend.lite.plist`) | `send autostart on` / `send autostart off` |
| **Windows** | Registry `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\LocalSendLite` (`send.exe daemon --no-console`) | `send autostart on` / `send autostart off` |

You can pass custom receiver options (`--dir`, `--port`, `--alias`) directly to `send autostart on` (arguments with spaces are properly quoted on all three OSes), or run the background daemon manually:

```bash
send start            # start background receiver and return prompt (same as `send daemon -d`)
send status           # verify PID, port, autostart, history counters, and RAM usage
send stop             # gracefully stop the background receiver via authenticated local IPC
```

## Transfer History

Both outgoing CLI transfers (`send`) and incoming daemon transfers (`send daemon`) are recorded to `history.jsonl` inside the private config directory (`0600` on POSIX, owner-only DACL on Windows). For privacy, raw clipboard/message text is **never** written to `history.jsonl` (stored only as `[text]` + byte length). The log automatically compacts itself when exceeding 500 entries.

```bash
send history              # last 20 sent & received transfers
send history 50 --sent    # last 50 outgoing transfers
send history --received   # incoming transfers only
send history --failed     # failed transfers only
send history --json       # machine-readable JSON array
send history clear        # wipe transfer history
```

## Compatibility

| Sender | Receiver | Verified |
| --- | --- | --- |
| `localsend-lite` | [Official CLI 1.19.1](https://github.com/localsend/localsend/releases/tag/v1.19.1) | File sent with `--guest` and accepted in the official CLI |
| Official CLI 1.19.1 | `localsend-lite` | File received by `send daemon` with temporary guest reception |
| `localsend-lite` (Linux) | `localsend-lite` (Windows/Wine) | Two-way file (UTF-8 Cyrillic & `&`) and text transfers verified byte-for-byte |
| `localsend-lite` | `localsend-lite` | C integration suite (`make test`) covers mTLS, keep-alive, chunked uploads, duplicate filenames, symlink/reparse blocking, IPC, and history |

The cross-client test against Official CLI 1.19.1 used two isolated Linux network namespaces connected by a virtual Ethernet pair. Each sender targeted the other endpoint by IP. Both received files matched the original 64 KiB binary file byte for byte.

Cross-platform CI ([`ci.yml`](.github/workflows/ci.yml)) builds and runs the C integration suite natively on Linux (`ubuntu-24.04`), macOS (`macos-15` arm64 and `macos-15-intel`), and Windows (`windows-latest` MinGW UCRT64 + MSVC CMake). Real-device Android/iOS, live macOS `launchd`/`osascript`, and native Windows Explorer tray clicks are outside automated headless tests.

<details>
<summary>Binary size and idle memory usage</summary>

Measured on Linux x86_64 with OpenSSL 3 (`-O2 -flto=auto -Wl,--gc-sections -s`):

| Metric | Value | Source |
|---|---|---|
| Stripped Linux binary (`send`) | `155,240 B` (`151.6 KiB`) | `wc -c send` |
| Idle Linux daemon PSS | `~2.1 MB` (`2,148 kB`) | `/proc/<pid>/smaps_rollup` |
| Idle Linux daemon `Private_Dirty` | `~1.4 MB` (`1,472 kB`) | `/proc/<pid>/smaps_rollup` |
| Static single-file Windows binary (`send.exe`, embedded OpenSSL 3) | `~5.9 MB` | `ls -lh send.exe` |

</details>

## Security Model

- **Stealth discovery by default:** The daemon does not broadcast UDP multicast announcements on startup and drops non-TLS or untrusted connections before reading HTTP requests or exposing `/info`.
- **Zero-Trust mTLS whitelist:** Only client TLS certificates whose SHA-256 fingerprints are listed in `trusted.conf` can `/register`, query `/info`, or send files/clipboard text.
- **Explicit pairing (`send pair`):** Opens a 3-minute pairing window during which a new peer is added to `trusted.conf` on first handshake/transfer.
- **Temporary guest mode (`send guest [min]`):** Opens untrusted access for 3 minutes (up to 15 minutes) without adding the peer to `trusted.conf`. Text messages received from guests are written to `$LOCALSEND_DIR/message.txt` instead of touching the system clipboard.
- **Protocol & TLS hardening:** Declared per-file `expected_size` and session caps (`LS_MAX_UPLOAD_BYTES`) are enforced live with `413 Payload Too Large`; upload tokens are compared via `CRYPTO_memcmp`; TLS session tickets and server-side TLS session caches are disabled (`SSL_OP_NO_TICKET`, `SSL_SESS_CACHE_OFF`).
- **Platform-specific filesystem & IPC hardening** (isolated in `platform_linux.c`, `platform_macos.c`, `platform_win32.c`):

| Security Primitive | Linux (`platform_linux.c`) | macOS (`platform_macos.c`) | Windows (`platform_win32.c`) |
| --- | --- | --- | --- |
| **Local IPC Auth** | Unix socket (`0600`, `lstat` non-symlink check) + `SO_PEERCRED` (`cred.uid == getuid()`) | Unix socket (`0600`, `lstat` non-symlink check) + `getpeereid()` (`euid == geteuid()`) | Named Pipe `\\.\pipe\localsend-lite-<UserSID>` with SDDL DACL (`SY`, `BA`, current user SID) + `PIPE_REJECT_REMOTE_CLIENTS` |
| **Symlink / Reparse Traversal Defense** | `openat(..., O_DIRECTORY \| O_NOFOLLOW)` per path segment | `openat(..., O_DIRECTORY \| O_NOFOLLOW)` per path segment | Per-segment `CreateFileW(..., FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT)` rejecting `FILE_ATTRIBUTE_REPARSE_POINT` |
| **Atomic Non-Overwriting Publish** | `renameat2(..., RENAME_NOREPLACE)` with `linkat` fallback -> `name (2).ext` | `renameatx_np(..., RENAME_EXCL)` with `linkat` fallback -> `name (2).ext` | `MoveFileExW(part, dst, 0)` (no `MOVEFILE_REPLACE_EXISTING`) -> `name (2).ext` |
| **Private Config & `.part` Files** | `umask(0077)`, dir `0700`, files `0600` (`O_CREAT \| O_EXCL \| O_NOFOLLOW`) | `umask(0077)`, dir `0700`, files `0600` (`O_CREAT \| O_EXCL \| O_NOFOLLOW`) | Owner-only SDDL DACL on config dir, `key.pem`, `trusted.conf`, `history.jsonl`, and `CREATE_NEW` `.part` files; reserved Win32 names (`CON`, `NUL`, `COM1`, `:`) sanitized across all OSes |

## Dependencies

**Linux build:**
- C11 compiler (`gcc` or `clang`), `make` (or `cmake`), and OpenSSL 3 development headers (`libssl-dev` / `openssl` / `openssl-devel`)

**Linux optional runtime:**
- `wl-clipboard` (`wl-copy`, `wl-paste`) on Wayland or `xclip` / `xsel` on X11 for clipboard send (`send -c`) and receive
- `libnotify` (`notify-send`) for desktop notifications (`--notify` and daemon transfer alerts; disable daemon notifications with `--no-desktop`)

**macOS build:**
- Xcode Command Line Tools (`clang`, `make`) and Homebrew OpenSSL 3 (`brew install openssl@3`)

**Windows build:**
- **MSYS2 UCRT64** (`make`, `mingw-w64-ucrt-x86_64-gcc`, `mingw-w64-ucrt-x86_64-openssl`) **or** **Visual Studio (MSVC) + CMake + OpenSSL**

## Build and Install

### Linux

```bash
make
make test
make install PREFIX=~/.local
```

This installs the `send` binary to `~/.local/bin/send` (default `PREFIX=/usr/local`). You can also build with CMake (`cmake -B build && cmake --build build && ctest --test-dir build --output-on-failure`).

#### systemd User Service

Distribution packages already include the unit. To start it, run `send autostart on` or:

```bash
systemctl --user daemon-reload
systemctl --user enable --now localsend-lite.service
```

For manual installation under `~/.local`, an example user unit is included at [`packaging/systemd/localsend-lite.service`](packaging/systemd/localsend-lite.service):

```bash
install -Dm644 packaging/systemd/localsend-lite.service ~/.config/systemd/user/localsend-lite.service
systemctl --user daemon-reload
systemctl --user enable --now localsend-lite.service
```

### macOS

```bash
brew install openssl@3
make
make test
sudo make install PREFIX=/usr/local
send autostart on
```

An example `launchd` plist is also included at [`packaging/macos/com.localsend.lite.plist`](packaging/macos/com.localsend.lite.plist).

### Windows

```powershell
# Option A: MSYS2 UCRT64 (static single-file send.exe with zero external DLLs)
make TARGET_OS=Windows CC=gcc OPENSSL_STATIC_LIBS="/ucrt64/lib/libssl.a /ucrt64/lib/libcrypto.a" all test

# Option B: CMake + MSVC / Ninja
cmake -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## Usage

```text
send <path...> [--to <alias|ip>] [--wait <sec>] [--guest] [--notify]
send -t 'text' [--to <alias|ip>] [--wait <sec>] [--guest] [--notify]
send -c                 send clipboard (text, files, or PNG image)
send history [N|clear]  transfer history (--sent, --received, --failed, --json)
send peers              list online trusted devices (by usage)
send status             daemon status, autostart, history, and RAM
send trust              list trusted fingerprints (trusted.conf)
send pair               pair a new device (3-minute window)
send guest [min]        toggle temporary untrusted receive (3..15m)
send untrust <name>     remove matching entries from trusted.conf
send install / uninstall install into PATH + autostart / uninstall
send autostart [on|off] manage login autostart (Run/launchd/systemd)
send start / stop       start or stop background receiver
send daemon [-d]        run receiver (--port, --dir, --alias)
```

Use `--guest` when sending once to an unpaired device without modifying `trusted.conf`.

## Environment Variables

- `LOCALSEND_DIR`: Override default download directory (Linux: `$XDG_DOWNLOAD_DIR` or `~/Downloads`; macOS: `~/Downloads`; Windows: `FOLDERID_Downloads` / `%USERPROFILE%\Downloads`).
- `LS_MAX_UPLOAD_BYTES`: Override maximum accepted upload bytes per session/file (defaults to `16 GiB`).
- `LOCALSEND_ALIAS`: Override device alias advertised on the network (defaults to `<config_dir>/alias` if present, otherwise system hostname).
- `LOCALSEND_LANG`: Force CLI/notification language (`ru` or `en`; auto-detected from system locale by default).
- `LOCALSEND_LITE_CONFIG`: Override config directory (Linux/macOS: `$XDG_CONFIG_HOME/localsend-lite` or `~/.config/localsend-lite`; Windows: `%APPDATA%\localsend-lite`).
- `LOCALSEND_LITE_FLUTTER_PREFS`: Override path to official LocalSend `shared_preferences.json` to import an existing TLS certificate/key on first run.

## Community

Shared with the [LINUX DO](https://linux.do/) open-source community.

## License

[MIT](LICENSE)
