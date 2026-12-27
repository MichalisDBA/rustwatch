# rustwatch — Running the Binary, Usage & Requirements

`rustwatch` is a lightweight Linux file/directory watcher. It watches configured paths with inotify, alerts on PHP-like filenames/extensions, optionally scans newly created files for embedded PHP/polyglot payloads (and optional ELF signatures), writes JSONL events, and posts generic webhook alerts.

For the complete project description, usage walkthrough, and detailed build-from-scratch/verification guide, see [`GUIDE.md`](GUIDE.md).

## 1. Requirements to run the binary

The prebuilt release binary is **standalone**: it needs no PHP, Python, database, YARA, ClamAV, libmagic, or external scanner at runtime.

### Runtime requirements

- **Linux with inotify** (kernel 2.6.13+; included in all modern distributions)
- **x86_64** for the prebuilt release binary (other architectures must build from source)
- **glibc 2.34 or newer** and **`libgcc_s.so.1`** for the prebuilt release binary
- Read permission on watched directories; **root** is recommended so the web/PHP user cannot stop the watcher
- Writable path for the JSONL log file (parent directories are created automatically)
- Outbound HTTPS access only if `webhook_url` is configured
- No installation step is normally needed on supported distributions — extract the tarball, make sure the binary is executable, and run it

The prebuilt binary links only `libc.so.6` (glibc 2.34+) and `libgcc_s.so.1`; both are present on supported desktop/server installations.

### Prebuilt binary compatibility and runtime packages by distribution

| Distribution family | Prebuilt binary runs? | Packages needed to run (if missing) |
|---|---|---|
| Ubuntu 22.04+ | Yes | `sudo apt-get install -y libc6 libgcc-s1` (usually preinstalled) |
| Debian 12+ | Yes | `sudo apt-get install -y libc6 libgcc-s1` (usually preinstalled) |
| RHEL / Rocky / AlmaLinux 9+ | Yes | `sudo dnf install -y glibc libgcc` (usually preinstalled) |
| Fedora (current releases) | Yes | `sudo dnf install -y glibc libgcc` (usually preinstalled) |
| Arch Linux / Manjaro | Yes | `sudo pacman -S --needed glibc libgcc` (usually preinstalled) |
| openSUSE Tumbleweed / Leap 15.6+ | Yes | `sudo zypper install -y glibc libgcc_s1` (usually preinstalled) |
| Ubuntu 20.04, Debian 11, RHEL/Rocky/AlmaLinux 8, Amazon Linux 2 | **No — glibc too old** | Build from source included in the tarball (section 3) |
| Alpine Linux or another musl distribution | **No — glibc binary incompatible** | Build from source on that machine (section 3) |
| ARM64 / aarch64, ARMv7, other architectures | **No — prebuilt is x86_64** | Build from source on that machine (section 3) |
| Containers based on the above | Same as host distribution | Same as above; use a glibc-based image for the prebuilt binary |

Check the glibc version on a machine with:

```bash
ldd --version | head -n 1
```

**Bottom line:** on modern glibc x86_64 distributions you only need the Linux kernel and the already-installed `glibc`/`libgcc_s` libraries. On older glibc, musl, or non-x86_64 systems, extract the release tarball and compile the included source on that machine.

### Quick run (after extraction)

```bash
tar -xzf rustwatch-v0.5.5-x86_64-unknown-linux-gnu.tar.gz
cd rustwatch-v0.5.5
./rustwatch --version
# rustwatch 0.5.5

# Validate and run with your JSON config
./rustwatch --config /path/to/config.json --check-config
./rustwatch --config /path/to/config.json
```

The binary is already executable in the archive; `chmod +x rustwatch` is only needed if your extraction tool loses permissions.

### Build requirements (fresh machine)

To compile from source you need:

- Rust stable toolchain (installed with `rustup`; works on all major Linux distributions)
- C compiler/linker (`gcc` or `clang`), `make`
- `curl` and CA certificates for downloading Rust and crates
- `perl` if missing on a minimal RHEL-family installation

Install Rust from scratch:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --profile minimal --default-toolchain stable
source "$HOME/.cargo/env"
rustc --version
cargo --version
```

Install build prerequisites by distribution:

```bash
# Debian / Ubuntu
sudo apt-get update
sudo apt-get install -y build-essential curl ca-certificates

# RHEL / Rocky Linux / AlmaLinux / Fedora
sudo dnf install -y gcc gcc-c++ make perl curl ca-certificates
# (or: sudo dnf group install -y "Development Tools")

# Arch Linux / Manjaro
sudo pacman -S --needed base-devel curl ca-certificates

# openSUSE / SLES
sudo zypper install -y -t pattern devel_basis
sudo zypper install -y curl ca-certificates

# Alpine Linux (builds a musl-linked binary on Alpine)
sudo apk add build-base curl ca-certificates
```

For other distributions, install the equivalent C toolchain (`gcc`/`clang`, `make`, `perl`), `curl`, and `ca-certificates`.

## 2. Install from a release tarball

Each release `.tar.gz` contains:

- `rustwatch` — compiled binary for the release target
- `Cargo.toml`, `Cargo.lock`, `src/`, `tests/`, `scripts/` — complete source tree
- `README.md`, `AGENTS.md`, `docs/`, `config.example.json`

```bash
# Verify checksum
sha256sum -c rustwatch-v0.5.5-x86_64-unknown-linux-gnu.sha256

# Extract
tar -xzf rustwatch-v0.5.5-x86_64-unknown-linux-gnu.tar.gz
cd rustwatch-v0.5.5

# Confirm binary and version
./rustwatch --version
./rustwatch --list-scanners

# Install system-wide (optional)
sudo install -m 0755 rustwatch /usr/local/bin/rustwatch
```

### Rebuild on another machine

The tarball includes the full source so you can build on a fresh machine even if the bundled binary does not match its glibc/musl environment:

```bash
cd rustwatch-v0.5.5
cargo test --locked
cargo build --release --locked
./target/release/rustwatch --version
```

## 3. Compile from source (from scratch)

```bash
# 1. Clone and enter the repository (or extract the release directory)
git clone https://github.com/MichalisDBA/rustwatch.git
cd rustwatch

# 2. Format, lint, test
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# 3. Build optimized release binary
cargo build --release --locked
./target/release/rustwatch --version

# 4. Build a versioned binary + release tarball containing source
./scripts/release.sh
# Outputs under dist/:
#   rustwatch-v<version>-<target>
#   rustwatch-v<version>-<target>.tar.gz
#   rustwatch-v<version>-<target>.sha256
```

For detailed fresh-machine steps, dependency installation, checksum verification, tarball rebuild verification, smoke tests, and troubleshooting, see [`GUIDE.md`](GUIDE.md).

## 4. Configuration

Create `/etc/rustwatch.json` (root-owned, `chmod 600` if it contains webhook secrets or custom headers):

```bash
sudo tee /etc/rustwatch.json >/dev/null <<'EOF'
{
  "watch": [
    {
      "path": "/var/www/example/uploads",
      "recursive": true,
      "match_extensions": ["php", "phtml", "phar", "inc", "py", "pyw", "sh", "bash", "js", "mjs", "cjs"],
      "match_names": [".user.ini", ".htaccess"],
      "inspect_new_file_contents": true,
      "watch_modifications": true,
      "inspect_modified_file_contents": true,
      "scanners": ["php", "python", "shell", "elf", "javascript"]
    },
    {
      "path": "/var/www/example/assets",
      "recursive": true,
      "match_extensions": ["php", "phtml", "phar", "inc"],
      "match_names": [".user.ini", ".htaccess"],
      "inspect_new_file_contents": false,
      "watch_modifications": false,
      "inspect_modified_file_contents": false
    }
  ],
  "log_file": "/var/log/rustwatch/events.jsonl",
  "webhook_enabled": true,
  "webhook_url": "https://example.com/webhook",
  "webhook_headers": {
    "Authorization": "Bearer replace-with-token"
  },
  "webhook_format": "generic",
  "max_scan_bytes": 8388608
}
EOF
sudo chmod 600 /etc/rustwatch.json
```

Validate the config before starting:

```bash
rustwatch --config /etc/rustwatch.json --check-config
```

For a line-by-line annotated example, see [`CONFIGURATION.md`](CONFIGURATION.md).

### Configuration reference

| Field | Required | Default | Description |
|---|---|---|---|
| `watch` | Yes | — | Non-empty list of watched directory rules |
| `watch[].path` | Yes | — | Existing directory path to watch |
| `watch[].recursive` | No | `true` | Watch existing and newly created subdirectories |
| `watch[].match_extensions` | No | `[]` | Case-insensitive suffix-segment matches; leading dot ignored; leading stem skipped (`php.jpg` not matched; `avatar.php.jpg` matched) |
| `watch[].match_names` | No | `[]` | Case-insensitive exact filename matches (e.g. `.user.ini`, `.htaccess`) |
| `watch[].inspect_new_file_contents` | No | `false` | When `true`, content-scan each newly created file at initial close and moved-in files per policy matrix, regardless of extension |
| `watch[].watch_modifications` | No | `false` | When `true`, emit `file_modified` for close-after-write changes to existing files with matched filenames |
| `watch[].inspect_modified_file_contents` | No | `false` | When `true`, content-scan modified existing files once on close-write; requires `watch_modifications: true` |
| `watch[].scanners` | No | `["php", "python", "shell"]` when scanning enabled | Content scanner names (`php`, `python`, `shell`, optional opt-in `elf` and `javascript`); unknown names fail config validation |
| `log_file` | Yes | — | JSONL log path (appended); parent directory is created if missing |
| `webhook_enabled` | No | `true` | Enable/disable webhook delivery; `false` keeps logging active but sends no webhook |
| `webhook_url` | No | — | HTTP(S) endpoint for JSON POST alerts; without it or with `webhook_enabled: false`, events are log-only |
| `webhook_headers` | No | `{}` | Optional custom headers for webhook POST requests |
| `webhook_format` | No | `"generic"` | Payload format: `generic` (raw event JSON) or `discord` (Discord webhook `content` payload) |
| `max_scan_bytes` | No | `8388608` (8 MB) | Maximum size of a created, moved-in, or modified file eligible for content scanning |

Unknown JSON fields are rejected to catch typos.

### Behavior summary

- Watches directories with inotify for `CREATE`, `MOVED_TO`, `CLOSE_WRITE`, and `MOVE_SELF`.
- **Filename match**: immediate `filename_match` event on create or move-in.
- **Content scan enabled for new files**: after a new file finishes writing (or immediately on move-in when the policy applies), it is read once up to `max_scan_bytes`, SHA-256 is computed, configured scanners run; no filename/extension is required for detection.
- **Modified existing files**: when `watch_modifications: true`, close-after-write modifications of files existing before or after startup emit `file_modified` for matched filenames; if `inspect_modified_file_contents: true`, content is scanned once and `content_match` is emitted on findings.
- **Low-load behavior**: watches only `CREATE | MOVED_TO | CLOSE_WRITE | MOVE_SELF` (no `IN_MODIFY`, `IN_OPEN`, or `IN_ACCESS`), does no startup/full scans, bounds reads with a one-open symlink-safe handle and `max_scan_bytes + 1` sentinel, and only reads files when content inspection is enabled.
- **Coverage tracking**: directory renames rebase paths; pending initial-close state is keyed by directory descriptor and basename so queued file events survive in-tree parent renames (including rapid chained renames whose intermediate destination disappeared) and replay only after destination identity verification (bounded buffer reports `deferred_events_dropped` on overflow); unresolved moves are reconciled by device/inode within the rule for a bounded grace interval (5 seconds), then retired with a gap diagnostic if still unresolved while the watcher stays active for other paths; configured roots classify identity before mappings are removed and exit with `root_moved`, `root_lost`, or `root_lookup_failed`; moved-out child subtrees are retired as a unit and kernel watches are released after the last rule leaves; watch invalidation, unreadable dirs/entries, queue overflow, root loss/move/lookup failure, pending expiry/limit, and deferred-event overflow emit `coverage_lost`. Loss of a configured root exits for supervised restart. Populated incoming directories are watched for future events only.
- **Policy matrix**: a newly created file is inspected at its initial close when `inspect_new_file_contents` is on; a completed file moved in is inspected if either new-file inspection or enabled modification inspection is on; later edits require both modification switches. See the table in `docs/CONFIGURATION.md`.

### Coverage-loss runbook

| Signal | Response |
|---|---|
| `root_moved` / `root_lost` / `root_lookup_failed` / root error exit | Keep watch roots stable across deployments; investigate lookup errors; verify coverage on the final path with a harmless marker; restart under supervision; treat events during the gap as unverified. |
| `inotify_queue_overflow` | Treat coverage as uncertain; perform a controlled restart, verify configured directories, and review the affected interval separately. |
| `watch_invalidated` on a child | Correlate with planned deletion/deployment; escalate if an expected directory still lacks coverage. |
| `deferred_events_dropped` | Unresolved rename events exceeded the bounded buffer; treat affected directory classification as unverified and restart supervision if expected coverage is missing. |
| `directory_unreadable` / `directory_entry_unreadable` / `directory_watch_failed` | Check permissions, inotify watch limits/resources, and verify registration after correction. |
| `pending_entries_expired` / `pending_limit_reached` / recovery | Check upload duration/concurrency; rejected counts are summarized when tracking recovers. |

Global coverage events (`inotify_queue_overflow`, `pending_entries_expired`, `deferred_events_dropped`, recovery) have an empty `path`; root/subtree events carry the affected path. Non-UTF-8 paths include optional `path_bytes_hex`.
- **Normal uploads**: a new file with no filename match and no scanner findings produces no log line and no webhook.
- **No existing-file scan at startup**; only new/moved-in files and, when enabled, files modified after startup are inspected.
- **No quarantine/delete**: log and webhook only.
- **Built-in content scanners** (selected by `scanners`; default `["php", "python", "shell"]`):
  - **PHP (`php`)**: `<?php` + whitespace/EOF, plausible `<?=` code, PHAR/`__HALT_COMPILER` stub, PHP inside images (`php:image_polyglot`), dangerous PHP functions/request variables, decode/compression + exec obfuscation chains (`php:php_obfuscated`).
  - **Python (`python`)**: Python shebangs, import/def/class/control syntax, dangerous APIs (`os.system`, `subprocess.*`, `socket.socket`, `pty.spawn`, `base64.b64decode`, `pickle.loads`, `__import__`, etc.), base64/hex/marshal/chr/eval/exec obfuscation chains (`python:python_obfuscated`), Python embedded in images (`python:image_polyglot`).
  - **Shell (`shell`)**: shell shebangs, shell control syntax, reverse/download/decode pipelines (`/dev/tcp/`, `bash -i`, `nc -e`, `curl|sh`, `base64 -d|sh`, `socat exec:`, `mkfifo`, etc.), `$IFS`/`printf` hex/`eval` obfuscation (`shell:shell_obfuscated`), shell embedded in images (`shell:image_polyglot`).
  - **ELF (`elf`, opt-in)**: files starting with the ELF signature `7F 45 4C 46` emit `elf:binary_detected` with `magic: "elf"` regardless of filename, extension, architecture class, or execute permission. Enable by adding `"elf"` to `scanners`; it is excluded from the default list. Signature match only; does not prove malicious intent or execution.
  - **JavaScript (`javascript`, opt-in)**: detects ordinary/minified JavaScript code (`javascript:code_detected`), likely obfuscation (`javascript:obfuscated`), and JavaScript inside raster images (`javascript:image_polyglot`) regardless of extension, including HTML/SVG inline script bodies and event attributes. Enable by adding `"javascript"` to `scanners`; it is excluded from the default list. Static bounded heuristics only; never executes or decodes payloads; normal bundles can trigger `code_detected`, so start with upload directories and review noise.
  - All are static byte heuristics — payloads are never executed or decoded; no external tools/rules; bounded by `max_scan_bytes`.
- Short open tag `<?` is not detected (modern PHP has `short_open_tag` off; `<?=` is detected).
- Highly obfuscated/encrypted payloads without recognizable tags, syntax, or decode/exec chains may evade heuristics; use defense-in-depth (Nginx no-PHP, permissions, logs).

### Multiple watches

Each entry in `watch` has its own matcher and scan settings. Use `inspect_new_file_contents: false` and `watch_modifications: false` for filename-only alerts (no content reads). Enable `inspect_new_file_contents` for new files and moved-in files, and `watch_modifications` + `inspect_modified_file_contents` for modifications where content inspection is wanted (moved-in files also scan when enabled edit inspection applies; see the policy matrix).

## 5. Running

```bash
# Run in foreground
rustwatch --config /etc/rustwatch.json

# Validate config only
rustwatch --config /etc/rustwatch.json --check-config

# Other commands
rustwatch --list-scanners
rustwatch --version
rustwatch --help
```

### Run as a systemd service

Create `/etc/systemd/system/rustwatch.service`:

```ini
[Unit]
Description=rustwatch generic file watcher
After=local-fs.target

[Service]
ExecStart=/usr/local/bin/rustwatch --config /etc/rustwatch.json
Restart=always
RestartSec=2
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/log/rustwatch
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo mkdir -p /var/log/rustwatch
sudo chmod 700 /var/log/rustwatch
sudo systemctl daemon-reload
sudo systemctl enable --now rustwatch
sudo journalctl -u rustwatch -f
```

Notes:
- Run as root (default for systemd) or a dedicated user with read access to all watched paths and write access to the log directory.
- If `log_file` is somewhere other than `/var/log/rustwatch`, update `ReadWritePaths` accordingly.
- Redirect `stderr` to journald for webhook errors/skipped-file warnings (systemd captures it automatically).

### Log rotation

`rustwatch` appends JSONL and does not rotate logs itself. Use `logrotate` (example `/etc/logrotate.d/rustwatch`):

```text
/var/log/rustwatch/events.jsonl {
    daily
    rotate 14
    compress
    missingok
    notifempty
    copytruncate
}
```

## 6. Log and webhook format

JSONL log lines and webhook bodies use the same schema:

```json
{
  "time": "2026-12-21T18:30:00Z",
  "event": "content_match",
  "path": "/var/www/example/uploads/photo.jpg",
  "reasons": [
    "php:php_open_tag",
    "php:image_polyglot",
    "php:dangerous_php_token:system"
  ],
  "size": 1024,
  "sha256": "…64 hex chars…",
  "magic": "jpeg"
}
```

Event fields:

| Field | Description |
|---|---|
| `time` | UTC timestamp (ISO-8601, seconds) |
| `event` | `filename_match`, `file_modified`, `content_match`, or `coverage_lost` |
| `path` | Full path of the created/moved-in/modified file |
| `reasons` | Matched filename rule or scanner finding labels |
| `size` | File size in bytes when available |
| `sha256` | SHA-256 of scanned content (content matches only) |
| `magic` | Sniffed file type: known signature (`jpeg`, `png`, `gif`, `webp`, `bmp`, `tiff`, `heic`, `pdf`, `elf`, `zip`), `php` when PHP markers are present, `text` for printable text, else `unknown` (content matches only) |
| `path_bytes_hex` | Optional raw Unix path bytes in hex when `path` lost non-UTF-8 bytes in display conversion |

Webhook delivery:
- One background worker thread; a slow/failing webhook does not block file watching.
- Sends `POST` with `Content-Type: application/json` and any configured `webhook_headers`. `webhook_format: "generic"` sends the raw event JSON; `"discord"` sends Discord's `content` payload format with content truncated to 2000 characters and mentions disabled.
- Disabled cleanly when `webhook_enabled: false`; logs still record every event.
- Bounded queue (256 events); a slow/unreachable consumer drops extra webhook copies with rate-limited stderr warnings while JSONL logging continues. Best-effort delivery; no retry queue or disk spool.
- 5-second timeout; transport/HTTP errors are printed to stderr without exposing webhook URLs/secrets.
- Full URL (`http://`/`https://` with host) and header names/values are validated at startup.
- JSONL logging flushes user-space buffers, not `fsync`; OS crash/power loss may lose recent lines.
- Errors never print the full webhook URL.

## 7. Testing and troubleshooting

```bash
# Check config
rustwatch --config /etc/rustwatch.json --check-config

# Verify scanner list
rustwatch --list-scanners        # php python shell elf javascript

# Unit + integration tests (when source available)
cargo test --locked
```

Common checks:

- **Permission denied / no events**: ensure the service user can read the watched directories; run as root if needed to catch all writes.
- **inotify limits** (many directories):
  ```bash
  cat /proc/sys/fs/inotify/max_user_watches
  cat /proc/sys/fs/inotify/max_user_instances
  cat /proc/sys/fs/inotify/max_queued_events
  ```
  If needed, raise them with `sysctl` (e.g. `/etc/sysctl.d/99-rustwatch.conf`):
  ```text
  fs.inotify.max_user_watches = 524288
  fs.inotify.max_queued_events = 65536
  ```
  Each directory uses one watch descriptor, not one per file.
- **Overflow warnings**: a burst of events exceeded the kernel queue; increase `max_queued_events` or reduce watched churn. The warning is written to stderr/journald.
- **Webhook not arriving**: check DNS/HTTPS connectivity from the host, `webhook_url` format (`http://` or `https://`), and journal logs for `rustwatch: webhook ...` errors. Check the JSONL log to confirm the event was detected.
- **Large files not scanned**: files over `max_scan_bytes` are skipped with a stderr warning; filename alerts still work.
- **Hidden code in an image not detected**: confirm the relevant content-scan option is enabled on that rule (`inspect_new_file_contents` for new files and moved-in files, `inspect_modified_file_contents` + `watch_modifications` for edits and also moved-in files) and that `scanners` includes `php`, `python`, `shell`, `elf`, or `javascript` as needed. Inspection is content-based and does not rely on the file extension.
- **`magic` values**: `php` means PHP markers found; `text` means printable text (e.g., plain Python/shell scripts); an image type means image magic header; `unknown` means binary without a recognized signature.
- **Changes to existing `.php` files not logged**: confirm `watch_modifications: true`; for content findings also enable `inspect_modified_file_contents: true`.
- **Coverage loss**: `coverage_lost` events indicate degraded watch state; if the watcher exits with `watched root lost`, check the configured root and restart under supervision.

## 8. Extending scanners

Scanners live in `src/scanner/` and implement the `Scanner` trait:

```rust
pub trait Scanner: Send + Sync {
    fn name(&self) -> &'static str;
    fn scan(&self, ctx: &FileContext, data: &[u8]) -> Vec<Finding>;
}
```

To add a scanner:
1. Create `src/scanner/<name>.rs` implementing `Scanner`.
2. Register its instance in `src/scanner/mod.rs` (`REGISTRY`).
3. Add matching unit tests (including false-positive/binary-noise tests).
4. Enable it by name in config: `"scanners": ["php", "<name>"]`.
5. Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `./scripts/release.sh`.

No watcher core or configuration parser changes are needed.
