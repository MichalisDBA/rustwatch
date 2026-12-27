# rustwatch — Guide, Usage, and Build from Scratch

This guide explains what `rustwatch` is, what it is not, how it works, how to use it, and how to compile and verify it from a completely fresh Linux machine.

For the complete annotated configuration reference see [`CONFIGURATION.md`](CONFIGURATION.md). For distribution-specific runtime requirements and operations guidance see [`USAGE.md`](USAGE.md).

## 1. What rustwatch is

`rustwatch` is a small Linux file and directory watcher written in Rust. It monitors configured directories with inotify, alerts on suspicious filenames or extensions, optionally scans completed new, moved-in, or modified files for malicious code patterns, writes structured JSONL events, and sends optional webhook alerts.

It is designed for server-side upload monitoring — for example, watching web upload directories for uploaded PHP shells, disguised polyglot images, executable/script content, unexpected shell scripts, or optionally ELF binaries.

Key properties:

- **One binary and one JSON config file**
  - No database, web UI, daemon runtime, or service mesh required.
- **Linux inotify based**
  - Reacts to filesystem events; does not poll or continuously rescan whole directory trees.
- **Generic**
  - No hardcoded site paths, domains, or deployment locations. Everything comes from config.
- **Self-contained scanning**
  - Built-in static byte scanners for PHP, Python, shell, and optional opt-in ELF and JavaScript detection.
  - No YARA, ClamAV, libmagic, external commands, or dynamic plugins.
- **Bounded runtime behavior**
  - Content reads are capped by `max_scan_bytes` (default 8 MiB).
  - Pending state, deferred rename events, and webhook delivery queues are bounded.
- **Observable alerts**
  - JSONL event log always available.
  - Optional generic JSON webhook, Discord-compatible webhook format, custom headers/API keys, and basic/bearer auth headers.
- **Coverage diagnostics**
  - Reports queue overflow, watch invalidation, unreadable paths, root loss/move, pending limits, and rename resolution gaps.

## 2. What rustwatch is not

Be clear about limits before deploying:

- **Not an antivirus or EDR product**
  - It is a focused upload/content heuristic watcher, not a full endpoint protection platform.
- **Not proof of compromise or execution**
  - Scanner findings are static heuristics. A match is a signal for review, not proof that code executed or is definitely malicious.
  - The optional ELF scanner only checks the four-byte ELF prefix at offset zero; object files, truncated files, and valid binaries can match, and the signature does not prove malice or successful execution.
- **Not a replacement for web server security**
  - Keep upload validation, no-PHP execution rules, file permissions, WAF/IDS, backups, and monitoring in place.
- **No quarantine, delete, block, or modify action**
  - It only logs and notifies. It never deletes, moves, chmods, or blocks uploads.
- **No startup or periodic full scan**
  - Pre-existing files are not scanned at startup. Only new/moved-in files and, when enabled, files modified after startup are inspected.
- **No network inspection or sandboxing**
  - It never connects to remote hosts for scanning and never executes or decodes payloads.
- **No guarantee for all obfuscation**
  - Encrypted, heavily obfuscated, or unrecognizable payloads can evade heuristic scanners.
- **Not a reliable/log-durable queue system**
  - Webhooks are best effort with a bounded in-memory queue and no retry/spool. Keep the JSONL log for auditing and use supervised alert routing if needed.
- **No provider-specific integrations beyond optional Discord payload formatting**
  - Generic JSON webhooks, custom headers, and an opt-in Discord format are supported; no built-in Telegram/Slack/email integrations.

## 3. How it works

### Event path

1. **inotify watches directories**
   - Watches use `CREATE | MOVED_TO | CLOSE_WRITE | MOVE_SELF`.
   - No `IN_MODIFY`, `IN_OPEN`, or `IN_ACCESS`.
   - Recursive setup adds one watch per directory and dynamically watches new directories.

2. **Filename matching**
   - On `CREATE`/`MOVED_TO`, `match_extensions` and `match_names` are checked.
   - Extension matching checks suffix segments; the leading stem is skipped (`php.jpg` is not an extension match, `avatar.php.jpg` is).
   - A match emits `filename_match` immediately.

3. **Content policy**
   - `inspect_new_file_contents`: scan newly created files on initial close; when enabled, also scans moved-in files according to policy.
   - `watch_modifications`: watch close-after-write edits to existing files, emit `file_modified` for matching names.
   - `inspect_modified_file_contents`: requires `watch_modifications`; scans modified existing files once on close-write.

| `inspect_new_file_contents` | `watch_modifications` | `inspect_modified_file_contents` | Initial close of new file | Moved-in file | Later edit of existing file |
|---|---|---|---|---|---|
| Off | Off | Off | No | No | No |
| Off | On | Off | No | No | No |
| Off | On | On | No | Yes | Yes |
| On | Off | Off | Yes | Yes | No |
| On | On | Off | Yes | Yes | No |
| On | On | On | Yes | Yes | Yes |

4. **Bounded file reading**
   - On content inspection, files are opened once safely (`O_NOFOLLOW | O_NONBLOCK`), checked as regular files beneath the configured canonical root, and read at most `max_scan_bytes + 1` bytes.
   - Files over `max_scan_bytes` are skipped with a stderr warning; filename alerts still work.
   - Reading is bounded and never executes file content.

5. **Built-in static scanners**
   - **`php`**: `<?php` tags, plausible `<?=` short echo, PHAR/`__HALT_COMPILER`, dangerous functions/request variables, obfuscation chains, and PHP embedded in images (`php:image_polyglot`).
   - **`python`**: Python shebangs, imports/definitions/control syntax, dangerous APIs, obfuscation chains, and Python in images (`python:image_polyglot`).
   - **`shell`**: shell shebangs/syntax, reverse shells/download/decode pipelines, dangerous command tokens, obfuscation, and shell in images (`shell:image_polyglot`).
   - **`elf`** (optional opt-in only): files starting with `7F 45 4C 46` emit `elf:binary_detected` with `magic: "elf"`, independent of filename, extension, class byte, or execute permission.
   - **`javascript`** (optional opt-in only): detects ordinary/minified code (`javascript:code_detected`), likely obfuscation (`javascript:obfuscated`), and JavaScript inside raster images (`javascript:image_polyglot`) regardless of extension, including HTML/SVG inline scripts and event attributes. Static bounded heuristics only; never executes or decodes code.
   - Default scanner list when omitted/empty: `["php", "python", "shell"]`. Enable optional scanners explicitly with e.g. `["php", "python", "shell", "elf", "javascript"]`.

6. **Events and outputs**
   - Every emitted event is appended as one compact JSON line to `log_file`.
   - If configured, the same event is queued for the background webhook worker.
   - Event types:
     - `filename_match`
     - `file_modified`
     - `content_match`
     - `coverage_lost`

Example `content_match` event:

```json
{
  "time": "2026-12-21T18:30:00Z",
  "event": "content_match",
  "path": "/var/www/example/uploads/photo.jpg",
  "reasons": ["php:php_open_tag", "php:image_polyglot"],
  "size": 1234,
  "sha256": "…64 hex chars…",
  "magic": "jpeg"
}
```

### Filename and directory move handling

- Directory renames inside a watched tree rebase mapped paths and preserve pending initial-close state.
- Queued file events are withheld until the destination identity is verified, then replayed at the current path; stale old-path alerts are not emitted.
- Rapid chained renames with vanished intermediate destinations are reconciled by device/inode within the rule during a bounded 5-second grace interval.
- Unresolved moves are retired with a coverage gap diagnostic after the grace interval.
- Moved-out child subtrees are retired as a unit and kernel watches are released after the last rule leaves.
- Configured roots are watched with `MOVE_SELF` and identity checks; losing, replacing, or failing to look up a configured root emits a root-specific `coverage_lost` event and exits non-zero for supervised restart.

### Webhooks

- Generic format (`webhook_format: "generic"`, default): POSTs the raw event JSON.
- Discord format (`webhook_format: "discord"`): POSTs Discord-compatible JSON with a bounded `content` message (2000-character limit) and mentions disabled.
- Custom headers are supported for API keys, Authorization Bearer tokens, Basic auth headers, etc.
- Delivery runs on a background thread with a bounded 256-event queue. A slow/unreachable receiver drops webhook copies with rate-limited warnings while JSONL logging continues; no retry/spool.

## 4. How rustwatch can help

Common uses:

- **Upload monitoring**: alert when files with dangerous extensions or special web config names appear in upload directories.
- **Disguised payload detection**: scan files regardless of extension for embedded PHP/Python/shell content or polyglot images.
- **Extensionless scripts**: detect scripts by content even when an attacker omits a filename extension.
- **Optional binary drop detection**: opt in to ELF signature alerts for suspicious ELF-prefixed files uploaded into web-accessible directories.
- **Fast incident triage**: JSONL records include event type, path, reasons, size, SHA-256, and magic type for review and correlation.
- **Low-overhead server deployment**: one compiled binary, one JSON config, no external scanners or runtime services, bounded reads and queues.
- **Operational visibility**: coverage-loss diagnostics make watch gaps and root failures visible to supervisors and alert pipelines.
- **Flexible alert routing**: generic JSON to any HTTP endpoint, custom headers for authenticated endpoints, or Discord-formatted alerts.

## 5. Requirements

### Runtime requirements

- Linux with inotify (`/proc/sys/fs/inotify` available; standard kernel 2.6.13+)
- x86_64 for the provided prebuilt binary
- glibc 2.34+ and `libgcc_s.so.1` for the prebuilt binary
- Read access to watched directories/files; running as root is common for upload paths
- Writable log path
- Outbound HTTPS only if a webhook URL is configured

Older glibc, musl distributions (e.g. Alpine), or non-x86_64 architectures should build from the included source.

### Build requirements (fresh machine)

- Linux
- Rust stable toolchain via `rustup`
- C compiler/linker (`gcc` or `clang`), `make`
- `curl` and CA certificates (to download Rust/crates)
- `perl` if missing on minimal RHEL-family systems

Distribution package commands are listed in [`USAGE.md`](USAGE.md).

## 6. Quick start with the prebuilt release

Download the release assets from GitHub Releases:

- `rustwatch-v0.5.4-x86_64-unknown-linux-gnu`
- `rustwatch-v0.5.4-x86_64-unknown-linux-gnu.tar.gz`
- `rustwatch-v0.5.4-x86_64-unknown-linux-gnu.sha256`

Verify, extract, and test:

```bash
sha256sum -c rustwatch-v0.5.4-x86_64-unknown-linux-gnu.sha256

tar -xzf rustwatch-v0.5.4-x86_64-unknown-linux-gnu.tar.gz
cd rustwatch-v0.5.4
./rustwatch --version
# rustwatch 0.5.4

./rustwatch --list-scanners
# php
# python
# shell
# elf
# javascript
```

### Minimal configuration

Create `/etc/rustwatch.json` (protect it if it contains webhook secrets):

```json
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
    }
  ],
  "log_file": "/var/log/rustwatch/events.jsonl",
  "webhook_enabled": false,
  "max_scan_bytes": 8388608
}
```

Validate and run:

```bash
./rustwatch --config /etc/rustwatch.json --check-config
./rustwatch --config /etc/rustwatch.json
```

Watch the JSONL log:

```bash
tail -f /var/log/rustwatch/events.jsonl
```

### Optional Discord webhook

```json
{
  "webhook_enabled": true,
  "webhook_url": "https://discord.com/api/webhooks/ID/TOKEN",
  "webhook_format": "discord"
}
```

### Optional authenticated webhook

```json
{
  "webhook_enabled": true,
  "webhook_url": "https://example.com/webhook",
  "webhook_headers": {
    "Authorization": "Bearer your-token",
    "X-API-Key": "your-key"
  },
  "webhook_format": "generic"
}
```

Use `"Authorization": "Basic <base64(user:password)>"` for Basic auth or `"X-API-Key": "..."` for API-key auth as required by your endpoint.

### Optional ELF and JavaScript detection

ELF and JavaScript detection are opt-in and off by default. Enable JavaScript with:

```json
"scanners": ["php", "python", "shell", "elf", "javascript"]
```

JavaScript code detection reports `javascript:code_detected`, likely obfuscation `javascript:obfuscated`, and raster image polyglots `javascript:image_polyglot`. Normal bundles can produce code alerts; start with upload directories.

ELF detection is enabled with:

```json
"scanners": ["php", "python", "shell", "elf"]
```

Or select only one optional scanner:

```json
"scanners": ["elf"]
```

```json
"scanners": ["javascript"]
```

## 7. Running as a systemd service

1. Install the binary and set root-only permissions (adjust paths as desired):

```bash
sudo install -o root -g root -m 0500 rustwatch /usr/local/sbin/rustwatch
sudo install -d -o root -g root -m 0700 /var/log/rustwatch
sudo install -o root -g root -m 0600 config.json /etc/rustwatch.json
```

2. Create `/etc/systemd/system/rustwatch.service`:

```ini
[Unit]
Description=rustwatch file watcher
After=local-fs.target network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/etc
ExecStart=/usr/local/sbin/rustwatch --config /etc/rustwatch.json
Restart=always
RestartSec=2

UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/log/rustwatch
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

If your watched files or config live under `/root`, do not set `ProtectHome=true`, and adjust `ReadWritePaths` to the actual log directory.

3. Reload, start, enable, and verify:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now rustwatch
sudo systemctl status rustwatch --no-pager
sudo journalctl -u rustwatch -n 100 --no-pager
```

4. Test with a harmless marker file in a watched directory and check the JSONL log/webhook.

## 8. Compile from scratch on a fresh Linux machine

### Step 1 — Install build prerequisites

Examples:

```bash
# Debian / Ubuntu
sudo apt-get update
sudo apt-get install -y build-essential curl ca-certificates

# RHEL / Rocky Linux / AlmaLinux / Fedora
sudo dnf install -y gcc gcc-c++ make perl curl ca-certificates

# Arch Linux / Manjaro
sudo pacman -S --needed base-devel curl ca-certificates

# openSUSE / SLES
sudo zypper install -y -t pattern devel_basis
sudo zypper install -y curl ca-certificates

# Alpine Linux (builds a musl-linked binary on Alpine)
sudo apk add build-base curl ca-certificates
```

### Step 2 — Install Rust with rustup

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --profile minimal --default-toolchain stable
source "$HOME/.cargo/env"
rustc --version
cargo --version
```

### Step 3 — Clone the repository

```bash
git clone https://github.com/MichalisDBA/rustwatch.git
cd rustwatch
```

### Step 4 — Format, lint, and test

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

All tests should pass with `0 failed`.

### Step 5 — Build the release binary

```bash
cargo build --release --locked
./target/release/rustwatch --version
# rustwatch 0.5.4

./target/release/rustwatch --list-scanners
# php
# python
# shell
# elf
# javascript
```

### Step 6 — Basic runtime smoke test

```bash
tmpdir="$(mktemp -d)"
mkdir -p "$tmpdir/watched"
cat > "$tmpdir/config.json" <<EOF
{
  "watch": [
    {
      "path": "$tmpdir/watched",
      "recursive": true,
      "match_extensions": ["php"],
      "inspect_new_file_contents": true
    }
  ],
  "log_file": "$tmpdir/events.jsonl",
  "webhook_enabled": false
}
EOF

./target/release/rustwatch --config "$tmpdir/config.json" --check-config

./target/release/rustwatch --config "$tmpdir/config.json" &
pid=$!
sleep 0.5
printf '<?php echo 1;\n' > "$tmpdir/watched/test.php"
sleep 0.5
kill "$pid"
wait "$pid" 2>/dev/null || true

cat "$tmpdir/events.jsonl"
rm -rf "$tmpdir"
```

Expected: the log contains a `filename_match` event and a `content_match` event for `test.php` (for example `php:php_open_tag`), with `size` and `sha256` fields.

### Step 7 — Build the release artifacts

```bash
./scripts/release.sh
```

This runs formatting, Clippy, tests, and the locked release build, then creates under `dist/` (ignored by git):

```text
dist/rustwatch-v0.5.4-x86_64-unknown-linux-gnu
dist/rustwatch-v0.5.4-x86_64-unknown-linux-gnu.tar.gz
dist/rustwatch-v0.5.4-x86_64-unknown-linux-gnu.sha256
```

The tarball contains both the compiled binary and the complete source tree so it can be copied to another machine and rebuilt.

### Step 8 — Verify checksums and rebuild from the tarball

```bash
cd dist
sha256sum -c rustwatch-v0.5.4-x86_64-unknown-linux-gnu.sha256

rm -rf /tmp/rustwatch-rebuild
mkdir -p /tmp/rustwatch-rebuild
tar -xzf rustwatch-v0.5.4-x86_64-unknown-linux-gnu.tar.gz -C /tmp/rustwatch-rebuild
cd /tmp/rustwatch-rebuild/rustwatch-v0.5.4

./rustwatch --version
cargo test --locked
cargo build --release --locked
./target/release/rustwatch --version
```

Both `--version` calls should print `rustwatch 0.5.4`.

### Step 9 — Check inotify availability

```bash
test -d /proc/sys/fs/inotify && echo "inotify available"
cat /proc/sys/fs/inotify/max_user_watches
cat /proc/sys/fs/inotify/max_user_instances
cat /proc/sys/fs/inotify/max_queued_events
```

For many directories, increase limits, for example:

```bash
sudo tee /etc/sysctl.d/99-rustwatch.conf >/dev/null <<'EOF'
fs.inotify.max_user_watches = 524288
fs.inotify.max_queued_events = 65536
EOF
sudo sysctl --system
```

## 9. Verification checklist

Before relying on a build:

- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy --locked --all-targets -- -D warnings` passes
- [ ] `cargo test --locked` passes
- [ ] `cargo build --release --locked` passes
- [ ] `./target/release/rustwatch --version` matches the expected version
- [ ] `./target/release/rustwatch --list-scanners` lists `php`, `python`, `shell`, `elf`, `javascript`
- [ ] `--check-config` accepts your config
- [ ] A harmless marker test file produces expected `filename_match`/`content_match` records in JSONL
- [ ] Webhook delivery is verified against your endpoint (or test receiver)
- [ ] Release tarball checksum matches and tarball rebuilds successfully
- [ ] Systemd cleanly restarts the service and coverage markers work in watched roots

## 10. Troubleshooting

- **No events:** verify the watched path exists, permissions allow read/traverse, and the service is running (`systemctl status rustwatch`, `journalctl -u rustwatch`).
- **No content alerts:** check `inspect_new_file_contents` / `watch_modifications` + `inspect_modified_file_contents`, `scanners`, file size against `max_scan_bytes`, and whether the file is a symlink or unreadable.
- **No webhook:** check stderr/journal for `rustwatch: webhook ...`; verify outbound HTTPS, `webhook_enabled: true`, correct URL, and for Discord set `webhook_format: "discord"`.
- **ELF alerts missing:** `elf` is opt-in; add `"elf"` to `scanners` on the rule.
- **JavaScript alerts missing:** `javascript` is opt-in; add `"javascript"` to `scanners` on the rule. Normal site bundles can produce code alerts, so review expected noise before enabling broadly.
- **Large files not scanned:** increase `max_scan_bytes` (consider memory/IO impact); filename alerts still work.
- **Coverage loss events:** review `docs/USAGE.md` coverage-loss runbook; keep watch roots stable during deployments and restart under supervision when a configured root is lost/replaced.
- **inotify limits:** check `/proc/sys/fs/inotify/*` and raise limits with sysctl.

## 11. Security and permissions

- Run with only the permissions needed; root is common for reading upload trees and cannot be stopped by the web/PHP user, but review systemd hardening and OS permissions.
- Protect config files containing webhook URLs/tokens/headers (`chmod 600`, root-owned).
- Do not give `rustwatch` write permissions on watched upload directories; it only needs read access.
- Protect logs from tampering by the web/PHP user.
- Treat reported findings as signals for investigation; preserve other server controls and defense-in-depth.
