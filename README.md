# rustwatch

Lightweight generic Linux file/directory watcher in Rust. It uses inotify, filters filenames/extensions, optionally content-scans newly created, moved-in, or modified files for embedded PHP, Python, or shell code/polyglot payloads (and optional ELF signatures), writes JSONL events, and sends generic webhook alerts.

**Complete description, usage, and build-from-scratch guide:** [`docs/GUIDE.md`](docs/GUIDE.md)
**Full usage and per-distribution runtime requirements:** [`docs/USAGE.md`](docs/USAGE.md)
**Annotated config reference:** [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)

**Current version:** `0.5.4`

- One binary: `rustwatch`
- One JSON config file
- No hardcoded paths
- No external tools (no YARA, ClamAV, libmagic, scripts)
- Webhook-only alerting (generic JSON, custom headers, optional Discord format)
- Extensible content-scanner trait
- Optional ELF signature scanner

## What rustwatch is

`rustwatch` is a lightweight Linux upload/file watcher for server administration. It watches configured directories with inotify, checks filenames/extensions, optionally scans completed files with built-in static content scanners, writes JSONL events, and sends optional webhook alerts.

It is useful for monitoring upload directories for:

- Uploaded `.php`/`.phtml`/`.phar`/`.inc` or script-like filenames.
- Special web-server configuration filenames such as `.user.ini` or `.htaccess`.
- Disguised PHP, Python, or shell content hidden in images or files with ordinary extensions.
- Extensionless scripts or suspicious content introduced during upload and edits.
- Optional ELF-prefixed binaries dropped into watched directories.
- Optional JavaScript code detection (ordinary/minified code and likely obfuscation) in any inspected file.
- Coverage gaps such as watch invalidation, directory/root loss, queue overflow, or rename resolution timeouts.

## What rustwatch is not

- **Not an antivirus or EDR product.** Scanner findings are heuristic signals, not proof of compromise or execution.
- **Not a sandbox or execution engine.** It never runs, loads, repairs, or decodes uploaded files.
- **Not a replacement for web-server security.** Keep upload restrictions, PHP execution controls, permissions, WAF/IDS, backups, and monitoring.
- **Not an auto-remediation tool.** It logs and sends webhooks only; it never deletes, quarantines, moves, or blocks files.
- **Not a full filesystem scanner.** It does not scan existing files at startup or perform periodic whole-tree scans; it reacts to inotify events.
- **Not a durable alert queue.** Webhook delivery is best-effort with a bounded in-memory queue and no retry/spool; the JSONL log is the durable record.
- **Not a catch-all malware detector.** Heavy obfuscation/encryption can evade static byte heuristics, and the ELF scanner only checks the four-byte ELF prefix at offset zero.

## How it works

1. inotify watches configured directories with `CREATE | MOVED_TO | CLOSE_WRITE | MOVE_SELF` (no `IN_MODIFY`/`IN_OPEN`/`IN_ACCESS` polling loops).
2. Filename matching emits `filename_match` for configured extensions/names.
3. When content inspection is enabled, completed new/moved-in/modified files are read once with a bounded, symlink-safe read up to `max_scan_bytes` (default 8 MiB).
4. Built-in static scanners (`php`, `python`, `shell`, plus optional opt-in `elf` and `javascript`) emit `content_match` with reasons, size, SHA-256, and magic type.
5. Events are appended as JSONL to `log_file` and optionally sent to a webhook (generic JSON or Discord format, with optional headers/auth).
6. Directory renames, pending initial closes, moved-out subtrees, root loss, queue overflow, and deferred events are handled with bounded state and coverage-loss diagnostics.

## How it can help

- Catch suspicious uploads quickly without installing a heavy agent or external scanner.
- Detect content-based payloads even when attackers omit or fake file extensions.
- Keep a searchable JSONL audit trail with SHA-256 and reason labels.
- Send alerts to generic HTTP endpoints, API-key/bearer/basic-auth endpoints, or Discord.
- Run with one binary and one config on a Linux web server with minimal dependencies.
- Surface coverage failures early so the watcher can be restarted under supervision.

## Requirements

- Linux (inotify)
- Network access to crates.io for the first build
- Rust toolchain (stable) — install from scratch:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --profile minimal --default-toolchain stable
source "$HOME/.cargo/env"
rustc --version
cargo --version
```

## Compile from scratch

```bash
# 1. Clone and enter the repository
git clone https://github.com/MichalisDBA/rustwatch.git
cd rustwatch

# 2. Run unit tests, formatting, and lint checks
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# 3. Build the optimized release binary
cargo build --release --locked

# 4. Verify the binary and version
./target/release/rustwatch --version
# rustwatch 0.5.4

./target/release/rustwatch --list-scanners
# php
# python
# shell
# elf
# javascript

# 5. Optional: build the release artifacts (binary + source tarball)
./scripts/release.sh
# Creates:
#   dist/rustwatch-v0.5.4-x86_64-unknown-linux-gnu
#   dist/rustwatch-v0.5.4-x86_64-unknown-linux-gnu.tar.gz
#   dist/rustwatch-v0.5.4-x86_64-unknown-linux-gnu.sha256
```

Each `.tar.gz` contains the compiled `rustwatch` binary **and** the complete source tree (`Cargo.toml`, `Cargo.lock`, `src/`, `tests/`, `docs/`, `scripts/`, `README.md`, `AGENTS.md`, `config.example.json`, `RUST_TOOLCHAIN.txt`), so it can be copied to a fresh machine and rebuilt with `cargo build --release` after installing Rust.

On a completely fresh machine with no Rust installed, the `rustup` commands above are the only prerequisites. No system libraries are required beyond a C compiler/linker for the bundled Rust TLS dependency build (`gcc`, `make`, `perl` are typically already present on Linux).

See [`docs/GUIDE.md`](docs/GUIDE.md) for the complete step-by-step build-from-scratch, checksum verification, tarball rebuild, smoke test, systemd, and troubleshooting guide.

## Usage

```bash
./rustwatch --config /path/to/config.json
./rustwatch --config /path/to/config.json --check-config
./rustwatch --list-scanners
./rustwatch --version
```

Example config (`config.example.json`):

```json
{
  "watch": [
    {
      "path": "/path/to/directory",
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
  "webhook_enabled": true,
  "webhook_url": "https://example.com/webhook",
  "webhook_headers": {},
  "webhook_format": "generic",
  "max_scan_bytes": 8388608
}
```

- `match_extensions` / `match_names` trigger immediate alerts on file create or move-in; extension matching checks suffix segments only (`php.jpg` is not an extension match, `avatar.php.jpg` is).
- `inspect_new_file_contents`: `false` = no content scan on initial close of newly created files (moved-in files are still scanned when `watch_modifications` + `inspect_modified_file_contents` are enabled); `true` = read and scan each newly created file once on initial close and moved-in file when the policy applies, regardless of extension, up to `max_scan_bytes`.
- `watch_modifications`: `true` = watch close-after-write changes to existing files; matched filenames emit `file_modified`.
- `inspect_modified_file_contents`: requires `watch_modifications: true`; when `true`, modified existing files are read and scanned once on close-write (up to `max_scan_bytes`).
- `scanners` is optional; default is `["php", "python", "shell"]`. The optional `elf` scanner can be enabled explicitly to alert on files starting with the ELF signature (`elf:binary_detected`). The optional `javascript` scanner reports `javascript:code_detected`, `javascript:obfuscated`, and image-polyglot findings (`javascript:image_polyglot`) regardless of file extension.
- `webhook_enabled` (default `true`) can disable webhook delivery; `webhook_url` is optional and validated as a complete HTTP(S) URL; without a URL or with webhooks disabled, events go only to the JSONL log. Webhook delivery is best effort with a bounded 256-event queue; overflow drops webhook copies with a rate-limited warning while JSONL logging continues.
- `webhook_headers` is optional custom header map for the webhook POST.
- `webhook_format` is optional: `"generic"` (default) sends the raw event JSON; `"discord"` wraps the event in Discord's `content` payload format (truncated to 2000 characters, mentions disabled).
- `log_file` is appended as JSON Lines (one event per line).
- `recursive` defaults to `true`.

## Event output

Events are written to `log_file` and posted to `webhook_url` as JSON:

```json
{
  "time": "2026-12-21T18:30:00Z",
  "event": "content_match",
  "path": "/path/to/directory/uploads/x.jpg",
  "reasons": ["php:php_open_tag", "php:image_polyglot", "php:dangerous_php_token:system"],
  "size": 1234,
  "sha256": "...",
  "magic": "jpeg"
}
```

Event types:
- `filename_match` — created/moved-in filename matched an extension or exact name.
- `file_modified` — an existing file was modified (close-after-write) and its filename matched an extension or exact name.
- `content_match` — content scanner found PHP/Python/shell/polyglot/dangerous-token evidence, optional ELF (`elf:binary_detected`), or optional JavaScript code/obfuscation findings (`javascript:code_detected`, `javascript:obfuscated`, `javascript:image_polyglot`) in a new, moved-in, or modified file. `magic` is `elf` for ELF findings, `php` for PHP, the image type for image polyglots, `text` for plain text scripts, else `unknown`.
- `coverage_lost` — watch coverage degraded (inotify queue overflow, invalidated/moved subdirectory, unreadable directory/entry, root move/loss/lookup failure, pending-state expiry/limit, deferred-event overflow). A moved/replaced, lost, or unverifiable configured watch root emits `root_moved`/`root_lost`/`root_lookup_failed` and exits non-zero for supervised restart.
- Policy: new files are inspected at initial close when `inspect_new_file_contents` is on; moved-in files when either new-file or enabled modification inspection is on; later edits require both modification switches. Directory renames preserve queued file state to the verified current path. See `docs/CONFIGURATION.md`.

## Systemd example (optional)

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

Run as root or a user with read access to watched paths. Adjust `ReadWritePaths` for your log directory; config and log permissions should be restricted.

## Repository layout

```text
AGENTS.md            project baseline and coding rules
Cargo.toml           package metadata and minimal dependencies
src/main.rs          CLI entry point
src/config.rs        JSON config + validation
src/matcher.rs       filename/extension matcher
src/event.rs         event schema + UTC timestamp
src/logger.rs        JSONL log writer
src/webhook.rs       background webhook worker
src/watcher.rs       inotify watcher event loop
src/scanner/mod.rs   Scanner trait + registry
src/scanner/magic.rs magic-byte sniffing
src/scanner/elf.rs   optional opt-in ELF signature scanner
src/scanner/javascript.rs optional opt-in JavaScript code/obfuscation scanner
src/scanner/php.rs   built-in PHP/polyglot scanner
src/scanner/python.rs built-in Python/polyglot scanner
src/scanner/shell.rs built-in shell/polyglot scanner
src/scanner/util.rs  shared scanner helpers
scripts/release.sh   build + test + source/binary tarball packaging
docs/GUIDE.md        full description, usage, build-from-scratch and verification guide
docs/USAGE.md        running the binary, per-distro requirements, config, operations
docs/CONFIGURATION.md annotated config reference
tests/               watcher and webhook integration tests
```
