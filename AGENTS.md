# rustwatch — Agent Baseline

Read this file before changing the project. It is the project baseline and overrides assumptions.

## Project

`rustwatch` is a lightweight Linux file/directory watcher written in Rust.

Deliverable: **one binary + one JSON config file**. No web UI, no database, no daemon runtime dependencies, no external commands or third-party scanning tools.

## Hard requirements

- **Generic watcher**: never hardcode server paths, domains, site names, or deployment locations in source or defaults. All watched paths and settings come from the JSON config.
- **Single binary + single JSON config**.
- **Linux inotify** via the `inotify` crate (no Tokio, no polling loop, no full-directory rescans).
- **Webhook-only alerting**: generic HTTP(S) JSON POST via `webhook_url`. No Telegram/Slack/email/provider-specific integrations.
- **JSONL event log** alongside webhook alerts.
- **No external tools**: no YARA, no ClamAV, no libmagic, no shell scripts, no dynamic plugin loading.
- **Minimal dependencies**: `inotify`, `serde`, `serde_json`, `sha2`, `ureq` (rustls TLS). Do not add unnecessary crates.
- **Extensible scanners**: the watcher core emits events, the path matcher checks names/extensions, and content scanners implement the `Scanner` trait and are selected by name from config. Adding a future scanner must only require adding a module, registering it, and enabling it in config.
- **Per-watch scan switches**:
  - `inspect_new_file_contents: false` → no content reads for newly created/moved-in files.
  - `inspect_new_file_contents: true` → after a newly created/moved-in file completes, scan it once regardless of extension (up to `max_scan_bytes`).
  - `watch_modifications: false` → in-place modifications to existing files are ignored.
  - `watch_modifications: true` → close-after-write modifications of existing files emit `file_modified` for matched filenames; content scanning runs only when `inspect_modified_file_contents: true`.
  - `inspect_modified_file_contents: false` → modification events do not read file contents.
  - `inspect_modified_file_contents: true` → requires `watch_modifications: true`; modified files are scanned once on close-write (up to `max_scan_bytes`).
- **No `IN_MODIFY`/`IN_OPEN`/`IN_ACCESS` watches**: only `CREATE | MOVED_TO | CLOSE_WRITE` to avoid IOPS spikes; no startup/full scans; content reads only for enabled inspections after close.
- **Built-in `php` scanner** for v1:
  - `<?php` followed by whitespace/EOF,
  - plausible `<?=` short echo code (reject random binary `<?=` noise),
  - PHAR/`__HALT_COMPILER` stub,
  - PHP embedded in images (polyglot signal: image magic + PHP evidence),
  - dangerous PHP tokens inside/near PHP content.
- **No short-tag `<?` scanning in v1** (`short_open_tag` is off on the server; `<?=` is always detected). Keep the trait extensible for future options.
- **No auto-quarantine/delete** in v1. Log + webhook only.
- **Config validation**: fail at startup on invalid JSON, unknown fields, unknown scanner names, missing directories, empty watch list, invalid `max_scan_bytes`, or invalid webhook URL.

## Config schema (v1)

```json
{
  "watch": [
    {
      "path": "/path/to/directory",
      "recursive": true,
      "match_extensions": ["php", "phtml", "phar", "inc"],
      "match_names": [".user.ini", ".htaccess"],
      "inspect_new_file_contents": true,
      "watch_modifications": true,
      "inspect_modified_file_contents": true,
      "scanners": ["php"]
    }
  ],
  "log_file": "/var/log/rustwatch/events.jsonl",
  "webhook_url": "https://example.com/webhook",
  "webhook_headers": {},
  "max_scan_bytes": 8388608
}
```

- `recursive` defaults to `true`.
- `match_extensions` are matched case-insensitively; a leading dot is ignored.
- `match_names` are matched case-insensitively against the file name.
- `scanners` is optional; when empty and either content-inspection option is enabled, default is `["php"]`.
- `inspect_modified_file_contents: true` requires `watch_modifications: true` (startup validation error otherwise).
- `webhook_url` and `webhook_headers` are optional; without a URL, alerts go to the JSONL log only.
- Extensions/names trigger immediate `filename_match` alerts on create/move-in; `watch_modifications` emits `file_modified` on close-after-write of existing files; content scanning runs after `IN_CLOSE_WRITE` for created/modified files and immediately for files moved into a watched directory.

## Event flow

1. inotify watches directories (`CREATE | MOVED_TO | CLOSE_WRITE`); recursive watch setup adds one watch per directory and dynamically watches new directories.
2. On file create/move-in: check filename via `PathMatcher`; emit `filename_match` event if matched.
3. If the rule has `inspect_new_file_contents: true`: scan the new/moved-in file once when complete (content, size cap, SHA-256, magic sniff, configured scanners).
4. On `CLOSE_WRITE` of an existing file when `watch_modifications: true`: emit `file_modified` for matched filenames; if `inspect_modified_file_contents: true`, scan content once.
5. On scanner findings: emit `content_match` event with finding reasons, size, SHA-256, and magic type.
6. Write every emitted event as one JSON line to the log; send the same JSON payload to the webhook worker if configured.
7. Ordinary image uploads with no filename match and no scanner findings produce no log line and no webhook.

## Coding standards

- **Do not over-engineer or complicate the codebase.** Prefer simple, direct Rust.
- **Clean, well-structured, minimal code.**
- **Every function, method, struct/enum, trait, and meaningful block gets a short comment** (a few words/phrases, on point — not paragraphs).
- Keep modules small and single-purpose.
- No dead code, no unused dependencies, no site-specific paths.
- Error messages should be clear and must not print webhook URLs or secrets.
- Run before committing:
  - `cargo fmt --check`
  - `cargo clippy --all-targets -- -D warnings`
  - `cargo test`
  - `cargo build --release`

## Unit tests

- Add unit tests for every new/changed behavior.
- Minimum coverage: config validation, path matching, scanner detection/false positives, magic sniffing, timestamp formatting, JSONL logger, webhook payload/event serialization.
- Keep tests offline and deterministic (use temporary directories; no real HTTP calls in unit tests).
- Add minimal or extensive tests as appropriate; never skip tests for a change.

## Repository layout

```text
src/main.rs          CLI entry point
src/config.rs        JSON config parse + validation
src/matcher.rs       filename/extension matcher
src/event.rs         event struct + UTC timestamp
src/logger.rs        JSONL log writer
src/webhook.rs       background webhook worker
src/watcher.rs       inotify watcher loop
src/scanner/mod.rs   Scanner trait, registry, context, findings
src/scanner/magic.rs magic-byte sniffing
src/scanner/php.rs   built-in PHP/polyglot scanner
docs/USAGE.md        runtime requirements, per-distro notes, usage and ops guide
docs/CONFIGURATION.md annotated config reference for all options
scripts/release.sh   release build and source+binary tarball packaging
tests/               watcher and webhook integration tests
```

## Releases

- Every release tarball must include the **complete source tree** (`Cargo.toml`, `Cargo.lock`, `src/`, `tests/`, `docs/`, `README.md`, `AGENTS.md`, `config.example.json`, `scripts/`) plus the compiled `rustwatch` binary, so it can be moved to a new machine and rebuilt.
- Keep `docs/CONFIGURATION.md` in sync with `src/config.rs` and `config.example.json`; it is the annotated reference for every config option (JSON itself cannot contain comments).
- Use `scripts/release.sh` to run `fmt`, `clippy`, tests, release build, and package `dist/rustwatch-v<version>-<target>.tar.gz` plus checksums.
- Increment `Cargo.toml` version for every new release; `rustwatch --version` must print `rustwatch <version>`.
- Keep release archives out of git (`dist/` is ignored).

## Safety

- No remote server changes from this repo. Build and test locally; deployment is a separate explicit step.
- Never log secrets or full webhook URLs.
- Keep the repo self-contained and reproducible with `cargo build --release`.
