# rustwatch — Agent Baseline

Read this file before changing the project. It is the project baseline and overrides assumptions.

## Project

`rustwatch` is a lightweight Linux file/directory watcher written in Rust.

Deliverable: **one binary + one JSON config file**. No web UI, no database, no daemon runtime dependencies, no external commands or third-party scanning tools.

## Hard requirements

- **Generic watcher**: never hardcode server paths, domains, site names, or deployment locations in source or defaults. All watched paths and settings come from the JSON config.
- **Single binary + single JSON config**.
- **Linux inotify** via the `inotify` crate (no Tokio, no polling loop, no full-directory rescans).
- **Webhook-only alerting**: generic HTTP(S) JSON POST via `webhook_url`; `webhook_enabled` (default `true`) can disable delivery while keeping the URL configured. Optional `webhook_format` defaults to `generic`; `discord` wraps events in Discord's `content` payload format. No Telegram/Slack/email integrations.
- **JSONL event log** alongside webhook alerts.
- **No external tools**: no YARA, no ClamAV, no libmagic, no shell scripts, no dynamic plugin loading.
- **Minimal dependencies**: `inotify`, `serde`, `serde_json`, `sha2`, `ureq` (rustls TLS), `url` (endpoint validation), `libc` (`O_NOFOLLOW`/`O_NONBLOCK` flags). Do not add unnecessary crates.
- **Extensible scanners**: the watcher core emits events, the path matcher checks names/extensions, and content scanners implement the `Scanner` trait and are selected by name from config. Adding a future scanner must only require adding a module, registering it, and enabling it in config.
- **Per-watch scan switches**:
  - `inspect_new_file_contents: false` → no content read on the initial close of newly created files; moved-in files still follow enabled modification inspection (see policy matrix in `docs/CONFIGURATION.md`).
  - `inspect_new_file_contents: true` → after a newly created file completes initial close (and for moved-in files when the policy applies), scan it once regardless of extension (up to `max_scan_bytes`).
  - `watch_modifications: false` → in-place modifications to existing files are ignored.
  - `watch_modifications: true` → close-after-write modifications of existing files emit `file_modified` for matched filenames; content scanning runs only when `inspect_modified_file_contents: true`.
  - `inspect_modified_file_contents: false` → modification events do not read file contents.
  - `inspect_modified_file_contents: true` → requires `watch_modifications: true`; modified files are scanned once on close-write (up to `max_scan_bytes`).
- **No `IN_MODIFY`/`IN_OPEN`/`IN_ACCESS` watches**: only `CREATE | MOVED_TO | CLOSE_WRITE | MOVE_SELF` (MOVE_SELF for root/subtree self-move detection) to avoid IOPS spikes; no startup/full scans; content reads only for enabled inspections after close.
- **Webhook formats**: generic event JSON default and opt-in Discord content format; bounded 256 queue, 5s timeout, no retries.
- **Bounded/resilient runtime**: content reads open once with `O_NOFOLLOW|O_NONBLOCK`, verify canonical root containment, check regular-file metadata, and read at most `max_scan_bytes + 1`; pending new-file state is keyed by directory descriptor and basename, capped/TTL-pruned with minute-bounded sweeps, existing-key handling, independent expiry summaries (`pending_entries_expired` once per nonempty sweep), and rejection/recovery summaries; unresolved file events are withheld until destination identity verifies and bounded (`deferred_events_dropped` on overflow); vanished intermediate directory destinations keep affected targets unresolved for a bounded 5-second grace interval while polls wake for deadlines; webhook queue is bounded (`sync_channel` + `try_send`) with full-queue recovery summaries and separate disconnect warnings; JSON parse errors report line/column/class only (no raw values); URL and headers validated at startup without echoing secrets.
- **Coverage reporting**: directory renames rebase mapped watch paths; pending initial-close identity uses descriptor + basename and queued file events replay only after destination identity validation (no stale old-path alerts); rapid chained renames reconcile subsequent destinations by registered device/inode within the same rule and retire unresolved targets with a gap diagnostic after the grace interval; configured roots classify identity before removing mappings and exit with root-specific `coverage_lost` (`root_moved`, `root_lost`, or `root_lookup_failed`) on loss; moved-out child subtrees are retired as a unit via inode identity checks and kernel watches are removed after the last rule leaves (shared descriptors preserve other rules); unreadable dirs/entries/overflow emit `coverage_lost`. Populated incoming directories only generate future events (no subtree scan). Ancestor replacement above a root requires deployment restart verification.
- **Built-in scanners**: `php`, `python`, `shell`, and optional opt-in `elf` and `javascript` (default list when `scanners` is empty: `["php", "python", "shell"]`). All scan content regardless of file extension.
  - `php`: `<?php` followed by whitespace/EOF, plausible `<?=` short echo code (reject random binary `<?=` noise), PHAR/`__HALT_COMPILER` stub, PHP embedded in images (image magic + PHP evidence), dangerous PHP tokens/obfuscation chains (base64/gzinflate/rot13/hex/eval etc.).
  - `python`: Python shebangs, import/def/class/control syntax, Python-specific dangerous APIs (`os.system`, `subprocess.*`, `socket.socket`, `pty.spawn`, `pickle.loads`, `__import__`, etc.), and obfuscation chains (`base64.b64decode`/`bytes.fromhex`/`codecs.decode`/`marshal`/`chr(`/hex escapes combined with `eval`/`exec`/`compile`), plus image-polyglot evidence.
  - `shell`: shell shebangs, shell control syntax, reverse-shell/download/decode pipelines (`/dev/tcp/`, `bash -i`, `nc -e`, `curl|sh`, `base64 -d|sh`, `socat exec:`, `mkfifo`, etc.), command/obfuscation indicators (`$IFS`, `printf` hex + pipe, `eval` substitution), plus image-polyglot evidence.
  - `elf` (opt-in only): files starting with `7F 45 4C 46` emit one `elf:binary_detected` finding with `magic: "elf"` regardless of filename, extension, class byte, or execute permission; an ELF finding selects `elf` magic even when another signature overlaps, while the shared classifier stays unchanged for non-ELF events; signature match only, not proof of intent or execution.
  - `javascript` (opt-in only): static bounded heuristics detect ordinary/minified JS (`javascript:code_detected`: distinctive calls, declarations with values, functions/arrows/IIFE, modules/Node shebang, inline HTML/SVG scripts and event attributes), likely obfuscation (`javascript:obfuscated`: eval/Function with nested decoders or escaped strings, repeated `_0x` hex identifiers with string arrays and indexed reads), and raster image polyglots (`javascript:image_polyglot`). Strings/comments/prose/JSON/data script blocks are ignored; normal bundles can trigger code alerts; never executes/decodes JS.
  - All static byte heuristics only — never execute or decode payloads; bounded by `max_scan_bytes`; no external rules/tools.
- **Magic sniffing**: known image/file signatures (HEIC/HEIF only for valid `ftyp` image brands, not generic `isom`); fallback `"php"` when PHP markers are present, `"text"` for printable text, else `"unknown"`.
- **No short-tag `<?` scanning in v0.5.4** (`short_open_tag` is off on the server; `<?=` is always detected). Keep the trait extensible for future options.
- **No auto-quarantine/delete** in v0.5.4. Log + webhook only.
- **Config validation**: fail at startup on invalid JSON, unknown fields, unknown scanner names, missing directories, empty watch list, invalid `max_scan_bytes`, invalid webhook URL, or unknown `webhook_format`.

## Config schema (v0.5.4)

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

- `recursive` defaults to `true`.
- `match_extensions` are matched case-insensitively against suffix segments (leading dot ignored); the leading stem is skipped so `php.jpg` is not an extension match while `avatar.php.jpg` is.
- `match_names` are matched case-insensitively against the file name.
- `scanners` is optional; when empty and either content-inspection option is enabled, default is `["php", "python", "shell"]`; `elf` and `javascript` must be selected explicitly. Unknown names fail validation. Scanner evidence is heuristic; shell weak evidence only comes from coherent printable ASCII lines with related shell-specific syntax (JS `export`/functions/loops/minified assignments excluded; ambiguous method-shaped functions require related shell commands); Python weak imports require validated Python import grammar (Node/JS imports rejected), and weak obfuscation requires bounded Python builtin calls plus related chain evidence; mixed-language image findings keep scanner-qualified `image_polyglot` labels.
- `webhook_enabled` defaults to `true`; set `false` to disable webhook delivery even if `webhook_url` is set (log-only).
- `inspect_modified_file_contents: true` requires `watch_modifications: true` (startup validation error otherwise).
- `webhook_url` (valid HTTP(S) URL with host), `webhook_headers` (valid HTTP token names/visible values), and `webhook_format` (`generic` or `discord`) are validated at startup; without a URL or with `webhook_enabled: false`, alerts go to the JSONL log only. Generic format sends raw event JSON; Discord format sends `content` bounded to 2000 characters with mentions disabled. Webhook delivery is best effort; a full 256-slot queue drops webhook copies with a rate-limited warning while JSONL logging continues.
- Extensions/names trigger immediate `filename_match` alerts on create/move-in; `watch_modifications` emits `file_modified` on close-after-write of existing files; content scanning runs after `IN_CLOSE_WRITE` for created/modified files and immediately for files moved into a watched directory.

## Event flow

1. inotify watches directories (`CREATE | MOVED_TO | CLOSE_WRITE | MOVE_SELF`); recursive watch setup adds one watch per directory and dynamically watches new directories.
2. On file create/move-in: check filename via `PathMatcher`; emit `filename_match` event if matched.
3. If the rule has `inspect_new_file_contents: true`: scan the new file once at initial close and moved-in files per the policy matrix (content, size cap, SHA-256, magic sniff, configured scanners).
4. On `CLOSE_WRITE` of an existing file when `watch_modifications: true`: emit `file_modified` for matched filenames; if `inspect_modified_file_contents: true`, scan content once.
5. On scanner findings: emit `content_match` event with finding reasons, size, SHA-256, and magic type (`php` for PHP, image types for polyglot images, `text` for plain Python/shell scripts). Non-UTF-8 paths include optional `path_bytes_hex`; all watcher events use the same path-aware constructor.
6. Write every emitted event as one JSON line to the log; send the event to the webhook worker if configured (generic event JSON or Discord content format per `webhook_format`).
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
src/scanner/magic.rs magic-byte sniffing + text/php fallback
src/scanner/elf.rs   optional opt-in ELF signature scanner
src/scanner/javascript.rs optional opt-in JavaScript code/obfuscation scanner
src/scanner/php.rs   built-in PHP/polyglot scanner
src/scanner/python.rs built-in Python/polyglot scanner
src/scanner/shell.rs built-in shell/polyglot scanner
src/scanner/util.rs  shared byte-scan helpers
docs/GUIDE.md        description, usage, build-from-scratch and verification guide
docs/USAGE.md        runtime requirements, per-distro notes, usage and ops guide
docs/CONFIGURATION.md annotated config reference for all options
scripts/release.sh   release build and source+binary tarball packaging
tests/               watcher and webhook integration tests
```

## Releases

- Every release tarball must include the **complete source tree** (`Cargo.toml`, `Cargo.lock`, `src/`, `tests/`, `docs/`, `README.md`, `AGENTS.md`, `config.example.json`, `scripts/`) plus the compiled `rustwatch` binary, so it can be moved to a new machine and rebuilt.
- Keep `docs/CONFIGURATION.md` in sync with `src/config.rs` and `config.example.json`; it is the annotated reference for every config option (JSON itself cannot contain comments). Document heuristic limitations and the content-scan policy matrix.
- Use `scripts/release.sh` to run locked `fmt`/`clippy`/tests/release build and package `dist/rustwatch-v<version>-<target>.tar.gz` (including `RUST_TOOLCHAIN.txt`) plus checksums; verify a clean build from the unpacked artifact when practical.
- Increment `Cargo.toml` version for every new release; `rustwatch --version` must print `rustwatch <version>`.
- Keep release archives out of git (`dist/` is ignored).

## Safety

- No remote server changes from this repo. Build and test locally; deployment is a separate explicit step.
- Never log secrets or full webhook URLs.
- Keep the repo self-contained and reproducible with `cargo build --release`.
