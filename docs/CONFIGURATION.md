# rustwatch — Configuration Guide

`rustwatch` uses **one JSON file**. JSON does not support comments, so this page is the annotated reference; `config.example.json` is the clean copy you can edit and pass to `--config`.

Validate your file before running:

```bash
rustwatch --config /etc/rustwatch.json --check-config
```

Unknown fields are rejected so typos are caught immediately.

## Annotated example

```jsonc
{
  // One or more directories to watch.
  "watch": [
    {
      // Existing directory to watch (required).
      "path": "/path/to/uploads",

      // Watch subdirectories and newly created subdirectories (default: true).
      "recursive": true,

      // Case-insensitive filename extensions to alert on.
      // Leading dot is ignored; inner extensions catch x.php.jpg too.
      "match_extensions": ["php", "phtml", "phar", "inc", "py", "pyw", "sh", "bash", "js", "mjs", "cjs"],

      // Case-insensitive exact filenames to alert on.
      "match_names": [".user.ini", ".htaccess"],

      // Content scanning for newly created files (moved-in files also follow
      // enabled modification inspection; see the policy matrix below).
      // false = no content read on initial close of newly created files.
      // true  = read each newly created file once on initial close (up to
      //         max_scan_bytes) regardless of extension and run scanners.
      "inspect_new_file_contents": true,

      // Watch in-place modifications to existing files (close-after-write events).
      // false = modifications to existing files are ignored.
      // true  = modifications emit file_modified for matched filenames, and
      //         content scanning runs only if inspect_modified_file_contents is true.
      "watch_modifications": true,

      // Content scanning for MODIFIED existing files.
      // Requires watch_modifications: true (validated at startup).
      // false = no content reads on modification (filename alerts still work).
      // true  = read each modified file once (up to max_scan_bytes) and scan.
      "inspect_modified_file_contents": true,

      // Content scanners to run when content inspection is enabled.
      // Optional; defaults to ["php", "python", "shell"] when omitted or empty.
      // Add "elf" and/or "javascript" explicitly to opt in to those scanners.
      "scanners": ["php", "python", "shell", "elf", "javascript"]
    }
  ],

  // JSONL event log path (required). Parent directory is auto-created.
  "log_file": "/var/log/rustwatch/events.jsonl",

  // Enable/disable webhook delivery (default: true).
  // false = log-only even if webhook_url is configured.
  "webhook_enabled": true,

  // Optional generic webhook URL (HTTP or HTTPS). Omit for log-only mode.
  "webhook_url": "https://example.com/webhook",

  // Optional custom HTTP headers sent with webhook POST requests.
  "webhook_headers": {
    "Authorization": "Bearer your-token"
  },

  // Optional webhook payload format (default: "generic").
  // "generic" = raw event JSON; "discord" = Discord webhook content payload.
  "webhook_format": "generic",

  // Maximum bytes read for one content scan (default: 8388608 = 8 MB).
  "max_scan_bytes": 8388608
}
```

## How the three behavior options work

### `inspect_new_file_contents`

Controls **content inspection of newly created or moved-in files**:

> When a new file appears here, should I inspect its contents for hidden PHP, or only check its filename?

| Value | Behavior |
|---|---|
| `false` (default) | Filename/extension alerts only on new/moved-in files, and no content scan on the initial close of newly created files. `shell.php`, `x.php.jpg`, `.user.ini` trigger `filename_match`; `photo.jpg` containing hidden `<?php … ?>` is **not** inspected unless enabled modification inspection applies to moved-in files (see matrix below). |
| `true` | Each newly created file is read once on initial close, and moved-in files are scanned when the policy applies (up to `max_scan_bytes`) regardless of extension; SHA-256 is computed, magic type sniffed, and configured scanners run. Hidden PHP in `photo.jpg` is detected as `php:image_polyglot`. Normal images without findings produce no event. |

- Created files are scanned on their **initial close** (`IN_CLOSE_WRITE`); moved-in files are scanned immediately on `IN_MOVED_TO` when either new-file or enabled modification inspection is active (see the policy matrix below).
- Files larger than `max_scan_bytes` are skipped for content scanning (filename alerts still apply).
- This does not scan existing files at startup or on a schedule.

### `watch_modifications`

Controls **whether in-place edits/appends to existing files are noticed**:

| Value | Behavior |
|---|---|
| `false` (default) | Modification `CLOSE_WRITE` events for existing files are ignored. |
| `true` | When an existing file is closed after being written, if its filename matches `match_extensions`/`match_names` a `file_modified` event is emitted. If `inspect_modified_file_contents` is also true, the file content is scanned for PHP/polyglot evidence and `content_match` is emitted on findings. |

- Uses **`IN_CLOSE_WRITE` only** — not `IN_MODIFY` — to avoid event floods and repeated mid-write I/O.
- The initial close of a newly created file is treated as the new-file event, not a modification.
- A pre-existing file modified after rustwatch starts is caught.
- Editor “write temp + rename over target” operations generate `IN_MOVED_TO`; those are treated as moved-in files and scanned according to `inspect_new_file_contents` (or modified inspection if enabled).
- Deletions/metadata-only changes (`chmod`, `chown`) are not watched.
- Directory renames within a watched tree rebase mapped watch paths; pending initial-close state is keyed by directory descriptor and basename so queued file events survive in-tree parent renames, including rapid chained renames whose intermediate destination has already disappeared. Unverified paths are withheld and replayed only at the verified final path (no stale old-path alerts; the bounded deferred buffer emits `deferred_events_dropped` if overflow drops classification). Unresolved destinations are reconciled by registered device/inode within the same rule for a bounded 5-second grace interval, then retired as a gap (`watch_invalidated`) if still unresolved while the watcher stays active for other paths.
- Populated directories moved in are watched for future events only; existing children are not re-scanned.
- Configured roots are watched with `IN_MOVE_SELF` and checked before mappings are removed; if a configured root is moved or replaced, missing, or cannot be verified, rustwatch emits a root-specific `coverage_lost` event (`root_moved`, `root_lost`, or `root_lookup_failed`) and exits (non-zero) for supervised restart. Moved-out child subtrees are retired as a unit when their old path identity no longer matches, releasing kernel watches after the last rule leaves; stale events are ignored and a `coverage_lost` diagnostic is emitted. Shared descriptors keep other rules intact.
- Ancestor-directory replacement above a configured root is not separately monitored; keep upload/watch roots stable or restart rustwatch after deployment and verify coverage with a harmless marker.
- Coverage degradation emits `coverage_lost` events; see the runbook table in `docs/USAGE.md`.

### `inspect_modified_file_contents`

Controls **content scanning of modified existing files**:

| Value | Behavior |
|---|---|
| `false` (default) | Modifications produce `file_modified` for matched filenames only; no file content is read. Lowest I/O. |
| `true` | Requires `watch_modifications: true`. Each modified file matching the rule is read once (up to `max_scan_bytes`) and scanned; findings emit `content_match`. |

- Config validation rejects `inspect_modified_file_contents: true` when `watch_modifications` is false.
- For high-churn directories, prefer `watch_modifications: true` + `inspect_modified_file_contents: false` if you only need filename alerts, or keep `max_scan_bytes` small.
- No `IN_MODIFY`, `IN_OPEN`, or `IN_ACCESS` events are watched; disk reads happen only once per completed close-write when content inspection is explicitly enabled.

## All options

| Option | Type | Required | Default | Description |
|---|---|---|---|---|
| `watch` | array | Yes | — | Non-empty list of watch rules |
| `watch[].path` | string | Yes | — | Existing directory path |
| `watch[].recursive` | boolean | No | `true` | Watch subdirectories and add watches for new subdirectories |
| `watch[].match_extensions` | string[] | No | `[]` | Case-insensitive suffix-segment matches; leading dot ignored; stem skipped (so `php.jpg` is not matched, `avatar.php.jpg` is) |
| `watch[].match_names` | string[] | No | `[]` | Case-insensitive exact filename matches |
| `watch[].inspect_new_file_contents` | boolean | No | `false` | Content-scan newly created files at initial close and moved-in files per policy matrix, regardless of extension |
| `watch[].watch_modifications` | boolean | No | `false` | Emit events for in-place modifications of existing files |
| `watch[].inspect_modified_file_contents` | boolean | No | `false` | Content-scan modified existing files; requires `watch_modifications: true` |
| `watch[].scanners` | string[] | No | `["php", "python", "shell"]` when content scanning enabled | Content scanner names: `php`, `python`, `shell`, `elf`, `javascript` (ELF and JavaScript are opt-in); unknown names fail validation |
| `log_file` | string | Yes | — | Append-only JSONL log path |
| `webhook_enabled` | boolean | No | `true` | Enable/disable webhook delivery; `false` forces log-only mode |
| `webhook_url` | string | No | — | Generic HTTP(S) webhook URL for JSON POST alerts |
| `webhook_headers` | object | No | `{}` | Extra headers for webhook requests |
| `webhook_format` | string | No | `"generic"` | Webhook payload format: `generic` (raw event JSON) or `discord` (Discord webhook `content` payload) |
| `max_scan_bytes` | integer | No | `8388608` | Maximum file size eligible for content scanning |

## Example configurations

### New files + modifications with content scanning

```json
{
  "watch": [
    {
      "path": "/path/to/uploads",
      "recursive": true,
      "match_extensions": ["php", "phtml", "phar", "inc"],
      "match_names": [".user.ini", ".htaccess"],
      "inspect_new_file_contents": true,
      "watch_modifications": true,
      "inspect_modified_file_contents": true,
      "scanners": ["php", "python", "shell", "elf", "javascript"]
    }
  ],
  "log_file": "/var/log/rustwatch/events.jsonl",
  "webhook_url": "https://example.com/webhook",
  "max_scan_bytes": 8388608
}
```

### Filename-only mode (no content reads)

```json
{
  "watch": [
    {
      "path": "/path/to/assets",
      "recursive": true,
      "match_extensions": ["php", "phtml", "phar"],
      "match_names": [".htaccess"],
      "inspect_new_file_contents": false,
      "watch_modifications": true,
      "inspect_modified_file_contents": false
    }
  ],
  "log_file": "/var/log/rustwatch/events.jsonl"
}
```

### Two directories with different modes

```json
{
  "watch": [
    {
      "path": "/path/to/uploads",
      "recursive": true,
      "match_extensions": ["php", "phtml", "phar", "inc"],
      "match_names": [".user.ini", ".htaccess"],
      "inspect_new_file_contents": true,
      "watch_modifications": true,
      "inspect_modified_file_contents": true,
      "scanners": ["php", "python", "shell", "elf", "javascript"]
    },
    {
      "path": "/path/to/static-assets",
      "recursive": true,
      "match_extensions": ["php", "phtml", "phar", "inc"],
      "match_names": [".user.ini", ".htaccess"],
      "inspect_new_file_contents": false,
      "watch_modifications": false,
      "inspect_modified_file_contents": false
    }
  ],
  "log_file": "/var/log/rustwatch/events.jsonl",
  "webhook_url": "https://example.com/webhook"
}
```

## Content-match policy matrix

| `inspect_new_file_contents` | `watch_modifications` | `inspect_modified_file_contents` | Initial close of new file | Moved-in file | Later edit of existing file |
|---|---|---|---|---|---|
| Off | Off | Off | No | No | No |
| Off | On | Off | No | No | No |
| Off | On | On | No | **Yes** | Yes |
| On | Off | Off | Yes | Yes | No |
| On | On | Off | Yes | Yes | No |
| On | On | On | Yes | Yes | Yes |

- Moved-in files are scanned when either content-inspection policy is active (compatibility behavior pinned by tests).
- Editor replace via temp-file rename arrives as `MOVED_TO`; files created before rustwatch starts are only inspected on later edits when modification watching/inspection are enabled.
- Content scanning is heuristic, not proof of execution/compromise. Existing files are not scanned at startup.

## Built-in content scanners

All scanners run only when content inspection is enabled, read only files at most `max_scan_bytes`, and use static byte heuristics (no execution, no payload decoding, no external tools). Findings are prefixed with the scanner name, e.g. `php:php_open_tag`, `python:python_obfuscated`, `shell:dangerous_shell_token:dev_tcp`, `elf:binary_detected`, `javascript:code_detected`. The default scanner list stays `php`, `python`, and `shell`; `elf` and `javascript` are opt-in.

### `php`

- Standard `<?php` open tag (whitespace/EOF after tag), plausible `<?=` short echo code.
- PHAR/`__HALT_COMPILER` stub.
- Image magic + PHP evidence → `php:image_polyglot`.
- Dangerous PHP tokens: `eval`, `assert`, `base64_decode`, `gzinflate`, `gzuncompress`, `gzdecode`, `gzdeflate`, `str_rot13`, `strrev`, `hex2bin`, `convert_uu_decode`, `urldecode`, `rawurldecode`, `shell_exec`, `system`, `passthru`, `proc_open`, `popen`, `pcntl_exec`, `create_function`, `preg_replace`, `call_user_func`, `array_map`, `extract`, `parse_str`, `move_uploaded_file`, `file_put_contents`, `file_get_contents`, `curl_exec`, `fsockopen`, superglobal request variables.
- Obfuscation chains (`php:php_obfuscated`): decode/compression primitives paired with `eval`/`assert`/`create_function`/`preg_replace`/`call_user_func`, multi-layer decode+long base64/hex/`chr(` chains.

### `python`

- Python shebang markers (`#!/usr/bin/env python`, `#!/usr/bin/python`, etc.).
- Python code syntax: `import`/`from ... import`, `def`/`class`, control keywords (`elif`, `except`, `try:`, `finally:`, `return`, `yield`, `lambda`, `with`, `raise`), `if __name__ == "__main__"` guard.
- Dangerous APIs: `os.system`, `os.popen`, `os.exec*`, `os.dup2`, `os.fork`, `subprocess.*`, `socket.socket`, `pty.spawn`, `eval`, `exec`, `compile`, `base64.b64decode`/`b64decode`/`decodebytes`, `codecs.decode`, `zlib/gzip.decompress`, `bytes.fromhex`/`bytearray.fromhex`, `binascii.unhexlify`, `marshal.loads`, `pickle.loads`, `__import__`, `__builtins__`, `sys.modules`, `urllib.request`, `requests`, `http.client`, `ftplib`, `paramiko`.
- Obfuscation (`python:python_obfuscated`): decode/hex/`chr(`/marshal/pickle chains combined with `eval`/`exec`/`compile`/`__import__`, or decode with long base64 literals; hex escape sequences and `chr()` chains reported as dangerous tokens.
- Image magic + Python evidence → `python:image_polyglot`.

### `shell`

- Shell shebang markers (`#!/bin/sh`, `#!/bin/bash`, `#!/usr/bin/env bash`, `dash`, `zsh`, `ksh`, etc.).
- Shell syntax: `if [`/`[[`, loops, `case`/`esac`, `function`/`() {`, `export`/`local`/assignment, `set -`, `trap`, `source`, command substitution `$(...)`/backticks, redirections, pipelines.
- Strong patterns: `/dev/tcp/`, `/dev/udp/`, `bash -i`, `sh -i`, `nc -e`, `ncat -e`, `socat exec:`, `mkfifo`, `exec 5<>/dev/tcp/`, download-to-shell pipes (`curl`/`wget ... | sh`/`bash`), decode-to-shell pipes (`base64 -d`/`xxd -r ... | sh`), `$IFS` obfuscation.
- Dangerous tokens: `curl`, `wget`, `chmod +x`, `crontab`, `authorized_keys`, `rm -rf`, `/etc/passwd`, `/etc/shadow`, `nohup`, `setsid`, `python -c`, `perl -e`, `ssh -R`, etc.
- Obfuscation (`shell:shell_obfuscated`): base64/xxd decode pipes, `$IFS`, `printf` hex escapes + pipe, `eval` with command substitution.
- Image magic + shell evidence → `shell:image_polyglot`.

### `elf`

- Optional opt-in scanner: files beginning with the ELF signature `7F 45 4C 46` emit one `elf:binary_detected` finding through the normal `content_match` event, with `magic: "elf"`. If a file also matches another signature (for example an overlapping `ftypheic` brand), an ELF finding still reports `magic: "elf"`; other events keep the shared classifier behavior.
- Detection depends only on the inspected bytes, not filename, extension, architecture/class byte, or execute permission; it applies to executables, shared libraries, extensionless files, and ELF-prefixed content inside other names.
- Signature match only: ELF object files, core dumps, or truncated headers can also match; it does not establish malicious intent or successful execution. File size limits and content-scan policy switches apply normally.

### `javascript`

- Optional opt-in scanner: detects JavaScript code and likely obfuscation in inspected bytes regardless of filename or extension.
- Reasons (each once, in this order):
  - `javascript:code_detected` — ordinary or minified JavaScript evidence such as distinctive calls (`console.log`, `document.querySelector`, `window.addEventListener` and similar), `const`/`let`/`var` declarations with values, arrow/named/IIFE functions, module syntax (`import`/`export`/`module.exports`/Node shebang), or inline HTML/SVG `<script>` bodies and event attributes. Comments, quoted prose, JSON values, and data-only script blocks are ignored.
  - `javascript:obfuscated` — likely obfuscation: `eval`/`Function` with a direct nested decoder (`atob`, `String.fromCharCode`, `decodeURIComponent`, `unescape`), escaped strings with at least four `\xNN`/`\uNNNN` escapes under `eval`/`Function` with separate JS evidence, or repeated `_0x` hex identifiers with a string-array declaration and indexed reads. Obfuscation heuristics stay within local windows and do not establish malicious intent.
  - `javascript:image_polyglot` — JavaScript code found inside a recognized raster image signature.
- Detection is static and bounded; it never executes or decodes JavaScript. Normal third-party bundles may produce `code_detected` alerts; start with upload directories and review expected noise before enabling on broad static-asset trees.

### Magic types

`magic` is one of the known signatures (`jpeg`, `png`, `gif`, `webp`, `bmp`, `tiff`, `heic`, `pdf`, `elf`, `zip`), `php` when PHP markers are present, `text` for printable text, otherwise `unknown`. HEIC/HEIF requires a valid `ftyp` image brand (`heic`, `heix`, `hevc`, `hevx`, `heim`, `heis`, `hevm`, `hevs`, `mif1`, `msf1`); generic `isom` containers stay `unknown`.

Heuristics can produce false positives/negatives; tune on your data and keep defense-in-depth. Weak shell evidence is counted only from coherent printable ASCII lines with related shell context (JS loops, methods and minified assignments are excluded); Python import/control parsing avoids prose/JavaScript false positives, and weak Python obfuscation requires bounded builtin calls plus related decode/chain evidence; binary content is never skipped.

### Performance notes

- Content scanners run once per completed new/moved-in/modified file only when enabled; no startup or periodic full scans.
- Input reads are bounded by `max_scan_bytes` (plus one sentinel byte); Python and shell scanners each allocate a lowercase ASCII scratch copy of the bounded input sequentially, and the JavaScript scanner allocates a bounded mask buffer, so peak memory includes the input plus scratch space. Matching passes are linear/bounded; binary files are scanned as printable fragments; no external processes or decoders are invoked.
- Modified-file scanning is opt-in (`watch_modifications: true` + `inspect_modified_file_contents: true`); for high-churn directories keep `inspect_modified_file_contents: false` for filename-only alerts or lower `max_scan_bytes`.

## Events generated

- `filename_match` — a created/moved-in filename matched `match_extensions` or `match_names`.
- `file_modified` — an existing file was modified (close-after-write) and its filename matched `match_extensions`/`match_names` (requires `watch_modifications: true`).
- `content_match` — a scanner found PHP/Python/shell/polyglot evidence, an optional ELF finding (`elf:binary_detected`, `magic: "elf"`), or optional JavaScript code/obfuscation findings (`javascript:code_detected`, `javascript:obfuscated`, `javascript:image_polyglot`) during content inspection of a new, moved-in, or modified file.
- `coverage_lost` — watch coverage degraded (`inotify_queue_overflow`, `watch_invalidated`, `directory_unreadable`, `directory_entry_unreadable`, `directory_watch_failed`, `root_moved`, `root_lost`, `root_lookup_failed`, `pending_entries_expired`, `pending_limit_reached`, `pending_limit_recovered:<count>`, `deferred_events_dropped`). Global events (`inotify_queue_overflow`, `pending_entries_expired`, `deferred_events_dropped`, recovery) use an empty `path`; root/subtree events carry the affected path. Loss of a configured watch root (or a root lookup failure) terminates with an error so a supervisor can restart it; the pending expiry summary is emitted once per nonempty sweep even when no entry is inserted.
- When a path contains non-UTF-8 bytes, events also include `path_bytes_hex` with the raw Unix path bytes (ordinary UTF-8 paths omit the field).

All events are written to `log_file` and optionally posted to `webhook_url` (if enabled and set). With `webhook_format: "generic"` (default), the POST body is the event JSON shown above. With `webhook_format: "discord"`, the body is `{"content": "...", "allowed_mentions": {"parse": []}}` with a human-readable summary truncated to Discord's 2000-character content limit. Logging flushes the user-space buffer, not `fsync`; recent lines may be lost on OS crash/power loss. Webhook delivery is best effort: the queue holds 256 events, overflow drops webhook copies with a rate-limited warning while JSONL logging continues; a later successful enqueue summarizes dropped copies, and disconnects use a separate warning timer.
