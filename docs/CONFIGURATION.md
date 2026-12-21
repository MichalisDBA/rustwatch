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
      "match_extensions": ["php", "phtml", "phar", "inc", "py", "pyw", "sh", "bash"],

      // Case-insensitive exact filenames to alert on.
      "match_names": [".user.ini", ".htaccess"],

      // Content scanning for NEW and MOVED-IN files.
      // false = no content reads for new/moved files.
      // true  = read each newly created/moved-in file once (up to max_scan_bytes)
      //         regardless of extension and run the configured scanners.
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
      "scanners": ["php", "python", "shell"]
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
| `false` (default) | Filename/extension alerts only for new/moved-in files. `shell.php`, `x.php.jpg`, `.user.ini` trigger `filename_match`, but `photo.jpg` containing hidden `<?php … ?>` is **not** inspected. |
| `true` | On every newly created or moved-in file, read it once (up to `max_scan_bytes`) regardless of extension, compute SHA-256, sniff magic type, and run configured scanners. Hidden PHP in `photo.jpg` is detected as `php:image_polyglot`. Normal images without findings produce no event. |

- Created files are scanned on their **initial close** (`IN_CLOSE_WRITE`); moved-in files are scanned immediately on `IN_MOVED_TO`.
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
- Deletions/metadata-only changes (`chmod`, `chown`) are not watched in v0.4.0.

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
| `watch[].match_extensions` | string[] | No | `[]` | Case-insensitive extension matches; leading dot ignored; catches double extensions (`x.php.jpg`) |
| `watch[].match_names` | string[] | No | `[]` | Case-insensitive exact filename matches |
| `watch[].inspect_new_file_contents` | boolean | No | `false` | Content-scan newly created/moved-in files regardless of extension |
| `watch[].watch_modifications` | boolean | No | `false` | Emit events for in-place modifications of existing files |
| `watch[].inspect_modified_file_contents` | boolean | No | `false` | Content-scan modified existing files; requires `watch_modifications: true` |
| `watch[].scanners` | string[] | No | `["php", "python", "shell"]` when content scanning enabled | Content scanner names: `php`, `python`, `shell`; unknown names fail validation |
| `log_file` | string | Yes | — | Append-only JSONL log path |
| `webhook_enabled` | boolean | No | `true` | Enable/disable webhook delivery; `false` forces log-only mode |
| `webhook_url` | string | No | — | Generic HTTP(S) webhook URL for JSON POST alerts |
| `webhook_headers` | object | No | `{}` | Extra headers for webhook requests |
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
      "scanners": ["php", "python", "shell"]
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
      "scanners": ["php", "python", "shell"]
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

## Built-in content scanners

All scanners run only when content inspection is enabled, read only files at most `max_scan_bytes`, and use static byte heuristics (no execution, no payload decoding, no external tools). Findings are prefixed with the scanner name, e.g. `php:php_open_tag`, `python:python_obfuscated`, `shell:dangerous_shell_token:dev_tcp`.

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

### Magic types

`magic` is one of the known signatures (`jpeg`, `png`, `gif`, `webp`, `bmp`, `tiff`, `heic`, `pdf`, `elf`, `zip`), `php` when PHP markers are present, `text` for printable text, otherwise `unknown`.

### Performance notes

- Content scanners run once per completed new/moved-in/modified file only when enabled; no startup or periodic full scans.
- Scanners work on a single bounded in-memory buffer (`max_scan_bytes`) and lowercase/matching passes are linear; no external processes or decoders are invoked.
- Modified-file scanning is opt-in (`watch_modifications: true` + `inspect_modified_file_contents: true`); for high-churn directories keep `inspect_modified_file_contents: false` for filename-only alerts or lower `max_scan_bytes`.

## Events generated

- `filename_match` — a created/moved-in filename matched `match_extensions` or `match_names`.
- `file_modified` — an existing file was modified (close-after-write) and its filename matched `match_extensions`/`match_names` (requires `watch_modifications: true`).
- `content_match` — a scanner found PHP/polyglot evidence during content inspection of a new, moved-in, or modified file.

All events are written to `log_file` and posted to `webhook_url` (if set).
