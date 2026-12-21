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
      "match_extensions": ["php", "phtml", "phar", "inc"],

      // Case-insensitive exact filenames to alert on.
      "match_names": [".user.ini", ".htaccess"],

      // false = filename/extension checks only (no file contents read).
      // true  = also read each newly created/moved-in file once and scan
      //         its contents for hidden PHP/polyglot payloads.
      "inspect_new_file_contents": true,

      // Content scanners to run when inspect_new_file_contents is true.
      // Optional; defaults to ["php"] when omitted or empty.
      "scanners": ["php"]
    }
  ],

  // JSONL event log path (required). Parent directory is auto-created.
  "log_file": "/var/log/rustwatch/events.jsonl",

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

## `inspect_new_file_contents` in plain English

`inspect_new_file_contents` answers one question for each watched directory:

> **When a new file appears here, should I inspect its contents for hidden PHP, or only check its filename?**

| Value | Behavior |
|---|---|
| `false` (default) | Only filename/extension checks. `shell.php`, `x.php.jpg`, `.user.ini` trigger alerts. A normal-named image such as `photo.jpg` containing hidden `<?php … ?>` is **not** detected because its contents are never read. |
| `true` | On every newly created or moved-in file, after it finishes writing (or immediately on move-in), read the file once (up to `max_scan_bytes`) regardless of extension, compute SHA-256, and run the configured scanners. Hidden PHP inside `photo.jpg` is detected as `php:image_polyglot`. Normal images without findings produce no log line or webhook. |

Notes:
- Applies only to **new files created/moved in after startup**; it is not a startup scan or periodic scan of existing files.
- `max_scan_bytes` limits content reading; larger files are skipped with a stderr warning (filename matching still applies).
- If `inspect_new_file_contents` is `false`, `scanners` is unused.
- If `inspect_new_file_contents` is `true` and `scanners` is omitted/empty, the default is `["php"]`.

## All options

| Option | Type | Required | Default | Description |
|---|---|---|---|---|
| `watch` | array | Yes | — | Non-empty list of watch rules |
| `watch[].path` | string | Yes | — | Existing directory path |
| `watch[].recursive` | boolean | No | `true` | Watch subdirectories and add watches for newly created subdirectories |
| `watch[].match_extensions` | string[] | No | `[]` | Case-insensitive extension matches; leading dot ignored; catches double extensions (`x.php.jpg`) |
| `watch[].match_names` | string[] | No | `[]` | Case-insensitive exact filename matches |
| `watch[].inspect_new_file_contents` | boolean | No | `false` | Read and content-scan newly created/moved-in files regardless of extension |
| `watch[].scanners` | string[] | No | `["php"]` when scanning | Content scanner names; currently `php` |
| `log_file` | string | Yes | — | Append-only JSONL log path |
| `webhook_url` | string | No | — | Generic HTTP(S) webhook URL for JSON POST alerts |
| `webhook_headers` | object | No | `{}` | Extra headers for webhook requests |
| `max_scan_bytes` | integer | No | `8388608` | Maximum file size eligible for content scanning |

## Example configurations

### Upload directory with content scanning

```json
{
  "watch": [
    {
      "path": "/path/to/uploads",
      "recursive": true,
      "match_extensions": ["php", "phtml", "phar", "inc"],
      "match_names": [".user.ini", ".htaccess"],
      "inspect_new_file_contents": true,
      "scanners": ["php"]
    }
  ],
  "log_file": "/var/log/rustwatch/events.jsonl",
  "webhook_url": "https://example.com/webhook",
  "max_scan_bytes": 8388608
}
```

### Filename-only mode

```json
{
  "watch": [
    {
      "path": "/path/to/assets",
      "recursive": true,
      "match_extensions": ["php", "phtml", "phar"],
      "match_names": [".htaccess"],
      "inspect_new_file_contents": false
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
      "scanners": ["php"]
    },
    {
      "path": "/path/to/static-assets",
      "recursive": true,
      "match_extensions": ["php", "phtml", "phar", "inc"],
      "match_names": [".user.ini", ".htaccess"],
      "inspect_new_file_contents": false
    }
  ],
  "log_file": "/var/log/rustwatch/events.jsonl",
  "webhook_url": "https://example.com/webhook"
}
```

## Events generated

- `filename_match` — created/moved-in filename matched `match_extensions` or `match_names`.
- `content_match` — `inspect_new_file_contents` was enabled and the scanner detected PHP evidence inside the new file (even with an image extension).

Both event types are written to `log_file` and posted to `webhook_url` (if set).
