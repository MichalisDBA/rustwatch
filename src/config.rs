//! JSON configuration schema and validation.

use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::scanner;

// Default maximum bytes read for a single content scan.
fn default_max_scan_bytes() -> u64 {
    8 * 1024 * 1024
}

// Recursive watching is enabled by default.
fn default_true() -> bool {
    true
}

// Default webhook payload format stays the generic event JSON.
fn default_webhook_format() -> String {
    "generic".to_string()
}

// Supported webhook payload formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebhookFormat {
    Generic,
    Discord,
}

impl WebhookFormat {
    // Parse the configured webhook_format value.
    pub fn parse(value: &str) -> Option<Self> {
        // Match exact lowercase format names from config.
        match value {
            "generic" => Some(Self::Generic),
            "discord" => Some(Self::Discord),
            _ => None,
        }
    }
}

// Top-level rustwatch configuration.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub watch: Vec<WatchRule>,
    pub log_file: PathBuf,
    #[serde(default = "default_true")]
    pub webhook_enabled: bool,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub webhook_headers: HashMap<String, String>,
    #[serde(default = "default_webhook_format")]
    pub webhook_format: String,
    #[serde(default = "default_max_scan_bytes")]
    pub max_scan_bytes: u64,
}

// Per-directory watch rule.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchRule {
    pub path: PathBuf,
    #[serde(default = "default_true")]
    pub recursive: bool,
    #[serde(default)]
    pub match_extensions: Vec<String>,
    #[serde(default)]
    pub match_names: Vec<String>,
    #[serde(default)]
    pub inspect_new_file_contents: bool,
    #[serde(default)]
    pub watch_modifications: bool,
    #[serde(default)]
    pub inspect_modified_file_contents: bool,
    #[serde(default)]
    pub scanners: Vec<String>,
}

impl std::fmt::Debug for Config {
    // Redacted debug output avoids printing webhook URLs/headers/secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("watch_count", &self.watch.len())
            .field("log_file", &self.log_file)
            .field("webhook_enabled", &self.webhook_enabled)
            .field(
                "webhook_url",
                &self.webhook_url.as_ref().map(|_| "<redacted>"),
            )
            .field("webhook_headers", &self.webhook_headers.len())
            .field("webhook_format", &self.webhook_format)
            .field("max_scan_bytes", &self.max_scan_bytes)
            .finish()
    }
}

impl Config {
    // Read, parse, and validate a configuration file.
    pub fn from_path(path: &Path) -> Result<Self, String> {
        // Read config text from disk.
        let raw = fs::read_to_string(path)
            .map_err(|err| format!("cannot read config {}: {err}", path.display()))?;
        Self::from_json(&raw)
    }

    // Parse JSON text and run validation.
    pub fn from_json(raw: &str) -> Result<Self, String> {
        // Deserialize into typed config with safe, non-echoing error details.
        let config: Self = serde_json::from_str(raw).map_err(|err| {
            format!(
                "invalid config JSON at line {}, column {} ({:?})",
                err.line(),
                err.column(),
                err.classify()
            )
        })?;
        // Enforce semantic constraints before use.
        config.validate()?;
        Ok(config)
    }

    // Return the webhook URL only when webhook delivery is enabled.
    pub fn active_webhook_url(&self) -> Option<String> {
        // Disabled switch suppresses delivery even when a URL is configured.
        if self.webhook_enabled {
            self.webhook_url.clone()
        } else {
            None
        }
    }

    // Resolve the validated webhook payload format.
    pub fn webhook_format_kind(&self) -> WebhookFormat {
        // Validation guarantees a known value; fall back defensively to generic.
        WebhookFormat::parse(&self.webhook_format).unwrap_or(WebhookFormat::Generic)
    }

    // Validate all configured paths, scanners, and settings.
    pub fn validate(&self) -> Result<(), String> {
        // At least one watch root is required.
        if self.watch.is_empty() {
            return Err("watch must contain at least one entry".to_string());
        }
        // Log file path must be specified.
        if self.log_file.as_os_str().is_empty() {
            return Err("log_file must not be empty".to_string());
        }
        // Scan limit must be positive to avoid reading nothing.
        if self.max_scan_bytes == 0 {
            return Err("max_scan_bytes must be greater than 0".to_string());
        }
        // Webhook payload format must be a known format name.
        if WebhookFormat::parse(&self.webhook_format).is_none() {
            return Err("unknown webhook_format (expected: generic, discord)".to_string());
        }
        // Webhook URL, if present, must be a complete HTTP(S) URL with a host.
        if let Some(url_string) = &self.webhook_url {
            let parsed =
                url::Url::parse(url_string).map_err(|_| "invalid webhook_url".to_string())?;
            if !matches!(parsed.scheme(), "http" | "https")
                || parsed.host_str().map(str::is_empty).unwrap_or(true)
            {
                return Err(
                    "webhook_url must be a valid http:// or https:// URL with a host".to_string(),
                );
            }
        }
        // Webhook header names/values must be valid HTTP tokens without newlines.
        for (name, value) in &self.webhook_headers {
            if !valid_header_name(name) {
                return Err("invalid webhook_headers name".to_string());
            }
            if !valid_header_value(value) {
                return Err("invalid webhook_headers value".to_string());
            }
        }
        // Reject limits that cannot be incremented for the bounded read sentinel.
        if self.max_scan_bytes.checked_add(1).is_none() {
            return Err("max_scan_bytes is too large".to_string());
        }
        // Validate each watch rule independently.
        for rule in &self.watch {
            // Watch target must exist and be a directory.
            if !rule.path.is_dir() {
                return Err(format!(
                    "watch path is not a directory: {}",
                    rule.path.display()
                ));
            }
            // Reject blank extension and name filters early.
            if rule
                .match_extensions
                .iter()
                .any(|ext| ext.trim().trim_start_matches('.').is_empty())
            {
                return Err(format!(
                    "empty extension in match_extensions for {}",
                    rule.path.display()
                ));
            }
            if rule.match_names.iter().any(|name| name.trim().is_empty()) {
                return Err(format!(
                    "empty name in match_names for {}",
                    rule.path.display()
                ));
            }
            // Modified-file content scanning only makes sense when modifications are watched.
            if rule.inspect_modified_file_contents && !rule.watch_modifications {
                return Err(format!(
                    "inspect_modified_file_contents requires watch_modifications: true for {}",
                    rule.path.display()
                ));
            }
            // Every explicitly requested scanner must be registered.
            for name in &rule.scanners {
                if !scanner::is_known(name) {
                    return Err(format!(
                        "unknown scanner '{name}' (available: {})",
                        scanner::list_scanners().join(", ")
                    ));
                }
            }
        }
        Ok(())
    }
}

// Validate an HTTP header name token.
fn valid_header_name(name: &str) -> bool {
    // Name must be a non-empty RFC token.
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

// Validate an HTTP header value without control/newline bytes.
fn valid_header_value(value: &str) -> bool {
    // Values may contain visible ASCII, space, or tab; no CR/LF/NUL.
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

impl WatchRule {
    // Resolve scanner names for this rule, defaulting to all built-in scanners when unspecified.
    pub fn effective_scanners(&self) -> Vec<String> {
        // Return empty when no content scanning is enabled.
        let scan_new = self.inspect_new_file_contents;
        let scan_modified = self.watch_modifications && self.inspect_modified_file_contents;
        if !scan_new && !scan_modified {
            return Vec::new();
        }
        // Use configured list, or the default built-in scanners.
        if self.scanners.is_empty() {
            scanner::default_scanner_names()
        } else {
            self.scanners.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    // Create a unique temporary directory for config tests.
    fn temp_dir(name: &str) -> PathBuf {
        // Combine process id, timestamp, and label for uniqueness.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rustwatch-config-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    // Build minimal valid JSON with one watched directory.
    fn minimal_json(dir: &Path, extra: &str) -> String {
        format!(
            r#"{{
                "watch": [{{
                    "path": "{}",
                    "match_extensions": ["php"]
                    {extra}
                }}],
                "log_file": "/tmp/rustwatch-test.jsonl"
            }}"#,
            dir.display()
        )
    }

    #[test]
    fn parses_minimal_config_and_defaults() {
        // Minimal config should parse with recursive=true and default scan limit.
        let dir = temp_dir("minimal");
        let cfg = Config::from_json(&minimal_json(&dir, "")).expect("valid config");
        assert_eq!(cfg.watch.len(), 1);
        assert!(cfg.watch[0].recursive);
        assert!(!cfg.watch[0].inspect_new_file_contents);
        assert!(!cfg.watch[0].watch_modifications);
        assert!(!cfg.watch[0].inspect_modified_file_contents);
        assert!(cfg.webhook_enabled);
        assert!(cfg.active_webhook_url().is_none());
        assert_eq!(cfg.webhook_format, "generic");
        assert_eq!(cfg.webhook_format_kind(), WebhookFormat::Generic);
        assert_eq!(cfg.max_scan_bytes, 8 * 1024 * 1024);
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn effective_scanners_respects_switch_and_default() {
        // Disabled scan returns empty list; enabled scan defaults to php.
        let dir = temp_dir("scanners");
        let cfg = Config::from_json(&minimal_json(
            &dir,
            r#", "inspect_new_file_contents": true"#,
        ))
        .expect("valid config");
        assert_eq!(
            cfg.watch[0].effective_scanners(),
            vec!["php", "python", "shell"]
        );
        let mut rule = cfg.watch[0].clone();
        rule.inspect_new_file_contents = false;
        assert!(rule.effective_scanners().is_empty());
        rule.watch_modifications = true;
        rule.inspect_modified_file_contents = true;
        assert_eq!(rule.effective_scanners(), vec!["php", "python", "shell"]);
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn modification_scan_requires_modification_watch() {
        // Modified-file scanning is rejected unless modification watching is enabled.
        let dir = temp_dir("modified-validation");
        let err = Config::from_json(&minimal_json(
            &dir,
            r#", "inspect_modified_file_contents": true"#,
        ))
        .expect_err("requires watch_modifications");
        assert!(err.contains("requires watch_modifications"));
        let cfg = Config::from_json(&minimal_json(
            &dir,
            r#", "watch_modifications": true, "inspect_modified_file_contents": true"#,
        ))
        .expect("valid modification config");
        assert!(cfg.watch[0].watch_modifications);
        assert!(cfg.watch[0].inspect_modified_file_contents);
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rejects_unknown_scanner() {
        // Unknown scanner names must fail validation.
        let dir = temp_dir("unknown-scanner");
        let err = Config::from_json(&minimal_json(&dir, r#", "scanners": ["not-a-scanner"]"#))
            .expect_err("unknown scanner rejected");
        assert!(err.contains("unknown scanner"));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rejects_unknown_json_field() {
        // Unknown config keys catch typos.
        let dir = temp_dir("unknown-field");
        let err = Config::from_json(&minimal_json(&dir, r#", "typo": true"#))
            .expect_err("unknown field rejected");
        assert!(err.contains("invalid config JSON"));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rejects_missing_directory_and_empty_watch() {
        // Missing watch roots and empty watch lists are rejected.
        let missing = std::env::temp_dir().join("rustwatch-definitely-missing-dir");
        let json = format!(
            r#"{{"watch":[{{"path":"{}"}}],"log_file":"/tmp/x.jsonl"}}"#,
            missing.display()
        );
        assert!(Config::from_json(&json).is_err());

        let err = Config::from_json(r#"{"watch":[],"log_file":"/tmp/x.jsonl"}"#)
            .expect_err("empty watch rejected");
        assert!(err.contains("at least one"));
    }

    #[test]
    fn rejects_bad_limits_and_webhook() {
        // Zero scan limit and non-HTTP webhook URLs are rejected.
        let dir = temp_dir("limits");
        let base = minimal_json(&dir, "");
        let with_zero = base.replace(
            "\"log_file\": \"/tmp/rustwatch-test.jsonl\"",
            "\"log_file\": \"/tmp/x.jsonl\", \"max_scan_bytes\": 0",
        );
        assert!(Config::from_json(&with_zero).is_err());
        let with_webhook = base.replace(
            "\"log_file\": \"/tmp/rustwatch-test.jsonl\"",
            "\"log_file\": \"/tmp/x.jsonl\", \"webhook_url\": \"ftp://bad\"",
        );
        assert!(Config::from_json(&with_webhook).is_err());
        fs::remove_dir_all(dir).ok();
    }
    #[test]
    fn webhook_switch_controls_active_url() {
        // webhook_enabled=false disables delivery while keeping URL harmless.
        let dir = temp_dir("webhook-switch");
        let base = minimal_json(&dir, "");
        let with_url = base.replace(
            "\"log_file\": \"/tmp/rustwatch-test.jsonl\"",
            "\"log_file\": \"/tmp/x.jsonl\", \"webhook_url\": \"https://example.com/hook\"",
        );
        let cfg = Config::from_json(&with_url).expect("valid config");
        assert_eq!(
            cfg.active_webhook_url().as_deref(),
            Some("https://example.com/hook")
        );

        let disabled = with_url.replace(
            "\"webhook_url\"",
            "\"webhook_enabled\": false, \"webhook_url\"",
        );
        let cfg_off = Config::from_json(&disabled).expect("valid disabled webhook");
        assert!(!cfg_off.webhook_enabled);
        assert!(cfg_off.active_webhook_url().is_none());
        fs::remove_dir_all(dir).ok();
    }
    #[test]
    fn webhook_format_accepts_discord_and_rejects_unknown() {
        // Discord is opted in explicitly while the default remains generic.
        let dir = temp_dir("webhook-format");
        let base = minimal_json(&dir, "");
        let discord = base.replace(
            "\"log_file\": \"/tmp/rustwatch-test.jsonl\"",
            "\"log_file\": \"/tmp/x.jsonl\", \"webhook_format\": \"discord\"",
        );
        let cfg = Config::from_json(&discord).expect("discord format accepted");
        assert_eq!(cfg.webhook_format, "discord");
        assert_eq!(cfg.webhook_format_kind(), WebhookFormat::Discord);
        let unknown = base.replace(
            "\"log_file\": \"/tmp/rustwatch-test.jsonl\"",
            "\"log_file\": \"/tmp/x.jsonl\", \"webhook_format\": \"slack\"",
        );
        let err = Config::from_json(&unknown).expect_err("unknown format rejected");
        assert!(err.contains("webhook_format"));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rejects_hostless_webhook_and_invalid_headers() {
        // Hostless URLs and invalid header names/values are rejected without echoing secrets.
        let dir = temp_dir("webhook-validate");
        let base = minimal_json(&dir, "");
        let hostless = base.replace(
            "\"log_file\": \"/tmp/rustwatch-test.jsonl\"",
            "\"log_file\": \"/tmp/x.jsonl\", \"webhook_url\": \"https://\"",
        );
        let err = Config::from_json(&hostless).expect_err("hostless URL rejected");
        assert!(err.contains("webhook"));

        let secret = "super-secret-token-value";
        let bad_header = base.replace(
            "\"log_file\": \"/tmp/rustwatch-test.jsonl\"",
            &format!(
                "\"log_file\": \"/tmp/x.jsonl\", \"webhook_url\": \"https://example.com/hook\", \"webhook_headers\": {{\"bad\\nheader\": \"{secret}\"}}"
            ),
        );
        let err = Config::from_json(&bad_header).expect_err("bad header rejected");
        assert!(err.contains("webhook_headers"));
        assert!(!err.contains(secret));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rejects_unrepresentable_scan_limit() {
        // u64::MAX cannot support the +1 sentinel read check.
        let dir = temp_dir("overflow-limit");
        let base = minimal_json(&dir, "");
        let huge = base.replace(
            "\"log_file\": \"/tmp/rustwatch-test.jsonl\"",
            "\"log_file\": \"/tmp/x.jsonl\", \"max_scan_bytes\": 18446744073709551615",
        );
        assert!(Config::from_json(&huge).is_err());
        fs::remove_dir_all(dir).ok();
    }
    #[test]
    fn wrong_type_errors_do_not_echo_supplied_secrets() {
        // Type errors must retain location/class without dumping raw values.
        let dir = temp_dir("redact-type");
        let token = "SYNTHETIC_REVIEW_VALUE_123";
        let base = minimal_json(&dir, "");
        let wrong = base.replace(
            "\"log_file\": \"/tmp/rustwatch-test.jsonl\"",
            &format!("\"log_file\": \"/tmp/x.jsonl\", \"webhook_headers\": \"{token}\""),
        );
        let err = Config::from_json(&wrong).expect_err("wrong type rejected");
        assert!(err.contains("invalid config JSON"));
        assert!(err.contains("line"));
        assert!(!err.contains(token));
        fs::remove_dir_all(dir).ok();
    }
}
