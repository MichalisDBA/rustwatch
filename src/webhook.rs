//! Background webhook delivery worker with bounded queue.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::WebhookFormat;
use crate::event::Event;

// Bounded webhook queue size (events waiting for HTTP delivery).
const WEBHOOK_QUEUE_CAPACITY: usize = 256;
// Minimum interval between repeated overload/disconnect warnings.
const WARNING_INTERVAL: Duration = Duration::from_secs(60);
// Discord webhook content character limit.
const DISCORD_CONTENT_LIMIT: usize = 2000;

// Non-blocking alert sender backed by one background worker thread.
pub struct AlertSender {
    tx: Option<SyncSender<Event>>,
    dropped_full: Arc<AtomicU64>,
    full_unreported: Arc<AtomicU64>,
    dropped_disconnected: Arc<AtomicU64>,
    last_full_warning: Arc<Mutex<Option<Instant>>>,
    last_disconnect_warning: Arc<Mutex<Option<Instant>>>,
}

impl AlertSender {
    // Start a worker when a webhook URL is configured; otherwise logging-only.
    pub fn new(
        webhook_url: Option<String>,
        headers: HashMap<String, String>,
    ) -> Result<Self, String> {
        // Preserve the generic webhook payload for callers using the original API.
        Self::with_format(webhook_url, headers, WebhookFormat::Generic)
    }

    // Start a worker with an explicit webhook payload format.
    pub fn with_format(
        webhook_url: Option<String>,
        headers: HashMap<String, String>,
        format: WebhookFormat,
    ) -> Result<Self, String> {
        // Counters/warning state are shared with the sender; worker exits on drop.
        let dropped_full = Arc::new(AtomicU64::new(0));
        let full_unreported = Arc::new(AtomicU64::new(0));
        let dropped_disconnected = Arc::new(AtomicU64::new(0));
        let last_full_warning = Arc::new(Mutex::new(None));
        let last_disconnect_warning = Arc::new(Mutex::new(None));
        // No webhook configured: sender becomes a no-op.
        let Some(url) = webhook_url else {
            return Ok(Self {
                tx: None,
                dropped_full,
                full_unreported,
                dropped_disconnected,
                last_full_warning,
                last_disconnect_warning,
            });
        };
        // Create a bounded queue and one background delivery thread.
        let (tx, rx) = mpsc::sync_channel::<Event>(WEBHOOK_QUEUE_CAPACITY);
        thread::Builder::new()
            .name("rustwatch-webhook".to_string())
            .spawn(move || {
                // Configure one agent with a short timeout to avoid hangs.
                let agent = ureq::AgentBuilder::new()
                    .timeout(Duration::from_secs(5))
                    .build();
                // Deliver events one by one until the sender is dropped.
                while let Ok(event) = rx.recv() {
                    // Serialize the configured payload format for the POST body.
                    let payload = match payload_for_format(format, &event) {
                        Ok(value) => value,
                        Err(err) => {
                            eprintln!("rustwatch: webhook serialize failed: {err}");
                            continue;
                        }
                    };
                    // Build POST request with JSON content type and custom headers.
                    let mut request = agent.post(&url).set("Content-Type", "application/json");
                    for (name, value) in &headers {
                        request = request.set(name, value);
                    }
                    // Send request and report only non-secret error information.
                    match request.send_string(&payload) {
                        Ok(_) => {}
                        Err(ureq::Error::Status(code, _)) => {
                            eprintln!("rustwatch: webhook returned HTTP {code}");
                        }
                        Err(ureq::Error::Transport(transport)) => {
                            eprintln!("rustwatch: webhook transport error: {}", transport.kind());
                        }
                    }
                }
            })
            .map_err(|err| format!("cannot start webhook worker: {err}"))?;
        Ok(Self {
            tx: Some(tx),
            dropped_full,
            full_unreported,
            dropped_disconnected,
            last_full_warning,
            last_disconnect_warning,
        })
    }

    // Queue an event without blocking; drop counts are observable on overload.
    pub fn send(&self, event: Event) {
        // Ignore when webhook delivery is disabled.
        let Some(tx) = &self.tx else {
            return;
        };
        match tx.try_send(event) {
            Ok(()) => {
                // Summarize full-queue drops when delivery succeeds again.
                let dropped = self.full_unreported.swap(0, Ordering::Relaxed);
                if dropped > 0 {
                    eprintln!(
                        "rustwatch: webhook queue recovered; {dropped} webhook copies were dropped during backlog"
                    );
                }
            }
            Err(TrySendError::Full(_event)) => {
                // Queue is full: preserve queued events and count the drop.
                self.dropped_full.fetch_add(1, Ordering::Relaxed);
                self.full_unreported.fetch_add(1, Ordering::Relaxed);
                self.warn_throttled(
                    "webhook queue full; dropping webhook copy",
                    &self.last_full_warning,
                    self.dropped_full.load(Ordering::Relaxed),
                );
            }
            Err(TrySendError::Disconnected(_event)) => {
                // Worker is gone: report separately from queue congestion.
                self.dropped_disconnected.fetch_add(1, Ordering::Relaxed);
                self.warn_throttled(
                    "webhook worker disconnected; dropping webhook copy",
                    &self.last_disconnect_warning,
                    self.dropped_disconnected.load(Ordering::Relaxed),
                );
            }
        }
    }

    // Print a rate-limited warning using a category-specific timer.
    fn warn_throttled(&self, message: &str, timer: &Arc<Mutex<Option<Instant>>>, count: u64) {
        // Lock only the category timer for the warning interval check.
        let Ok(mut guard) = timer.lock() else {
            return;
        };
        let now = Instant::now();
        let should_warn = guard
            .map(|last| now.duration_since(last) >= WARNING_INTERVAL)
            .unwrap_or(true);
        if !should_warn {
            return;
        }
        *guard = Some(now);
        eprintln!("rustwatch: {message} (count: {count})");
    }
}

// Serialize one event in the configured webhook payload format.
fn payload_for_format(format: WebhookFormat, event: &Event) -> Result<String, serde_json::Error> {
    // Generic keeps the raw event JSON; Discord wraps content for its API.
    match format {
        WebhookFormat::Generic => serde_json::to_string(event),
        WebhookFormat::Discord => {
            let payload = serde_json::json!({
                "content": discord_content(event),
                "allowed_mentions": { "parse": [] }
            });
            serde_json::to_string(&payload)
        }
    }
}

// Build bounded human-readable Discord content from one event.
fn discord_content(event: &Event) -> String {
    // Summarize core event fields without exposing anything outside the event.
    let mut content = format!("rustwatch: {}\npath: {}", event.event, event.path);
    if !event.reasons.is_empty() {
        content.push_str(&format!("\nreasons: {}", event.reasons.join(", ")));
    }
    if let Some(size) = event.size {
        content.push_str(&format!("\nsize: {size}"));
    }
    if let Some(magic) = &event.magic {
        content.push_str(&format!("\nmagic: {magic}"));
    }
    if let Some(sha256) = &event.sha256 {
        content.push_str(&format!("\nsha256: {sha256}"));
    }
    if let Some(path_bytes_hex) = &event.path_bytes_hex {
        content.push_str(&format!("\npath_bytes_hex: {path_bytes_hex}"));
    }
    truncate_chars(&content, DISCORD_CONTENT_LIMIT)
}

// Truncate text safely at a character limit.
fn truncate_chars(text: &str, limit: usize) -> String {
    // Keep short strings unchanged; mark truncated output with an ellipsis.
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut out: String = text.chars().take(limit.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::new_event;

    // Build a no-op event for webhook tests.
    fn sample_event() -> Event {
        new_event(
            "filename_match",
            "/x.php",
            vec!["extension:php".into()],
            None,
            None,
            None,
        )
    }

    #[test]
    fn no_url_creates_log_only_sender() {
        // Without webhook URL, sender accepts events without spawning errors.
        let sender = AlertSender::new(None, HashMap::new()).expect("sender");
        assert!(sender.tx.is_none());
        sender.send(sample_event());
    }

    #[test]
    fn webhook_payload_is_valid_json() {
        // Event JSON used for webhook matches the documented shape.
        let event = new_event(
            "content_match",
            "/x/y.jpg",
            vec!["php:php_open_tag".into(), "php:image_polyglot".into()],
            Some(42),
            Some("abc".into()),
            Some("jpeg".into()),
        );
        let text = serde_json::to_string(&event).expect("json");
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("parse");
        assert_eq!(parsed["event"], "content_match");
        assert_eq!(parsed["reasons"][1], "php:image_polyglot");
        assert_eq!(parsed["magic"], "jpeg");
    }

    #[test]
    fn discord_payload_wraps_content_and_truncates_safely() {
        // Short Discord payload has content, no top-level event key, and no mentions.
        let event = new_event(
            "content_match",
            "/tmp/example.php",
            vec!["php:php_open_tag".into()],
            Some(42),
            Some("abc".into()),
            Some("php".into()),
        );
        let text = payload_for_format(WebhookFormat::Discord, &event).expect("discord json");
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("parse");
        assert!(parsed.get("event").is_none());
        let content = parsed["content"].as_str().expect("content");
        assert!(content.contains("rustwatch: content_match"));
        assert!(content.contains("path: /tmp/example.php"));
        assert!(content.contains("reasons: php:php_open_tag"));
        assert!(content.contains("sha256: abc"));
        assert_eq!(parsed["allowed_mentions"]["parse"], serde_json::json!([]));

        // Long multibyte content stays valid UTF-8 and within Discord's limit.
        let long_path = format!("/tmp/{}.php", "é".repeat(2500));
        let long_event = new_event(
            "filename_match",
            &long_path,
            vec!["extension:php".into()],
            None,
            None,
            None,
        );
        let long_text =
            payload_for_format(WebhookFormat::Discord, &long_event).expect("long discord json");
        let long_parsed: serde_json::Value = serde_json::from_str(&long_text).expect("parse long");
        let long_content = long_parsed["content"].as_str().expect("long content");
        assert!(long_content.chars().count() <= DISCORD_CONTENT_LIMIT);
        assert!(long_content.ends_with('…'));

        // Generic and Discord formats both preserve an ELF reason.
        let elf_event = new_event(
            "content_match",
            "/tmp/photo.jpg",
            vec!["elf:binary_detected".into()],
            Some(4),
            None,
            Some("elf".into()),
        );
        let elf_generic: serde_json::Value =
            serde_json::from_str(&payload_for_format(WebhookFormat::Generic, &elf_event).unwrap())
                .unwrap();
        assert_eq!(elf_generic["reasons"][0], "elf:binary_detected");
        let elf_discord: serde_json::Value =
            serde_json::from_str(&payload_for_format(WebhookFormat::Discord, &elf_event).unwrap())
                .unwrap();
        assert!(elf_discord["content"]
            .as_str()
            .expect("content")
            .contains("elf:binary_detected"));

        // Generic and Discord formats both preserve JavaScript reasons too.
        let js_event = new_event(
            "content_match",
            "/tmp/app.js",
            vec![
                "javascript:code_detected".into(),
                "javascript:obfuscated".into(),
            ],
            Some(24),
            None,
            Some("text".into()),
        );
        let js_generic: serde_json::Value =
            serde_json::from_str(&payload_for_format(WebhookFormat::Generic, &js_event).unwrap())
                .unwrap();
        assert_eq!(js_generic["reasons"][0], "javascript:code_detected");
        assert_eq!(js_generic["reasons"][1], "javascript:obfuscated");
        let js_discord: serde_json::Value =
            serde_json::from_str(&payload_for_format(WebhookFormat::Discord, &js_event).unwrap())
                .unwrap();
        assert!(js_discord["content"]
            .as_str()
            .expect("content")
            .contains("javascript:obfuscated"));

        // Generic payload remains the unchanged raw event JSON.
        let generic = payload_for_format(WebhookFormat::Generic, &event).expect("generic json");
        let generic_parsed: serde_json::Value = serde_json::from_str(&generic).expect("parse");
        assert_eq!(generic_parsed["event"], "content_match");
        assert!(generic_parsed.get("content").is_none());
    }

    #[test]
    fn full_queue_drops_without_blocking_and_counts() {
        // A full channel returns immediately and increments the full counter.
        let (tx, rx) = mpsc::sync_channel::<Event>(2);
        let sender = AlertSender {
            tx: Some(tx),
            dropped_full: Arc::new(AtomicU64::new(0)),
            full_unreported: Arc::new(AtomicU64::new(0)),
            dropped_disconnected: Arc::new(AtomicU64::new(0)),
            last_full_warning: Arc::new(Mutex::new(None)),
            last_disconnect_warning: Arc::new(Mutex::new(None)),
        };
        sender.send(sample_event());
        sender.send(sample_event());
        sender.send(sample_event());
        assert_eq!(sender.dropped_full.load(Ordering::Relaxed), 1);
        // Receiver still holds the first two queued events.
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
        // A successful enqueue after draining reports recovery and clears pending count.
        sender.send(sample_event());
        assert_eq!(sender.full_unreported.load(Ordering::Relaxed), 0);
        assert_eq!(sender.dropped_full.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn disconnected_worker_is_counted_separately() {
        // Dropping the receiver increments the disconnected counter only.
        let (tx, rx) = mpsc::sync_channel::<Event>(2);
        drop(rx);
        let sender = AlertSender {
            tx: Some(tx),
            dropped_full: Arc::new(AtomicU64::new(0)),
            full_unreported: Arc::new(AtomicU64::new(0)),
            dropped_disconnected: Arc::new(AtomicU64::new(0)),
            last_full_warning: Arc::new(Mutex::new(None)),
            last_disconnect_warning: Arc::new(Mutex::new(None)),
        };
        sender.send(sample_event());
        assert_eq!(sender.dropped_full.load(Ordering::Relaxed), 0);
        assert_eq!(sender.dropped_disconnected.load(Ordering::Relaxed), 1);
    }
}
