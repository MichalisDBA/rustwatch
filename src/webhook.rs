//! Background webhook delivery worker.

use std::collections::HashMap;
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;

use crate::event::Event;

// Non-blocking alert sender backed by one background worker thread.
pub struct AlertSender {
    tx: Option<Sender<Event>>,
}

impl AlertSender {
    // Start a worker when a webhook URL is configured; otherwise logging-only.
    pub fn new(
        webhook_url: Option<String>,
        headers: HashMap<String, String>,
    ) -> Result<Self, String> {
        // No webhook configured: sender becomes a no-op.
        let Some(url) = webhook_url else {
            return Ok(Self { tx: None });
        };
        // Create a single bounded-work channel and background worker.
        let (tx, rx) = mpsc::channel::<Event>();
        thread::Builder::new()
            .name("rustwatch-webhook".to_string())
            .spawn(move || {
                // Configure one agent with a short timeout to avoid hangs.
                let agent = ureq::AgentBuilder::new()
                    .timeout(Duration::from_secs(5))
                    .build();
                // Deliver events one by one until the sender is dropped.
                while let Ok(event) = rx.recv() {
                    // Serialize event JSON for the POST body.
                    let payload = match serde_json::to_string(&event) {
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
        Ok(Self { tx: Some(tx) })
    }

    // Queue an event for webhook delivery without blocking the watcher.
    pub fn send(&self, event: Event) {
        // Ignore send errors if the worker has exited.
        if let Some(tx) = &self.tx {
            let _ = tx.send(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::new_event;

    #[test]
    fn no_url_creates_log_only_sender() {
        // Without webhook URL, sender accepts events without spawning errors.
        let sender = AlertSender::new(None, HashMap::new()).expect("sender");
        assert!(sender.tx.is_none());
        sender.send(new_event(
            "filename_match",
            "/x.php",
            vec!["extension:php".into()],
            None,
            None,
            None,
        ));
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
}
