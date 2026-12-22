//! End-to-end webhook delivery tests using a bounded local HTTP listener.

use rustwatch::config::WebhookFormat;
use rustwatch::event::new_event;
use rustwatch::webhook::AlertSender;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

// Start a one-request local HTTP listener and return its address and capture handle.
fn local_listener() -> (SocketAddr, mpsc::Receiver<String>, thread::JoinHandle<()>) {
    // Bind a nonblocking listener with an explicit accept deadline.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
    let addr = listener.local_addr().expect("listener addr");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let (request_tx, request_rx) = mpsc::channel::<String>();
    let server = thread::spawn(move || {
        // Wait for the first connection before the deadline.
        let deadline = Instant::now() + Duration::from_secs(4);
        let (mut stream, _) = loop {
            match listener.accept() {
                Ok(pair) => break pair,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "no webhook connection before deadline"
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("accept failed: {err}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set timeout");
        // Accumulate until headers and Content-Length body arrive.
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).expect("read request");
            if n == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..n]);
            if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&request[..pos]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let lower = line.to_ascii_lowercase();
                        lower
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if request.len() >= pos + 4 + content_length {
                    break;
                }
            }
        }
        let _ = request_tx.send(String::from_utf8_lossy(&request).to_string());
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .expect("write response");
    });
    (addr, request_rx, server)
}

// Extract the JSON body from a captured HTTP request.
fn request_body(request: &str) -> &str {
    // Split headers from body at the HTTP blank line.
    request
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .expect("request body")
}

#[test]
fn delivers_json_webhook_with_custom_header() {
    // Capture one generic webhook request with custom header.
    let (addr, request_rx, server) = local_listener();
    let mut headers = HashMap::new();
    headers.insert("X-Rustwatch-Test".to_string(), "ok".to_string());
    let sender =
        AlertSender::new(Some(format!("http://{addr}/hook")), headers).expect("create sender");
    sender.send(new_event(
        "filename_match",
        "/tmp/example.php",
        vec!["extension:php".to_string()],
        Some(12),
        None,
        None,
    ));
    drop(sender);

    // Wait for captured request with a timeout, then join server thread.
    let request = request_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("webhook request not received before deadline");
    server.join().expect("server join");

    // Check request line, headers, and unchanged generic event JSON body.
    assert!(request.starts_with("POST /hook HTTP/1.1"));
    let lowered = request.to_ascii_lowercase();
    assert!(lowered.contains("content-type: application/json"));
    assert!(lowered.contains("x-rustwatch-test: ok"));
    let event: serde_json::Value = serde_json::from_str(request_body(&request)).expect("json body");
    assert_eq!(event["event"], "filename_match");
    assert_eq!(event["path"], "/tmp/example.php");
    assert_eq!(event["reasons"][0], "extension:php");
    assert_eq!(event["size"], 12);
}

#[test]
fn delivers_discord_formatted_webhook_payload() {
    // Capture one opt-in Discord-format webhook request.
    let (addr, request_rx, server) = local_listener();
    let sender = AlertSender::with_format(
        Some(format!("http://{addr}/discord")),
        HashMap::new(),
        WebhookFormat::Discord,
    )
    .expect("create sender");
    sender.send(new_event(
        "content_match",
        "/tmp/example.php",
        vec!["php:php_open_tag".to_string()],
        Some(42),
        Some("abc".to_string()),
        Some("php".to_string()),
    ));
    drop(sender);

    // Wait for captured request and parse Discord's content wrapper.
    let request = request_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("discord webhook request not received before deadline");
    server.join().expect("server join");
    assert!(request.starts_with("POST /discord HTTP/1.1"));
    let payload: serde_json::Value =
        serde_json::from_str(request_body(&request)).expect("json body");
    assert!(payload.get("event").is_none());
    let content = payload["content"].as_str().expect("discord content");
    assert!(content.contains("rustwatch: content_match"));
    assert!(content.contains("path: /tmp/example.php"));
    assert!(content.contains("reasons: php:php_open_tag"));
    assert!(content.contains("sha256: abc"));
    assert_eq!(payload["allowed_mentions"]["parse"], serde_json::json!([]));
}
