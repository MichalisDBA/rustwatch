//! End-to-end webhook delivery test using a bounded local HTTP listener.

use rustwatch::event::new_event;
use rustwatch::webhook::AlertSender;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn delivers_json_webhook_with_custom_header() {
    // Start a non-blocking local listener with an explicit accept deadline.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
    let addr = listener.local_addr().expect("listener addr");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let (request_tx, request_rx) = mpsc::channel::<String>();

    // Capture one HTTP request with headers + body, then reply 200.
    let server = thread::spawn(move || {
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
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            // Accumulate until headers and Content-Length body arrive.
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

    // Send one event through the background webhook worker.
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

    // Check request line, headers, and parsed JSON body fields.
    assert!(request.starts_with("POST /hook HTTP/1.1"));
    let lowered = request.to_ascii_lowercase();
    assert!(lowered.contains("content-type: application/json"));
    assert!(lowered.contains("x-rustwatch-test: ok"));
    let body = request
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .expect("request body");
    let event: serde_json::Value = serde_json::from_str(body).expect("json body");
    assert_eq!(event["event"], "filename_match");
    assert_eq!(event["path"], "/tmp/example.php");
    assert_eq!(event["reasons"][0], "extension:php");
    assert_eq!(event["size"], 12);
}
