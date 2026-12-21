//! End-to-end webhook delivery test using a local HTTP listener.

use rustwatch::event::new_event;
use rustwatch::webhook::AlertSender;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[test]
fn delivers_json_webhook_with_custom_header() {
    // Start a one-shot local HTTP listener.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
    let addr = listener.local_addr().expect("listener addr");
    let captured = Arc::new(Mutex::new(String::new()));
    let captured_worker = Arc::clone(&captured);

    // Read one HTTP request (headers + body) and reply 200.
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept request");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set timeout");
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            // Accumulate bytes until headers and Content-Length body arrive.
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
        *captured_worker.lock().expect("lock") = String::from_utf8_lossy(&request).to_string();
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

    // Wait for the server thread and inspect captured request.
    server.join().expect("server join");
    let request = captured.lock().expect("lock").clone();
    assert!(request.starts_with("POST /hook HTTP/1.1"));
    let lowered = request.to_ascii_lowercase();
    assert!(lowered.contains("content-type: application/json"));
    assert!(lowered.contains("x-rustwatch-test: ok"));
    assert!(request.contains("\"event\":\"filename_match\""));
    assert!(request.contains("\"path\":\"/tmp/example.php\""));
}
