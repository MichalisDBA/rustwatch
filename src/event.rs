//! Event payload and UTC timestamp helpers.

use serde::{Deserialize, Serialize};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

// One emitted watcher/scanner event, serialized to JSONL and webhook payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub time: String,
    pub event: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_bytes_hex: Option<String>,
    pub reasons: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic: Option<String>,
}

// Create an event using a UTF-8 path string (no lossless byte field).
pub fn new_event(
    event: &str,
    path: &str,
    reasons: Vec<String>,
    size: Option<u64>,
    sha256: Option<String>,
    magic: Option<String>,
) -> Event {
    // Build a normal event without lossy-path metadata.
    Event {
        time: utc_timestamp(SystemTime::now()),
        event: event.to_string(),
        path: path.to_string(),
        path_bytes_hex: None,
        reasons,
        size,
        sha256,
        magic,
    }
}

// Create an event from a Path, preserving raw bytes when lossy conversion occurs.
pub fn new_event_for_path(
    event: &str,
    path: &Path,
    reasons: Vec<String>,
    size: Option<u64>,
    sha256: Option<String>,
    magic: Option<String>,
) -> Event {
    // Add raw Unix path bytes in hex only when UTF-8 conversion loses bytes.
    let path_bytes_hex = if path.to_str().is_none() {
        Some(hex_encode(path.as_os_str().as_bytes()))
    } else {
        None
    };
    Event {
        time: utc_timestamp(SystemTime::now()),
        event: event.to_string(),
        path: path.to_string_lossy().into_owned(),
        path_bytes_hex,
        reasons,
        size,
        sha256,
        magic,
    }
}

// Encode raw bytes as lowercase hexadecimal.
fn hex_encode(bytes: &[u8]) -> String {
    // Two hex chars per input byte.
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

// Format a SystemTime as UTC ISO-8601 with second precision.
pub fn utc_timestamp(time: SystemTime) -> String {
    // Clamp pre-epoch clocks to Unix epoch.
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

// Convert days since 1970-01-01 into (year, month, day).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil date algorithm.
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::time::Duration;

    #[test]
    fn formats_epoch_and_known_timestamp() {
        // Unix epoch formats exactly.
        assert_eq!(utc_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        // Known reference timestamp: 2023-11-14T22:13:20Z.
        assert_eq!(
            utc_timestamp(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            "2023-11-14T22:13:20Z"
        );
    }

    #[test]
    fn event_serialization_omits_none_fields() {
        // Event JSON includes only populated optional fields.
        let ev = new_event(
            "filename_match",
            "/x/a.php",
            vec!["extension:php".into()],
            None,
            None,
            None,
        );
        let value = serde_json::to_value(&ev).expect("serialize");
        assert_eq!(value["event"], "filename_match");
        assert!(value.get("size").is_none());
        assert!(value.get("sha256").is_none());
        assert!(value.get("path_bytes_hex").is_none());
    }

    #[test]
    fn non_utf8_paths_keep_distinct_lossless_bytes() {
        // Two lossy-displayed names remain distinguishable via path_bytes_hex.
        let first_os = OsString::from_vec(vec![b'x', 0xff, b'.', b'p', b'h', b'p']);
        let second_os = OsString::from_vec(vec![b'x', 0xfe, b'.', b'p', b'h', b'p']);
        let first = Path::new(&first_os);
        let second = Path::new(&second_os);
        let ev1 = new_event_for_path(
            "filename_match",
            first,
            vec!["extension:php".into()],
            None,
            None,
            None,
        );
        let ev2 = new_event_for_path(
            "filename_match",
            second,
            vec!["extension:php".into()],
            None,
            None,
            None,
        );
        assert_ne!(ev1.path_bytes_hex, ev2.path_bytes_hex);
        assert!(ev1.path_bytes_hex.is_some());
        assert!(ev2.path_bytes_hex.is_some());

        // Ordinary UTF-8 paths keep the existing schema without extra field.
        let utf8 = new_event_for_path(
            "filename_match",
            Path::new("/tmp/ok.php"),
            vec!["extension:php".into()],
            None,
            None,
            None,
        );
        assert!(utf8.path_bytes_hex.is_none());
        let json = serde_json::to_value(&utf8).expect("serialize");
        assert!(json.get("path_bytes_hex").is_none());
    }
}
