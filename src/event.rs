//! Event payload and UTC timestamp helpers.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

// One emitted watcher/scanner event, serialized to JSONL and webhook payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub time: String,
    pub event: String,
    pub path: String,
    pub reasons: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic: Option<String>,
}

// Create an event using the current UTC timestamp.
pub fn new_event(
    event: &str,
    path: &str,
    reasons: Vec<String>,
    size: Option<u64>,
    sha256: Option<String>,
    magic: Option<String>,
) -> Event {
    Event {
        time: utc_timestamp(SystemTime::now()),
        event: event.to_string(),
        path: path.to_string(),
        reasons,
        size,
        sha256,
        magic,
    }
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
    }
}
