//! Append-only JSONL event logger.

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::event::Event;

// JSONL log writer; one JSON object per line.
pub struct Logger {
    writer: BufWriter<File>,
}

impl Logger {
    // Open or create the log file, creating parent directories when needed.
    pub fn new(path: &Path) -> Result<Self, String> {
        // Ensure parent directory exists before opening the file.
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    format!("cannot create log directory {}: {err}", parent.display())
                })?;
            }
        }
        // Open in append mode so restarts keep history.
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|err| format!("cannot open log file {}: {err}", path.display()))?;
        Ok(Self {
            writer: BufWriter::new(file),
        })
    }

    // Serialize and append one event line, then flush the user-space buffer.
    pub fn write(&mut self, event: &Event) -> Result<(), String> {
        // Serialize as compact JSON and terminate with a newline.
        let line = serde_json::to_string(event).map_err(|err| format!("log serialize: {err}"))?;
        writeln!(self.writer, "{line}").map_err(|err| format!("log write failed: {err}"))?;
        self.writer
            .flush()
            .map_err(|err| format!("log flush failed: {err}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::new_event;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn writes_one_json_line_per_event() {
        // Use a unique temp-log path and verify two appended lines.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("rustwatch-log-{}-{nanos}", std::process::id()));
        let path = dir.join("events.jsonl");
        let mut logger = Logger::new(&path).expect("logger");
        let first = new_event(
            "filename_match",
            "/a.php",
            vec!["extension:php".into()],
            None,
            None,
            None,
        );
        let second = new_event(
            "content_match",
            "/b.jpg",
            vec!["php:php_open_tag".into()],
            Some(10),
            None,
            Some("jpeg".into()),
        );
        logger.write(&first).expect("write first");
        logger.write(&second).expect("write second");

        // Read back and parse both lines.
        let text = fs::read_to_string(&path).expect("read log");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let parsed: Event = serde_json::from_str(lines[0]).expect("line 1 json");
        assert_eq!(parsed.path, "/a.php");
        let parsed2: Event = serde_json::from_str(lines[1]).expect("line 2 json");
        assert_eq!(parsed2.magic.as_deref(), Some("jpeg"));
        fs::remove_dir_all(dir).ok();
    }
}
