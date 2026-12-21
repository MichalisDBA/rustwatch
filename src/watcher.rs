//! Inotify watcher loop and per-event handling.

use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{Config, WatchRule};
use crate::event::new_event;
use crate::logger::Logger;
use crate::matcher::PathMatcher;
use crate::scanner::{self, magic, FileContext};
use crate::webhook::AlertSender;

// One watched directory mapped to the owning rule.
#[derive(Debug, Clone)]
struct WatchTarget {
    dir: PathBuf,
    rule_idx: usize,
}

// Main watcher state: config, inotify instance, watch map, and output sinks.
pub struct Watcher {
    config: Config,
    logger: Logger,
    alerts: AlertSender,
    inotify: Inotify,
    targets: HashMap<WatchDescriptor, Vec<WatchTarget>>,
    matchers: Vec<PathMatcher>,
    pending_new_files: HashSet<(usize, PathBuf)>,
}

impl Watcher {
    // Initialize inotify and register all configured watch roots.
    pub fn new(config: Config, logger: Logger, alerts: AlertSender) -> Result<Self, String> {
        // Create one inotify instance and precompile path matchers.
        let inotify = Inotify::init().map_err(|err| format!("inotify init failed: {err}"))?;
        let matchers = config
            .watch
            .iter()
            .map(|rule| PathMatcher::new(&rule.match_extensions, &rule.match_names))
            .collect();
        let mut watcher = Self {
            config,
            logger,
            alerts,
            inotify,
            targets: HashMap::new(),
            matchers,
            pending_new_files: HashSet::new(),
        };
        // Register every watch root (recursively when requested).
        watcher.setup_watches()?;
        Ok(watcher)
    }

    // Add watches for all configured roots.
    fn setup_watches(&mut self) -> Result<(), String> {
        // Iterate indices so add_tree can borrow self mutably.
        for idx in 0..self.config.watch.len() {
            let path = self.config.watch[idx].path.clone();
            let recursive = self.config.watch[idx].recursive;
            self.add_tree(&path, idx, recursive)?;
        }
        Ok(())
    }

    // Add watches for a directory and optionally all existing descendants.
    fn add_tree(&mut self, root: &Path, rule_idx: usize, recursive: bool) -> Result<(), String> {
        // Iterative stack avoids recursion depth issues.
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            // Register the directory watch; root failure is fatal.
            if let Err(err) = self.add_dir_watch(&dir, rule_idx) {
                if dir == root {
                    return Err(err);
                }
                eprintln!("rustwatch: cannot watch {}: {err}", dir.display());
                continue;
            }
            // Discover child directories without following symlinks.
            if recursive {
                let entries = match fs::read_dir(&dir) {
                    Ok(entries) => entries,
                    Err(err) => {
                        eprintln!("rustwatch: cannot read dir {}: {err}", dir.display());
                        continue;
                    }
                };
                for entry in entries.flatten() {
                    let file_type = match entry.file_type() {
                        Ok(file_type) => file_type,
                        Err(_) => continue,
                    };
                    if file_type.is_dir() {
                        stack.push(entry.path());
                    }
                }
            }
        }
        Ok(())
    }

    // Add one inotify watch and record its target directory/rule.
    fn add_dir_watch(&mut self, dir: &Path, rule_idx: usize) -> Result<(), String> {
        // Watch create/move-in/close-write events only.
        let mask = WatchMask::CREATE | WatchMask::MOVED_TO | WatchMask::CLOSE_WRITE;
        let wd = self
            .inotify
            .watches()
            .add(dir, mask)
            .map_err(|err| format!("watch {}: {err}", dir.display()))?;
        let target = WatchTarget {
            dir: dir.to_path_buf(),
            rule_idx,
        };
        // Deduplicate targets when two rules share one directory.
        let targets = self.targets.entry(wd).or_default();
        if !targets
            .iter()
            .any(|existing| existing.rule_idx == rule_idx && existing.dir == dir)
        {
            targets.push(target);
        }
        Ok(())
    }

    // Blocking event loop: read inotify events and dispatch them.
    pub fn run(&mut self) -> Result<(), String> {
        // Reuse a fixed read buffer for all event batches.
        let mut buffer = [0u8; 8192];
        loop {
            // Wait for the next batch of inotify events.
            let events = self
                .inotify
                .read_events_blocking(&mut buffer)
                .map_err(|err| format!("inotify read failed: {err}"))?;
            for event in events {
                // Overflow means missed events; warn without blocking.
                if event.mask.contains(EventMask::Q_OVERFLOW) {
                    eprintln!("rustwatch: inotify queue overflow; events may be missed");
                    continue;
                }
                // Clean up mappings for invalidated watches.
                if event.mask.contains(EventMask::IGNORED) {
                    self.targets.remove(&event.wd);
                    continue;
                }
                // Directory watch events always carry a name here.
                let Some(name) = event.name else {
                    continue;
                };
                // Clone matching targets to release the map borrow.
                let targets = self.targets.get(&event.wd).cloned().unwrap_or_default();
                if targets.is_empty() {
                    continue;
                }
                // Process the event for every rule watching this directory.
                for target in targets {
                    let path = target.dir.join(name);
                    // New directories are watched recursively when configured.
                    if event.mask.contains(EventMask::ISDIR) {
                        let is_new_dir = event.mask.contains(EventMask::CREATE)
                            || event.mask.contains(EventMask::MOVED_TO);
                        let recursive = self.config.watch[target.rule_idx].recursive;
                        if is_new_dir && recursive {
                            if let Err(err) = self.add_tree(&path, target.rule_idx, true) {
                                eprintln!(
                                    "rustwatch: cannot watch new dir {}: {err}",
                                    path.display()
                                );
                            }
                        }
                        continue;
                    }
                    // Handle regular file events for this rule.
                    self.handle_file_event(path, target.rule_idx, event.mask);
                }
            }
        }
    }

    // Handle create/move-in/close-write events for one file and rule.
    fn handle_file_event(&mut self, path: PathBuf, rule_idx: usize, mask: EventMask) {
        // Clone the small rule struct to avoid borrow conflicts.
        let rule = self.config.watch[rule_idx].clone();
        let created = mask.contains(EventMask::CREATE);
        let moved_in = mask.contains(EventMask::MOVED_TO);

        // New or moved-in file: check filename and schedule content scan.
        if created || moved_in {
            // Filename hit produces an immediate event.
            if let Some(reason) = self.matchers[rule_idx].match_path(&path) {
                self.emit_filename_match(&path, reason);
            }
            // Moved-in files are complete; scan if new or modified scanning is enabled.
            let scan_moved_in = rule.inspect_new_file_contents
                || (rule.watch_modifications && rule.inspect_modified_file_contents);
            if scan_moved_in && moved_in {
                self.scan_file(&path, &rule);
            }
            // Track new paths so their initial close is not treated as a modification.
            if created && (rule.inspect_new_file_contents || rule.watch_modifications) {
                self.pending_new_files.insert((rule_idx, path.clone()));
            }
        }

        // Close of a writable file: handle initial close of new files or later modifications.
        if mask.contains(EventMask::CLOSE_WRITE) {
            if self.pending_new_files.remove(&(rule_idx, path.clone())) {
                // Initial close of a newly created file: content-scan if configured.
                if rule.inspect_new_file_contents {
                    self.scan_file(&path, &rule);
                }
            } else if rule.watch_modifications {
                // Existing file modification: alert matched paths and optionally scan content.
                self.handle_modification(&path, rule_idx, &rule);
            }
        }
    }

    // Handle a completed modification of an existing file.
    fn handle_modification(&mut self, path: &Path, rule_idx: usize, rule: &WatchRule) {
        // Filename matches emit a dedicated modification event.
        if let Some(reason) = self.matchers[rule_idx].match_path(path) {
            let size = fs::metadata(path).ok().map(|meta| meta.len());
            let event = new_event(
                "file_modified",
                &path.to_string_lossy(),
                vec![reason],
                size,
                None,
                None,
            );
            self.emit(event);
        }
        // Optional content scan for modified files.
        if rule.inspect_modified_file_contents {
            self.scan_file(path, rule);
        }
    }

    // Emit a filename-match event with best-effort size metadata.
    fn emit_filename_match(&mut self, path: &Path, reason: String) {
        // Stat is best-effort; failure leaves size unset.
        let size = fs::metadata(path).ok().map(|meta| meta.len());
        let event = new_event(
            "filename_match",
            &path.to_string_lossy(),
            vec![reason],
            size,
            None,
            None,
        );
        self.emit(event);
    }

    // Read a completed file once, run configured scanners, and emit findings.
    fn scan_file(&mut self, path: &Path, rule: &WatchRule) {
        // Only regular files are content-scanned.
        let meta = match fs::metadata(path) {
            Ok(meta) if meta.is_file() => meta,
            _ => return,
        };
        // Skip files larger than the configured scan limit.
        if meta.len() > self.config.max_scan_bytes {
            eprintln!(
                "rustwatch: skipping scan of {} ({} bytes > limit)",
                path.display(),
                meta.len()
            );
            return;
        }
        // Read file bytes once for hashing and all scanners.
        let data = match fs::read(path) {
            Ok(data) => data,
            Err(err) => {
                eprintln!("rustwatch: cannot read {}: {err}", path.display());
                return;
            }
        };
        // Build scanner context and run configured content scanners.
        let ctx = FileContext {
            path: path.to_path_buf(),
            size: data.len() as u64,
        };
        let names = rule.effective_scanners();
        let findings = match scanner::scan_files(&names, &ctx, &data) {
            Ok(findings) => findings,
            Err(err) => {
                eprintln!("rustwatch: scanner error for {}: {err}", path.display());
                return;
            }
        };
        if findings.is_empty() {
            return;
        }
        // Emit content findings with hash and sniffed magic type.
        let reasons = findings.iter().map(|finding| finding.label()).collect();
        let event = new_event(
            "content_match",
            &path.to_string_lossy(),
            reasons,
            Some(data.len() as u64),
            Some(sha256_hex(&data)),
            Some(magic::sniff(&data).to_string()),
        );
        self.emit(event);
    }

    // Write one event to the JSONL log and queue it for the webhook worker.
    fn emit(&mut self, event: crate::event::Event) {
        // Logging failure is reported but never stops the watcher.
        if let Err(err) = self.logger.write(&event) {
            eprintln!("rustwatch: {err}");
        }
        // Webhook delivery is asynchronous and optional.
        self.alerts.send(event);
    }
}

// Lowercase hex SHA-256 digest.
fn sha256_hex(data: &[u8]) -> String {
    // Hash all bytes and format each digest byte as two hex chars.
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_matches_known_vector() {
        // SHA-256("abc") is a standard reference value.
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
