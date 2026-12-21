//! Inotify watcher loop and per-event handling.

use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::event::new_event;
use crate::logger::Logger;
use crate::matcher::PathMatcher;
use crate::scanner::{self, magic, FileContext, Scanner};
use crate::webhook::AlertSender;

// Pending new-file entries expire after one day.
const PENDING_MAX_AGE: Duration = Duration::from_secs(86_400);
// Cap pending new-file state to bound memory during churn.
const PENDING_MAX_ENTRIES: usize = 50_000;

// One watched directory mapped to its owning rule.
#[derive(Debug, Clone)]
struct WatchTarget {
    dir: PathBuf,
    rule_idx: usize,
}

// Result of a bounded file read for content scanning.
#[derive(Debug)]
enum BoundedRead {
    Data(Vec<u8>),
    TooLarge(u64),
    Unsupported,
    Vanished,
}

// Main watcher state: config, inotify instance, watch map, and output sinks.
pub struct Watcher {
    config: Config,
    logger: Logger,
    alerts: AlertSender,
    inotify: Inotify,
    targets: HashMap<WatchDescriptor, Vec<WatchTarget>>,
    matchers: Vec<PathMatcher>,
    scanners: Vec<Vec<&'static dyn Scanner>>,
    canonical_roots: Vec<PathBuf>,
    pending_new_files: HashMap<(usize, PathBuf), Instant>,
    last_pending_prune: Instant,
    last_pending_warning: Option<Instant>,
}

impl Watcher {
    // Initialize inotify and register all configured watch roots.
    pub fn new(config: Config, logger: Logger, alerts: AlertSender) -> Result<Self, String> {
        // Create one inotify instance and precompile per-rule state.
        let inotify = Inotify::init().map_err(|err| format!("inotify init failed: {err}"))?;
        let matchers: Vec<PathMatcher> = config
            .watch
            .iter()
            .map(|rule| PathMatcher::new(&rule.match_extensions, &rule.match_names))
            .collect();
        let scanners = config
            .watch
            .iter()
            .map(|rule| scanner::resolve(&rule.effective_scanners()))
            .collect::<Result<Vec<_>, _>>()?;
        let canonical_roots = config
            .watch
            .iter()
            .map(|rule| {
                fs::canonicalize(&rule.path).map_err(|err| {
                    format!("cannot resolve watch root {}: {err}", rule.path.display())
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut watcher = Self {
            config,
            logger,
            alerts,
            inotify,
            targets: HashMap::new(),
            matchers,
            scanners,
            canonical_roots,
            pending_new_files: HashMap::new(),
            last_pending_prune: Instant::now(),
            last_pending_warning: None,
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
                self.emit_coverage_lost(&dir, "directory_watch_failed");
                continue;
            }
            // Discover child directories without following symlinks.
            if recursive {
                let entries = match fs::read_dir(&dir) {
                    Ok(entries) => entries,
                    Err(err) => {
                        // Root enumeration loss is fatal; child errors are reported.
                        if dir == root {
                            return Err(format!(
                                "cannot read watched root {}: {err}",
                                dir.display()
                            ));
                        }
                        eprintln!("rustwatch: cannot read dir {}: {err}", dir.display());
                        self.emit_coverage_lost(&dir, "directory_unreadable");
                        continue;
                    }
                };
                for entry in entries.flatten() {
                    let file_type = match entry.file_type() {
                        Ok(file_type) => file_type,
                        Err(_) => {
                            self.emit_coverage_lost(&dir, "directory_entry_unreadable");
                            continue;
                        }
                    };
                    if file_type.is_dir() {
                        stack.push(entry.path());
                    }
                }
            }
        }
        Ok(())
    }

    // Add one inotify watch and keep one current path per rule/descriptor.
    fn add_dir_watch(&mut self, dir: &Path, rule_idx: usize) -> Result<(), String> {
        // Watch create/move-in/close-write events only.
        let mask = WatchMask::CREATE | WatchMask::MOVED_TO | WatchMask::CLOSE_WRITE;
        let wd = self
            .inotify
            .watches()
            .add(dir, mask)
            .map_err(|err| format!("watch {}: {err}", dir.display()))?;
        // Rebase stale paths if this descriptor was already mapped for this rule.
        let previous = self
            .targets
            .get(&wd)
            .and_then(|targets| targets.iter().find(|t| t.rule_idx == rule_idx))
            .map(|target| target.dir.clone());
        if let Some(old_dir) = previous {
            if old_dir != dir {
                self.rebase_watch_paths(&old_dir, dir, rule_idx);
            }
        }
        // Replace the rule's target on this descriptor or append a new rule.
        let targets = self.targets.entry(wd).or_default();
        if let Some(existing) = targets.iter_mut().find(|t| t.rule_idx == rule_idx) {
            existing.dir = dir.to_path_buf();
        } else {
            targets.push(WatchTarget {
                dir: dir.to_path_buf(),
                rule_idx,
            });
        }
        Ok(())
    }

    // Rewrite mapped paths for a rule after a watched directory rename.
    fn rebase_watch_paths(&mut self, old_dir: &Path, new_dir: &Path, rule_idx: usize) {
        // Update every rule target beneath the renamed directory.
        for targets in self.targets.values_mut() {
            for target in targets.iter_mut() {
                if target.rule_idx != rule_idx {
                    continue;
                }
                if let Ok(rel) = target.dir.strip_prefix(old_dir) {
                    target.dir = if rel.as_os_str().is_empty() {
                        new_dir.to_path_buf()
                    } else {
                        new_dir.join(rel)
                    };
                }
            }
        }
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
                // Overflow means missed events; warn and clear pending state.
                if event.mask.contains(EventMask::Q_OVERFLOW) {
                    self.pending_new_files.clear();
                    eprintln!("rustwatch: inotify queue overflow; events may be missed");
                    self.emit_coverage_lost(Path::new(""), "inotify_queue_overflow");
                    continue;
                }
                // Invalidated watches require a visible state update.
                if event.mask.contains(EventMask::IGNORED) {
                    let lost = self.targets.remove(&event.wd).unwrap_or_default();
                    // A lost configured root is a fatal coverage failure.
                    if let Some(root_lost) = lost
                        .iter()
                        .find(|t| self.config.watch[t.rule_idx].path == t.dir)
                    {
                        return Err(format!("watched root lost: {}", root_lost.dir.display()));
                    }
                    // Subdirectory loss is reported and stale pending state cleared.
                    for target in lost {
                        self.clear_pending_under(target.rule_idx, &target.dir);
                        self.emit_coverage_lost(&target.dir, "watch_invalidated");
                    }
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
                                self.emit_coverage_lost(&path, "directory_watch_failed");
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
        // Copy per-rule switches to avoid cloning the whole rule.
        let inspect_new = self.config.watch[rule_idx].inspect_new_file_contents;
        let watch_mods = self.config.watch[rule_idx].watch_modifications;
        let inspect_modified = self.config.watch[rule_idx].inspect_modified_file_contents;
        let created = mask.contains(EventMask::CREATE);
        let moved_in = mask.contains(EventMask::MOVED_TO);

        // New or moved-in file: check filename and schedule content scan.
        if created || moved_in {
            // Filename hit produces an immediate event.
            if let Some(reason) = self.matchers[rule_idx].match_path(&path) {
                self.emit_filename_match(&path, reason);
            }
            // Moved-in files are complete; scan if new or modified scanning is enabled.
            if moved_in && scans_on_move_in(inspect_new, watch_mods, inspect_modified) {
                self.scan_file(&path, rule_idx);
            }
            // Track new paths so their initial close is not treated as a modification.
            if created && (inspect_new || watch_mods) {
                self.track_pending(rule_idx, path.clone());
            }
        }

        // Close of a writable file: handle initial close of new files or later modifications.
        if mask.contains(EventMask::CLOSE_WRITE) {
            if self
                .pending_new_files
                .remove(&(rule_idx, path.clone()))
                .is_some()
            {
                // Initial close of a newly created file: content-scan if configured.
                if scans_on_initial_close(inspect_new) {
                    self.scan_file(&path, rule_idx);
                }
            } else if watch_mods {
                // Existing file modification: alert matched paths and optionally scan content.
                self.handle_modification(&path, rule_idx, watch_mods, inspect_modified);
            }
        }
    }

    // Handle a completed modification of an existing file.
    fn handle_modification(
        &mut self,
        path: &Path,
        rule_idx: usize,
        watch_mods: bool,
        inspect_modified: bool,
    ) {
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
        if scans_on_later_edit(watch_mods, inspect_modified) {
            self.scan_file(path, rule_idx);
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

    // Track a newly created path with bounded size and expiry.
    fn track_pending(&mut self, rule_idx: usize, path: PathBuf) {
        // Prune expired entries periodically or when approaching the cap.
        let now = Instant::now();
        if now.duration_since(self.last_pending_prune) >= Duration::from_secs(60)
            || self.pending_new_files.len() >= PENDING_MAX_ENTRIES
        {
            let before = self.pending_new_files.len();
            self.pending_new_files
                .retain(|_, seen| now.duration_since(*seen) < PENDING_MAX_AGE);
            let expired = before.saturating_sub(self.pending_new_files.len());
            self.last_pending_prune = now;
            if expired > 0 {
                eprintln!("rustwatch: expired {expired} pending new-file entries");
                self.emit_coverage_lost(Path::new(""), "pending_entries_expired");
            }
        }
        // Capacity limit prevents unbounded pending memory under churn.
        if self.pending_new_files.len() >= PENDING_MAX_ENTRIES {
            let should_warn = self
                .last_pending_warning
                .map(|last| now.duration_since(last) >= Duration::from_secs(60))
                .unwrap_or(true);
            if should_warn {
                self.last_pending_warning = Some(now);
                eprintln!(
                    "rustwatch: pending new-file limit reached; content scan may skip a close"
                );
                self.emit_coverage_lost(&path, "pending_limit_reached");
            }
            return;
        }
        // Record the creation time for later close matching.
        self.pending_new_files.insert((rule_idx, path), now);
    }

    // Remove pending entries beneath a lost directory for one rule.
    fn clear_pending_under(&mut self, rule_idx: usize, dir: &Path) {
        // Retain only entries outside the invalidated subtree.
        self.pending_new_files
            .retain(|(idx, path), _| !(*idx == rule_idx && path.starts_with(dir)));
    }

    // Emit an observable coverage-loss event.
    fn emit_coverage_lost(&mut self, path: &Path, reason: &str) {
        // Log and optionally webhook the degraded-coverage state.
        let event = new_event(
            "coverage_lost",
            &path.to_string_lossy(),
            vec![reason.to_string()],
            None,
            None,
            None,
        );
        self.emit(event);
    }

    // Read a completed file once with bounded size, then run scanners.
    fn scan_file(&mut self, path: &Path, rule_idx: usize) {
        // Read via bounded helper using canonical root and symlink policy.
        let root = self.canonical_roots[rule_idx].clone();
        let max_bytes = self.config.max_scan_bytes;
        let data = match read_limited_file(path, &root, max_bytes) {
            Ok(BoundedRead::Data(data)) => data,
            Ok(BoundedRead::TooLarge(size)) => {
                eprintln!(
                    "rustwatch: skipping scan of {} ({} bytes > limit)",
                    path.display(),
                    size
                );
                return;
            }
            Ok(BoundedRead::Unsupported) => return,
            Ok(BoundedRead::Vanished) => return,
            Err(err) => {
                eprintln!("rustwatch: cannot read {}: {err}", path.display());
                return;
            }
        };
        // Build scanner context and run pre-resolved scanners.
        let ctx = FileContext {
            path: path.to_path_buf(),
            size: data.len() as u64,
        };
        let scanners = self.scanners[rule_idx].clone();
        let findings = scanner::scan_with(&scanners, &ctx, &data);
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

// Initial close of a new file scans only when new-file scanning is enabled.
fn scans_on_initial_close(inspect_new: bool) -> bool {
    // Preserve documented create/close policy.
    inspect_new
}

// Moved-in files scan when new or modified inspection is enabled.
fn scans_on_move_in(inspect_new: bool, watch_mods: bool, inspect_mod: bool) -> bool {
    // Compatibility: moved-in files follow either enabled content policy.
    inspect_new || (watch_mods && inspect_mod)
}

// Later edits scan only when modification watching and inspection are both enabled.
fn scans_on_later_edit(watch_mods: bool, inspect_mod: bool) -> bool {
    // Modification path requires both switches.
    watch_mods && inspect_mod
}

// Open once, constrain beneath root, and read at most max_bytes + 1.
fn read_limited_file(path: &Path, root: &Path, max_bytes: u64) -> Result<BoundedRead, String> {
    // Resolve path and ensure it stays beneath the configured canonical root.
    let canonical = match fs::canonicalize(path) {
        Ok(path) => path,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BoundedRead::Vanished),
        Err(err) => return Err(format!("cannot resolve path: {err}")),
    };
    if !canonical.starts_with(root) {
        return Err("path escapes watched root".to_string());
    }
    // Open without following a final symlink.
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BoundedRead::Vanished),
        Err(err) => return Err(format!("open failed: {err}")),
    };
    // Check regular-file type and size on the opened handle.
    let meta = file
        .metadata()
        .map_err(|err| format!("metadata failed: {err}"))?;
    if !meta.is_file() {
        return Ok(BoundedRead::Unsupported);
    }
    if meta.len() > max_bytes {
        return Ok(BoundedRead::TooLarge(meta.len()));
    }
    // Read at most limit + 1 bytes to detect growth during read.
    let limit = max_bytes
        .checked_add(1)
        .ok_or_else(|| "max_scan_bytes overflow".to_string())?;
    let mut data = Vec::new();
    file.take(limit)
        .read_to_end(&mut data)
        .map_err(|err| format!("read failed: {err}"))?;
    if data.len() as u64 > max_bytes {
        return Ok(BoundedRead::TooLarge(data.len() as u64));
    }
    Ok(BoundedRead::Data(data))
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
    use std::time::{SystemTime, UNIX_EPOCH};

    // Create a unique temporary directory for read-limit tests.
    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rustwatch-watcher-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        // SHA-256("abc") is a standard reference value.
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn bounded_read_handles_exact_and_oversize_files() {
        // Exact limit reads; one byte over reports TooLarge.
        let dir = temp_dir("limit");
        let root = fs::canonicalize(&dir).expect("canonical root");
        let exact = dir.join("exact.txt");
        fs::write(&exact, b"12345").expect("write exact");
        match read_limited_file(&exact, &root, 5).expect("read exact") {
            BoundedRead::Data(data) => assert_eq!(data, b"12345"),
            _ => panic!("exact file should be read"),
        }
        let over = dir.join("over.txt");
        fs::write(&over, b"123456").expect("write over");
        match read_limited_file(&over, &root, 5).expect("read over") {
            BoundedRead::TooLarge(size) => assert_eq!(size, 6),
            _ => panic!("over-limit file should be TooLarge"),
        }
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn bounded_read_rejects_symlink_and_path_escape() {
        // Symlinks are rejected by O_NOFOLLOW; outside-root paths are rejected.
        let dir = temp_dir("symlink");
        let root = fs::canonicalize(&dir).expect("canonical root");
        let target = dir.join("target.txt");
        fs::write(&target, b"data").expect("write target");
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(read_limited_file(&link, &root, 10).is_err());
        let outside =
            std::env::temp_dir().join(format!("rustwatch-outside-{}.txt", std::process::id()));
        fs::write(&outside, b"data").expect("write outside");
        let err = read_limited_file(&outside, &root, 10).expect_err("outside root");
        assert!(err.contains("escapes watched root"));
        fs::remove_dir_all(dir).ok();
        fs::remove_file(outside).ok();
    }
    #[test]
    fn policy_matrix_matches_documented_behavior() {
        // Six switch combinations from the developer review table.
        let rows = [
            (false, false, false, [false, false, false]),
            (false, true, false, [false, false, false]),
            (false, true, true, [false, true, true]),
            (true, false, false, [true, true, false]),
            (true, true, false, [true, true, false]),
            (true, true, true, [true, true, true]),
        ];
        for (inspect_new, watch_mods, inspect_mod, expected) in rows {
            let got = [
                scans_on_initial_close(inspect_new),
                scans_on_move_in(inspect_new, watch_mods, inspect_mod),
                scans_on_later_edit(watch_mods, inspect_mod),
            ];
            assert_eq!(
                got, expected,
                "row {inspect_new}/{watch_mods}/{inspect_mod}"
            );
        }
    }
}
