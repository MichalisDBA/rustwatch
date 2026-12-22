//! Inotify watcher loop and per-event handling.

use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::event::new_event_for_path;
use crate::logger::Logger;
use crate::matcher::PathMatcher;
use crate::scanner::{self, magic, FileContext, Scanner};
use crate::webhook::AlertSender;

// Pending new-file entries expire after one day.
const PENDING_MAX_AGE: Duration = Duration::from_secs(86_400);
// Cap pending new-file state to bound memory during churn.
const PENDING_MAX_ENTRIES: usize = 50_000;
// Limit whole-map pending-state sweeps to once per minute.
const PENDING_PRUNE_INTERVAL: Duration = Duration::from_secs(60);
// Re-warn about pending capacity at most once per minute.
const PENDING_WARNING_INTERVAL: Duration = Duration::from_secs(60);
// Bound unresolved events buffered while a directory rename is resolved.
const DEFERRED_MAX_EVENTS: usize = 4096;
// Grace period for a vanished intermediate rename destination to resolve.
const UNRESOLVED_MOVE_GRACE: Duration = Duration::from_secs(5);

// One watched directory mapped to its owning rule and identity.
#[derive(Debug, Clone)]
struct WatchTarget {
    dir: PathBuf,
    rule_idx: usize,
    dev: u64,
    ino: u64,
}

// Kernel descriptor and all rule targets sharing the watched directory.
struct WatchEntry {
    wd: WatchDescriptor,
    targets: Vec<WatchTarget>,
}

// Verified filesystem identity for one watched path.
#[derive(Debug, Clone)]
enum TargetIdentity {
    Same,
    Replaced,
    Missing,
    LookupError(String),
}

// A named file event waiting for its directory path to be verified or retired.
struct DeferredEvent {
    mask: EventMask,
    name: OsString,
}

// Platform-neutral view of one inotify event for dispatch and unit tests.
struct FsEvent {
    wd_id: i32,
    mask: EventMask,
    name: Option<OsString>,
}

// Result of waiting for inotify readability or an unresolved deadline.
enum WaitOutcome {
    Readable,
    TimedOut,
}

// Result of a bounded file read for content scanning.
#[derive(Debug)]
enum BoundedRead {
    Data(Vec<u8>),
    TooLarge(u64),
    Unsupported,
    Vanished,
}

// Outcome of tracking a newly created path.
enum TrackOutcome {
    Tracked { recovered: Option<u64> },
    Existing,
    Rejected { should_warn: bool },
}

// Tracking result keeps expiry count independent from insertion outcome.
struct TrackResult {
    outcome: TrackOutcome,
    expired: u64,
}

// Pending new-file key uses directory descriptor and basename to survive renames.
type PendingKey = (usize, i32, OsString);

// Bounded, time-pruned pending new-file tracker.
struct PendingFiles {
    entries: HashMap<PendingKey, Instant>,
    max_entries: usize,
    max_age: Duration,
    prune_interval: Duration,
    last_prune: Instant,
    rejected_since_recovery: u64,
    last_warning: Option<Instant>,
}

impl PendingFiles {
    // Create a tracker with production limits.
    fn new(now: Instant) -> Self {
        // Use production constants for the live watcher.
        Self::with_limits(
            now,
            PENDING_MAX_ENTRIES,
            PENDING_MAX_AGE,
            PENDING_PRUNE_INTERVAL,
        )
    }

    // Create a tracker with explicit limits for tests.
    fn with_limits(
        now: Instant,
        max_entries: usize,
        max_age: Duration,
        prune_interval: Duration,
    ) -> Self {
        // Initialize empty bounded state.
        Self {
            entries: HashMap::new(),
            max_entries,
            max_age,
            prune_interval,
            last_prune: now,
            rejected_since_recovery: 0,
            last_warning: None,
        }
    }

    // Track a descriptor/name key and report expired entries from any sweep.
    fn track(&mut self, key: PendingKey, now: Instant) -> TrackResult {
        // Sweep expired entries only at the configured interval.
        let mut expired = 0u64;
        if now.duration_since(self.last_prune) >= self.prune_interval {
            let before = self.entries.len();
            self.entries
                .retain(|_, seen| now.duration_since(*seen) < self.max_age);
            expired = (before - self.entries.len()) as u64;
            self.last_prune = now;
        }
        // Existing keys stay tracked without consuming capacity.
        if let Some(seen) = self.entries.get_mut(&key) {
            if now.duration_since(*seen) < self.max_age {
                return TrackResult {
                    outcome: TrackOutcome::Existing,
                    expired,
                };
            }
            // Expired existing key is refreshed explicitly.
            *seen = now;
            return TrackResult {
                outcome: TrackOutcome::Existing,
                expired,
            };
        }
        // Capacity rejection counts entries and rate-limits warnings.
        if self.entries.len() >= self.max_entries {
            self.rejected_since_recovery = self.rejected_since_recovery.saturating_add(1);
            let should_warn = self
                .last_warning
                .map(|last| now.duration_since(last) >= PENDING_WARNING_INTERVAL)
                .unwrap_or(true);
            if should_warn {
                self.last_warning = Some(now);
            }
            return TrackResult {
                outcome: TrackOutcome::Rejected { should_warn },
                expired,
            };
        }
        // Insert new key and report any rejected count recovery summary.
        self.entries.insert(key, now);
        let recovered = if self.rejected_since_recovery > 0 {
            let count = self.rejected_since_recovery;
            self.rejected_since_recovery = 0;
            Some(count)
        } else {
            None
        };
        TrackResult {
            outcome: TrackOutcome::Tracked { recovered },
            expired,
        }
    }

    // Remove a pending key, returning its start time.
    fn remove(&mut self, key: &PendingKey) -> Option<Instant> {
        // Remove exact descriptor/name entry.
        self.entries.remove(key)
    }

    // Clear all pending entries on queue overflow.
    fn clear(&mut self) {
        // Drop stale new-file timestamps after event loss.
        self.entries.clear();
    }

    // Clear pending entries belonging to one descriptor for one rule.
    fn clear_for_wd(&mut self, rule_idx: usize, wd_id: i32) {
        // Remove keys tied to the retired directory watch.
        self.entries
            .retain(|(idx, wd, _), _| !(*idx == rule_idx && *wd == wd_id));
    }

    // Clear all pending entries for one rule after configured root loss.
    fn clear_rule(&mut self, rule_idx: usize) {
        // Drop every pending creation owned by the lost rule.
        self.entries.retain(|(idx, _, _), _| *idx != rule_idx);
    }
}

// Main watcher state: config, inotify instance, watch map, and output sinks.
pub struct Watcher {
    config: Config,
    logger: Logger,
    alerts: AlertSender,
    inotify: Inotify,
    targets: HashMap<i32, WatchEntry>,
    deferred: HashMap<(i32, usize), VecDeque<DeferredEvent>>,
    deferred_count: usize,
    deferred_overflow_reported: bool,
    unresolved: HashMap<(i32, usize), Instant>,
    superseded_until: HashMap<usize, Instant>,
    matchers: Vec<PathMatcher>,
    scanners: Vec<Vec<&'static dyn Scanner>>,
    canonical_roots: Vec<PathBuf>,
    pending: PendingFiles,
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
            .map(|rule| {
                let names = rule.effective_scanners();
                // Keep explicitly disabled inspection disabled instead of resolving defaults.
                if names.is_empty() {
                    Ok(Vec::new())
                } else {
                    scanner::resolve(&names)
                }
            })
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
            deferred: HashMap::new(),
            deferred_count: 0,
            deferred_overflow_reported: false,
            unresolved: HashMap::new(),
            superseded_until: HashMap::new(),
            matchers,
            scanners,
            canonical_roots,
            pending: PendingFiles::new(Instant::now()),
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
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(err) => {
                            // Iterator errors are reported against the parent directory.
                            eprintln!("rustwatch: cannot read entry in {}: {err}", dir.display());
                            self.emit_coverage_lost(&dir, "directory_entry_unreadable");
                            continue;
                        }
                    };
                    let file_type = match entry.file_type() {
                        Ok(file_type) => file_type,
                        Err(err) => {
                            eprintln!("rustwatch: cannot stat entry in {}: {err}", dir.display());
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
        // Watch file events plus self-move detection.
        let mask =
            WatchMask::CREATE | WatchMask::MOVED_TO | WatchMask::CLOSE_WRITE | WatchMask::MOVE_SELF;
        let wd = self
            .inotify
            .watches()
            .add(dir, mask)
            .map_err(|err| format!("watch {}: {err}", dir.display()))?;
        // Capture directory identity to reject stale moved-out events.
        let meta = fs::metadata(dir).map_err(|err| format!("metadata {}: {err}", dir.display()))?;
        if !meta.is_dir() {
            return Err(format!(
                "watch target is not a directory: {}",
                dir.display()
            ));
        }
        let dev = meta.dev();
        let ino = meta.ino();
        let wd_id = wd.get_watch_descriptor_id();
        // Rebase this rule's paths only when the descriptor kept the same inode.
        let previous = self.targets.get(&wd_id).and_then(|entry| {
            entry
                .targets
                .iter()
                .find(|target| target.rule_idx == rule_idx)
                .cloned()
        });
        if let Some(old_target) = &previous {
            if old_target.dir != dir && old_target.dev == dev && old_target.ino == ino {
                self.rebase_watch_paths(&old_target.dir, dir, rule_idx);
            }
        }
        // Replace the rule's target on this descriptor or append a new rule.
        let entry = self.targets.entry(wd_id).or_insert_with(|| WatchEntry {
            wd: wd.clone(),
            targets: Vec::new(),
        });
        if let Some(existing) = entry
            .targets
            .iter_mut()
            .find(|target| target.rule_idx == rule_idx)
        {
            existing.dir = dir.to_path_buf();
            existing.dev = dev;
            existing.ino = ino;
        } else {
            entry.targets.push(WatchTarget {
                dir: dir.to_path_buf(),
                rule_idx,
                dev,
                ino,
            });
        }
        // Replay withheld events once the destination path is verified.
        self.unresolved.remove(&(wd_id, rule_idx));
        self.replay_deferred(wd_id, rule_idx);
        Ok(())
    }

    // Rewrite mapped paths after a watched directory rename.
    fn rebase_watch_paths(&mut self, old_dir: &Path, new_dir: &Path, rule_idx: usize) {
        // Clear unresolved state for targets that now resolve beneath old_dir.
        let resolved: Vec<(i32, usize)> = self
            .unresolved
            .keys()
            .filter(|(wd_id, rule)| {
                *rule == rule_idx
                    && self
                        .targets
                        .get(wd_id)
                        .and_then(|entry| {
                            entry
                                .targets
                                .iter()
                                .find(|target| target.rule_idx == rule_idx)
                        })
                        .map(|target| target.dir.starts_with(old_dir))
                        .unwrap_or(false)
            })
            .copied()
            .collect();
        for key in resolved {
            self.unresolved.remove(&key);
        }
        // Update every rule target beneath the renamed directory.
        for entry in self.targets.values_mut() {
            for target in entry.targets.iter_mut() {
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
            let now = Instant::now();
            self.expire_unresolved(now);
            // Wake for unresolved deadlines while waiting for more events.
            if let Some(deadline) = self.unresolved_deadline() {
                match self.wait_for_events(deadline)? {
                    // Deadline elapsed without readiness; refresh clock before reading.
                    WaitOutcome::TimedOut => continue,
                    WaitOutcome::Readable => {}
                }
                let events = match self.inotify.read_events(&mut buffer) {
                    Ok(events) => events,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(err) => return Err(format!("inotify read failed: {err}")),
                };
                for event in events {
                    let fs_event = FsEvent {
                        wd_id: event.wd.get_watch_descriptor_id(),
                        mask: event.mask,
                        name: event.name.map(|name| name.to_os_string()),
                    };
                    self.dispatch_event(fs_event)?;
                }
            } else {
                let events = match self.inotify.read_events_blocking(&mut buffer) {
                    Ok(events) => events,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(err) => return Err(format!("inotify read failed: {err}")),
                };
                for event in events {
                    let fs_event = FsEvent {
                        wd_id: event.wd.get_watch_descriptor_id(),
                        mask: event.mask,
                        name: event.name.map(|name| name.to_os_string()),
                    };
                    self.dispatch_event(fs_event)?;
                }
            }
        }
    }

    // Retire unresolved directory targets whose move grace period elapsed.
    fn expire_unresolved(&mut self, now: Instant) {
        // Drop expired intermediate-destination markers.
        self.superseded_until.retain(|_, deadline| *deadline > now);
        // Retire targets whose destination could not be resolved in time.
        let expired: Vec<(i32, usize)> = self
            .unresolved
            .iter()
            .filter(|(_, deadline)| **deadline <= now)
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            self.unresolved.remove(&key);
            let target = self.targets.get(&key.0).and_then(|entry| {
                entry
                    .targets
                    .iter()
                    .find(|target| target.rule_idx == key.1)
                    .cloned()
            });
            if let Some(target) = target {
                eprintln!(
                    "rustwatch: unresolved directory move timed out for {}",
                    target.dir.display()
                );
                self.retire_subtree(key.1, &target.dir);
            }
        }
    }

    // Earliest unresolved move deadline, if any.
    fn unresolved_deadline(&self) -> Option<Instant> {
        // Pick the closest deadline across unresolved directory targets.
        self.unresolved.values().min().copied()
    }

    // Poll the inotify descriptor until readable or deadline.
    fn wait_for_events(&mut self, deadline: Instant) -> Result<WaitOutcome, String> {
        // Recompute remaining time after EINTR so grace does not extend.
        let mut pollfd = libc::pollfd {
            fd: self.inotify.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout_ms = poll_timeout_ms(remaining);
            pollfd.revents = 0;
            let result = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
            if result == 0 {
                return Ok(WaitOutcome::TimedOut);
            }
            if result > 0 {
                // Descriptor errors are fatal and reported explicitly.
                let errors = libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;
                if pollfd.revents & errors != 0 {
                    return Err(format!("inotify poll error: revents {:#x}", pollfd.revents));
                }
                if pollfd.revents & libc::POLLIN != 0 {
                    return Ok(WaitOutcome::Readable);
                }
                return Err(format!(
                    "inotify poll unexpected revents: {:#x}",
                    pollfd.revents
                ));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll failed: {err}"));
        }
    }

    // Keep a stale child unresolved while a superseded rename may resolve.
    fn defer_or_retire_moved(&mut self, wd_id: i32, target: &WatchTarget, now: Instant) {
        // Existing unresolved targets wait until their bounded deadline.
        let key = (wd_id, target.rule_idx);
        if let Some(deadline) = self.unresolved.get(&key).copied() {
            if now < deadline {
                return;
            }
            self.unresolved.remove(&key);
            self.retire_subtree(target.rule_idx, &target.dir);
            return;
        }
        // A vanished destination on this rule suggests a chained in-tree rename.
        let superseded = self
            .superseded_until
            .get(&target.rule_idx)
            .map(|deadline| now < *deadline)
            .unwrap_or(false);
        if superseded {
            self.unresolved.insert(key, now + UNRESOLVED_MOVE_GRACE);
        } else {
            self.retire_subtree(target.rule_idx, &target.dir);
        }
    }

    // Dispatch one inotify event while preserving verified directory identity.
    fn dispatch_event(&mut self, event: FsEvent) -> Result<(), String> {
        // Overflow means events may be missing; reset unresolved state visibly.
        if event.mask.contains(EventMask::Q_OVERFLOW) {
            self.pending.clear();
            self.clear_all_deferred();
            eprintln!("rustwatch: inotify queue overflow; events may be missed");
            self.emit_coverage_lost(Path::new(""), "inotify_queue_overflow");
            return Ok(());
        }
        // Self-move requires resolving in-tree moves before retiring a child.
        if event.mask.contains(EventMask::MOVE_SELF) {
            return self.handle_move_self(event.wd_id);
        }
        // Invalidated watches require a visible state update.
        if event.mask.contains(EventMask::IGNORED) {
            return self.handle_ignored(event.wd_id);
        }
        // Named directory entry events carry the entry name.
        let Some(name) = event.name else {
            return Ok(());
        };
        self.handle_named_event(event.wd_id, event.mask, name)
    }

    // Process a directory MOVE_SELF after checking all rules on its descriptor.
    fn handle_move_self(&mut self, wd_id: i32) -> Result<(), String> {
        // Classify every rule sharing the descriptor before retiring any of them.
        let Some(entry) = self.targets.get(&wd_id) else {
            return Ok(());
        };
        let classified: Vec<(WatchTarget, TargetIdentity)> = entry
            .targets
            .iter()
            .cloned()
            .map(|target| {
                let identity = classify_target(&target);
                (target, identity)
            })
            .collect();
        // Configured root self-move is fatal coverage loss; keep lookup errors visible.
        if let Some((root, identity)) = classified
            .iter()
            .find(|(target, _)| self.is_root_target(target))
        {
            return match identity {
                TargetIdentity::LookupError(detail) => {
                    self.fail_root(root, "root_lookup_failed", Some(detail))
                }
                _ => self.fail_root(root, "root_moved", None),
            };
        }
        // In-tree moves were rebased by MOVED_TO; stale children may still resolve.
        let now = Instant::now();
        for (target, identity) in classified {
            match identity {
                TargetIdentity::Same => {
                    self.unresolved.remove(&(wd_id, target.rule_idx));
                    self.replay_deferred(wd_id, target.rule_idx);
                }
                TargetIdentity::LookupError(detail) => {
                    eprintln!(
                        "rustwatch: cannot verify moved directory {}: {detail}",
                        target.dir.display()
                    );
                    self.defer_or_retire_moved(wd_id, &target, now);
                }
                TargetIdentity::Replaced | TargetIdentity::Missing => {
                    self.defer_or_retire_moved(wd_id, &target, now);
                }
            }
        }
        Ok(())
    }

    // Process an IGNORED watch after checking root identity before removing state.
    fn handle_ignored(&mut self, wd_id: i32) -> Result<(), String> {
        // Classify shared rules before removing the descriptor mapping.
        let Some(entry) = self.targets.get(&wd_id) else {
            return Ok(());
        };
        let classified: Vec<(WatchTarget, TargetIdentity)> = entry
            .targets
            .iter()
            .cloned()
            .map(|target| {
                let identity = classify_target(&target);
                (target, identity)
            })
            .collect();
        // Check for any lost configured root before retiring other rules.
        let root_issue = classified
            .iter()
            .find(|(target, identity)| {
                self.is_root_target(target) && !matches!(identity, TargetIdentity::Same)
            })
            .or_else(|| {
                classified
                    .iter()
                    .find(|(target, _)| self.is_root_target(target))
            });
        if let Some((root, identity)) = root_issue {
            return self.fail_root_identity(root, identity);
        }
        // The kernel removed this watch; report every non-root rule target lost.
        self.targets.remove(&wd_id);
        self.remove_deferred_for_wd(wd_id);
        self.unresolved.retain(|(wd, _), _| *wd != wd_id);
        for (target, _) in classified {
            self.pending.clear_for_wd(target.rule_idx, wd_id);
            self.emit_coverage_lost(&target.dir, "watch_invalidated");
        }
        Ok(())
    }

    // Process a named file or directory event for all rules on a descriptor.
    fn handle_named_event(
        &mut self,
        wd_id: i32,
        mask: EventMask,
        name: OsString,
    ) -> Result<(), String> {
        // Classify all rules sharing the descriptor before mutating state.
        let Some(entry) = self.targets.get(&wd_id) else {
            return Ok(());
        };
        let classified: Vec<(WatchTarget, TargetIdentity)> = entry
            .targets
            .iter()
            .cloned()
            .map(|target| {
                let identity = classify_target(&target);
                (target, identity)
            })
            .collect();
        if classified.is_empty() {
            return Ok(());
        }
        // Any identity mismatch on a configured root is fatal before retirement.
        if let Some((root, identity)) = classified.iter().find(|(target, identity)| {
            self.is_root_target(target) && !matches!(identity, TargetIdentity::Same)
        }) {
            return self.fail_root_identity(root, identity);
        }
        // Process each rule target with its verified or withheld path.
        for (target, identity) in classified {
            if matches!(identity, TargetIdentity::Same) {
                let path = target.dir.join(&name);
                if mask.contains(EventMask::ISDIR) {
                    self.handle_directory_event(&path, target.rule_idx, mask);
                } else {
                    self.handle_file_event(path, target.rule_idx, wd_id, name.clone(), mask);
                }
            } else {
                // Withhold unverified paths; directory traversal resolves later.
                if mask.contains(EventMask::ISDIR) {
                    continue;
                }
                // Preserve original creation time in the descriptor/name key.
                if mask.contains(EventMask::CREATE) {
                    let rule = &self.config.watch[target.rule_idx];
                    if rule.inspect_new_file_contents || rule.watch_modifications {
                        self.track_pending(target.rule_idx, wd_id, name.clone(), None);
                    }
                }
                self.defer_event(
                    wd_id,
                    target.rule_idx,
                    DeferredEvent {
                        mask,
                        name: name.clone(),
                    },
                );
            }
        }
        Ok(())
    }

    // Handle a directory creation or move-in for one rule.
    fn handle_directory_event(&mut self, path: &Path, rule_idx: usize, mask: EventMask) {
        // New directories are watched recursively when configured.
        let is_new_dir = mask.contains(EventMask::CREATE) || mask.contains(EventMask::MOVED_TO);
        let recursive = self.config.watch[rule_idx].recursive;
        if !is_new_dir || !recursive {
            return;
        }
        if let Err(err) = self.add_tree(path, rule_idx, true) {
            // A vanished intermediate rename destination resolves on the next move.
            let vanished = matches!(
                fs::metadata(path),
                Err(ref error) if error.kind() == std::io::ErrorKind::NotFound
            );
            if vanished {
                self.superseded_until
                    .insert(rule_idx, Instant::now() + UNRESOLVED_MOVE_GRACE);
            } else {
                eprintln!("rustwatch: cannot watch new dir {}: {err}", path.display());
                self.emit_coverage_lost(path, "directory_watch_failed");
            }
        }
    }

    // Replay withheld events after their directory path identity is verified.
    fn replay_deferred(&mut self, wd_id: i32, rule_idx: usize) {
        // Only replay when events exist and the target is still current.
        let key = (wd_id, rule_idx);
        if !self.deferred.contains_key(&key) {
            return;
        }
        let target = self
            .targets
            .get(&wd_id)
            .and_then(|entry| entry.targets.iter().find(|t| t.rule_idx == rule_idx))
            .cloned();
        let Some(target) = target else {
            self.remove_deferred_key(key);
            return;
        };
        if !matches!(classify_target(&target), TargetIdentity::Same) {
            return;
        }
        let Some(mut events) = self.deferred.remove(&key) else {
            return;
        };
        self.deferred_count = self.deferred_count.saturating_sub(events.len());
        while let Some(event) = events.pop_front() {
            // Revalidate destination identity before emitting any path.
            let target = self
                .targets
                .get(&wd_id)
                .and_then(|entry| entry.targets.iter().find(|t| t.rule_idx == rule_idx))
                .cloned();
            let Some(target) = target else {
                break;
            };
            if !matches!(classify_target(&target), TargetIdentity::Same) {
                events.push_front(event);
                self.deferred_count = self.deferred_count.saturating_add(events.len());
                self.deferred.insert(key, events);
                return;
            }
            let path = target.dir.join(&event.name);
            self.handle_file_event(path, rule_idx, wd_id, event.name.clone(), event.mask);
        }
        if self.deferred_count == 0 {
            self.deferred_overflow_reported = false;
        }
    }

    // Buffer an unresolved file event with a bounded capacity fallback.
    fn defer_event(&mut self, wd_id: i32, rule_idx: usize, event: DeferredEvent) {
        // Drop new events once the unresolved buffer cap is reached.
        if self.deferred_count >= DEFERRED_MAX_EVENTS {
            if !self.deferred_overflow_reported {
                self.deferred_overflow_reported = true;
                eprintln!("rustwatch: deferred event buffer full; dropping unresolved events");
                self.emit_coverage_lost(Path::new(""), "deferred_events_dropped");
            }
            return;
        }
        self.deferred
            .entry((wd_id, rule_idx))
            .or_default()
            .push_back(event);
        self.deferred_count += 1;
    }

    // Drop one deferred event queue and refresh the total count.
    fn remove_deferred_key(&mut self, key: (i32, usize)) {
        // Remove queued events for one descriptor/rule pair.
        if let Some(events) = self.deferred.remove(&key) {
            self.deferred_count = self.deferred_count.saturating_sub(events.len());
        }
        if self.deferred_count == 0 {
            self.deferred_overflow_reported = false;
        }
    }

    // Drop all deferred event queues for one descriptor.
    fn remove_deferred_for_wd(&mut self, wd_id: i32) {
        // Retain queues for other descriptors and refresh cached count.
        self.deferred.retain(|(wd, _), _| *wd != wd_id);
        self.refresh_deferred_count();
    }

    // Drop all deferred event queues for one rule.
    fn remove_deferred_for_rule(&mut self, rule_idx: usize) {
        // Retain queues for other rules and refresh cached count.
        self.deferred.retain(|(_, rule), _| *rule != rule_idx);
        self.refresh_deferred_count();
    }

    // Clear all deferred events after queue overflow.
    fn clear_all_deferred(&mut self) {
        // Drop all unresolved event buffers.
        self.deferred.clear();
        self.deferred_count = 0;
        self.deferred_overflow_reported = false;
    }

    // Recompute cached deferred event count from queues.
    fn refresh_deferred_count(&mut self) {
        // Sum remaining queues after bulk removal.
        self.deferred_count = self.deferred.values().map(VecDeque::len).sum();
        if self.deferred_count == 0 {
            self.deferred_overflow_reported = false;
        }
    }

    // Check whether a target is the configured root of its rule.
    fn is_root_target(&self, target: &WatchTarget) -> bool {
        // Compare the rule's configured path with the target's current path.
        self.config
            .watch
            .get(target.rule_idx)
            .map(|rule| rule.path == target.dir)
            .unwrap_or(false)
    }

    // Record configured root loss and propagate a fatal error.
    fn fail_root(
        &mut self,
        target: &WatchTarget,
        reason: &str,
        detail: Option<&str>,
    ) -> Result<(), String> {
        // Clear pending state and emit the root-specific diagnostic.
        let path = target.dir.clone();
        self.pending.clear_rule(target.rule_idx);
        self.remove_deferred_for_rule(target.rule_idx);
        self.unresolved
            .retain(|(_, rule), _| *rule != target.rule_idx);
        self.emit_coverage_lost(&path, reason);
        let message = match reason {
            "root_moved" => format!("watched root moved: {}", path.display()),
            "root_lost" => format!("watched root lost: {}", path.display()),
            _ => format!(
                "watched root lookup failed: {}: {}",
                path.display(),
                detail.unwrap_or("lookup error")
            ),
        };
        Err(message)
    }

    // Map a target identity classification to configured root failure handling.
    fn fail_root_identity(
        &mut self,
        target: &WatchTarget,
        identity: &TargetIdentity,
    ) -> Result<(), String> {
        // Convert classification into the documented root failure reason.
        match identity {
            TargetIdentity::Same => self.fail_root(target, "root_lost", None),
            TargetIdentity::Replaced => self.fail_root(target, "root_moved", None),
            TargetIdentity::Missing => self.fail_root(target, "root_lost", None),
            TargetIdentity::LookupError(detail) => {
                self.fail_root(target, "root_lookup_failed", Some(detail))
            }
        }
    }

    // Retire all stale targets beneath a moved-out directory for one rule.
    fn retire_subtree(&mut self, rule_idx: usize, moved_dir: &Path) {
        // Collect stale descriptors for this rule beneath the moved directory.
        let mut stale_wds = Vec::new();
        for (wd_id, entry) in &self.targets {
            if entry.targets.iter().any(|target| {
                target.rule_idx == rule_idx
                    && target.dir.starts_with(moved_dir)
                    && !matches!(classify_target(target), TargetIdentity::Same)
            }) {
                stale_wds.push(*wd_id);
            }
        }
        // Remove each stale rule target and keep shared descriptors for other rules.
        let mut retired_any = false;
        for wd_id in stale_wds {
            let mut removed = false;
            let mut remove_entry = false;
            if let Some(entry) = self.targets.get_mut(&wd_id) {
                let before = entry.targets.len();
                entry.targets.retain(|target| target.rule_idx != rule_idx);
                removed = entry.targets.len() != before;
                remove_entry = entry.targets.is_empty();
            }
            if remove_entry {
                if let Some(entry) = self.targets.remove(&wd_id) {
                    let _ = self.inotify.watches().remove(entry.wd);
                }
            }
            if removed {
                retired_any = true;
                self.unresolved.remove(&(wd_id, rule_idx));
                self.pending.clear_for_wd(rule_idx, wd_id);
                self.remove_deferred_key((wd_id, rule_idx));
            }
        }
        // Report one diagnostic for the moved-out subtree root.
        if retired_any {
            self.emit_coverage_lost(moved_dir, "watch_invalidated");
        }
    }

    // Handle create/move-in/close-write events for one file and rule.
    fn handle_file_event(
        &mut self,
        path: PathBuf,
        rule_idx: usize,
        wd_id: i32,
        name: OsString,
        mask: EventMask,
    ) {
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
                self.track_pending(rule_idx, wd_id, name.clone(), Some(&path));
            }
        }

        // Close of a writable file: handle initial close of new files or later modifications.
        if mask.contains(EventMask::CLOSE_WRITE) {
            if self
                .pending
                .remove(&(rule_idx, wd_id, name.clone()))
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
            let size = regular_file_size(path);
            let event = new_event_for_path("file_modified", path, vec![reason], size, None, None);
            self.emit(event);
        }
        // Optional content scan for modified files.
        if scans_on_later_edit(watch_mods, inspect_modified) {
            self.scan_file(path, rule_idx);
        }
    }

    // Emit a filename-match event with best-effort size metadata.
    fn emit_filename_match(&mut self, path: &Path, reason: String) {
        // No-follow size reporting matches content-scan policy.
        let size = regular_file_size(path);
        let event = new_event_for_path("filename_match", path, vec![reason], size, None, None);
        self.emit(event);
    }

    // Track a newly created descriptor/name key with bounded size and expiry.
    fn track_pending(&mut self, rule_idx: usize, wd_id: i32, name: OsString, path: Option<&Path>) {
        // Use the current instant for live tracking.
        self.track_pending_at(rule_idx, wd_id, name, Instant::now(), path);
    }

    // Track pending state at an explicit time and translate sweep outcomes.
    fn track_pending_at(
        &mut self,
        rule_idx: usize,
        wd_id: i32,
        name: OsString,
        now: Instant,
        path: Option<&Path>,
    ) {
        // Delegate bounded tracking and report expiry independently of outcome.
        let result = self.pending.track((rule_idx, wd_id, name), now);
        if result.expired > 0 {
            eprintln!(
                "rustwatch: expired {} pending new-file entries",
                result.expired
            );
            self.emit_coverage_lost(Path::new(""), "pending_entries_expired");
        }
        match result.outcome {
            TrackOutcome::Tracked { recovered } => {
                if let Some(count) = recovered {
                    eprintln!(
                        "rustwatch: pending new-file tracking recovered; {count} creations were not tracked"
                    );
                    self.emit_coverage_lost(
                        Path::new(""),
                        &format!("pending_limit_recovered:{count}"),
                    );
                }
            }
            TrackOutcome::Existing => {}
            TrackOutcome::Rejected { should_warn } => {
                if should_warn {
                    eprintln!(
                        "rustwatch: pending new-file limit reached; content scan may skip a close"
                    );
                    self.emit_coverage_lost(path.unwrap_or(Path::new("")), "pending_limit_reached");
                }
            }
        }
    }

    // Emit an observable coverage-loss event.
    fn emit_coverage_lost(&mut self, path: &Path, reason: &str) {
        // Log and optionally webhook the degraded-coverage state.
        let event = new_event_for_path(
            "coverage_lost",
            path,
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
        // Emit content findings with hash and ELF-aware magic type.
        let reasons = findings.iter().map(|finding| finding.label()).collect();
        let event = new_event_for_path(
            "content_match",
            path,
            reasons,
            Some(data.len() as u64),
            Some(sha256_hex(&data)),
            Some(event_magic(&findings, &data)),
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

// Choose content-event magic, preferring ELF when the ELF scanner matched.
fn event_magic(findings: &[crate::scanner::Finding], data: &[u8]) -> String {
    // Overlapping signatures still report elf for any ELF finding.
    if findings.iter().any(|finding| finding.scanner == "elf") {
        "elf".to_string()
    } else {
        magic::sniff(data).to_string()
    }
}

// Convert remaining wait time to poll milliseconds, rounding up.
fn poll_timeout_ms(remaining: Duration) -> i32 {
    // Positive sub-millisecond waits round up to avoid busy zero-timeout polls.
    let millis = if remaining.is_zero() {
        0
    } else {
        remaining.as_nanos().div_ceil(1_000_000)
    };
    millis.min(i32::MAX as u128) as i32
}

// Classify whether a watched path still refers to the registered directory.
fn classify_target(target: &WatchTarget) -> TargetIdentity {
    // Distinguish missing paths, replaced directories, and lookup errors.
    match fs::metadata(&target.dir) {
        Ok(meta) if meta.is_dir() && meta.dev() == target.dev && meta.ino() == target.ino => {
            TargetIdentity::Same
        }
        Ok(_) => TargetIdentity::Replaced,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => TargetIdentity::Missing,
        Err(err) => TargetIdentity::LookupError(err.to_string()),
    }
}

// Report no-follow size only for regular files.
fn regular_file_size(path: &Path) -> Option<u64> {
    // Reject symlinks and non-regular files for consistent size reporting.
    fs::symlink_metadata(path)
        .ok()
        .filter(|meta| meta.is_file())
        .map(|meta| meta.len())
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
    // Open without following a final symlink or blocking on special files.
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
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    // Monotonic suffix prevents collisions across parallel unit tests.
    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

    // Create a unique temporary directory for read-limit tests.
    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let sequence = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustwatch-watcher-{label}-{}-{nanos}-{sequence}",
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

    // Build a Watcher with a temporary log file for event-sequence tests.
    fn test_watcher(config_json: &str, log: &Path) -> Watcher {
        // Reuse production construction with log-only alerting.
        let config = Config::from_json(config_json).expect("valid config");
        let logger = Logger::new(log).expect("logger");
        let alerts = AlertSender::new(None, HashMap::new()).expect("alerts");
        Watcher::new(config, logger, alerts).expect("watcher")
    }

    // Build a named event for synthetic dispatch tests.
    fn named_event(wd_id: i32, mask: EventMask, name: &str) -> FsEvent {
        // Convert the test name to the platform event representation.
        FsEvent {
            wd_id,
            mask,
            name: Some(OsString::from(name)),
        }
    }

    // Find the watch descriptor id for a rule and mapped directory.
    fn wd_for(watcher: &Watcher, rule_idx: usize, dir: &Path) -> i32 {
        // Search active rule targets for the expected path.
        watcher
            .targets
            .iter()
            .find_map(|(wd_id, entry)| {
                entry
                    .targets
                    .iter()
                    .any(|target| target.rule_idx == rule_idx && target.dir == dir)
                    .then_some(*wd_id)
            })
            .expect("watch descriptor for directory")
    }

    // Read logged events from a test log file.
    fn logged_events(log: &Path) -> Vec<crate::event::Event> {
        // Parse complete JSONL lines written by the watcher.
        fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).expect("valid event json"))
            .collect()
    }

    #[test]
    fn pending_tracker_limits_sweeps_and_recovers() {
        // Tiny tracker proves sweep interval, existing-key and recovery behavior.
        let t0 = Instant::now();
        let mut tracker =
            PendingFiles::with_limits(t0, 2, Duration::from_secs(10), Duration::from_secs(60));
        let key_a = (0, 1, OsString::from("a"));
        let key_b = (0, 1, OsString::from("b"));
        let first = tracker.track(key_a.clone(), t0);
        assert!(matches!(first.outcome, TrackOutcome::Tracked { .. }));
        assert_eq!(first.expired, 0);
        let second = tracker.track(key_b, t0);
        assert!(matches!(second.outcome, TrackOutcome::Tracked { .. }));
        // Existing key is handled before capacity rejection.
        let existing = tracker.track(key_a.clone(), t0 + Duration::from_secs(1));
        assert!(matches!(existing.outcome, TrackOutcome::Existing));
        // 1000 creates at capacity within the sweep interval are rejected without sweeps.
        for i in 0..1000 {
            let result = tracker.track(
                (0, 1, OsString::from(format!("x{i}"))),
                t0 + Duration::from_secs(2),
            );
            assert!(matches!(result.outcome, TrackOutcome::Rejected { .. }));
            assert_eq!(result.expired, 0);
        }
        assert_eq!(tracker.rejected_since_recovery, 1000);
        // Advancing past sweep interval expires old entries and tracks new keys.
        let later = t0 + Duration::from_secs(61);
        let result = tracker.track((0, 1, OsString::from("new")), later);
        assert_eq!(result.expired, 2);
        match result.outcome {
            TrackOutcome::Tracked { recovered } => assert_eq!(recovered, Some(1000)),
            _ => panic!("expected recovery tracking"),
        }
        assert_eq!(tracker.entries.len(), 1);
    }

    #[test]
    fn pending_expiry_emits_one_summary_per_nonempty_sweep() {
        // Tiny tracker limits plus explicit clock verify event output and map length.
        let dir = temp_dir("pending-expiry");
        let watched = dir.join("watched");
        fs::create_dir_all(&watched).expect("watched");
        let log = dir.join("events.jsonl");
        let config = format!(
            r#"{{
              "watch": [{{ "path": "{}", "match_extensions": ["flag"] }}],
              "log_file": "{}"
            }}"#,
            watched.display(),
            log.display()
        );
        let mut watcher = test_watcher(&config, &log);
        let t0 = Instant::now();
        watcher.pending =
            PendingFiles::with_limits(t0, 10, Duration::from_secs(120), Duration::from_secs(60));
        watcher.track_pending_at(0, 1, OsString::from("a"), t0, None);
        watcher.track_pending_at(0, 1, OsString::from("b"), t0, None);
        assert_eq!(watcher.pending.entries.len(), 2);
        // Sweep at t0+65 is empty because entries are younger than max_age.
        watcher.track_pending_at(
            0,
            1,
            OsString::from("a"),
            t0 + Duration::from_secs(65),
            None,
        );
        assert!(!logged_events(&log)
            .iter()
            .any(|event| event.reasons.iter().any(|r| r == "pending_entries_expired")));
        assert_eq!(watcher.pending.entries.len(), 2);
        // Next sweep expires two entries and emits one global summary.
        watcher.track_pending_at(
            0,
            1,
            OsString::from("c"),
            t0 + Duration::from_secs(126),
            None,
        );
        let expiry_events: Vec<_> = logged_events(&log)
            .into_iter()
            .filter(|event| {
                event.event == "coverage_lost"
                    && event.path.is_empty()
                    && event.reasons == vec!["pending_entries_expired".to_string()]
            })
            .collect();
        assert_eq!(expiry_events.len(), 1);
        assert_eq!(watcher.pending.entries.len(), 1);
        // Later empty sweep emits no duplicate and keeps current entries.
        watcher.track_pending_at(
            0,
            1,
            OsString::from("d"),
            t0 + Duration::from_secs(187),
            None,
        );
        let expiry_events: Vec<_> = logged_events(&log)
            .into_iter()
            .filter(|event| {
                event.event == "coverage_lost"
                    && event.path.is_empty()
                    && event.reasons == vec!["pending_entries_expired".to_string()]
            })
            .collect();
        assert_eq!(expiry_events.len(), 1);
        assert_eq!(watcher.pending.entries.len(), 2);
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn pending_key_survives_directory_rename_by_descriptor() {
        // Pending keys use descriptor/name so rename does not require key rebasing.
        let t0 = Instant::now();
        let mut tracker = PendingFiles::new(t0);
        let key = (0, 7, OsString::from("report.php"));
        tracker.track(key.clone(), t0 + Duration::from_secs(1));
        assert!(tracker.remove(&key).is_some());
        assert!(tracker.remove(&key).is_none());
    }

    #[test]
    fn queued_create_survives_parent_rename_for_both_policies() {
        // Simulate create, rename and close arriving in separate read batches.
        for policy in [(true, false, false), (true, true, true)] {
            let dir = temp_dir("queued-rename");
            let watched = dir.join("watched");
            let child = watched.join("child");
            fs::create_dir_all(&child).expect("dirs");
            let log = dir.join("events.jsonl");
            let config = format!(
                r#"{{
                  "watch": [{{
                    "path": "{}",
                    "recursive": true,
                    "match_extensions": ["flag"],
                    "inspect_new_file_contents": {},
                    "watch_modifications": {},
                    "inspect_modified_file_contents": {},
                    "scanners": ["php"]
                  }}],
                  "log_file": "{}"
                }}"#,
                watched.display(),
                policy.0,
                policy.1,
                policy.2,
                log.display()
            );
            let mut watcher = test_watcher(&config, &log);
            let root_wd = wd_for(&watcher, 0, &watched);
            let child_wd = wd_for(&watcher, 0, &child);
            // Rename parent and write file after open to match queued events.
            let current = watched.join("renamed");
            fs::rename(&child, &current).expect("rename child");
            fs::write(current.join("report.flag"), b"<?php ").expect("write file");
            // Batch 1: queued CREATE arrives while old path identity is stale.
            watcher
                .dispatch_event(named_event(child_wd, EventMask::CREATE, "report.flag"))
                .expect("dispatch create");
            assert!(logged_events(&log).is_empty());
            let pending_key = (0, child_wd, OsString::from("report.flag"));
            let created_at = *watcher
                .pending
                .entries
                .get(&pending_key)
                .expect("deferred create tracked");
            // Batch 2: parent MOVED_TO resolves the destination and replays create.
            let moved_dir = named_event(root_wd, EventMask::MOVED_TO | EventMask::ISDIR, "renamed");
            watcher.dispatch_event(moved_dir).expect("dispatch rename");
            assert_eq!(watcher.pending.entries.get(&pending_key), Some(&created_at));
            let file = current.join("report.flag");
            let types: Vec<String> = logged_events(&log)
                .into_iter()
                .filter(|event| event.path == file.to_string_lossy())
                .map(|event| event.event)
                .collect();
            assert_eq!(types, vec!["filename_match"]);
            // Batch 3: MOVE_SELF confirms in-tree resolution; close scans once.
            watcher
                .dispatch_event(FsEvent {
                    wd_id: child_wd,
                    mask: EventMask::MOVE_SELF,
                    name: None,
                })
                .expect("dispatch move self");
            watcher
                .dispatch_event(named_event(child_wd, EventMask::CLOSE_WRITE, "report.flag"))
                .expect("dispatch close");
            let events = logged_events(&log);
            let final_types: Vec<String> = events
                .iter()
                .filter(|event| event.path == file.to_string_lossy())
                .map(|event| event.event.clone())
                .collect();
            assert_eq!(final_types, vec!["filename_match", "content_match"]);
            assert!(!events.iter().any(|event| event.path.contains("/child/")));
            assert!(!events.iter().any(|event| event.event == "file_modified"));
            // A later edit follows the rule's modification policy.
            fs::write(&file, b"<?php  ").expect("edit file");
            watcher
                .dispatch_event(named_event(child_wd, EventMask::CLOSE_WRITE, "report.flag"))
                .expect("dispatch later close");
            let later_types: Vec<String> = logged_events(&log)
                .into_iter()
                .filter(|event| event.path == file.to_string_lossy())
                .map(|event| event.event)
                .collect();
            if policy.1 {
                assert_eq!(
                    later_types,
                    vec![
                        "filename_match",
                        "content_match",
                        "file_modified",
                        "content_match"
                    ]
                );
            } else {
                assert_eq!(later_types, vec!["filename_match", "content_match"]);
            }
            fs::remove_dir_all(dir).ok();
        }
    }

    #[test]
    fn queued_nested_child_rename_replays_file_for_final_path() {
        // A queued create in a nested directory follows a top-level rename.
        let dir = temp_dir("queued-nested");
        let watched = dir.join("watched");
        let child = watched.join("child");
        let nested = child.join("nested");
        fs::create_dir_all(&nested).expect("nested dirs");
        let log = dir.join("events.jsonl");
        let config = format!(
            r#"{{
              "watch": [{{
                "path": "{}",
                "recursive": true,
                "match_extensions": ["flag"],
                "inspect_new_file_contents": true,
                "scanners": ["php"]
              }}],
              "log_file": "{}"
            }}"#,
            watched.display(),
            log.display()
        );
        let mut watcher = test_watcher(&config, &log);
        let root_wd = wd_for(&watcher, 0, &watched);
        let child_wd = wd_for(&watcher, 0, &child);
        let nested_wd = wd_for(&watcher, 0, &nested);
        let renamed = watched.join("renamed");
        fs::rename(&child, &renamed).expect("rename parent");
        let final_file = renamed.join("nested").join("report.flag");
        fs::write(&final_file, b"<?php ").expect("write final file");
        watcher
            .dispatch_event(named_event(nested_wd, EventMask::CREATE, "report.flag"))
            .expect("dispatch nested create");
        watcher
            .dispatch_event(named_event(
                root_wd,
                EventMask::MOVED_TO | EventMask::ISDIR,
                "renamed",
            ))
            .expect("dispatch parent rename");
        watcher
            .dispatch_event(FsEvent {
                wd_id: child_wd,
                mask: EventMask::MOVE_SELF,
                name: None,
            })
            .expect("dispatch move self");
        watcher
            .dispatch_event(named_event(
                nested_wd,
                EventMask::CLOSE_WRITE,
                "report.flag",
            ))
            .expect("dispatch nested close");
        let events = logged_events(&log);
        let final_types: Vec<String> = events
            .iter()
            .filter(|event| event.path == final_file.to_string_lossy())
            .map(|event| event.event.clone())
            .collect();
        assert_eq!(final_types, vec!["filename_match", "content_match"]);
        assert!(!events.iter().any(|event| event.path.contains("/child/")));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn queued_rename_replays_for_two_overlapping_rules() {
        // A rename beneath an overlapping parent/child pair resolves for both rules.
        let dir = temp_dir("queued-overlap");
        let watched = dir.join("watched");
        let child = watched.join("child");
        let inner = child.join("inner");
        fs::create_dir_all(&inner).expect("dirs");
        let log = dir.join("events.jsonl");
        let config = format!(
            r#"{{
              "watch": [
                {{ "path": "{}", "recursive": true,
                   "match_extensions": ["flag"], "inspect_new_file_contents": true,
                   "scanners": ["php"] }},
                {{ "path": "{}", "recursive": true,
                   "match_extensions": ["flag"], "inspect_new_file_contents": true,
                   "scanners": ["php"] }}
              ],
              "log_file": "{}"
            }}"#,
            watched.display(),
            child.display(),
            log.display()
        );
        let mut watcher = test_watcher(&config, &log);
        let child_wd = wd_for(&watcher, 0, &child);
        let inner_wd = wd_for(&watcher, 0, &inner);
        let renamed = child.join("inner2");
        fs::rename(&inner, &renamed).expect("rename inner");
        let final_file = renamed.join("report.flag");
        fs::write(&final_file, b"<?php ").expect("write");
        watcher
            .dispatch_event(named_event(inner_wd, EventMask::CREATE, "report.flag"))
            .expect("dispatch create");
        watcher
            .dispatch_event(named_event(
                child_wd,
                EventMask::MOVED_TO | EventMask::ISDIR,
                "inner2",
            ))
            .expect("dispatch rename");
        watcher
            .dispatch_event(FsEvent {
                wd_id: inner_wd,
                mask: EventMask::MOVE_SELF,
                name: None,
            })
            .expect("dispatch move self");
        watcher
            .dispatch_event(named_event(inner_wd, EventMask::CLOSE_WRITE, "report.flag"))
            .expect("dispatch close");
        let events = logged_events(&log);
        let final_types: Vec<String> = events
            .iter()
            .filter(|event| event.path == final_file.to_string_lossy())
            .map(|event| event.event.clone())
            .collect();
        assert_eq!(
            final_types,
            vec![
                "filename_match",
                "filename_match",
                "content_match",
                "content_match"
            ]
        );
        assert!(!events.iter().any(|event| event.path.contains("/inner/")));
        assert!(!events.iter().any(|event| event.event == "file_modified"));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn modifications_only_policy_after_queued_parent_rename() {
        // Initial close stays quiet for content, later edit scans once.
        let dir = temp_dir("queued-mods-only");
        let watched = dir.join("watched");
        let child = watched.join("child");
        fs::create_dir_all(&child).expect("dirs");
        let log = dir.join("events.jsonl");
        let config = format!(
            r#"{{
              "watch": [{{
                "path": "{}",
                "recursive": true,
                "match_extensions": ["flag"],
                "inspect_new_file_contents": false,
                "watch_modifications": true,
                "inspect_modified_file_contents": true,
                "scanners": ["php"]
              }}],
              "log_file": "{}"
            }}"#,
            watched.display(),
            log.display()
        );
        let mut watcher = test_watcher(&config, &log);
        let root_wd = wd_for(&watcher, 0, &watched);
        let child_wd = wd_for(&watcher, 0, &child);
        let renamed = watched.join("renamed");
        fs::rename(&child, &renamed).expect("rename child");
        let file = renamed.join("report.flag");
        fs::write(&file, b"<?php ").expect("write");
        watcher
            .dispatch_event(named_event(child_wd, EventMask::CREATE, "report.flag"))
            .expect("dispatch create");
        watcher
            .dispatch_event(named_event(
                root_wd,
                EventMask::MOVED_TO | EventMask::ISDIR,
                "renamed",
            ))
            .expect("dispatch rename");
        watcher
            .dispatch_event(named_event(child_wd, EventMask::CLOSE_WRITE, "report.flag"))
            .expect("dispatch initial close");
        let initial: Vec<String> = logged_events(&log)
            .into_iter()
            .filter(|event| event.path == file.to_string_lossy())
            .map(|event| event.event)
            .collect();
        assert_eq!(initial, vec!["filename_match"]);
        fs::write(&file, b"<?php  ").expect("edit");
        watcher
            .dispatch_event(named_event(child_wd, EventMask::CLOSE_WRITE, "report.flag"))
            .expect("dispatch edit close");
        let later: Vec<String> = logged_events(&log)
            .into_iter()
            .filter(|event| event.path == file.to_string_lossy())
            .map(|event| event.event)
            .collect();
        assert_eq!(
            later,
            vec!["filename_match", "file_modified", "content_match"]
        );
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn overlapping_child_root_loss_is_fatal_for_both_actions() {
        // Parent/child overlapping rules exit on child root replace or deletion.
        for replace in [true, false] {
            let dir = temp_dir("overlap-root");
            let watched = dir.join("watched");
            let child = watched.join("child");
            fs::create_dir_all(&child).expect("dirs");
            let log = dir.join("events.jsonl");
            let config = format!(
                r#"{{
                  "watch": [
                    {{ "path": "{}", "recursive": true,
                       "match_extensions": ["flag"] }},
                    {{ "path": "{}", "recursive": true,
                       "match_extensions": ["flag"] }}
                  ],
                  "log_file": "{}"
                }}"#,
                watched.display(),
                child.display(),
                log.display()
            );
            let mut watcher = test_watcher(&config, &log);
            let child_wd = wd_for(&watcher, 1, &child);
            if replace {
                fs::rename(&child, dir.join("retired")).expect("rename child");
                fs::create_dir(&child).expect("replacement");
            } else {
                fs::remove_dir(&child).expect("remove child");
            }
            let err = watcher
                .dispatch_event(named_event(child_wd, EventMask::CREATE, "queued.flag"))
                .expect_err("child root loss is fatal");
            let expected_reason = if replace {
                assert!(err.contains("watched root moved"));
                "root_moved"
            } else {
                assert!(err.contains("watched root lost"));
                "root_lost"
            };
            let events = logged_events(&log);
            assert!(events.iter().any(|event| {
                event.event == "coverage_lost"
                    && event.path == child.to_string_lossy()
                    && event.reasons.iter().any(|reason| reason == expected_reason)
            }));
            // Parent rule mapping was not retired before root failure.
            assert!(watcher.targets.values().any(|entry| entry
                .targets
                .iter()
                .any(|target| target.rule_idx == 0 && target.dir == child)));
            fs::remove_dir_all(dir).ok();
        }
    }

    // Run a deterministic two-rename sequence and assert final-path policy.
    fn assert_chained_parent_rename(policy: (bool, bool, bool), split_moves: bool) {
        // Prepare watched tree and capture descriptors before both renames.
        let dir = temp_dir("chained-rename");
        let watched = dir.join("watched");
        let child = watched.join("child");
        let nested = child.join("nested");
        fs::create_dir_all(&nested).expect("dirs");
        let log = dir.join("events.jsonl");
        let config = format!(
            r#"{{
              "watch": [{{
                "path": "{}",
                "recursive": true,
                "match_extensions": ["flag"],
                "inspect_new_file_contents": {},
                "watch_modifications": {},
                "inspect_modified_file_contents": {},
                "scanners": ["php"]
              }}],
              "log_file": "{}"
            }}"#,
            watched.display(),
            policy.0,
            policy.1,
            policy.2,
            log.display()
        );
        let mut watcher = test_watcher(&config, &log);
        let root_wd = wd_for(&watcher, 0, &watched);
        let child_wd = wd_for(&watcher, 0, &child);
        let nested_wd = wd_for(&watcher, 0, &nested);
        // Both renames complete before dispatch so the intermediate path vanished.
        let middle = watched.join("processing");
        let final_dir = watched.join("published");
        fs::rename(&child, &middle).expect("first rename");
        fs::rename(&middle, &final_dir).expect("second rename");
        let file = final_dir.join("nested").join("report.flag");
        fs::write(&file, b"<?php ").expect("write file");
        // Queue the initial create on the nested descriptor.
        watcher
            .dispatch_event(named_event(nested_wd, EventMask::CREATE, "report.flag"))
            .expect("dispatch create");
        if split_moves {
            // Split each rename phase across separate dispatch batches.
            watcher
                .dispatch_event(named_event(
                    root_wd,
                    EventMask::MOVED_TO | EventMask::ISDIR,
                    "processing",
                ))
                .expect("dispatch vanished destination");
            watcher
                .dispatch_event(FsEvent {
                    wd_id: child_wd,
                    mask: EventMask::MOVE_SELF,
                    name: None,
                })
                .expect("dispatch first move self");
            assert!(watcher.unresolved.contains_key(&(child_wd, 0)));
            assert!(!logged_events(&log)
                .iter()
                .any(|event| event.event == "coverage_lost"));
            watcher
                .dispatch_event(named_event(
                    root_wd,
                    EventMask::MOVED_TO | EventMask::ISDIR,
                    "published",
                ))
                .expect("dispatch final destination");
            assert!(!watcher.unresolved.contains_key(&(child_wd, 0)));
        } else {
            // First destination is gone before dispatch; final resolves in tree.
            watcher
                .dispatch_event(named_event(
                    root_wd,
                    EventMask::MOVED_TO | EventMask::ISDIR,
                    "processing",
                ))
                .expect("dispatch vanished destination");
            watcher
                .dispatch_event(FsEvent {
                    wd_id: child_wd,
                    mask: EventMask::MOVE_SELF,
                    name: None,
                })
                .expect("dispatch first move self");
            watcher
                .dispatch_event(named_event(
                    root_wd,
                    EventMask::MOVED_TO | EventMask::ISDIR,
                    "published",
                ))
                .expect("dispatch final destination");
        }
        // Second self-move confirms the resolved destination; close scans once.
        watcher
            .dispatch_event(FsEvent {
                wd_id: child_wd,
                mask: EventMask::MOVE_SELF,
                name: None,
            })
            .expect("dispatch second move self");
        watcher
            .dispatch_event(named_event(
                nested_wd,
                EventMask::CLOSE_WRITE,
                "report.flag",
            ))
            .expect("dispatch close");
        let events = logged_events(&log);
        let final_types: Vec<String> = events
            .iter()
            .filter(|event| event.path == file.to_string_lossy())
            .map(|event| event.event.clone())
            .collect();
        let switch_profile = match policy {
            (true, false, false) => true,
            (false, true, true) => false,
            (true, true, true) => true,
            _ => panic!("unsupported test policy"),
        };
        if switch_profile {
            assert_eq!(final_types, vec!["filename_match", "content_match"]);
        } else {
            assert_eq!(final_types, vec!["filename_match"]);
        }
        assert!(!events.iter().any(|event| {
            event.path.contains("/child/") || event.path.contains("/processing/")
        }));
        assert!(!events.iter().any(|event| event.event == "coverage_lost"));
        assert!(!events.iter().any(|event| event.event == "file_modified"));
        // Later edit follows the policy switches exactly once.
        fs::write(&file, b"<?php  ").expect("edit file");
        watcher
            .dispatch_event(named_event(
                nested_wd,
                EventMask::CLOSE_WRITE,
                "report.flag",
            ))
            .expect("dispatch edit close");
        let later_types: Vec<String> = logged_events(&log)
            .into_iter()
            .filter(|event| event.path == file.to_string_lossy())
            .map(|event| event.event)
            .collect();
        if policy.1 {
            if switch_profile {
                assert_eq!(
                    later_types,
                    vec![
                        "filename_match",
                        "content_match",
                        "file_modified",
                        "content_match"
                    ]
                );
            } else {
                assert_eq!(
                    later_types,
                    vec!["filename_match", "file_modified", "content_match"]
                );
            }
        } else {
            assert_eq!(later_types, vec!["filename_match", "content_match"]);
        }
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn chained_parent_rename_with_vanished_destination_replays_final_path() {
        // First destination already disappeared before dispatch.
        for policy in [
            (true, false, false),
            (false, true, true),
            (true, true, true),
        ] {
            assert_chained_parent_rename(policy, false);
        }
    }

    #[test]
    fn chained_parent_rename_split_across_reads_replays_final_path() {
        // Renames split across dispatch batches still preserve queued state.
        for policy in [
            (true, false, false),
            (false, true, true),
            (true, true, true),
        ] {
            assert_chained_parent_rename(policy, true);
        }
    }

    #[test]
    fn chained_rename_replays_for_two_overlapping_rules() {
        // Rapid rename beneath an overlapping parent/child pair resolves both.
        let dir = temp_dir("chained-overlap");
        let watched = dir.join("watched");
        let child = watched.join("child");
        let inner = child.join("inner");
        fs::create_dir_all(&inner).expect("dirs");
        let log = dir.join("events.jsonl");
        let config = format!(
            r#"{{
              "watch": [
                {{ "path": "{}", "recursive": true,
                   "match_extensions": ["flag"], "inspect_new_file_contents": true,
                   "scanners": ["php"] }},
                {{ "path": "{}", "recursive": true,
                   "match_extensions": ["flag"], "inspect_new_file_contents": true,
                   "scanners": ["php"] }}
              ],
              "log_file": "{}"
            }}"#,
            watched.display(),
            child.display(),
            log.display()
        );
        let mut watcher = test_watcher(&config, &log);
        let child_wd = wd_for(&watcher, 0, &child);
        let inner_wd = wd_for(&watcher, 0, &inner);
        let middle = child.join("mid");
        let final_dir = child.join("final");
        fs::rename(&inner, &middle).expect("first rename");
        fs::rename(&middle, &final_dir).expect("second rename");
        let file = final_dir.join("report.flag");
        fs::write(&file, b"<?php ").expect("write");
        watcher
            .dispatch_event(named_event(inner_wd, EventMask::CREATE, "report.flag"))
            .expect("dispatch create");
        watcher
            .dispatch_event(named_event(
                child_wd,
                EventMask::MOVED_TO | EventMask::ISDIR,
                "mid",
            ))
            .expect("dispatch vanished destination");
        watcher
            .dispatch_event(FsEvent {
                wd_id: inner_wd,
                mask: EventMask::MOVE_SELF,
                name: None,
            })
            .expect("dispatch first move self");
        assert!(watcher.unresolved.contains_key(&(inner_wd, 0)));
        assert!(watcher.unresolved.contains_key(&(inner_wd, 1)));
        watcher
            .dispatch_event(named_event(
                child_wd,
                EventMask::MOVED_TO | EventMask::ISDIR,
                "final",
            ))
            .expect("dispatch final destination");
        watcher
            .dispatch_event(FsEvent {
                wd_id: inner_wd,
                mask: EventMask::MOVE_SELF,
                name: None,
            })
            .expect("dispatch second move self");
        watcher
            .dispatch_event(named_event(inner_wd, EventMask::CLOSE_WRITE, "report.flag"))
            .expect("dispatch close");
        let events = logged_events(&log);
        let final_types: Vec<String> = events
            .iter()
            .filter(|event| event.path == file.to_string_lossy())
            .map(|event| event.event.clone())
            .collect();
        assert_eq!(
            final_types,
            vec![
                "filename_match",
                "filename_match",
                "content_match",
                "content_match"
            ]
        );
        assert!(!events
            .iter()
            .any(|event| { event.path.contains("/inner/") || event.path.contains("/mid/") }));
        assert!(!events.iter().any(|event| event.event == "coverage_lost"));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn unresolved_move_expires_and_reports_gap() {
        // A chained move that never resolves is retired after the grace period.
        let dir = temp_dir("unresolved-timeout");
        let watched = dir.join("watched");
        let child = watched.join("child");
        fs::create_dir_all(&child).expect("dirs");
        let log = dir.join("events.jsonl");
        let config = format!(
            r#"{{
              "watch": [{{
                "path": "{}",
                "recursive": true,
                "match_extensions": ["flag"],
                "inspect_new_file_contents": true
              }}],
              "log_file": "{}"
            }}"#,
            watched.display(),
            log.display()
        );
        let mut watcher = test_watcher(&config, &log);
        let root_wd = wd_for(&watcher, 0, &watched);
        let child_wd = wd_for(&watcher, 0, &child);
        let middle = watched.join("processing");
        let outside = dir.join("outside");
        fs::rename(&child, &middle).expect("first rename");
        fs::rename(&middle, &outside).expect("move outside");
        watcher
            .dispatch_event(named_event(child_wd, EventMask::CREATE, "report.flag"))
            .expect("dispatch create");
        watcher
            .dispatch_event(named_event(
                root_wd,
                EventMask::MOVED_TO | EventMask::ISDIR,
                "processing",
            ))
            .expect("dispatch vanished destination");
        watcher
            .dispatch_event(FsEvent {
                wd_id: child_wd,
                mask: EventMask::MOVE_SELF,
                name: None,
            })
            .expect("dispatch move self");
        assert!(watcher.unresolved.contains_key(&(child_wd, 0)));
        watcher.expire_unresolved(Instant::now() + UNRESOLVED_MOVE_GRACE + Duration::from_secs(1));
        assert!(watcher.unresolved.is_empty());
        assert!(!watcher.targets.contains_key(&child_wd));
        assert!(watcher.pending.entries.is_empty());
        assert_eq!(watcher.deferred_count, 0);
        let events = logged_events(&log);
        assert!(events.iter().any(|event| {
            event.event == "coverage_lost"
                && event.path == child.to_string_lossy()
                && event
                    .reasons
                    .iter()
                    .any(|reason| reason == "watch_invalidated")
        }));
        assert!(!events.iter().any(|event| event.event == "filename_match"));
        assert!(!events.iter().any(|event| event.event == "content_match"));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn queued_create_moved_out_is_dropped_and_reported() {
        // Queued create in a moved-out child never restores old-path alerts.
        let dir = temp_dir("queued-move-out");
        let watched = dir.join("watched");
        let child = watched.join("child");
        fs::create_dir_all(&child).expect("dirs");
        let log = dir.join("events.jsonl");
        let config = format!(
            r#"{{
              "watch": [{{
                "path": "{}",
                "recursive": true,
                "match_extensions": ["flag"],
                "inspect_new_file_contents": true
              }}],
              "log_file": "{}"
            }}"#,
            watched.display(),
            log.display()
        );
        let mut watcher = test_watcher(&config, &log);
        let child_wd = wd_for(&watcher, 0, &child);
        let retired = dir.join("retired");
        fs::rename(&child, &retired).expect("move out");
        fs::write(retired.join("report.flag"), b"<?php ").expect("write");
        watcher
            .dispatch_event(named_event(child_wd, EventMask::CREATE, "report.flag"))
            .expect("dispatch create");
        watcher
            .dispatch_event(FsEvent {
                wd_id: child_wd,
                mask: EventMask::MOVE_SELF,
                name: None,
            })
            .expect("dispatch move self");
        watcher
            .dispatch_event(named_event(child_wd, EventMask::CLOSE_WRITE, "report.flag"))
            .expect("dispatch close");
        let events = logged_events(&log);
        assert!(!events.iter().any(|event| event.event == "filename_match"));
        assert!(!events.iter().any(|event| event.event == "content_match"));
        assert!(events.iter().any(|event| {
            event.event == "coverage_lost"
                && event.path == child.to_string_lossy()
                && event.reasons.iter().any(|r| r == "watch_invalidated")
        }));
        assert!(watcher.pending.entries.is_empty());
        assert!(!watcher.targets.contains_key(&child_wd));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn busy_root_identity_mismatch_exits_before_retiring_mappings() {
        // Queued event on a replaced root must fail with root_moved and clear state.
        let dir = temp_dir("root-mismatch");
        let root_a = dir.join("root-a");
        let root_b = dir.join("root-b");
        fs::create_dir_all(&root_a).expect("root a");
        fs::create_dir_all(&root_b).expect("root b");
        let log = dir.join("events.jsonl");
        let config = format!(
            r#"{{
              "watch": [
                {{ "path": "{}", "match_extensions": ["flag"] }},
                {{ "path": "{}", "match_extensions": ["flag"],
                   "inspect_new_file_contents": true }}
              ],
              "log_file": "{}"
            }}"#,
            root_a.display(),
            root_b.display(),
            log.display()
        );
        let mut watcher = test_watcher(&config, &log);
        let wd_b = wd_for(&watcher, 1, &root_b);
        watcher.track_pending_at(1, wd_b, OsString::from("queued.flag"), Instant::now(), None);
        watcher.track_pending_at(
            0,
            wd_for(&watcher, 0, &root_a),
            OsString::from("other.flag"),
            Instant::now(),
            None,
        );
        let retired = dir.join("retired");
        fs::rename(&root_b, &retired).expect("move root");
        fs::create_dir(&root_b).expect("replacement root");
        let err = watcher
            .dispatch_event(named_event(wd_b, EventMask::CREATE, "queued.flag"))
            .expect_err("root replacement is fatal");
        assert!(err.contains("watched root moved"));
        let events = logged_events(&log);
        assert!(events.iter().any(|event| {
            event.event == "coverage_lost"
                && event.path == root_b.to_string_lossy()
                && event.reasons.iter().any(|r| r == "root_moved")
        }));
        assert_eq!(watcher.pending.entries.len(), 1);
        assert!(watcher
            .targets
            .get(&wd_b)
            .map(|entry| entry
                .targets
                .iter()
                .any(|t| t.rule_idx == 1 && t.dir == root_b))
            .unwrap_or(false));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn poll_timeout_rounds_positive_submillisecond_waits() {
        // Zero stays nonblocking; positive partial milliseconds round up.
        assert_eq!(poll_timeout_ms(Duration::ZERO), 0);
        assert_eq!(poll_timeout_ms(Duration::from_nanos(1)), 1);
        assert_eq!(poll_timeout_ms(Duration::from_nanos(1_000_000)), 1);
        assert_eq!(poll_timeout_ms(Duration::from_millis(25)), 25);
    }

    #[test]
    fn wait_for_events_reports_timeout_without_events() {
        // An idle inotify descriptor returns TimedOut rather than WouldBlock.
        let dir = temp_dir("poll-timeout");
        let watched = dir.join("watched");
        fs::create_dir_all(&watched).expect("watched");
        let log = dir.join("events.jsonl");
        let config = format!(
            r#"{{
              "watch": [{{ "path": "{}", "match_extensions": ["flag"] }}],
              "log_file": "{}"
            }}"#,
            watched.display(),
            log.display()
        );
        let mut watcher = test_watcher(&config, &log);
        let outcome = watcher
            .wait_for_events(Instant::now() + Duration::from_millis(20))
            .expect("poll timeout");
        assert!(matches!(outcome, WaitOutcome::TimedOut));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn elf_finding_forces_elf_magic_for_overlapping_signatures() {
        // Synthetic ELF prefix also matches HEIC brand; shared sniff stays unchanged.
        let data = b"\x7fELFftypheic";
        assert_eq!(magic::sniff(data), "heic");
        let ctx = FileContext {
            path: PathBuf::from("/x/overlap"),
            size: data.len() as u64,
        };
        // ELF enabled: scanner reports ELF and event magic becomes elf.
        let elf_findings = scanner::scan_files(&["elf".to_string()], &ctx, data).expect("elf scan");
        assert_eq!(event_magic(&elf_findings, data), "elf");
        // ELF disabled defaults: original behavior stays quiet for this fixture.
        let default_findings = scanner::scan_files(&[], &ctx, data).expect("default scan");
        assert!(default_findings.is_empty());
    }

    #[test]
    fn target_classification_distinguishes_identity_states() {
        // Classify same, missing, replaced and lookup error outcomes.
        let dir = temp_dir("classification");
        let path = dir.join("dir");
        fs::create_dir(&path).expect("dir");
        let meta = fs::metadata(&path).expect("meta");
        let target = WatchTarget {
            dir: path.clone(),
            rule_idx: 0,
            dev: meta.dev(),
            ino: meta.ino(),
        };
        assert!(matches!(classify_target(&target), TargetIdentity::Same));
        fs::remove_dir(&path).expect("remove dir");
        assert!(matches!(classify_target(&target), TargetIdentity::Missing));
        fs::create_dir(&path).expect("replacement dir");
        assert!(matches!(classify_target(&target), TargetIdentity::Replaced));
        let file = dir.join("file");
        fs::write(&file, b"x").expect("file");
        let bad = WatchTarget {
            dir: file.join("below"),
            rule_idx: 0,
            dev: meta.dev(),
            ino: meta.ino(),
        };
        assert!(matches!(
            classify_target(&bad),
            TargetIdentity::LookupError(_)
        ));
        fs::remove_dir_all(dir).ok();
    }
}
