//! Network behaviour that can be tuned: timeouts, the retry policy and the
//! cap on new connections per second.
//!
//! The defaults come from a full-speed test against pCloud (2026-12-31):
//!
//! * pCloud's API front end refuses new TCP connections above roughly 30 to
//!   50 new connections per second (12 parallel one-shot CLI processes ran
//!   clean, 16 had one burst of failures, 32 broke within seconds). Hence
//!   [`DEFAULT_CONNECT_RATE`] = 10 per second, and "connection refused" is
//!   retried with exponential backoff and jitter.
//! * About one connection in 3,000 was accepted and then never answered: the
//!   TLS ClientHello was retransmitted for 150 s without a reply. Hence one
//!   deadline for TCP connect plus TLS handshake, [`DEFAULT_CONNECT_TIMEOUT_SECS`]
//!   = 20 s, after which a new connection is tried (the second attempt
//!   succeeded every time in the test).
//! * With about 110 connections open, some handshakes were reset by the
//!   server; those are retried the same way.
//!
//! No request is ever sent twice because of these rules: a failed connection
//! attempt has sent nothing, so repeating it is safe for mutations too. What
//! happens after a request was sent is decided in [`crate::api`].

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Seconds allowed for one connection attempt: TCP connect plus TLS handshake.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 20;
/// Seconds a call may wait without receiving any data. This is an idle limit
/// per read, not a limit on a whole transfer: a download that keeps
/// delivering data never runs into it, however long it takes.
pub const DEFAULT_READ_TIMEOUT_SECS: u64 = 60;
/// The reply to a mutation (an upload being committed, a move) may wait at
/// least this long, whatever the read timeout: the server may be busy
/// committing, and a mutation that timed out cannot be repeated safely. This
/// is the read timeout that applied to every call up to version 0.3.0.
pub const MUTATION_REPLY_TIMEOUT: Duration = Duration::from_secs(180);
/// Longest wait for the server to accept more data while sending.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(120);
/// How many times a failed attempt is repeated.
pub const DEFAULT_RETRIES: u32 = 5;
/// New connections per second, well under the 30 to 50 at which pCloud
/// starts refusing them.
pub const DEFAULT_CONNECT_RATE: u32 = 10;
/// Pause before the first retry; doubled for every further one.
pub const RETRY_BASE_DELAY: Duration = Duration::from_millis(500);
/// Longest pause between two attempts.
pub const RETRY_MAX_DELAY: Duration = Duration::from_secs(30);
/// Name of the file in the state directory through which processes share the
/// new-connection cap.
pub const SLOT_FILE: &str = "connect.slot";

/// The longest a new connection is held back by the new-connection cap. A
/// longer wait means that more than `60 * rate` connections are queued at
/// once; the connection is then opened anyway, and the retry policy deals
/// with a refusal.
const MAX_SLOT_WAIT: Duration = Duration::from_secs(60);
/// How long to try for the lock on the shared slot file before limiting
/// within this process only (the lock is normally held for microseconds).
const LOCK_PATIENCE: Duration = Duration::from_secs(2);

/// Timeouts, retries and the new-connection cap of an [`crate::api::ApiClient`]
/// and its [`crate::transport::TlsConnector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetConfig {
    /// Budget for one connection attempt, TCP connect plus TLS handshake
    /// (`None`: no limit).
    pub connect_timeout: Option<Duration>,
    /// Longest wait for data from the server, per read (`None`: no limit).
    pub read_timeout: Option<Duration>,
    /// Longest wait for the server to accept more data (`None`: no limit).
    pub write_timeout: Option<Duration>,
    /// How many times a failed attempt is repeated (0: never).
    pub retries: u32,
    /// Pause before the first retry; doubled for every further one.
    pub retry_base: Duration,
    /// Longest pause between two attempts.
    pub retry_max: Duration,
    /// New connections per second (0: unlimited).
    pub connect_rate: u32,
}

impl Default for NetConfig {
    fn default() -> Self {
        NetConfig::from_options(DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_READ_TIMEOUT_SECS, DEFAULT_RETRIES, DEFAULT_CONNECT_RATE)
    }
}

impl NetConfig {
    /// From the command-line values: timeouts in whole seconds (0: no
    /// limit), the retry count and the new connections per second (0: unlimited).
    pub fn from_options(connect_timeout_secs: u64, read_timeout_secs: u64, retries: u32, connect_rate: u32) -> Self {
        let secs = |s: u64| (s > 0).then(|| Duration::from_secs(s));
        NetConfig {
            connect_timeout: secs(connect_timeout_secs),
            read_timeout: secs(read_timeout_secs),
            write_timeout: Some(WRITE_TIMEOUT),
            retries,
            retry_base: RETRY_BASE_DELAY,
            retry_max: RETRY_MAX_DELAY,
            connect_rate,
        }
    }

    /// The read timeout while waiting for the reply to a mutation: the
    /// configured one, but at least [`MUTATION_REPLY_TIMEOUT`].
    pub fn mutation_read_timeout(&self) -> Option<Duration> {
        self.read_timeout.map(|t| t.max(MUTATION_REPLY_TIMEOUT))
    }

    /// The pause before retry number `retry` (1 is the first retry), with
    /// random jitter; see [`backoff_delay`].
    pub fn retry_delay(&self, retry: u32) -> Duration {
        let unit = rand::Rng::gen_range(&mut rand::rngs::OsRng, 0.0..=1.0);
        backoff_delay(self.retry_base, self.retry_max, retry, unit)
    }
}

/// Exponential backoff with "equal jitter": the nominal pause is
/// `base * 2^(retry - 1)`, capped at `max`; half of it is always waited and
/// the other half is scaled by `unit` (a random number from 0 to 1). The
/// fixed half gives a server that is refusing connections time to recover;
/// the random half spreads out clients that failed at the same moment.
pub fn backoff_delay(base: Duration, max: Duration, retry: u32, unit: f64) -> Duration {
    let doublings = retry.saturating_sub(1);
    let factor = 1u32.checked_shl(doublings).unwrap_or(u32::MAX);
    let nominal = base.saturating_mul(factor).min(max);
    let half = nominal / 2;
    let unit = if unit.is_nan() { 0.0 } else { unit.clamp(0.0, 1.0) };
    half + half.mul_f64(unit)
}

/// Caps new connections per second: within this process always and, with a
/// slot file ([`ConnectLimiter::shared_in`]), across every process that uses
/// the same state directory. The second part matters for the command-line
/// client, where each invocation opens one connection: the limit pCloud
/// enforces counts the connections of all of them together.
///
/// Connections are spaced evenly, one every `1 / rate` seconds. There are no
/// bursts, also not after a quiet period.
///
/// * Within the process, callers are given consecutive slots and sleep until
///   theirs starts.
/// * Across processes, the slot file holds the time at which the most recent
///   connection was started (microseconds since the Unix epoch). A process
///   takes its turn by writing the current time there, which it may do once
///   one interval has passed since the time it finds; until then it sleeps
///   and looks again. The file is locked only while it is read and rewritten.
///   Only connections that are really being opened are recorded, so a
///   process that is killed while it waits leaves nothing behind that others
///   would have to wait for.
///
/// The limiter never fails a connection. If the file cannot be used (missing
/// directory, read-only or unusual file system, a stuck lock holder, or a
/// symbolic link in its place), the cap applies within this process only. A
/// time in the file that lies in the future (the clock was set back) is
/// ignored. No connection waits longer than a minute.
#[derive(Debug)]
pub struct ConnectLimiter {
    interval: Option<Duration>,
    next: Mutex<Option<Instant>>,
    slot_file: Option<PathBuf>,
    /// Set when the slot file turned out to be unusable (said once in the log).
    file_unusable: AtomicBool,
}

impl ConnectLimiter {
    /// At most `per_sec` new connections per second (0: unlimited).
    pub fn new(per_sec: u32) -> Self {
        ConnectLimiter { interval: interval_of(per_sec), next: Mutex::new(None), slot_file: None, file_unusable: AtomicBool::new(false) }
    }

    /// Change the rate, keeping the slot file.
    pub fn set_rate(&mut self, per_sec: u32) {
        self.interval = interval_of(per_sec);
    }

    /// Share the cap with every process using `dir` (the state directory)
    /// through the file [`SLOT_FILE`] in it.
    pub fn shared_in(mut self, dir: &Path) -> Self {
        self.slot_file = Some(dir.join(SLOT_FILE));
        self
    }

    /// The spacing between two new connections (`None`: unlimited).
    pub fn interval(&self) -> Option<Duration> {
        self.interval
    }

    /// Wait until one more connection may be opened.
    pub fn acquire(&self) {
        let Some(interval) = self.interval else { return };
        let started = Instant::now();
        let wait = self.reserve_local(started, interval);
        if !wait.is_zero() {
            tracing::debug!(wait_ms = wait.as_millis() as u64, "waiting for a new-connection slot");
            std::thread::sleep(wait);
        }
        let Some(path) = self.slot_file.as_deref() else { return };
        loop {
            match claim_shared_slot(path, interval, wall_clock_micros) {
                Claim::Granted => return,
                Claim::Wait(wait) => {
                    if started.elapsed() >= MAX_SLOT_WAIT {
                        tracing::warn!("waited {} s for a new-connection slot; connecting anyway", MAX_SLOT_WAIT.as_secs());
                        return;
                    }
                    tracing::debug!(wait_ms = wait.as_millis() as u64, "another process opened a connection; waiting for the next slot");
                    std::thread::sleep(wait);
                }
                Claim::Unavailable => {
                    if !self.file_unusable.swap(true, Ordering::Relaxed) {
                        tracing::debug!("cannot use {}: new connections are limited within this process only", path.display());
                    }
                    return;
                }
            }
        }
    }

    /// Reserve this process's next slot at time `now` and return how long to
    /// wait for it. Beyond a backlog of [`MAX_SLOT_WAIT`] nothing more is
    /// reserved and the wait stays at that maximum.
    fn reserve_local(&self, now: Instant, interval: Duration) -> Duration {
        let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let slot = next.map_or(now, |n| n.max(now));
        let wait = slot - now;
        if wait < MAX_SLOT_WAIT {
            *next = Some(slot + interval);
        }
        wait.min(MAX_SLOT_WAIT)
    }
}

fn interval_of(per_sec: u32) -> Option<Duration> {
    (per_sec > 0).then(|| Duration::from_secs_f64(1.0 / f64::from(per_sec)))
}

fn wall_clock_micros() -> Option<u64> {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(since_epoch.as_micros()).ok()
}

/// The outcome of one try for a turn in the shared slot file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The connection may be opened now; the file records its start.
    Granted,
    /// Another connection was started less than one interval ago: look again
    /// after this long (never more than one interval).
    Wait(Duration),
    /// The file cannot be used.
    Unavailable,
}

/// Try to take a turn in the slot file at `path`. `now` gives the wall-clock
/// time in microseconds since the Unix epoch. It is called while the file is
/// locked, so the times that processes write never run backwards.
pub fn claim_shared_slot(path: &Path, interval: Duration, now: impl FnOnce() -> Option<u64>) -> Claim {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    // Nothing is created or written through a symbolic link: what is there
    // already has to be a plain file, and so does what was opened.
    if std::fs::symlink_metadata(path).is_ok_and(|named| !named.file_type().is_file()) {
        return Claim::Unavailable;
    }
    let Ok(mut file) = opts.open(path) else { return Claim::Unavailable };
    if !is_own_plain_file(&file, path) || !lock_patiently(&file) {
        return Claim::Unavailable;
    }
    let claim = match now() {
        Some(now) => take_turn(&mut file, interval, now),
        None => Claim::Unavailable,
    };
    let _ = file.unlock();
    claim
}

/// The slot file is rewritten in place, so it must never be a way to write
/// into some other file: `file`, opened at `path`, has to be a regular file
/// that `path` itself names, not one reached through a symbolic link.
fn is_own_plain_file(file: &File, path: &Path) -> bool {
    let (Ok(opened), Ok(named)) = (file.metadata(), std::fs::symlink_metadata(path)) else { return false };
    if !opened.is_file() || !named.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
            return false;
        }
    }
    true
}

/// Under the lock: read when the last connection was started and, if one
/// interval has passed since, record this one.
fn take_turn(file: &mut File, interval: Duration, now: u64) -> Claim {
    let mut text = String::new();
    // The first line holds the time; anything unreadable counts as "no
    // connection yet".
    (&mut *file).take(64).read_to_string(&mut text).ok();
    let last: u64 = text.lines().next().and_then(|line| line.trim().parse().ok()).unwrap_or(0);
    let interval = u64::try_from(interval.as_micros()).unwrap_or(u64::MAX);
    // A start that lies in the future was written before the clock was set
    // back, or is garbage: it is not waited for.
    let free_at = if last > now { 0 } else { last.saturating_add(interval) };
    if now < free_at {
        return Claim::Wait(Duration::from_micros(free_at - now));
    }
    // Always the same width, so the line is overwritten in place and the file
    // never has to be truncated.
    let recorded = file.seek(SeekFrom::Start(0)).and_then(|_| file.write_all(format!("{now:020}\n").as_bytes()));
    match recorded {
        Ok(()) => Claim::Granted,
        Err(_) => Claim::Unavailable,
    }
}

/// Take the exclusive lock, polling so that a frozen lock holder cannot
/// block this process for ever.
fn lock_patiently(file: &File) -> bool {
    let give_up = Instant::now() + LOCK_PATIENCE;
    let mut pause = Duration::from_micros(500);
    loop {
        match file.try_lock() {
            Ok(()) => return true,
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(_)) => return false,
        }
        if Instant::now() >= give_up {
            return false;
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_documented_values() {
        let n = NetConfig::default();
        assert_eq!(n.connect_timeout, Some(Duration::from_secs(20)));
        assert_eq!(n.read_timeout, Some(Duration::from_secs(60)));
        assert_eq!(n.write_timeout, Some(Duration::from_secs(120)));
        assert_eq!((n.retries, n.connect_rate), (5, 10));
        assert_eq!((n.retry_base, n.retry_max), (Duration::from_millis(500), Duration::from_secs(30)));
    }

    #[test]
    fn zero_means_no_limit() {
        let n = NetConfig::from_options(0, 0, 0, 0);
        assert_eq!((n.connect_timeout, n.read_timeout), (None, None));
        assert_eq!(n.mutation_read_timeout(), None);
        assert_eq!(ConnectLimiter::new(n.connect_rate).interval(), None);
        // an unlimited limiter neither waits nor touches its slot file
        let dir = tempfile::tempdir().unwrap();
        let l = ConnectLimiter::new(0).shared_in(dir.path());
        let t = Instant::now();
        for _ in 0..1000 {
            l.acquire();
        }
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(!dir.path().join(SLOT_FILE).exists());
    }

    #[test]
    fn mutation_replies_keep_at_least_the_old_read_timeout() {
        assert_eq!(NetConfig::default().mutation_read_timeout(), Some(Duration::from_secs(180)));
        assert_eq!(NetConfig::from_options(20, 5, 5, 10).mutation_read_timeout(), Some(Duration::from_secs(180)));
        assert_eq!(NetConfig::from_options(20, 600, 5, 10).mutation_read_timeout(), Some(Duration::from_secs(600)));
    }

    #[test]
    fn backoff_doubles_is_capped_and_jitters_within_the_upper_half() {
        let (base, max) = (Duration::from_millis(500), Duration::from_secs(30));
        let ms = |retry, unit| backoff_delay(base, max, retry, unit).as_millis();
        // no jitter (unit 0): half the nominal pause; full jitter (unit 1): all of it
        assert_eq!([ms(1, 0.0), ms(2, 0.0), ms(3, 0.0), ms(4, 0.0), ms(5, 0.0)], [250, 500, 1000, 2000, 4000]);
        assert_eq!([ms(1, 1.0), ms(2, 1.0), ms(3, 1.0), ms(4, 1.0), ms(5, 1.0)], [500, 1000, 2000, 4000, 8000]);
        assert_eq!(ms(3, 0.5), 1500);
        // capped at `max`, also for absurd retry numbers and out-of-range units
        assert_eq!((ms(7, 1.0), ms(8, 1.0), ms(40, 1.0), ms(u32::MAX, 1.0)), (30_000, 30_000, 30_000, 30_000));
        assert_eq!((ms(1, -3.0), ms(1, 7.0), ms(1, f64::NAN), ms(0, 1.0)), (250, 500, 250, 500));
        // the default policy waits 7.75 s to 15.5 s in total over its 5 retries
        let total = |unit| (1..=DEFAULT_RETRIES).map(|r| ms(r, unit)).sum::<u128>();
        assert_eq!((total(0.0), total(1.0)), (7_750, 15_500));
    }

    #[test]
    fn retry_delay_stays_within_its_bounds() {
        let n = NetConfig::default();
        for retry in 1..=8 {
            let (lo, hi) = (backoff_delay(n.retry_base, n.retry_max, retry, 0.0), backoff_delay(n.retry_base, n.retry_max, retry, 1.0));
            for _ in 0..50 {
                let d = n.retry_delay(retry);
                assert!(d >= lo && d <= hi, "retry {retry}: {d:?} not in {lo:?}..={hi:?}");
            }
        }
        // jitter: not always the same value
        let all: std::collections::HashSet<Duration> = (0..20).map(|_| n.retry_delay(5)).collect();
        assert!(all.len() > 1);
    }

    #[test]
    fn in_process_slots_are_spaced_by_the_interval() {
        let ms = Duration::from_millis;
        let mut l = ConnectLimiter::new(10);
        assert_eq!(l.interval(), Some(ms(100)));
        let t = Instant::now();
        assert_eq!(l.reserve_local(t, ms(100)), ms(0), "the first connection never waits");
        // three more at the same moment line up 100 ms apart
        assert_eq!([l.reserve_local(t, ms(100)), l.reserve_local(t, ms(100)), l.reserve_local(t, ms(100))], [ms(100), ms(200), ms(300)]);
        // 250 ms later one slot (300 ms) is still taken; the next free one is at 400 ms
        assert_eq!(l.reserve_local(t + ms(250), ms(100)), ms(150));
        // after a quiet period nothing is owed, and no burst was saved up
        assert_eq!(l.reserve_local(t + ms(60_000), ms(100)), ms(0));
        assert_eq!(l.reserve_local(t + ms(60_000), ms(100)), ms(100));
        // the rate can be changed
        l.set_rate(2);
        assert_eq!(l.interval(), Some(ms(500)));
        l.set_rate(0);
        assert_eq!(l.interval(), None);
        // no wait is longer than a minute: beyond that backlog nothing more is reserved
        let l = ConnectLimiter::new(1);
        let waits: Vec<Duration> = (0..70).map(|_| l.reserve_local(t, ms(1000))).collect();
        assert_eq!((waits[0], waits[1], waits[59]), (ms(0), ms(1000), ms(59_000)));
        assert!(waits[60..].iter().all(|w| *w == MAX_SLOT_WAIT), "{:?}", &waits[58..]);
    }

    const T0: u64 = 1_800_000_000_000_000; // some wall-clock time, in microseconds
    const MS: u64 = 1_000;
    const INTERVAL: Duration = Duration::from_millis(100);

    /// One try for a turn at wall-clock time `now`, at 10 connections per second.
    fn claim(path: &Path, now: u64) -> Claim {
        claim_shared_slot(path, INTERVAL, || Some(now))
    }

    fn wait(ms: u64) -> Claim {
        Claim::Wait(Duration::from_millis(ms))
    }

    /// The start time on the first line of the slot file.
    fn stored(path: &Path) -> u64 {
        let text = String::from_utf8_lossy(&std::fs::read(path).unwrap()).into_owned();
        text.lines().next().unwrap().parse().unwrap()
    }

    #[test]
    fn the_slot_file_spaces_the_connections_of_all_processes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SLOT_FILE);
        // nothing recorded yet: the first connection starts at once
        assert_eq!(claim(&path, T0), Claim::Granted);
        assert_eq!(stored(&path), T0);
        // other "processes" wait until 100 ms have passed, and record nothing while they wait
        assert_eq!(claim(&path, T0), wait(100));
        assert_eq!(claim(&path, T0 + 40 * MS), wait(60));
        assert_eq!(stored(&path), T0);
        // then the next one starts, and the ones after it wait for that start
        assert_eq!(claim(&path, T0 + 100 * MS), Claim::Granted);
        assert_eq!(claim(&path, T0 + 130 * MS), wait(70));
        assert_eq!(stored(&path), T0 + 100 * MS);
        // after a quiet period there is no wait, and no burst was saved up
        assert_eq!(claim(&path, T0 + 60_000 * MS), Claim::Granted);
        assert_eq!(claim(&path, T0 + 60_000 * MS), wait(100));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn a_time_in_the_future_or_garbage_in_the_slot_file_is_not_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SLOT_FILE);
        assert_eq!(claim(&path, T0), Claim::Granted);
        // the clock was set back by an hour: the old entry is ignored
        assert_eq!(claim(&path, T0 - 3_600_000 * MS), Claim::Granted);
        assert_eq!(stored(&path), T0 - 3_600_000 * MS);
        let long = "x".repeat(300);
        for junk in ["not a number\n", "", "-5\n", "99999999999999999999999999999999999999\n", "18446744073709551615\n", "\u{fffd}\n", long.as_str()] {
            std::fs::write(&path, junk).unwrap();
            assert_eq!(claim(&path, T0), Claim::Granted, "{junk:?}");
            assert_eq!(stored(&path), T0, "{junk:?}");
            // what was written is read back, whatever is left of the junk behind it
            assert_eq!(claim(&path, T0 + 30 * MS), wait(70), "{junk:?}");
        }
        std::fs::write(&path, [0xff, 0xfe, b'\n']).unwrap();
        assert_eq!(claim(&path, T0), Claim::Granted, "bytes that are not text");
        assert_eq!(stored(&path), T0);
        // without a usable clock the file is left alone
        assert_eq!(claim_shared_slot(&path, INTERVAL, || None), Claim::Unavailable);
        assert_eq!(stored(&path), T0);
    }

    #[test]
    fn an_unusable_slot_file_leaves_the_in_process_limit() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("no-such-dir");
        assert_eq!(claim(&gone.join(SLOT_FILE), T0), Claim::Unavailable);
        // 20 per second: three connections take at least 100 ms, file or no file
        let l = ConnectLimiter::new(20).shared_in(&gone);
        let t = Instant::now();
        for _ in 0..3 {
            l.acquire();
        }
        assert!(t.elapsed() >= Duration::from_millis(100), "{:?}", t.elapsed());
        assert!(!gone.exists(), "the limiter never creates directories");
    }

    #[cfg(unix)]
    #[test]
    fn the_slot_file_is_never_written_through_a_symbolic_link() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SLOT_FILE);
        // someone else's file, and a link to it where the slot file belongs
        let other = dir.path().join("other-file");
        std::fs::write(&other, "not ours\n").unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert_eq!(claim(&path, T0), Claim::Unavailable);
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "not ours\n");
        // the same for a link that points nowhere yet, and for a directory
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.path().join("not-there"), &path).unwrap();
        assert_eq!(claim(&path, T0), Claim::Unavailable);
        assert!(!dir.path().join("not-there").exists(), "nothing is created through the link");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(claim(&path, T0), Claim::Unavailable);
        // the cap itself still holds within the process
        let l = ConnectLimiter::new(20).shared_in(dir.path());
        let t = Instant::now();
        for _ in 0..3 {
            l.acquire();
        }
        assert!(t.elapsed() >= Duration::from_millis(100), "{:?}", t.elapsed());
    }

    #[test]
    fn processes_that_share_a_directory_take_turns() {
        let dir = tempfile::tempdir().unwrap();
        // two "processes", 20 connections per second between them
        let (a, b) = (ConnectLimiter::new(20).shared_in(dir.path()), ConnectLimiter::new(20).shared_in(dir.path()));
        let t = Instant::now();
        a.acquire();
        assert!(dir.path().join(SLOT_FILE).exists());
        // within its own process b has no reason to wait: it waits for a's connection
        b.acquire();
        a.acquire();
        // (the file holds wall-clock times, hence the small allowance)
        assert!(t.elapsed() >= Duration::from_millis(95), "{:?}", t.elapsed());
    }

    #[test]
    fn a_held_lock_is_waited_for_not_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SLOT_FILE);
        assert_eq!(claim(&path, T0), Claim::Granted);
        // Another "process" holds the lock for a moment, and records its own
        // connection start (at T0 + 450 ms) before it lets go.
        let mut holder = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        holder.lock().unwrap();
        let waiting = std::thread::spawn({
            let path = path.clone();
            move || claim(&path, T0 + 500 * MS)
        });
        std::thread::sleep(Duration::from_millis(150));
        holder.write_all(format!("{:020}\n", T0 + 450 * MS).as_bytes()).unwrap();
        holder.unlock().unwrap();
        // A claim that waited for the lock has seen that start and is told to
        // wait for it. One that read the file without the lock would have seen
        // the old start and taken the turn.
        match waiting.join().unwrap() {
            Claim::Wait(d) => assert_eq!(d, Duration::from_millis(50)),
            // an overloaded machine can keep this thread from releasing the lock in time
            Claim::Unavailable => {}
            Claim::Granted => panic!("the claim did not wait for the lock"),
        }
        assert_eq!(stored(&path), T0 + 450 * MS);
    }

    #[test]
    fn only_one_of_several_simultaneous_claims_is_granted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SLOT_FILE);
        // 8 threads ask at the same wall-clock instant: one gets the turn, the others are told to wait
        let claims: Vec<Claim> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8).map(|_| s.spawn(|| claim(&path, T0))).collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(claims.iter().filter(|c| **c == Claim::Granted).count(), 1, "{claims:?}");
        // (on an overloaded machine a thread may give up on the lock instead)
        assert!(claims.iter().all(|c| matches!(c, Claim::Granted | Claim::Unavailable) || *c == wait(100)), "{claims:?}");
        assert_eq!(stored(&path), T0);
    }
}
