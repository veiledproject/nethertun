//! What wakes an async task that waits on a device or a watch, the same on
//! every system and for any runtime: [`crate::Device::poll_readable`] and
//! [`crate::route::Watch::poll_changed`] hand the task's waker here with
//! what to wait on, and one thread of the crate's waits on everything
//! handed to it at once and wakes each task once its wait is over.
//!
//! The thread runs while anything waits, and ends when nothing does. Each
//! wait is woken once and then forgotten; the task looks again and hands
//! its waker anew where it still has to wait. An owner forgets its waits
//! with [`forget`] before it closes what they wait on: the wait in progress
//! lets go of it first, since Windows does not allow a handle to close
//! beneath a wait.
//!
//! A task's waker is the program's code: it is woken holding no lock of
//! the crate's, and a panic of it goes no further than the wake, so that
//! neither the thread nor an owner's destructor stops part way.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::Waker;
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use crate::sys::notify::{MAX_RAW, Raw};

/// The most waits kept at once.
const MAX: usize = 4096;
/// How long a wait lasts at most while more wait than one wait of the
/// system takes: each turn waits on another share of them.
const TURN: Duration = Duration::from_millis(10);

/// How long the thread waits after a wait the system refused.
const REFUSED: Duration = Duration::from_millis(50);

/// What a wait waits on.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Source {
    /// A descriptor or handle, until it is readable or signalled.
    Raw(Raw),
    /// A time, for what the system tells of no other way.
    #[cfg_attr(
        all(
            unix,
            not(any(
                target_os = "android",
                target_os = "ios",
                target_os = "tvos",
                target_os = "visionos"
            )),
            not(test)
        ),
        expect(
            dead_code,
            reason = "Windows waits on a TAP adapter while it restarts, and a phone on a watch that compares"
        )
    )]
    At(Instant),
}

/// What a wait does when it is over: wakes its task, and marks a flag where
/// the source is an event that waiting takes away, as Windows' auto-reset
/// events are, so that the owner still knows it came.
struct Action {
    waker: Waker,
    flag: Option<Arc<AtomicBool>>,
}

impl Action {
    /// Marks the flag, under the notifier's lock where the wait was over,
    /// so that a task that looks once the wait is gone sees what came.
    fn mark(&self) {
        if let Some(f) = &self.flag {
            f.store(true, Ordering::Release);
        }
    }
}

/// Wakes the task of `waker`, holding no lock of the crate's, and lets a
/// panic of the task's waker go no further: the waker is the program's
/// code, and the thread that wakes it may be the notifier's own, or an
/// owner's destructor that still has to close what it waits on.
pub(crate) fn wake(waker: Waker) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| waker.wake()));
}

struct Wait {
    id: u64,
    source: Source,
    action: Action,
}

#[derive(Default)]
struct Notifier {
    waits: Vec<Wait>,
    /// The waits the system's wait in progress holds.
    holding: Vec<u64>,
    /// Where the next turn starts, while more wait than one wait takes.
    turn: usize,
    /// The thread that waits, while it runs.
    thread: Option<ThreadId>,
    running: bool,
}

static NOTIFIER: Mutex<Notifier> = Mutex::new(Notifier {
    waits: Vec::new(),
    holding: Vec::new(),
    turn: 0,
    thread: None,
    running: false,
});
/// Tells [`forget`] that the system's wait let go of what it held.
static LET_GO: Condvar = Condvar::new();

fn lock() -> MutexGuard<'static, Notifier> {
    NOTIFIER.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Returns a number for an owner of waits, its own for the life of the
/// process.
pub(crate) fn id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Wakes `waker` once `source` is readable, signalled or due, in place of
/// any wait `id` has already; with `flag`, marks it too.
///
/// # Errors
///
/// Fails where too many wait at once, or the thread cannot start.
pub(crate) fn register(
    id: u64,
    source: Source,
    waker: &Waker,
    flag: Option<Arc<AtomicBool>>,
) -> std::io::Result<()> {
    let action = Action {
        waker: waker.clone(),
        flag,
    };
    let mut n = lock();
    let replaced = n.waits.iter().position(|w| w.id == id).map(|at| {
        let w = n.waits.swap_remove(at);
        w.action
    });
    if n.waits.len() >= MAX {
        drop(n);
        drop(replaced);
        return Err(std::io::Error::other("too many waits at once"));
    }
    n.waits.push(Wait { id, source, action });
    if n.running {
        drop(n);
        crate::sys::notify::wake();
    } else {
        // The thread starts under the lock, so no other wait counts on it
        // before it has: where it cannot start, this wait alone was
        // handed over, and goes.
        let started = spawn();
        if let Err(e) = started {
            let gone = n
                .waits
                .iter()
                .position(|w| w.id == id)
                .map(|at| n.waits.swap_remove(at));
            drop(n);
            drop(gone);
            return Err(e);
        }
        n.running = true;
        drop(n);
    }
    // The waker it took the place of belongs to an earlier look of the
    // same owner, which this one supersedes.
    drop(replaced);
    Ok(())
}

/// Ends the wait of `id`, waking its task, and returns once the system's
/// wait holds nothing of it: what it waited on may be closed then. A panic
/// of the task's waker stays here, so an owner's destructor that calls this
/// goes on to close what the wait held.
pub(crate) fn forget(id: u64) {
    let mut n = lock();
    let action = n.waits.iter().position(|w| w.id == id).map(|at| {
        let w = n.waits.swap_remove(at);
        w.action
    });
    let here = n.thread == Some(std::thread::current().id());
    while !here && n.holding.contains(&id) {
        crate::sys::notify::wake();
        n = LET_GO
            .wait_timeout(n, Duration::from_millis(100))
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
    drop(n);
    if let Some(a) = action {
        a.mark();
        wake(a.waker);
    }
}

/// Starts the thread that waits.
fn spawn() -> std::io::Result<()> {
    #[cfg(test)]
    if tests::FAIL_SPAWN.swap(false, Ordering::Relaxed) {
        return Err(std::io::Error::other("refused, as the test asked"));
    }
    std::thread::Builder::new()
        .name("nethertun-notify".to_string())
        .spawn(run)
        .map(drop)
}

/// Lets go of the notifier where its thread ends any way but the usual,
/// so that the next wait starts another, and wakes every wait left, whose
/// tasks look again.
struct Ending;

impl Drop for Ending {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            return;
        }
        let left: Vec<Wait> = {
            let mut n = lock();
            n.running = false;
            n.thread = None;
            n.holding.clear();
            LET_GO.notify_all();
            std::mem::take(&mut n.waits)
        };
        for w in left {
            w.action.mark();
            wake(w.action.waker);
        }
    }
}

/// Waits on every wait handed over, and wakes each one that is over, until
/// none is left.
fn run() {
    let _ending = Ending;
    {
        let mut n = lock();
        n.thread = Some(std::thread::current().id());
    }
    loop {
        let (ids, raw, timeout) = {
            let mut n = lock();
            if n.waits.is_empty() {
                n.running = false;
                n.thread = None;
                return;
            }
            look(&mut n)
        };
        let ready = crate::sys::notify::wait(&raw, timeout);
        let now = Instant::now();
        let over: Vec<Waker> = {
            let mut n = lock();
            n.holding.clear();
            LET_GO.notify_all();
            let ready_ids: Vec<u64> = match &ready {
                Ok(at) => at.iter().filter_map(|i| ids.get(*i).copied()).collect(),
                // A wait the system refused wakes everything, which looks
                // again and says what is wrong.
                Err(_) => n.waits.iter().map(|w| w.id).collect(),
            };
            let mut over = Vec::new();
            let mut i = 0;
            while i < n.waits.len() {
                let w = &n.waits[i];
                let due = match w.source {
                    Source::At(at) => at <= now,
                    Source::Raw(_) => ready_ids.contains(&w.id),
                };
                if due {
                    let action = n.waits.swap_remove(i).action;
                    action.mark();
                    over.push(action.waker);
                } else {
                    i += 1;
                }
            }
            over
        };
        for w in over {
            wake(w);
        }
        // A wait the system refused may be refused again at once: the
        // tasks it woke look, find nothing and wait again, so the next
        // turn waits a moment first rather than spin.
        if ready.is_err() {
            std::thread::sleep(REFUSED);
        }
    }
}

/// Returns what this turn waits on: the waits' ids and sources, at most
/// what one wait of the system takes, and how long it waits.
fn look(n: &mut Notifier) -> (Vec<u64>, Vec<Raw>, Option<Duration>) {
    let raw: Vec<(u64, Raw)> = n
        .waits
        .iter()
        .filter_map(|w| match w.source {
            Source::Raw(r) => Some((w.id, r)),
            Source::At(_) => None,
        })
        .collect();
    let now = Instant::now();
    let mut timeout = n
        .waits
        .iter()
        .filter_map(|w| match w.source {
            Source::At(at) => Some(at.saturating_duration_since(now)),
            Source::Raw(_) => None,
        })
        .min();
    let taken: Vec<(u64, Raw)> = if raw.len() > MAX_RAW {
        timeout = Some(timeout.map_or(TURN, |t| t.min(TURN)));
        let start = n.turn % raw.len();
        n.turn = start + MAX_RAW;
        raw.iter()
            .cycle()
            .skip(start)
            .take(MAX_RAW)
            .copied()
            .collect()
    } else {
        raw
    };
    n.holding = taken.iter().map(|(id, _)| *id).collect();
    let (ids, raw) = taken.into_iter().unzip();
    (ids, raw, timeout)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::task::Wake;

    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Has a test start the notifier's thread where it cannot, once.
    pub(super) static FAIL_SPAWN: AtomicBool = AtomicBool::new(false);

    /// Has the tests that share the notifier run one at a time.
    pub(crate) fn serial() -> MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for the notifier's thread to end, with nothing to wait on.
    fn idle() {
        let end = Instant::now() + Duration::from_secs(5);
        while lock().running && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!lock().running);
    }

    /// Waits at most five seconds for `count` to reach `n`.
    fn reaches(count: &Count, n: usize) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while count.0.load(Ordering::Relaxed) < n && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        count.0.load(Ordering::Relaxed) == n
    }

    struct Panics;

    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            panic!("a waker that panics, as the test asked");
        }
    }

    #[test]
    fn a_thread_that_cannot_start_strands_no_wait() {
        let _serial = serial();
        idle();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        FAIL_SPAWN.store(true, Ordering::Relaxed);
        let soon = || Source::At(Instant::now() + Duration::from_millis(20));
        assert!(register(id(), soon(), &waker, None).is_err());
        assert!(!lock().running);
        assert!(lock().waits.is_empty());
        // The next wait starts the thread, and is woken.
        register(id(), soon(), &waker, None).unwrap();
        assert!(reaches(&count, 1));
    }

    #[test]
    fn a_waker_that_panics_stops_no_other_wait() {
        let _serial = serial();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let panics = Waker::from(Arc::new(Panics));
        let soon = Instant::now() + Duration::from_millis(20);
        register(id(), Source::At(soon), &panics, None).unwrap();
        register(id(), Source::At(soon), &waker, None).unwrap();
        assert!(reaches(&count, 1));
        // The thread goes on for later waits, and forgetting a wait whose
        // waker panics comes back.
        register(id(), Source::At(Instant::now()), &waker, None).unwrap();
        assert!(reaches(&count, 2));
        let a = id();
        register(
            a,
            Source::At(Instant::now() + Duration::from_secs(3600)),
            &panics,
            None,
        )
        .unwrap();
        forget(a);
    }

    #[test]
    fn a_wait_over_marks_its_flag_before_it_is_gone() {
        let _serial = serial();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let flag = Arc::new(AtomicBool::new(false));
        let a = id();
        register(
            a,
            Source::At(Instant::now()),
            &waker,
            Some(Arc::clone(&flag)),
        )
        .unwrap();
        // Once the wait has left the notifier, its flag is marked, whether
        // or not its waker has run.
        let end = Instant::now() + Duration::from_secs(5);
        while lock().waits.iter().any(|w| w.id == a) && Instant::now() < end {
            std::thread::yield_now();
        }
        assert!(flag.load(Ordering::Acquire));
        assert!(reaches(&count, 1));
    }

    #[test]
    fn a_due_wait_wakes_once_and_a_forgotten_one_at_once() {
        let _serial = serial();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let flag = Arc::new(AtomicBool::new(false));
        let a = id();
        register(
            a,
            Source::At(Instant::now() + Duration::from_millis(20)),
            &waker,
            Some(Arc::clone(&flag)),
        )
        .unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while count.0.load(Ordering::Relaxed) == 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(flag.load(Ordering::Acquire));
        let b = id();
        register(
            b,
            Source::At(Instant::now() + Duration::from_secs(3600)),
            &waker,
            None,
        )
        .unwrap();
        forget(b);
        assert_eq!(count.0.load(Ordering::Relaxed), 2);
        // Nothing is left to wake.
        forget(b);
        assert_eq!(count.0.load(Ordering::Relaxed), 2);
    }
}
