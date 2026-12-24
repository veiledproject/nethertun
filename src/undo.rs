//! Undoing everything the process set up with a tag, for
//! [`crate::Tag::undo`]: which calls with each tag are in progress, that no
//! call with an undone tag starts, and the undoing itself.
//!
//! A program that ends without running its destructors, such as by
//! `std::process::exit`, undoes its run while its other threads still work.
//! So the tag ends first, for every call after, and the undoing waits for the
//! calls that began before: none can add something behind its back.

use std::cell::RefCell;
use std::marker::PhantomData;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::config::Tag;
use crate::error::{Error, ErrorKind, Result};

/// How long an undoing waits for the calls in progress with the tag.
const WAIT: Duration = Duration::from_secs(30);

/// The calls of the process with each tag.
struct Gates {
    /// How many are in progress.
    passes: [u32; 256],
    /// The tags the program undid, with which no call starts.
    ended: [bool; 256],
}

static GATES: Mutex<Gates> = Mutex::new(Gates {
    passes: [0; 256],
    ended: [false; 256],
});

/// Told whenever a call in progress ends.
static LEFT: Condvar = Condvar::new();

/// Has one undoing of each tag at a time.
static TURNS: [Mutex<()>; 256] = [const { Mutex::new(()) }; 256];

thread_local! {
    /// The tags of the calls in progress on this thread: a call that is part
    /// of one goes on, whether or not the tag has ended since.
    static MINE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    /// The tags of the interfaces that drop on this thread.
    static GOING: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    /// The tags this thread is undoing.
    static UNDOING: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn gates() -> MutexGuard<'static, Gates> {
    GATES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A thread's list of tags.
type Tags = std::thread::LocalKey<RefCell<Vec<u8>>>;

/// How many times this thread's `list` has the tag `n`.
fn count(list: &'static Tags, n: u8) -> u32 {
    list.try_with(|l| l.borrow().iter().fold(0, |sum, t| sum + u32::from(*t == n)))
        .unwrap_or(0)
}

/// Takes the tag `n` once out of this thread's `list`.
fn take(list: &'static Tags, n: u8) {
    let _ = list.try_with(|l| {
        let mut l = l.borrow_mut();
        if let Some(at) = l.iter().rposition(|t| *t == n) {
            l.remove(at);
        }
    });
}

/// How many calls in progress on this thread have the tag `n`.
fn mine(n: u8) -> u32 {
    count(&MINE, n)
}

/// A call in progress with a tag, or with none. It stays on its thread.
#[must_use = "the call is in progress while this lives"]
#[derive(Debug)]
pub(crate) struct Pass {
    tag: Option<u8>,
    thread: PhantomData<*const ()>,
}

impl Pass {
    /// Begins a call with `tag`, where it has one.
    ///
    /// # Errors
    ///
    /// Fails with [`ErrorKind::Stopped`] where the program undid the tag, but
    /// for a call that is part of one in progress on this thread.
    pub(crate) fn begin(tag: Option<Tag>) -> Result<Pass> {
        let tag = tag.map(Tag::get);
        if let Some(n) = tag {
            let part = mine(n) > 0;
            let mut gates = gates();
            if gates.ended[usize::from(n)] && !part {
                return Err(Error::new(
                    ErrorKind::Stopped,
                    format!("the program undid what it set up with the tag {n}"),
                ));
            }
            gates.passes[usize::from(n)] += 1;
            drop(gates);
            let _ = MINE.try_with(|m| m.borrow_mut().push(n));
        }
        Ok(Pass {
            tag,
            thread: PhantomData,
        })
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        let Some(n) = self.tag else { return };
        take(&MINE, n);
        leave(n);
    }
}

fn leave(n: u8) {
    gates().passes[usize::from(n)] -= 1;
    LEFT.notify_all();
}

/// The drop of an interface in progress, which an undoing of its tag on
/// another thread waits for as for a call: from when [`Going::begin`] names
/// the tag until this drops, after everything of the interface. A call that a
/// waker makes meanwhile is no part of it.
#[derive(Debug, Default)]
pub(crate) struct Going(Option<u8>);

impl Going {
    /// Begins the drop of an interface marked `tag`, where it has a tag. It
    /// may go whether or not the tag has ended.
    pub(crate) fn begin(&mut self, tag: Option<Tag>) {
        if let Some(n) = tag.map(Tag::get)
            && self.0.is_none()
        {
            gates().passes[usize::from(n)] += 1;
            let _ = GOING.try_with(|g| g.borrow_mut().push(n));
            self.0 = Some(n);
        }
    }
}

impl Drop for Going {
    fn drop(&mut self) {
        if let Some(n) = self.0 {
            take(&GOING, n);
            leave(n);
        }
    }
}

/// Ends the tag `n`: no call with it starts from here on.
fn end(n: u8) {
    gates().ended[usize::from(n)] = true;
}

/// Returns whether the tag `tag` has ended.
pub(crate) fn ended(tag: Option<Tag>) -> bool {
    tag.is_some_and(|t| gates().ended[usize::from(t.get())])
}

/// Waits until `end` that no call with the tag `n` is in progress on another
/// thread.
fn alone(n: u8, end: Instant) -> Result<()> {
    let own = mine(n) + count(&GOING, n);
    let mut gates = gates();
    while gates.passes[usize::from(n)] > own {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Error::new(
                ErrorKind::TimedOut,
                format!("undoing the tag {n}: a call with it is still in progress"),
            ));
        }
        gates = LEFT
            .wait_timeout(gates, left)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
    Ok(())
}

/// Marks this thread as the one that undoes a tag, while it lives.
struct Undoing(u8);

impl Undoing {
    /// Returns `None` where the thread undoes the tag `n` already: a waker
    /// the undoing woke called it again.
    ///
    /// # Errors
    ///
    /// Fails in the destructor of a thread's own value, where the thread no
    /// longer knows which calls are its own.
    fn begin(n: u8) -> Result<Option<Undoing>> {
        let begun = UNDOING.try_with(|u| {
            let mut u = u.borrow_mut();
            if u.contains(&n) {
                return None;
            }
            u.push(n);
            Some(Undoing(n))
        });
        begun.map_err(|_| {
            Error::new(
                ErrorKind::Refused,
                format!("undoing the tag {n}: the thread is ending; call it from another"),
            )
        })
    }
}

impl Drop for Undoing {
    fn drop(&mut self) {
        let _ = UNDOING.try_with(|u| u.borrow_mut().retain(|t| *t != self.0));
    }
}

/// Undoes everything the process set up with `tag`, as [`crate::Tag::undo`]
/// says. Each step is taken whichever fails, and the first failure returned.
pub(crate) fn undo(tag: Tag) -> Result<()> {
    let n = tag.get();
    let Some(_undoing) = Undoing::begin(n)? else {
        return Ok(());
    };
    let until = Instant::now() + WAIT;
    end(n);
    // Before anything waits: a read in progress ends, and with it whatever a
    // thread would do next. A waker this runs begins no call with the tag.
    let marked = crate::iface::marked(tag);
    for made in &marked {
        made.closing();
    }
    // A waker that undoes the tag inside a drop waits here with the drop still
    // counted, which the one whose turn it is waits for: that ends with `WAIT`.
    let _turn = TURNS[usize::from(n)]
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    // The calls below name the tag too: they are part of this one. Only from
    // here on, since another undoing in its turn would wait for it.
    let _pass = Pass::whatever(n);
    let mut first = First(alone(n, until).err());
    // A tag the process never took marks nothing of its own: what an earlier
    // run left, or another process holds, is not this run's.
    let took = crate::iface::took(tag);
    if took == crate::iface::Hold::No {
        return first.0.map_or(Ok(()), Err);
    }
    // Those above, whose devices have ended, and those a call made meanwhile.
    // Each is tried once: one that will not go takes seconds to say so.
    let mut tried = Vec::new();
    let mut close = |all: Vec<crate::iface::Made>, first: &mut First| {
        for made in all {
            if !tried.iter().any(|t| made.is(t)) {
                tried.push(made.id());
                first.of(made.close());
            }
        }
    };
    close(marked, &mut first);
    close(crate::iface::marked(tag), &mut first);
    // An interface the program let go of meanwhile is not among those above,
    // and what it takes back is this run's too.
    first.of(alone(n, until));
    // Those a waker made while the ones above closed.
    close(crate::iface::marked(tag), &mut first);
    let (resolvers, addresses) = crate::state::with_tag(n);
    for (index, route) in crate::prefer::with_tag(n) {
        first.of(crate::route::remove(index, &route, Some(tag)));
    }
    for index in resolvers {
        first.of(crate::resolver::remove(index, Some(tag)));
    }
    for (index, address) in addresses {
        first.of(crate::system::remove_address(index, address, Some(tag)));
    }
    // Then what the crate keeps no table of, such as rules and forwarding, by
    // the record the next run would clean up by. Without the tag's lock the
    // record is another process's.
    if took != crate::iface::Hold::Locked {
        return first.0.map_or(Ok(()), Err);
    }
    first.of(crate::sys::cleanup(n).map_err(|e| {
        Error::system(
            format!("undoing what the program set up with the tag {n}"),
            e,
        )
    }));
    first.0.map_or(Ok(()), Err)
}

impl Pass {
    /// Begins a call with the tag `n`, whether or not it has ended.
    fn whatever(n: u8) -> Pass {
        gates().passes[usize::from(n)] += 1;
        let _ = MINE.try_with(|m| m.borrow_mut().push(n));
        Pass {
            tag: Some(n),
            thread: PhantomData,
        }
    }
}

/// The first failure of several steps.
struct First(Option<Error>);

impl First {
    fn of(&mut self, step: Result<()>) {
        if let Err(e) = step {
            self.0.get_or_insert(e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tag_ends_for_every_call_but_those_in_progress() {
        let tag = Tag::new(131).unwrap();
        let other = Some(Tag::new(132).unwrap());
        let (begun, wait) = std::sync::mpsc::channel();
        let (go, told) = std::sync::mpsc::channel::<()>();
        let call = std::thread::spawn(move || {
            let pass = Pass::begin(Some(tag)).unwrap();
            begun.send(()).unwrap();
            told.recv().unwrap();
            // A part of the call goes on once the tag has ended.
            let part = Pass::begin(Some(tag));
            assert!(part.is_ok(), "{part:?}");
            drop((part, pass));
            Pass::begin(Some(tag)).map(drop).map_err(|e| e.kind())
        });
        wait.recv().unwrap();
        let ending = std::thread::spawn(move || {
            end(131);
            alone(131, Instant::now() + WAIT).unwrap();
        });
        while !gates().ended[131] {
            std::thread::yield_now();
        }
        assert_eq!(
            Pass::begin(Some(tag)).map(drop).map_err(|e| e.kind()),
            Err(ErrorKind::Stopped)
        );
        assert!(!ending.is_finished());
        go.send(()).unwrap();
        assert_eq!(call.join().unwrap(), Err(ErrorKind::Stopped));
        ending.join().unwrap();
        assert!(Pass::begin(other).is_ok() && Pass::begin(None).is_ok());
        assert_eq!(gates().passes[131], 0);
    }

    #[test]
    fn a_drop_in_progress_is_waited_for() {
        let mut going = Going::default();
        going.begin(Some(Tag::new(133).unwrap()));
        end(133);
        // The thread it drops on does not wait for itself, as where a waker
        // the drop wakes undoes the tag.
        alone(133, Instant::now()).unwrap();
        // Nor may a call that a waker makes there begin.
        assert!(Pass::begin(Some(Tag::new(133).unwrap())).is_err());
        let waits = std::thread::spawn(|| alone(133, Instant::now() + WAIT));
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waits.is_finished());
        drop(going);
        waits.join().unwrap().unwrap();
        // One without a tag is no call's.
        Going::default().begin(None);
    }

    #[test]
    fn an_undoing_within_itself_does_nothing() {
        let first = Undoing::begin(134).unwrap().unwrap();
        assert!(Undoing::begin(134).unwrap().is_none());
        assert!(Undoing::begin(135).unwrap().is_some());
        drop(first);
        assert!(Undoing::begin(134).unwrap().is_some());
        // A tag the process never took has nothing to undo.
        undo(Tag::new(136).unwrap()).unwrap();
        undo(Tag::new(136).unwrap()).unwrap();
    }

    #[test]
    fn undoings_of_one_tag_at_once_do_not_wait_for_each_other() {
        let begun = Instant::now();
        let together = std::sync::Barrier::new(4);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    together.wait();
                    undo(Tag::new(137).unwrap()).unwrap();
                });
            }
        });
        assert!(begun.elapsed() < WAIT / 2, "{:?}", begun.elapsed());
        assert_eq!(gates().passes[137], 0);
    }

    #[test]
    fn an_undoing_as_a_thread_ends_says_that_it_did_nothing() {
        struct Undoes(std::sync::mpsc::Sender<Option<ErrorKind>>);
        impl Drop for Undoes {
            fn drop(&mut self) {
                let undone = undo(Tag::new(138).unwrap());
                let _ = self.0.send(undone.err().map(|e| e.kind()));
            }
        }
        thread_local! {
            static LAST: RefCell<Option<Undoes>> = const { RefCell::new(None) };
        }
        let (send, said) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            LAST.with(|l| *l.borrow_mut() = Some(Undoes(send)));
            // Destroyed first, as the last to be used first.
            drop(Undoing::begin(138));
        })
        .join()
        .unwrap();
        // The order in which a thread destroys its values is the system's.
        assert!(matches!(
            said.recv().unwrap(),
            None | Some(ErrorKind::Refused)
        ));
    }
}
