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
    /// The tags this thread is undoing.
    static UNDOING: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn gates() -> MutexGuard<'static, Gates> {
    GATES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How many calls in progress on this thread have the tag `n`.
fn mine(n: u8) -> u32 {
    MINE.try_with(|m| m.borrow().iter().fold(0, |sum, t| sum + u32::from(*t == n)))
        .unwrap_or(0)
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
        let _ = MINE.try_with(|m| {
            let mut m = m.borrow_mut();
            if let Some(at) = m.iter().rposition(|t| *t == n) {
                m.remove(at);
            }
        });
        leave(n);
    }
}

fn leave(n: u8) {
    gates().passes[usize::from(n)] -= 1;
    LEFT.notify_all();
}

/// The drop of an interface in progress, which an undoing of its tag waits
/// for as for a call: from when [`Going::begin`] names the tag until this
/// drops, after everything of the interface.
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
            self.0 = Some(n);
        }
    }
}

impl Drop for Going {
    fn drop(&mut self) {
        if let Some(n) = self.0 {
            leave(n);
        }
    }
}

/// Ends the tag `n`: no call with it starts from here on.
fn end(n: u8) {
    gates().ended[usize::from(n)] = true;
}

/// Waits until no call with the tag `n` is in progress on another thread.
fn alone(n: u8) -> Result<()> {
    let end = Instant::now() + WAIT;
    let mut gates = gates();
    while gates.passes[usize::from(n)] > mine(n) {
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
    fn begin(n: u8) -> Option<Undoing> {
        UNDOING
            .try_with(|u| {
                let mut u = u.borrow_mut();
                if u.contains(&n) {
                    return None;
                }
                u.push(n);
                Some(Undoing(n))
            })
            .ok()
            .flatten()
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
    let Some(_undoing) = Undoing::begin(n) else {
        return Ok(());
    };
    // The calls below name the tag too: they are part of this one.
    let _pass = Pass::whatever(n);
    end(n);
    // Before anything waits: a read in progress ends, and with it whatever a
    // thread would do next.
    let marked = crate::iface::marked(tag);
    for made in &marked {
        made.closing();
    }
    let _turn = TURNS[usize::from(n)]
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut first = First(alone(n).err());
    // A tag the process never took marks nothing of its own: what an earlier
    // run left, or another process holds, is not this run's.
    if !crate::iface::took(tag) {
        return first.0.map_or(Ok(()), Err);
    }
    // Those above, whose devices have ended, and those a call made meanwhile.
    for made in marked.iter().chain(&crate::iface::marked(tag)) {
        first.of(made.close());
    }
    drop(marked);
    // An interface the program let go of meanwhile is not among those above,
    // and what it takes back is this run's too.
    first.of(alone(n));
    let (resolvers, addresses) = crate::state::with_tag(n);
    let mut standing = false;
    for (index, route) in crate::prefer::with_tag(n) {
        let removed = crate::route::remove(index, &route, Some(tag));
        standing |= removed.is_err();
        first.of(removed);
    }
    for index in resolvers {
        first.of(crate::resolver::remove(index, Some(tag)));
    }
    for (index, address) in addresses {
        first.of(crate::system::remove_address(index, address, Some(tag)));
    }
    // Then what the crate keeps no table of, such as rules and forwarding, by
    // the record the next run would clean up by. On Windows that takes a
    // route the process still holds for one to leave, and lets go of its
    // record: with one standing, the record is the next run's.
    if !(cfg!(windows) && standing) {
        first.of(crate::sys::cleanup(n).map_err(|e| {
            Error::system(
                format!("undoing what the program set up with the tag {n}"),
                e,
            )
        }));
    }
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
            alone(131).unwrap();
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
        let waits = std::thread::spawn(|| alone(133));
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waits.is_finished());
        drop(going);
        waits.join().unwrap().unwrap();
        // One without a tag is no call's.
        Going::default().begin(None);
    }

    #[test]
    fn an_undoing_within_itself_does_nothing() {
        let first = Undoing::begin(134).unwrap();
        assert!(Undoing::begin(134).is_none());
        assert!(Undoing::begin(135).is_some());
        drop(first);
        assert!(Undoing::begin(134).is_some());
        // A tag the process never took has nothing to undo.
        undo(Tag::new(136).unwrap()).unwrap();
        undo(Tag::new(136).unwrap()).unwrap();
    }
}
