//! A watch on the system's routes, addresses and interfaces on a phone,
//! told of each change where the system tells an app: on Android by the
//! crate's own network callback, on iOS by the routing socket, as the
//! desktops are by the kernel. Where neither is there, it reads the
//! system's state again at each look and compares it with what it read
//! before: it sees a difference between two looks, never a change undone
//! between them, and a look comes [`EVERY`] after the last one ended, so
//! the time a read takes comes on top.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often a watch that compares reads the system's state while it
/// waits.
const EVERY: Duration = Duration::from_millis(250);

/// `ENOBUFS`: the kernel dropped messages it could not hold, a change all
/// the same; Linux's number, and that of Apple's systems.
const ENOBUFS: i32 = if cfg!(target_vendor = "apple") {
    55
} else {
    105
};

/// Returns what a watch that compares reads: the system's interfaces,
/// addresses and routes, as text.
fn state() -> io::Result<String> {
    let interfaces = super::system_interfaces()?;
    let addresses = super::system_addresses()?;
    let routes = super::system_routes()?;
    Ok(format!("{interfaces:?}{addresses:?}{routes:?}"))
}

#[derive(Debug)]
pub(crate) enum Watch {
    /// The system's socket of messages of a change, or what wakes the
    /// watch at one.
    Told(Arc<File>),
    /// The state read last, where the system refuses the socket.
    Compared(Mutex<String>),
}

impl Watch {
    pub(crate) fn new() -> io::Result<Watch> {
        match super::change_socket() {
            Ok(socket) => {
                // Reads never wait: another reader of the watch may take
                // the message a look found. Android's is so from the start.
                #[cfg(target_vendor = "apple")]
                crate::sys::wait::set_nonblocking(socket.as_raw_fd())?;
                Ok(Watch::Told(socket))
            }
            Err(_) => Ok(Watch::Compared(Mutex::new(state()?))),
        }
    }

    pub(crate) fn changed(&self, timeout: Duration) -> io::Result<bool> {
        match self {
            Watch::Told(socket) => told(socket, timeout),
            Watch::Compared(seen) => compared(seen, timeout),
        }
    }

    /// Has `waker` woken, as the wait `id`, once a change comes; where the
    /// watch compares, when it is time to read the system's state again.
    pub(crate) fn register(&self, id: u64, waker: &std::task::Waker) -> io::Result<()> {
        let source = match self {
            Watch::Told(socket) => crate::notify::Source::Raw(socket.as_raw_fd()),
            Watch::Compared(_) => crate::notify::Source::At(Instant::now() + EVERY),
        };
        crate::notify::register(id, source, waker, None)
    }
}

/// Waits at most `timeout` for a message of a change, then reads away every
/// message there, so that one wait reports any number of changes once.
fn told(socket: &File, timeout: Duration) -> io::Result<bool> {
    crate::sys::wait::changed(socket, timeout, 64, |e| e.raw_os_error() == Some(ENOBUFS))
}

/// Reads the system's state at most every [`EVERY`] for at most `timeout`,
/// and returns whether it differs from what was read before. A change and
/// its undoing between two reads leave nothing to see.
fn compared(seen: &Mutex<String>, timeout: Duration) -> io::Result<bool> {
    let end = crate::deadline(timeout);
    loop {
        let now = state()?;
        let mut last = seen
            .lock()
            .map_err(|_| io::Error::other("the watch was poisoned"))?;
        if *last != now {
            *last = now;
            return Ok(true);
        }
        drop(last);
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        std::thread::sleep(left.min(EVERY));
    }
}
