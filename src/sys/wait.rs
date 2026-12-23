//! Waiting for a device to have something to read, with a time limit, so
//! that a reader can stop when the interface is no longer wanted.
//!
//! The calls safe Rust cannot make are here: `poll` on one descriptor, and
//! `fcntl` to make a watch's socket non-blocking.

use std::ffi::{c_int, c_short};
use std::io;
use std::os::fd::RawFd;
use std::time::Duration;

unsafe extern "C" {
    fn poll(fds: *mut PollFd, count: PollCount, timeout: c_int) -> c_int;
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
unsafe extern "C" {
    fn dup3(old: c_int, new: c_int, flags: c_int) -> c_int;
}
#[cfg(not(any(target_os = "linux", target_os = "android")))]
unsafe extern "C" {
    fn dup2(old: c_int, new: c_int) -> c_int;
}

/// `F_GETFL` and `F_SETFL`, the same on Linux, Android and Apple's systems.
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
/// `O_NONBLOCK`.
#[cfg(any(target_os = "linux", target_os = "android"))]
const O_NONBLOCK: c_int = 0o4000;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const O_NONBLOCK: c_int = 0x0004;

/// `nfds_t`: an unsigned long in glibc and musl on Linux, and an unsigned
/// int in Android's bionic and on Apple's systems.
#[cfg(target_os = "linux")]
type PollCount = std::ffi::c_ulong;
#[cfg(not(target_os = "linux"))]
type PollCount = std::ffi::c_uint;

/// `POLLIN`, the same on every Unix.
const POLLIN: c_short = 1;
/// `EINTR`, the same on every Unix.
const EINTR: i32 = 4;

/// `struct pollfd`.
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

/// Returns whether `fd` has something to read within `timeout`. A signal
/// that cuts the wait short counts as a timeout.
pub(crate) fn readable(fd: RawFd, timeout: Duration) -> io::Result<bool> {
    ready(fd, POLLIN, timeout)
}

/// Returns whether `fd` takes a write within `timeout`, as a socket does
/// once it has connected. A signal that cuts the wait short counts as a
/// timeout.
pub(crate) fn writable(fd: RawFd, timeout: Duration) -> io::Result<bool> {
    /// `POLLOUT`, the same on every Unix.
    const POLLOUT: c_short = 4;
    ready(fd, POLLOUT, timeout)
}

/// Returns whether `fd` is ready for `events` within `timeout`.
fn ready(fd: RawFd, events: c_short, timeout: Duration) -> io::Result<bool> {
    let millis = c_int::try_from(timeout.as_millis()).unwrap_or(c_int::MAX);
    let mut one = PollFd {
        fd,
        events,
        revents: 0,
    };
    // SAFETY: `poll` reads and writes one `struct pollfd` at the pointer,
    // which is `one`, live and writable for the call, with the kernel's
    // layout; the count says there is one.
    let r = unsafe { poll(&raw mut one, 1, millis) };
    if r < 0 {
        let e = io::Error::last_os_error();
        // A signal cuts the wait short, which is the same as a timeout.
        return if e.raw_os_error() == Some(EINTR) {
            Ok(false)
        } else {
            Err(e)
        };
    }
    // Anything in `revents`, an error or a hang-up included, means the call
    // will not wait, and reports what it is.
    Ok(r > 0 && one.revents != 0)
}

/// Returns whether `fd` reports an error or a hang-up now.
#[cfg(target_os = "android")]
pub(crate) fn failed(fd: RawFd) -> io::Result<bool> {
    ready(fd, 0, Duration::ZERO)
}

/// Puts a descriptor with nothing behind it in the place of `fd`, a number
/// the caller owns and closes later, and so lets go of what `fd` was. The
/// number stays open, so whoever borrowed it never finds another file
/// there: a read of it gives the end of the file, a wait on it returns at
/// once, and a write to it fails.
pub(crate) fn replace(fd: RawFd) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // The read end of a pipe that nobody can write to.
    let (dead, writer) = io::pipe()?;
    drop(writer);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        /// `O_CLOEXEC`.
        const O_CLOEXEC: c_int = 0o2_000_000;
        // SAFETY: `dup3` takes two descriptors, both open, and a flag, and
        // touches no memory of ours; the caller owns `fd`.
        if unsafe { dup3(dead.as_raw_fd(), fd, O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        const F_SETFD: c_int = 2;
        const FD_CLOEXEC: c_int = 1;
        // SAFETY: `dup2` takes two descriptors, both open, and touches no
        // memory of ours; the caller owns `fd`.
        if unsafe { dup2(dead.as_raw_fd(), fd) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fcntl` with `F_SETFD` takes the descriptor and an
        // integer of flags, and touches no memory of ours.
        if unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Makes reads of `fd` return at once where nothing is there.
pub(crate) fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl` with `F_GETFL` takes the descriptor alone and returns
    // its flags; it touches no memory of ours.
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fcntl` with `F_SETFL` takes the descriptor and an integer of
    // flags, and touches no memory of ours.
    if unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Waits at most `timeout` for a message of a change on `socket`, a watch's
/// non-blocking socket, then reads away at most `reads` messages, so that
/// one wait reports any number of changes once, and returns whether one
/// came. A message that `missed` says the kernel dropped is a change too.
/// Where another reader of the watch took the messages first, it waits on
/// until the time is up, which a signal does not cut short.
pub(crate) fn changed(
    socket: &std::fs::File,
    timeout: Duration,
    reads: usize,
    missed: impl Fn(&io::Error) -> bool,
) -> io::Result<bool> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    let end = crate::deadline(timeout);
    let mut buf = vec![0; 65_536];
    loop {
        let left = end.saturating_duration_since(std::time::Instant::now());
        if readable(fd, left)? {
            let mut came = false;
            for _ in 0..reads {
                match (&*socket).read(&mut buf) {
                    Ok(_) => came = true,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if missed(&e) => came = true,
                    Err(e) => return Err(e),
                }
            }
            if came {
                return Ok(true);
            }
        }
        if left.is_zero() || std::time::Instant::now() >= end {
            return Ok(false);
        }
    }
}
