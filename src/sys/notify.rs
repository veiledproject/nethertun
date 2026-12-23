//! The system's side of [`crate::notify`]: waiting on many descriptors or
//! handles at once, with one more that wakes the wait when what it waits on
//! changes.
//!
//! On Linux and Android the wait is `poll` and the wake an `eventfd`; on
//! Apple's systems `poll` and a pipe; on Windows `WaitForMultipleObjects`
//! and an event. What wakes the wait is made once and kept for the life of
//! the process. Where it cannot be made, the wait comes back every
//! [`UNWOKEN`] to look again.
//!
//! The calls safe Rust cannot make are here, written by hand.

use std::io;
use std::time::Duration;

/// How long a wait lasts at most where nothing can wake it.
const UNWOKEN: Duration = Duration::from_millis(50);

/// What the wait waits on: a descriptor, or a Windows handle.
#[cfg(unix)]
pub(crate) type Raw = std::os::fd::RawFd;
#[cfg(windows)]
pub(crate) type Raw = usize;
#[cfg(not(any(unix, windows)))]
pub(crate) type Raw = ();

/// The most a wait waits on at once: on Windows, what
/// `WaitForMultipleObjects` takes beside the wake; elsewhere few enough
/// that `poll` takes them beside the wake under the smallest limit of
/// open files a process is commonly given, 256, since Linux refuses more
/// descriptors than that limit. More waits take turns.
#[cfg(windows)]
pub(crate) const MAX_RAW: usize = 63;
#[cfg(not(windows))]
pub(crate) const MAX_RAW: usize = 255;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
mod imp {
    use std::ffi::{c_int, c_short};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::OnceLock;
    use std::time::Duration;

    unsafe extern "C" {
        fn poll(fds: *mut PollFd, count: PollCount, timeout: c_int) -> c_int;
        fn read(fd: c_int, buf: *mut std::ffi::c_void, len: usize) -> isize;
        fn write(fd: c_int, buf: *const std::ffi::c_void, len: usize) -> isize;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        fn eventfd(initial: u32, flags: c_int) -> c_int;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        fn pipe(fds: *mut c_int) -> c_int;
    }

    /// `nfds_t`: an unsigned long in glibc and musl on Linux, and an
    /// unsigned int in Android's bionic and on Apple's systems.
    #[cfg(target_os = "linux")]
    type PollCount = std::ffi::c_ulong;
    #[cfg(not(target_os = "linux"))]
    type PollCount = std::ffi::c_uint;

    /// `POLLIN`, the same on every Unix.
    const POLLIN: c_short = 1;
    /// `EINTR`, the same on every Unix.
    const EINTR: i32 = 4;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const EFD_CLOEXEC: c_int = 0o2_000_000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const EFD_NONBLOCK: c_int = 0o4000;

    /// `struct pollfd`.
    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: c_short,
        revents: c_short,
    }

    /// The ends of what wakes the wait: the read end first. An `eventfd`
    /// is both.
    struct Wake {
        read: OwnedFd,
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        write: OwnedFd,
    }

    impl Wake {
        fn write_end(&self) -> RawFd {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            return self.read.as_raw_fd();
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            self.write.as_raw_fd()
        }
    }

    static WAKE: OnceLock<Option<Wake>> = OnceLock::new();

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn make() -> io::Result<Wake> {
        // SAFETY: `eventfd` takes two integers and returns a new descriptor
        // or -1; it reads and writes no memory of ours.
        let fd = unsafe { eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a descriptor the kernel has just opened for us,
        // that nothing else holds.
        let read = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Wake { read })
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn make() -> io::Result<Wake> {
        let mut fds: [c_int; 2] = [0; 2];
        // SAFETY: writes two descriptors into `fds`, live for the call.
        if unsafe { pipe(fds.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fds[0]` is a descriptor the kernel has just opened for
        // us, that nothing else holds.
        let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: as above, for `fds[1]`.
        let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        for end in [&read, &write] {
            crate::sys::apple::cloexec(end)?;
            crate::sys::apple::set_nonblocking(end.as_raw_fd(), true)?;
        }
        Ok(Wake { read, write })
    }

    fn wake_ends() -> Option<&'static Wake> {
        WAKE.get_or_init(|| make().ok()).as_ref()
    }

    pub(super) fn woken() -> bool {
        wake_ends().is_some()
    }

    pub(super) fn wake() {
        if let Some(w) = wake_ends() {
            let one = 1u64;
            // SAFETY: `write` reads the 8 bytes of `one`, live for the call;
            // a pipe takes them as bytes, an `eventfd` adds them to its
            // count. A full pipe or count is readable already, the aim.
            let _ = unsafe { write(w.write_end(), (&raw const one).cast(), 8) };
        }
    }

    /// Reads away every wake, a bounded number of reads at most.
    fn drain(w: &Wake) {
        let mut buf = [0u8; 64];
        for _ in 0..64 {
            // SAFETY: `read` writes at most `buf.len()` bytes into `buf`,
            // live and writable for the call.
            let n = unsafe { read(w.read.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
        }
    }

    pub(super) fn wait(raw: &[RawFd], timeout: Option<Duration>) -> io::Result<Vec<usize>> {
        let wake = wake_ends();
        let mut fds: Vec<PollFd> = Vec::with_capacity(raw.len() + 1);
        fds.push(PollFd {
            fd: wake.map_or(-1, |w| w.read.as_raw_fd()),
            events: POLLIN,
            revents: 0,
        });
        fds.extend(raw.iter().map(|fd| PollFd {
            fd: *fd,
            events: POLLIN,
            revents: 0,
        }));
        let millis = timeout.map_or(-1, |t| {
            c_int::try_from(t.as_millis().max(u128::from(!t.is_zero()))).unwrap_or(c_int::MAX)
        });
        let count = PollCount::try_from(fds.len()).unwrap_or(PollCount::MAX);
        // SAFETY: `poll` reads and writes `count` `struct pollfd` at the
        // pointer, which `fds` holds, live and writable for the call, with
        // the kernel's layout. A descriptor of -1 is left out.
        let r = unsafe { poll(fds.as_mut_ptr(), count, millis) };
        if r < 0 {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(EINTR) {
                Ok(Vec::new())
            } else {
                Err(e)
            };
        }
        if fds[0].revents != 0
            && let Some(w) = wake
        {
            drain(w);
        }
        // Anything in `revents`, an error, a hang-up or a closed descriptor
        // included, is a reason to look.
        Ok(fds[1..]
            .iter()
            .enumerate()
            .filter(|(_, f)| f.revents != 0)
            .map(|(i, _)| i)
            .collect())
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::io;
    use std::sync::OnceLock;
    use std::time::Duration;

    type Handle = *mut c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateEventW(
            attributes: *mut c_void,
            manual: i32,
            initial: i32,
            name: *const u16,
        ) -> Handle;
        fn SetEvent(event: Handle) -> i32;
        fn WaitForMultipleObjects(
            count: u32,
            handles: *const Handle,
            all: i32,
            milliseconds: u32,
        ) -> u32;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    }

    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_ABANDONED_0: u32 = 0x80;
    const WAIT_TIMEOUT: u32 = 0x102;
    const INFINITE: u32 = u32::MAX;

    /// The event that wakes the wait, kept as a number so that it may be
    /// shared between threads; never closed.
    static WAKE: OnceLock<Option<usize>> = OnceLock::new();

    fn event() -> Option<usize> {
        *WAKE.get_or_init(|| {
            // SAFETY: the function creates an unnamed auto-reset event with
            // default security; it reads no memory of ours.
            let e = unsafe { CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null()) };
            (!e.is_null()).then_some(e as usize)
        })
    }

    pub(super) fn woken() -> bool {
        event().is_some()
    }

    pub(super) fn wake() {
        if let Some(e) = event() {
            // SAFETY: `e` is the event made above, never closed.
            unsafe { SetEvent(e as Handle) };
        }
    }

    pub(super) fn wait(raw: &[usize], timeout: Option<Duration>) -> io::Result<Vec<usize>> {
        let mut handles: Vec<Handle> = Vec::with_capacity(raw.len() + 1);
        let wake = event();
        if let Some(e) = wake {
            handles.push(e as Handle);
        }
        let skip = handles.len();
        handles.extend(raw.iter().map(|h| *h as Handle));
        let ms = timeout.map_or(INFINITE, |t| {
            u32::try_from(t.as_millis().max(u128::from(!t.is_zero()))).unwrap_or(INFINITE - 1)
        });
        if handles.is_empty() {
            std::thread::sleep(Duration::from_millis(u64::from(ms.min(1000))));
            return Ok(Vec::new());
        }
        let count = u32::try_from(handles.len()).unwrap_or(u32::MAX);
        // SAFETY: reads `count` handles at the pointer, which `handles`
        // holds, live for the call. Each is open: [`crate::notify::forget`]
        // takes a handle out of the wait before its owner closes it.
        let r = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, ms) };
        let first = if r < WAIT_OBJECT_0 + count {
            usize::try_from(r - WAIT_OBJECT_0).unwrap_or(usize::MAX)
        } else if (WAIT_ABANDONED_0..WAIT_ABANDONED_0 + count).contains(&r) {
            usize::try_from(r - WAIT_ABANDONED_0).unwrap_or(usize::MAX)
        } else if r == WAIT_TIMEOUT {
            return Ok(Vec::new());
        } else {
            return Err(io::Error::last_os_error());
        };
        // The wait names the first handle signalled alone; the others that
        // are signalled too are looked at without waiting.
        let mut ready = Vec::new();
        for (i, h) in handles.iter().enumerate().skip(first) {
            let signalled = i == first || {
                // SAFETY: as above, for one handle.
                let w = unsafe { WaitForSingleObject(*h, 0) };
                w == WAIT_OBJECT_0 || w == WAIT_ABANDONED_0
            };
            if signalled && i >= skip {
                ready.push(i - skip);
            }
        }
        Ok(ready)
    }
}

/// A system the crate makes no interface on: nothing is waited on there.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos",
    windows
)))]
mod imp {
    use std::io;
    use std::time::Duration;

    pub(super) fn woken() -> bool {
        false
    }

    pub(super) fn wake() {}

    #[expect(
        clippy::unnecessary_wraps,
        reason = "the same signature as the systems whose wait can fail"
    )]
    pub(super) fn wait(_: &[super::Raw], timeout: Option<Duration>) -> io::Result<Vec<usize>> {
        std::thread::sleep(timeout.unwrap_or(super::UNWOKEN));
        Ok(Vec::new())
    }
}

/// Wakes a wait in progress, so that it looks again at what to wait on.
pub(crate) fn wake() {
    imp::wake();
}

/// Waits at most `timeout`, or without end with `None`, for one of `raw`
/// to be readable or signalled, or for [`wake`], and returns the places in
/// `raw` of those that are.
///
/// # Errors
///
/// Fails where the system's wait fails.
pub(crate) fn wait(raw: &[Raw], timeout: Option<Duration>) -> io::Result<Vec<usize>> {
    let timeout = if imp::woken() {
        timeout
    } else {
        Some(timeout.map_or(UNWOKEN, |t| t.min(UNWOKEN)))
    };
    imp::wait(raw, timeout)
}
