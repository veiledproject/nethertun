//! A descriptor that becomes readable when an emulated TAP interface has
//! something to read: a packet on its TUN device, or a frame its emulator
//! made, such as an answer to the program's ARP request. An async runtime
//! waits on it, and a blocking read waits on it too.
//!
//! On Linux and Android it is an `epoll` descriptor that holds the TUN
//! device and an `eventfd`; on Apple's systems a `kqueue` that holds the
//! TUN device and the read end of a pipe. Either is readable while one of
//! what it holds is. The emulator's side is woken by writing to the
//! `eventfd` or the pipe, and cleared by reading from it.
//!
//! The calls safe Rust cannot make are here, written by hand.

use std::ffi::c_int;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

unsafe extern "C" {
    fn read(fd: c_int, buf: *mut std::ffi::c_void, len: usize) -> isize;
    fn write(fd: c_int, buf: *const std::ffi::c_void, len: usize) -> isize;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use super::{AsRawFd, FromRawFd, OwnedFd, RawFd, c_int, io};

    unsafe extern "C" {
        fn epoll_create1(flags: c_int) -> c_int;
        fn epoll_ctl(epoll: c_int, op: c_int, fd: c_int, event: *mut Event) -> c_int;
        fn eventfd(initial: u32, flags: c_int) -> c_int;
    }

    const EPOLL_CLOEXEC: c_int = 0o2_000_000;
    const EPOLL_CTL_ADD: c_int = 1;
    const EPOLLIN: u32 = 0x1;
    const EFD_CLOEXEC: c_int = 0o2_000_000;
    const EFD_NONBLOCK: c_int = 0o4000;

    /// `struct epoll_event`, which `x86_64` packs and other architectures
    /// do not.
    #[cfg_attr(target_arch = "x86_64", repr(C, packed))]
    #[cfg_attr(not(target_arch = "x86_64"), repr(C))]
    pub(super) struct Event {
        events: u32,
        data: u64,
    }

    fn owned(fd: c_int) -> io::Result<OwnedFd> {
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a descriptor the kernel has just opened for us,
        // that nothing else holds.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Adds `fd`, which is open, to the `epoll` descriptor `poll`.
    fn add(poll: RawFd, fd: RawFd) -> io::Result<()> {
        let mut e = Event {
            events: EPOLLIN,
            data: u64::try_from(fd).unwrap_or(0),
        };
        // SAFETY: reads one `struct epoll_event` at the pointer, `e`, live
        // for the call, and adds `fd` to `poll`.
        if unsafe { epoll_ctl(poll, EPOLL_CTL_ADD, fd, &raw mut e) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `EEXIST`: the number is in the `epoll` descriptor already.
    #[cfg(any(target_os = "android", test))]
    const EEXIST: i32 = 17;

    /// A waker kept for its device's renewals: its device, its `epoll`
    /// descriptor, the `eventfd` that is readable while the device's
    /// number is out of the `epoll` descriptor, and whether it is out,
    /// which it is where the system refused to take it again.
    #[cfg(any(target_os = "android", test))]
    type Held = (RawFd, RawFd, RawFd, bool);

    /// The wakers of this process. Android puts a new tunnel under the
    /// number of a device (`dup3`), which closes the tunnel the `epoll`
    /// descriptor held and so takes it out; the number is then added
    /// again.
    #[cfg(any(target_os = "android", test))]
    static HELD: std::sync::Mutex<Vec<Held>> = std::sync::Mutex::new(Vec::new());
    /// The most wakers kept there.
    #[cfg(any(target_os = "android", test))]
    const MAX_HELD: usize = 1024;

    #[cfg(any(target_os = "android", test))]
    fn held() -> std::sync::MutexGuard<'static, Vec<Held>> {
        HELD.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keeps the waker of `device` whose `epoll` descriptor is `poll` and
    /// whose `eventfd` for a refused renewal is `out`.
    ///
    /// # Errors
    ///
    /// Fails where [`MAX_HELD`] wakers are kept: one not kept would never
    /// hear of its device's next tunnel.
    #[cfg(any(target_os = "android", test))]
    pub(super) fn hold(device: RawFd, poll: RawFd, out: RawFd) -> io::Result<()> {
        let mut held = held();
        if held.len() >= MAX_HELD {
            return Err(io::Error::other("too many wakers"));
        }
        held.push((device, poll, out, false));
        Ok(())
    }

    /// Forgets the waker whose `epoll` descriptor is `poll`, before the
    /// descriptor closes.
    #[cfg(any(target_os = "android", test))]
    pub(super) fn release(poll: RawFd) {
        held().retain(|h| h.1 != poll);
    }

    /// Adds `device`, a number that holds a new tunnel, to the `epoll`
    /// descriptor of each of its wakers. A waker's descriptor stays open
    /// while this runs, since it is forgotten here before it closes.
    ///
    /// Where the system refuses, the waker is left readable, so that a
    /// task waiting on it looks at the device and is not left asleep, and
    /// it tries again each time it is cleared, waited on or registered,
    /// until the number is back in.
    #[cfg(any(target_os = "android", test))]
    pub(super) fn renew(device: RawFd) {
        for h in held().iter_mut().filter(|h| h.0 == device) {
            put_in(h);
        }
    }

    /// Adds the device of `h` to its `epoll` descriptor, and returns
    /// whether it is in, which it is already where the kernel says so.
    /// While it is out, the waker's `eventfd` for it keeps the waker
    /// readable; once it is in, that is read away, and the waker follows
    /// the device and its emulator alone again.
    #[cfg(any(target_os = "android", test))]
    fn put_in(h: &mut Held) -> bool {
        match add(h.1, h.0) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(EEXIST) => {}
            Err(_) => {
                let token = 1u64.to_ne_bytes();
                // SAFETY: writes eight bytes of `token` to the waker's
                // `eventfd`, which is open while the waker is kept; a full
                // counter means it is readable already, which is the aim.
                unsafe { super::write(h.2, token.as_ptr().cast(), TOKEN) };
                h.3 = true;
                return false;
            }
        }
        if h.3 {
            let mut buf = [0u8; TOKEN];
            // SAFETY: reads at most eight bytes into `buf`, which has eight;
            // the `eventfd` is non-blocking, and one read takes its whole
            // count.
            unsafe { super::read(h.2, buf.as_mut_ptr().cast(), TOKEN) };
            h.3 = false;
        }
        true
    }

    /// Tries again to add the device of the waker whose `epoll` descriptor
    /// is `poll`, where the system refused it, and returns whether the
    /// device is in.
    #[cfg(any(target_os = "android", test))]
    pub(super) fn repair(poll: RawFd) -> bool {
        let mut held = held();
        match held.iter_mut().find(|h| h.1 == poll) {
            Some(h) if h.3 => put_in(h),
            _ => true,
        }
    }

    #[cfg(not(any(target_os = "android", test)))]
    pub(super) fn repair(_poll: RawFd) -> bool {
        true
    }

    /// Returns the `epoll` descriptor of `device` and two new `eventfd`s,
    /// the `eventfd` that wakes for the emulator twice, as what is cleared
    /// and what wakes, and the `eventfd` for a refused renewal.
    pub(super) fn make(device: RawFd) -> io::Result<(OwnedFd, OwnedFd, OwnedFd, OwnedFd)> {
        // SAFETY: takes flags alone and returns a new descriptor or -1.
        let poll = owned(unsafe { epoll_create1(EPOLL_CLOEXEC) })?;
        // SAFETY: as above.
        let event = owned(unsafe { eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) })?;
        // SAFETY: as above.
        let out = owned(unsafe { eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) })?;
        for fd in [device, event.as_raw_fd(), out.as_raw_fd()] {
            add(poll.as_raw_fd(), fd)?;
        }
        // The `eventfd` is both what wakes and what is cleared.
        let wake = event.try_clone()?;
        Ok((poll, event, wake, out))
    }

    /// An `eventfd` takes and gives eight bytes.
    pub(super) const TOKEN: usize = 8;

    /// `epoll` looks at what it holds again whenever it is polled, so
    /// nothing needs settling.
    pub(super) fn settle(_poll: RawFd) {}
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
mod imp {
    use super::{AsRawFd, FromRawFd, OwnedFd, RawFd, c_int, io};

    unsafe extern "C" {
        fn kqueue() -> c_int;
        fn kevent(
            queue: c_int,
            changes: *const Kevent,
            change_count: c_int,
            events: *mut Kevent,
            event_count: c_int,
            timeout: *const std::ffi::c_void,
        ) -> c_int;
        fn pipe(fds: *mut c_int) -> c_int;
    }

    const EVFILT_READ: i16 = -1;
    const EV_ADD: u16 = 0x1;

    /// `struct kevent`.
    #[repr(C)]
    pub(super) struct Kevent {
        ident: usize,
        filter: i16,
        flags: u16,
        fflags: u32,
        data: isize,
        udata: *mut std::ffi::c_void,
    }

    fn owned(fd: c_int) -> io::Result<OwnedFd> {
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a descriptor the kernel has just opened for us,
        // that nothing else holds.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        crate::sys::apple::cloexec(&fd)?;
        Ok(fd)
    }

    /// Returns the two ends of a new pipe, the read end first. Both have
    /// an owner before anything can fail, so neither is left open.
    fn pipe_ends() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds: [c_int; 2] = [0; 2];
        // SAFETY: writes two descriptors into `fds`, live for the call.
        if unsafe { pipe(fds.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fds[0]` is a descriptor the kernel has just opened for
        // us, that nothing else holds.
        let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: as above, for `fds[1]`.
        let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        crate::sys::apple::cloexec(&r)?;
        crate::sys::apple::cloexec(&w)?;
        Ok((r, w))
    }

    /// Returns a `kqueue` of `device` and the read end of a new pipe, the
    /// read end, and the write end.
    pub(super) fn make(device: RawFd) -> io::Result<(OwnedFd, OwnedFd, OwnedFd)> {
        // SAFETY: takes nothing and returns a new descriptor or -1.
        let queue = owned(unsafe { kqueue() })?;
        let (r, w) = pipe_ends()?;
        crate::sys::apple::set_nonblocking(r.as_raw_fd(), true)?;
        crate::sys::apple::set_nonblocking(w.as_raw_fd(), true)?;
        let change = |fd: RawFd| Kevent {
            ident: usize::try_from(fd).unwrap_or(0),
            filter: EVFILT_READ,
            flags: EV_ADD,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        let changes = [change(device), change(r.as_raw_fd())];
        // SAFETY: reads the two changes at the pointer, live for the call,
        // and takes no events back.
        let n = unsafe {
            kevent(
                queue.as_raw_fd(),
                changes.as_ptr(),
                2,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((queue, r, w))
    }

    /// A pipe takes and gives a byte at a time.
    pub(super) const TOKEN: usize = 1;

    /// `struct timespec`.
    #[repr(C)]
    struct Timespec {
        sec: i64,
        nsec: i64,
    }

    /// Collects the queue's events without waiting: an event stays queued,
    /// and the queue readable, until it is collected and found to hold no
    /// longer. One that holds still, such as a packet on the TUN device, is
    /// queued again at once.
    pub(super) fn settle(queue: RawFd) {
        let mut events: [std::mem::MaybeUninit<Kevent>; 8] =
            [const { std::mem::MaybeUninit::uninit() }; 8];
        let zero = Timespec { sec: 0, nsec: 0 };
        // SAFETY: writes at most eight events into `events`, which has room
        // for eight and whose values are never read; waits not at all.
        unsafe {
            kevent(
                queue,
                std::ptr::null(),
                0,
                events.as_mut_ptr().cast(),
                8,
                (&raw const zero).cast(),
            )
        };
    }
}

/// The descriptor of an emulated TAP interface, and its emulator's side.
#[derive(Debug)]
pub(crate) struct Waker {
    poll: OwnedFd,
    clear: OwnedFd,
    wake: OwnedFd,
    /// The `eventfd` readable while the system refuses to take the
    /// device's renewed tunnel, which only taking it again clears.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    _out: OwnedFd,
    /// The device's number, which a wait looks at alone while it is out of
    /// the `epoll` descriptor.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    device: RawFd,
}

/// How long a wait looks at the device alone, while the system refuses to
/// take its renewed tunnel, before it looks again: so neither a frame of
/// the emulator nor the tunnel's coming back waits longer.
#[cfg(any(target_os = "linux", target_os = "android"))]
const OUT_POLL: Duration = Duration::from_millis(100);

impl Waker {
    /// Returns a waker of the TUN device `device`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn new(device: RawFd) -> io::Result<Waker> {
        let (poll, clear, wake, out) = imp::make(device)?;
        #[cfg(any(target_os = "android", test))]
        imp::hold(device, poll.as_raw_fd(), out.as_raw_fd())?;
        Ok(Waker {
            poll,
            clear,
            wake,
            _out: out,
            device,
        })
    }

    /// Returns a waker of the TUN device `device`.
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    ))]
    pub(crate) fn new(device: RawFd) -> io::Result<Waker> {
        let (poll, clear, wake) = imp::make(device)?;
        Ok(Waker { poll, clear, wake })
    }

    /// Returns a waker of `device`, where one can be made.
    pub(crate) fn for_device(device: &super::Device) -> Option<Waker> {
        Waker::new(device.as_fd().as_raw_fd()).ok()
    }

    /// Makes the descriptor readable, for a frame the emulator made.
    pub(crate) fn wake(&self) {
        let token = 1u64.to_ne_bytes();
        // SAFETY: writes `TOKEN` bytes of `token`, which has eight; a full
        // pipe or counter means it is readable already, which is the aim.
        unsafe { write(self.wake.as_raw_fd(), token.as_ptr().cast(), imp::TOKEN) };
    }

    /// Takes away what [`Waker::wake`] gave, so the descriptor follows the
    /// TUN device alone until the next wake.
    pub(crate) fn clear(&self) {
        // A waker whose device the system would not take again stays
        // readable until it does, through its own `eventfd`.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        imp::repair(self.poll.as_raw_fd());
        let mut buf = [0u8; 64];
        // A bounded number of reads: the pipe holds at most this many
        // wakes worth reading.
        for _ in 0..64 {
            // SAFETY: reads at most `buf`'s 64 bytes into it; the end is
            // non-blocking, and an empty one fails at once.
            let n = unsafe { read(self.clear.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
        }
        imp::settle(self.poll.as_raw_fd());
    }

    /// Waits at most `timeout` for the device or the emulator to have
    /// something.
    ///
    /// While the system refuses to take the device's renewed tunnel, the
    /// waker stays readable, so a wait on it would return at once: the
    /// device's own number is waited on instead, a while at a time.
    pub(crate) fn wait(&self, timeout: Duration) -> io::Result<bool> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if !imp::repair(self.poll.as_raw_fd()) {
            return crate::sys::wait::readable(self.device, timeout.min(OUT_POLL));
        }
        crate::sys::wait::readable(self.poll.as_raw_fd(), timeout)
    }

    /// Makes the waker ready for a task to wait on: where the system
    /// refused the device's renewed tunnel, takes it again, so that a task
    /// with nothing to read is not woken again at once by what the refusal
    /// left.
    ///
    /// # Errors
    ///
    /// Fails while the system refuses it: the device's packets cannot wake
    /// the task.
    #[cfg_attr(
        any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos"
        ),
        expect(
            clippy::unused_self,
            clippy::unnecessary_wraps,
            reason = "Apple's systems renew no device under its waker"
        )
    )]
    pub(crate) fn ready(&self) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if !imp::repair(self.poll.as_raw_fd()) {
            return Err(io::Error::other(
                "the system would not take the device's renewed tunnel to wait on",
            ));
        }
        Ok(())
    }

    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        use std::os::fd::AsFd;
        self.poll.as_fd()
    }
}

#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
impl Drop for Waker {
    fn drop(&mut self) {
        imp::release(self.poll.as_raw_fd());
    }
}

/// Has the wakers of `device` take its number again, after Android put a
/// new tunnel under it.
#[cfg(target_os = "android")]
pub(crate) fn renewed(device: RawFd) {
    imp::renew(device);
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    unsafe extern "C" {
        fn pipe(fds: *mut c_int) -> c_int;
        fn dup2(old: c_int, new: c_int) -> c_int;
        fn close(fd: c_int) -> c_int;
    }

    /// Returns the two ends of a new pipe.
    fn pipe_ends() -> (OwnedFd, OwnedFd) {
        let mut fds: [c_int; 2] = [0; 2];
        // SAFETY: writes two descriptors into `fds`, live for the call.
        assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: `fds[0]` is a descriptor the kernel has just opened.
        let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: as above, for `fds[1]`.
        let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        (r, w)
    }

    #[test]
    fn a_waker_the_system_would_not_take_again_stays_readable_until_it_does() {
        let (r, w) = pipe_ends();
        let device = r.as_raw_fd();
        let waker = Waker::new(device).unwrap();
        assert!(!waker.wait(Duration::ZERO).unwrap());
        // The next tunnel, made first, so that it takes another number.
        let (r2, w2) = pipe_ends();
        // The device's number closes, as Android's renewal closes the old
        // tunnel, and nothing is open under it to add: the system refuses.
        let r = std::os::fd::IntoRawFd::into_raw_fd(r);
        // SAFETY: `r` is the read end's number, which this test owns.
        unsafe { close(r) };
        imp::renew(device);
        let readable = |w: &Waker| crate::sys::wait::readable(w.poll.as_raw_fd(), Duration::ZERO);
        assert!(readable(&waker).unwrap());
        // Cleared while the number is still out, it stays readable.
        waker.clear();
        assert!(readable(&waker).unwrap());
        // A task registers while the number is out: it is told, rather
        // than woken again at once with nothing to read.
        assert!(waker.ready().is_err());
        // A new tunnel under the number: the next registration puts it in,
        // with no clear, as an idle task makes none, and the waker follows
        // the device again.
        // SAFETY: `dup2` puts the new read end under the device's number,
        // which is closed; it touches no memory of ours.
        assert_eq!(unsafe { dup2(r2.as_raw_fd(), device) }, device);
        // SAFETY: the number now holds a descriptor this test owns.
        let held = unsafe { OwnedFd::from_raw_fd(device) };
        waker.ready().unwrap();
        assert!(!waker.wait(Duration::ZERO).unwrap());
        // A wake for the emulator is cleared as before.
        waker.wake();
        assert!(waker.wait(Duration::ZERO).unwrap());
        waker.clear();
        assert!(!waker.wait(Duration::ZERO).unwrap());
        let mut f = std::fs::File::from(w2);
        io::Write::write_all(&mut f, b"x").unwrap();
        assert!(waker.wait(Duration::from_secs(1)).unwrap());
        drop((held, r2, w, waker));
    }
}
