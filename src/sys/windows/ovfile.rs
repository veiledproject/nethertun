//! Reading and writing a Windows handle opened for overlapped I/O, one
//! packet or frame at a time, with every wait bounded: a `tap-windows6`
//! adapter, or a named pipe in message mode, where one message is one
//! packet.
//!
//! The calls safe Rust cannot make are here, written by hand: `ReadFile`,
//! `WriteFile` and their completion and cancellation, and the events they
//! signal. The buffers and `OVERLAPPED`s of a read and of a write are the
//! file's own and boxed, so their addresses stay put while the system uses
//! them, and an operation still pending is cancelled and waited for before
//! they are freed, before anything else the file's drop does.
//!
//! A write copies its frame into the write's buffer. On a non-blocking
//! file a write the system cannot finish at once stays pending with that
//! copy, and the next write fails with `WouldBlock` until it ends, so no
//! write waits. A non-blocking read or write that finds another thread's
//! read, wait or write holding the file fails with `WouldBlock` too, rather
//! than wait for it.
//!
//! Windows cancels a pending read when the thread that started it exits,
//! since the handle has no completion port. Such a read ends with
//! `ERROR_OPERATION_ABORTED`, and the next reader starts another, unless
//! [`OvFile::cancel_all`] asked for the cancellation.

use std::ffi::c_void;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

pub(crate) type Handle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn ReadFile(
        file: Handle,
        buf: *mut u8,
        len: u32,
        read: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn WriteFile(
        file: Handle,
        buf: *const u8,
        len: u32,
        written: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn GetOverlappedResult(
        file: Handle,
        overlapped: *mut Overlapped,
        done: *mut u32,
        wait: i32,
    ) -> i32;
    fn CancelIoEx(file: Handle, overlapped: *mut Overlapped) -> i32;
    fn CreateEventW(attributes: *mut c_void, manual: i32, initial: i32, name: *const u16)
    -> Handle;
    fn ResetEvent(event: Handle) -> i32;
    #[cfg(test)]
    fn SetEvent(event: Handle) -> i32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn CloseHandle(handle: Handle) -> i32;
    fn GetLastError() -> u32;
}

const ERROR_IO_PENDING: u32 = 997;
/// `ERROR_IO_INCOMPLETE`: an overlapped operation that goes on.
const ERROR_IO_INCOMPLETE: i32 = 996;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 0x102;
pub(crate) const INFINITE: u32 = u32::MAX;
/// The largest packet or frame read or written: an Ethernet frame of the
/// longest IP packet, 65,535 bytes and its header of 14, which an emulated
/// TAP interface's relay carries in one message.
pub(crate) const FRAME: usize = 65_535 + 14;
/// How long a write may take to complete.
const WRITE_WAIT: u32 = 5_000;
/// `ERROR_OPERATION_ABORTED`: an operation that was cancelled.
pub(crate) const ERROR_OPERATION_ABORTED: i32 = 995;
/// How long an operation that was cancelled, or whose event says it ended,
/// may take to end: a driver that never ends one does not hold its caller.
const END_WAIT: Duration = Duration::from_secs(5);
/// How many times one call starts anew a read that the system cancelled.
const READ_RESTARTS: u32 = 4;
/// How long a wait to read sleeps between looks while another thread
/// reads.
const BUSY: Duration = Duration::from_millis(5);

/// `OVERLAPPED`.
#[repr(C)]
pub(crate) struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    pub(crate) event: Handle,
}

pub(crate) fn last_error() -> io::Error {
    // SAFETY: reads the calling thread's last error.
    let code = unsafe { GetLastError() };
    // A code with its highest bit set keeps its bits.
    io::Error::from_raw_os_error(i32::from_ne_bytes(code.to_ne_bytes()))
}

/// Waits at most [`END_WAIT`] for the overlapped operation `ov` on
/// `handle`, which is pending, to finish, and returns its length.
///
/// # Errors
///
/// Fails with the error the operation ended with. An operation whose event
/// is set while it goes on, which the system reports as
/// `ERROR_IO_INCOMPLETE`, is waited for again. Fails with `TimedOut` where
/// it goes on past the wait. An error does not say that the operation
/// ended: [`ended`] does, and the caller frees or uses its buffers again
/// only then.
pub(crate) fn wait_done(handle: Handle, ov: &mut Overlapped) -> io::Result<u32> {
    let end = Instant::now() + END_WAIT;
    loop {
        let mut n = 0u32;
        // SAFETY: looks, without a wait, whether the operation on this
        // `OVERLAPPED` has finished, and writes its length into `n`.
        if unsafe { GetOverlappedResult(handle, ov, &raw mut n, 0) } != 0 {
            return Ok(n);
        }
        let e = last_error();
        if e.raw_os_error() != Some(ERROR_IO_INCOMPLETE) || ov.event.is_null() {
            return Err(e);
        }
        // The operation's end sets the event again; one that came before
        // the reset is read at once.
        let left = end.saturating_duration_since(Instant::now());
        if !rearm(ov) && !wait(ov.event, millis(left))? && !ended(ov) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the device did not end an operation in time",
            ));
        }
    }
}

/// Resets the event of the overlapped operation `ov`, which was set while
/// the operation goes on, and returns whether the operation has ended
/// since: its end then set the event before it was reset, and its result is
/// read without a wait on the event, which the end does not set again.
fn rearm(ov: &Overlapped) -> bool {
    // SAFETY: the event is the operation's own, alive while `ov` is.
    unsafe { ResetEvent(ov.event) };
    // The system writes the status before it sets the event, so an end
    // that came before the reset shows here.
    ended(ov)
}

/// `STATUS_PENDING`, in an `OVERLAPPED`'s status while the system has not
/// finished its operation.
const STATUS_PENDING: usize = 0x103;

/// Cancels the pending operation `ov` on `handle`, waits for it as
/// [`wait_done`] does, and returns whether it ended. Where it did not, the
/// system may still write the operation's buffers and its `OVERLAPPED`: the
/// caller then leaks them, and the event, rather than free what the system
/// may use.
#[must_use]
pub(crate) fn cancel(handle: Handle, ov: &mut Overlapped) -> bool {
    // SAFETY: cancels the operation, whose buffers are alive.
    unsafe { CancelIoEx(handle, ov) };
    let _ = wait_done(handle, ov);
    ended(ov)
}

/// Returns whether the operation of `ov` has ended, as
/// `HasOverlappedIoCompleted` tells it.
pub(crate) fn ended(ov: &Overlapped) -> bool {
    // SAFETY: reads the status the system writes into this `OVERLAPPED`,
    // live and aligned; a volatile read, since the system writes it beside
    // this thread.
    let status = unsafe { std::ptr::read_volatile(&raw const ov.internal) };
    status != STATUS_PENDING
}

/// Waits at most `ms` on `event`, and returns whether it was signalled.
pub(crate) fn wait(event: Handle, ms: u32) -> io::Result<bool> {
    // SAFETY: the event is the caller's, alive for the call.
    match unsafe { WaitForSingleObject(event, ms) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(last_error()),
    }
}

pub(crate) fn close(handle: Handle) {
    // SAFETY: the caller closes a handle of its own, once.
    unsafe { CloseHandle(handle) };
}

/// A handle that is closed when this drops, unless it is taken first.
pub(crate) struct Owned(Handle);

impl Owned {
    /// Returns the owner of `handle`.
    ///
    /// # Safety
    ///
    /// The handle is open, and nothing else closes it.
    pub(crate) unsafe fn new(handle: Handle) -> Owned {
        Owned(handle)
    }

    pub(crate) fn get(&self) -> Handle {
        self.0
    }

    /// Returns the handle, which the caller then closes.
    pub(crate) fn take(self) -> Handle {
        let handle = self.0;
        std::mem::forget(self);
        handle
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        close(self.0);
    }
}

/// A pending or finished read of a frame.
struct Read {
    overlapped: Box<Overlapped>,
    buf: Box<[u8]>,
    /// `Some(n)` once a read has finished with `n` bytes, `None` while one
    /// is pending, and no read at all while `pending` is false.
    done: Option<usize>,
    pending: bool,
}

impl Read {
    /// A completed read is no longer pending even if the device gave
    /// an impossible count. None of its buffer is a frame in that case.
    fn complete(&mut self, n: u32) -> io::Result<()> {
        self.done = usize::try_from(n).ok().filter(|len| *len <= self.buf.len());
        self.pending = self.done.is_some();
        if self.pending {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the device reported {n} bytes in a read of at most {}",
                    self.buf.len()
                ),
            ))
        }
    }
}

/// A finite wait never takes the value Windows reserves for no deadline.
fn millis(wait: Duration) -> u32 {
    u32::try_from(wait.as_millis())
        .unwrap_or(INFINITE)
        .min(INFINITE - 1)
}

/// A write, and the frame it holds while the system has not finished it.
struct Write {
    overlapped: Box<Overlapped>,
    buf: Box<[u8]>,
    /// The length of a write the system still holds, which reads `buf`
    /// until it ends.
    pending: Option<usize>,
}

/// A handle opened for overlapped I/O, read and written one packet or frame
/// at a time.
pub(crate) struct OvFile {
    handle: Handle,
    /// Whether the handle is this file's to close.
    owned: bool,
    read: Mutex<Read>,
    write: Mutex<Write>,
    nonblocking: AtomicBool,
    /// Set by `cancel_all`: a cancelled read is reported, not started
    /// anew, and no further read starts.
    halted: AtomicBool,
    /// The file's number among the waits of [`crate::notify`].
    waits: u64,
}

impl std::fmt::Debug for OvFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OvFile").finish_non_exhaustive()
    }
}

// SAFETY: the handle and events are the system's, not tied to a thread;
// reads and writes each go through their own lock, and the handle is
// closed only in `drop`.
unsafe impl Send for OvFile {}
// SAFETY: as above.
unsafe impl Sync for OvFile {}

/// Takes `lock`: on a non-blocking file only where no other call holds it,
/// failing with `WouldBlock` otherwise, since a blocking read or write of
/// another thread may hold it for long.
fn admit<'a, T>(
    lock: &'a Mutex<T>,
    nonblocking: bool,
    poisoned: &'static str,
) -> io::Result<MutexGuard<'a, T>> {
    if !nonblocking {
        return lock.lock().map_err(|_| io::Error::other(poisoned));
    }
    match lock.try_lock() {
        Ok(guard) => Ok(guard),
        Err(TryLockError::WouldBlock) => Err(io::ErrorKind::WouldBlock.into()),
        Err(TryLockError::Poisoned(_)) => Err(io::Error::other(poisoned)),
    }
}

/// Returns a new unnamed manual-reset event, which closes when it drops
/// unless it is taken.
pub(crate) fn event() -> io::Result<Owned> {
    // SAFETY: creates an unnamed manual-reset event with default security.
    let e = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
    if e.is_null() {
        Err(last_error())
    } else {
        Ok(Owned(e))
    }
}

/// Returns an `OVERLAPPED` of `event` in a box, whose address stays put
/// while the system uses it.
#[expect(
    clippy::unnecessary_box_returns,
    reason = "the system keeps the address until the I/O ends"
)]
pub(crate) fn overlapped(event: Handle) -> Box<Overlapped> {
    Box::new(Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        event,
    })
}

/// Fails for a frame no write takes.
fn check_frame(frame: &[u8]) -> io::Result<()> {
    if frame.is_empty() || frame.len() > FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a packet or frame of 1 to 65,549 bytes",
        ));
    }
    Ok(())
}

impl OvFile {
    /// Returns the file of `handle`, which it closes when it drops where
    /// `owned` says so, and closes at once where it fails.
    pub(crate) fn new(handle: Handle, owned: bool) -> io::Result<OvFile> {
        let guard = owned.then(|| Owned(handle));
        let (re, we) = (event()?, event()?);
        if let Some(g) = guard {
            g.take();
        }
        Ok(OvFile {
            handle,
            owned,
            read: Mutex::new(Read {
                overlapped: overlapped(re.take()),
                buf: vec![0u8; FRAME].into_boxed_slice(),
                done: None,
                pending: false,
            }),
            write: Mutex::new(Write {
                overlapped: overlapped(we.take()),
                buf: vec![0u8; FRAME].into_boxed_slice(),
                pending: None,
            }),
            nonblocking: AtomicBool::new(false),
            waits: crate::notify::id(),
            halted: AtomicBool::new(false),
        })
    }

    pub(crate) fn handle(&self) -> Handle {
        self.handle
    }

    /// Returns the file's number among the waits of [`crate::notify`].
    #[cfg(test)]
    pub(crate) fn waits(&self) -> u64 {
        self.waits
    }

    /// Sets the event of the pending read, as a signal that comes before
    /// the read ends would.
    #[cfg(test)]
    pub(crate) fn signal_read(&self) {
        let r = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: the event is the read's own, alive while `self` is.
        unsafe { SetEvent(r.overlapped.event) };
    }

    /// Sets the event of the pending write, as [`OvFile::signal_read`] does
    /// the read's.
    #[cfg(test)]
    pub(crate) fn signal_write(&self) {
        let w = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(w.pending.is_some(), "no write is pending");
        // SAFETY: the event is the write's own, alive while `self` is.
        unsafe { SetEvent(w.overlapped.event) };
    }

    /// Waits for the pending read as after a cancellation, which none asked
    /// for here, and returns what the wait answers.
    #[cfg(test)]
    pub(crate) fn wait_read_done(&self) -> io::Result<u32> {
        let mut r = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(r.pending && r.done.is_none(), "no read is pending");
        wait_done(self.handle, &mut r.overlapped)
    }

    /// Takes the file's read: on a non-blocking file only where no other
    /// call holds it, failing with `WouldBlock` otherwise, since another
    /// thread's read or wait may hold it for long.
    fn read_state(&self, nonblocking: bool) -> io::Result<MutexGuard<'_, Read>> {
        admit(&self.read, nonblocking, "the device's read was poisoned")
    }

    /// Starts a read where none is pending or finished.
    fn start(&self, r: &mut Read) -> io::Result<()> {
        if r.pending {
            return Ok(());
        }
        if self.halted.load(Ordering::Acquire) {
            // A read started after `cancel_all` would miss its cancellation
            // and keep the caller waiting.
            return Err(io::Error::from_raw_os_error(ERROR_OPERATION_ABORTED));
        }
        // SAFETY: the event is the read's own, alive while `self` is.
        unsafe { ResetEvent(r.overlapped.event) };
        let mut n = 0u32;
        let len = u32::try_from(r.buf.len()).unwrap_or(u32::MAX);
        // SAFETY: the read writes at most `len` bytes into `buf`, whose box
        // stays where it is until the read finishes or is cancelled in
        // `drop`, as does the `OVERLAPPED`.
        let ok = unsafe {
            ReadFile(
                self.handle,
                r.buf.as_mut_ptr(),
                len,
                &raw mut n,
                &raw mut *r.overlapped,
            )
        };
        r.pending = true;
        r.done = None;
        if ok != 0 {
            return r.complete(n);
        }
        // SAFETY: reads this thread's last error.
        let code = unsafe { GetLastError() };
        if code == ERROR_IO_PENDING {
            return Ok(());
        }
        r.pending = false;
        Err(io::Error::from_raw_os_error(
            i32::try_from(code).unwrap_or(i32::MAX),
        ))
    }

    /// Waits for the pending read to finish until `end`, or with `None` for
    /// as long as it takes. A read that the system cancelled, as it does
    /// when the thread that started it exits, is started anew within the
    /// same deadline; one that `cancel_all` cancelled fails.
    fn finish(&self, r: &mut Read, end: Option<Instant>) -> io::Result<()> {
        let mut restarts = 0;
        // Whether the read's result is read without waiting on its event,
        // which `rearm` reset after the read ended.
        let mut look = false;
        loop {
            if r.done.is_some() || !r.pending {
                return Ok(());
            }
            if !look {
                let ms = end.map_or(INFINITE, |end| {
                    let left = end.saturating_duration_since(Instant::now());
                    millis(left)
                });
                // SAFETY: the event is the read's own.
                match unsafe { WaitForSingleObject(r.overlapped.event, ms) } {
                    WAIT_OBJECT_0 => {}
                    WAIT_TIMEOUT => return Ok(()),
                    _ => return Err(last_error()),
                }
            }
            let mut n = 0u32;
            // SAFETY: the read on this `OVERLAPPED` has finished, as its
            // event says, or is still going on, which the call reports; the
            // function writes its length into `n`.
            if unsafe { GetOverlappedResult(self.handle, &raw mut *r.overlapped, &raw mut n, 0) }
                != 0
            {
                return r.complete(n);
            }
            let e = last_error();
            if e.raw_os_error() == Some(ERROR_IO_INCOMPLETE) {
                // The read goes on, though its event was set, and keeps its
                // buffer: the wait goes on too, rather than turn on an
                // event that stays set.
                look = rearm(&r.overlapped);
                continue;
            }
            look = false;
            r.pending = false;
            if e.raw_os_error() != Some(ERROR_OPERATION_ABORTED)
                || self.halted.load(Ordering::Acquire)
            {
                return Err(e);
            }
            self.start(r)?;
            // The read started last is the caller's to wait for.
            restarts += 1;
            if restarts > READ_RESTARTS {
                return Ok(());
            }
        }
    }

    pub(crate) fn readable(&self, timeout: Duration) -> io::Result<bool> {
        // Another thread's read holds the device's read for as long as it
        // waits, without bound in blocking mode. This wait keeps to its
        // own time: while the other reads, whatever comes is the other's,
        // and nothing is readable here.
        let end = crate::deadline(timeout);
        let mut r = loop {
            match self.read.try_lock() {
                Ok(r) => break r,
                Err(TryLockError::Poisoned(_)) => {
                    return Err(io::Error::other("the device's read was poisoned"));
                }
                Err(TryLockError::WouldBlock) => {
                    let left = end.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Ok(false);
                    }
                    std::thread::sleep(left.min(BUSY));
                }
            }
        };
        self.start(&mut r)?;
        self.finish(&mut r, Some(end))?;
        Ok(r.done.is_some())
    }

    /// Ends the wait of an async task on the file, and wakes it.
    pub(crate) fn forget_waits(&self) {
        crate::notify::forget(self.waits);
    }

    /// Has `waker` woken once a read will not wait: the pending read, which
    /// this starts where none is, has finished. Where another thread's read
    /// holds the file, the waker is woken shortly to look again.
    pub(crate) fn register(&self, waker: &std::task::Waker) -> io::Result<()> {
        let mut r = match self.read.try_lock() {
            Ok(r) => r,
            Err(TryLockError::Poisoned(_)) => {
                return Err(io::Error::other("the device's read was poisoned"));
            }
            Err(TryLockError::WouldBlock) => {
                let at = Instant::now() + BUSY;
                return crate::notify::register(
                    self.waits,
                    crate::notify::Source::At(at),
                    waker,
                    None,
                );
            }
        };
        self.start(&mut r)?;
        // A read that finished at once leaves its event set, and the wait
        // is over as soon as it starts.
        let event = r.overlapped.event as usize;
        drop(r);
        crate::notify::register(self.waits, crate::notify::Source::Raw(event), waker, None)
    }

    pub(crate) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_as(buf, self.nonblocking.load(Ordering::Acquire))
    }

    /// Reads one frame where one is there, and fails with `WouldBlock` at
    /// once where none is, whatever the file's mode.
    pub(crate) fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_as(buf, true)
    }

    /// Reads one frame, waiting for one unless `nonblocking`.
    fn read_as(&self, buf: &mut [u8], nonblocking: bool) -> io::Result<usize> {
        let mut r = self.read_state(nonblocking)?;
        loop {
            self.start(&mut r)?;
            self.finish(&mut r, nonblocking.then(Instant::now))?;
            if let Some(n) = r.done.take() {
                r.pending = false;
                let n = n.min(buf.len());
                buf[..n].copy_from_slice(&r.buf[..n]);
                return Ok(n);
            }
            if nonblocking {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
    }

    /// Ends the write the system still holds, if any: waits at most `ms`
    /// for it, and then, where `give_up` says so, cancels it and waits for
    /// that. Returns whether no write is pending any more, and fails with
    /// the error of the write that ended, or with `TimedOut` for one given
    /// up, which the device never took and the caller may write again. A
    /// write whose end cannot be confirmed fails too, and stays pending:
    /// the system still reads its buffer.
    fn finish_write(&self, w: &mut Write, ms: u32, give_up: bool) -> io::Result<bool> {
        let Some(len) = w.pending else {
            return Ok(true);
        };
        // The event of an earlier write may come late and find this one
        // still going on: the wait then goes on too, for what is left of it.
        let end = Instant::now() + Duration::from_millis(ms.into());
        let late = loop {
            let left = millis(end.saturating_duration_since(Instant::now()));
            let set = wait(w.overlapped.event, left)?;
            if ended(&w.overlapped) || (set && rearm(&w.overlapped)) {
                break false;
            }
            if !set {
                break true;
            }
        };
        if late {
            if !give_up {
                return Ok(false);
            }
            // SAFETY: cancels this write, whose buffer and `OVERLAPPED` are
            // the file's own and alive until the write is seen to end.
            unsafe { CancelIoEx(self.handle, &raw mut *w.overlapped) };
        }
        let done = wait_done(self.handle, &mut w.overlapped);
        if !ended(&w.overlapped) {
            return done.map(|_| false);
        }
        w.pending = None;
        let n = match done {
            Ok(n) => n,
            Err(e) => {
                if e.raw_os_error() == Some(ERROR_OPERATION_ABORTED) {
                    if late {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("a pending write of {len} bytes was cancelled after {ms} ms"),
                        ));
                    }
                    // Cancelled by the system, as when the thread that started a
                    // non-blocking write exits: that frame is lost, as a network
                    // loses one, and the next one goes.
                    if !self.halted.load(Ordering::Acquire) {
                        return Ok(true);
                    }
                }
                return Err(e);
            }
        };
        if usize::try_from(n).unwrap_or(0) != len {
            return Err(io::Error::other(
                "the device took part of a packet or frame",
            ));
        }
        Ok(true)
    }

    pub(crate) fn write(&self, frame: &[u8]) -> io::Result<()> {
        self.write_as(frame, self.nonblocking.load(Ordering::Acquire))
    }

    /// Writes `frame` as [`OvFile::write`] does in the mode `nonblocking`
    /// says, whatever the file's: the crate's own answers to the system
    /// never wait.
    pub(crate) fn write_as(&self, frame: &[u8], nonblocking: bool) -> io::Result<()> {
        check_frame(frame)?;
        let mut w = admit(&self.write, nonblocking, "the device's write was poisoned")?;
        // A write the system still holds goes first. A non-blocking file
        // takes no frame until it ends, and a blocking one waits for it as
        // for its own write.
        if !self.finish_write(
            &mut w,
            if nonblocking { 0 } else { WRITE_WAIT },
            !nonblocking,
        )? {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if !self.start_write(&mut w, frame)? || nonblocking {
            // Done, or held by the system, whose copy the next write waits
            // for.
            return Ok(());
        }
        self.finish_write(&mut w, WRITE_WAIT, true).map(drop)
    }

    /// Writes `frame` as [`OvFile::write`] does, waiting at most `wait` at
    /// a time, whatever the file's blocking mode, as a relay that looks
    /// often whether it is to stop writes: where a write the system still
    /// holds does not end in that time, this fails with `WouldBlock`,
    /// having taken nothing; where its own does not, the system keeps the
    /// file's copy of the frame, which the next write waits for. No write
    /// is given up, so none is cut short.
    pub(crate) fn write_within(&self, frame: &[u8], wait: Duration) -> io::Result<()> {
        check_frame(frame)?;
        let ms = millis(wait);
        let mut w = admit(&self.write, false, "the device's write was poisoned")?;
        if !self.finish_write(&mut w, ms, false)? {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.start_write(&mut w, frame)? {
            self.finish_write(&mut w, ms, false)?;
        }
        Ok(())
    }

    /// Starts writing `frame`, and returns whether the system holds the
    /// write still, which then reads the file's copy of it until it ends.
    fn start_write(&self, w: &mut Write, frame: &[u8]) -> io::Result<bool> {
        // The system reads the buffer of a write it holds: none is started
        // beside it.
        if w.pending.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let len = frame.len();
        w.buf[..len].copy_from_slice(frame);
        // SAFETY: the event is the write's own.
        unsafe { ResetEvent(w.overlapped.event) };
        let mut n = 0u32;
        // SAFETY: the write reads `len` bytes of the write's buffer, which,
        // with the `OVERLAPPED`, the file keeps until the write ends: a
        // write still pending is waited for before either is used again or
        // freed.
        let ok = unsafe {
            WriteFile(
                self.handle,
                w.buf.as_ptr(),
                u32::try_from(len).unwrap_or(0),
                &raw mut n,
                &raw mut *w.overlapped,
            )
        };
        if ok != 0 {
            if usize::try_from(n).unwrap_or(0) != len {
                return Err(io::Error::other(
                    "the device took part of a packet or frame",
                ));
            }
            return Ok(false);
        }
        // SAFETY: reads this thread's last error.
        let code = unsafe { GetLastError() };
        if code != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(code).unwrap_or(i32::MAX),
            ));
        }
        w.pending = Some(len);
        Ok(true)
    }

    pub(crate) fn set_nonblocking(&self, nonblocking: bool) {
        self.nonblocking.store(nonblocking, Ordering::Release);
    }

    /// Cancels every read and write pending on the handle, whichever
    /// thread started it: each ends with `ERROR_OPERATION_ABORTED`, and so
    /// does every read asked for until [`OvFile::resume`].
    pub(crate) fn cancel_all(&self) {
        self.halted.store(true, Ordering::Release);
        // SAFETY: with no `OVERLAPPED` given, cancels every operation on
        // the handle; the buffers of each stay alive until its own call
        // sees it end.
        unsafe { CancelIoEx(self.handle, std::ptr::null_mut()) };
    }

    /// Lets reads start again after `cancel_all`.
    pub(crate) fn resume(&self) {
        self.halted.store(false, Ordering::Release);
    }

    /// Ends the file's read, and returns the packet or frame it had
    /// finished with and no caller took: one that `readable` reported, or
    /// that arrived before the read was cancelled.
    pub(crate) fn last_frame(&mut self) -> Option<Vec<u8>> {
        let handle = self.handle;
        let r = self.read.get_mut().unwrap_or_else(PoisonError::into_inner);
        if r.pending && r.done.is_none() {
            // SAFETY: cancels the read, whose buffer and `OVERLAPPED` are
            // alive until the wait below sees it end.
            unsafe { CancelIoEx(handle, &raw mut *r.overlapped) };
            // A read that finished before its cancellation gives its length.
            r.done = wait_done(handle, &mut r.overlapped)
                .ok()
                .map(|n| usize::try_from(n).unwrap_or(0));
            // One whose end cannot be confirmed stays pending, for the drop
            // to leave its buffer to the system.
            if !ended(&r.overlapped) {
                return None;
            }
        }
        r.pending = false;
        let n = r.done.take()?;
        let frame = r.buf.get(..n)?;
        (!frame.is_empty()).then(|| frame.to_vec())
    }
}

/// Leaks the `OVERLAPPED` and the buffer of an operation that may not have
/// ended, leaving empty ones in their place.
fn leak(overlapped: &mut Box<Overlapped>, buf: &mut Box<[u8]>) {
    let ov = std::mem::replace(overlapped, self::overlapped(std::ptr::null_mut()));
    std::mem::forget(ov);
    std::mem::forget(std::mem::take(buf));
}

impl Drop for OvFile {
    fn drop(&mut self) {
        let handle = self.handle;
        // The system writes into the read's buffer and reads the write's
        // until each operation ends: both are cancelled and waited for
        // first, before anything that could unwind, such as a task's waker,
        // runs and the buffers are freed. A poisoned lock still holds its
        // operation, which is ended all the same.
        // An operation whose end cannot be confirmed keeps its buffer, its
        // `OVERLAPPED` and its event, leaked, since the system may still
        // use them.
        let r = self.read.get_mut().unwrap_or_else(PoisonError::into_inner);
        let read_ended = !(r.pending && r.done.is_none()) || cancel(handle, &mut r.overlapped);
        r.pending = false;
        let re = if read_ended {
            Some(Owned(r.overlapped.event))
        } else {
            leak(&mut r.overlapped, &mut r.buf);
            None
        };
        let w = self.write.get_mut().unwrap_or_else(PoisonError::into_inner);
        let write_ended = w.pending.take().is_none() || cancel(handle, &mut w.overlapped);
        let we = if write_ended {
            Some(Owned(w.overlapped.event))
        } else {
            leak(&mut w.overlapped, &mut w.buf);
            None
        };
        let file = self.owned.then(|| Owned(handle));
        // A wait lets go of the read's event before it closes. The events
        // and the handle close as these guards drop, even where waking the
        // wait's task unwinds: the wait has let go of them by then.
        crate::notify::forget(self.waits);
        drop((re, we, file));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finite_wait_never_means_forever() {
        let last = Duration::from_millis(u64::from(INFINITE - 1));
        assert_eq!(millis(Duration::ZERO), 0);
        assert_eq!(millis(Duration::from_millis(1)), 1);
        for wait in [last, last + Duration::from_millis(1), Duration::MAX] {
            assert_eq!(millis(wait), INFINITE - 1);
        }
    }

    #[test]
    fn an_impossible_count_leaves_no_frame_or_pending_read() {
        let mut r = Read {
            overlapped: overlapped(std::ptr::null_mut()),
            buf: vec![0; FRAME].into_boxed_slice(),
            pending: true,
            done: None,
        };
        let limit = u32::try_from(FRAME).unwrap();
        for n in [limit + 1, u32::MAX] {
            r.complete(limit).unwrap();
            assert_eq!(r.done, Some(FRAME));
            assert_eq!(
                r.complete(n).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(r.done, None);
            assert!(!r.pending);
        }
        r.complete(1).unwrap();
        assert_eq!(r.done, Some(1));
    }
}
