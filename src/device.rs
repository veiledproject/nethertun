//! The part of an interface that reads and writes its packets or frames.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::advert::Advertised;
use crate::clamp::{Mtus, Verdict};
use crate::emulate::{Emulator, ToSystem};
use crate::error::{Error, ErrorKind, Result};
use crate::sys;

/// How long a blocking read of an emulated TAP interface waits at a time,
/// on a system without a waker: the most a frame the emulator made, such
/// as an answer to a write, waits to be read there. Where the system has
/// a waker, such a frame wakes the read at once.
const EMULATED_POLL: Duration = Duration::from_millis(10);

/// How long a blocking read of a device whose route MTUs the crate holds
/// to waits at a time, on a system without a waker: the most a fragment
/// that another reader's look left waits to be read there.
const HELD_POLL: Duration = Duration::from_millis(100);

/// How many packets a look takes from the system's device, each answered
/// or dropped by the crate, before it lets its caller look again: a look
/// that finds the device still not empty, with its time up, says so, and
/// an async task is woken at once to look on.
const LOOK_BUDGET: u32 = 64;

/// What the crate's own read of the system's device took.
enum Taken {
    /// A packet or frame for the program, of this length.
    Gave(usize),
    /// A packet the crate answered or dropped.
    Handled,
    /// Nothing: the device had nothing to read.
    Empty,
}

/// What a look for a packet or frame for the program found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Look {
    /// One waits to be read.
    Ready,
    /// The device had nothing, and the time is up.
    Empty,
    /// The time is up while the device still had packets, each of which
    /// the crate answered or dropped.
    Busy,
}

/// The longest IP packet a TUN device gives.
const MAX_PACKET: usize = 65_535;

/// The longest frame a TAP device gives or takes: an IP packet of the
/// longest length behind its Ethernet header.
pub(crate) const MAX_FRAME: usize = MAX_PACKET + 14;

/// Returns the IP packet of the Ethernet frame `f`, or `None` where it
/// carries another protocol. A tag of VLAN 0 gives a frame a priority and
/// no VLAN (IEEE 802.1Q), and Linux takes such a frame as one without it,
/// so any number of them is looked past.
fn ip_in(f: &[u8]) -> Option<&[u8]> {
    let mut at = 12;
    loop {
        match f.get(at..at + 2)? {
            [0x86, 0xdd] | [0x08, 0x00] => return f.get(at + 2..),
            [0x81, 0x00] | [0x88, 0xa8] => {
                let tag = f.get(at + 2..at + 4)?;
                if (tag[0] & 0x0f, tag[1]) != (0, 0) {
                    return None;
                }
                at += 4;
            }
            _ => return None,
        }
    }
}

/// Copies the packet or frame `f` into `buf`, cut to its length, and
/// returns how much it copied.
fn give(f: &[u8], buf: &mut [u8]) -> usize {
    let n = f.len().min(buf.len());
    buf[..n].copy_from_slice(&f[..n]);
    n
}

/// What an interface carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// IP packets, on a TUN interface.
    Tun,
    /// Ethernet frames, on a TAP interface.
    Tap,
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Kind::Tun => "TUN",
            Kind::Tap => "TAP",
        })
    }
}

/// The part of an interface that reads and writes its packets or frames,
/// one per call, with no header of the system's own.
///
/// A device can be read and written from different threads at once.
#[derive(Debug)]
pub struct Device {
    /// The descriptor of an emulated TAP interface, readable when its TUN
    /// device or its emulator has something to read. It drops before the
    /// device, whose number it names among a system's waits.
    waker: Option<sys::waker::Waker>,
    pub(crate) inner: sys::Device,
    kind: Kind,
    /// The emulator of a TAP interface run over a TUN device, which `inner`
    /// then is.
    emulator: Option<Arc<Mutex<Emulator>>>,
    /// The route MTUs the crate holds to, where the system keeps none.
    mtus: Option<Arc<Mtus>>,
    /// What the crate takes from the advertisements the program writes,
    /// where the system cannot take routes alone.
    advertised: Option<Arc<Advertised>>,
    nonblocking: std::sync::atomic::AtomicBool,
    /// The connection to the helper that handed the device over, kept open
    /// while the device lives, so that the helper learns when it closes.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    ))]
    link: Option<std::os::unix::net::UnixStream>,
    /// The device's number among the waits of [`crate::notify`].
    id: u64,
    /// The task that waits for a frame the emulator makes, or a packet or
    /// fragment the crate keeps for the program, which nothing of the
    /// system's tells of where the device has no waker.
    frames: Mutex<Option<std::task::Waker>>,
    /// Whether the other end of a relay closed: the system says so once,
    /// and every later read and write fails with [`ErrorKind::Gone`].
    ended: std::sync::atomic::AtomicBool,
    /// Whether the program closed the interface: every later read and write
    /// fails with [`ErrorKind::Stopped`].
    closed: std::sync::atomic::AtomicBool,
    /// Whether the program took the system's own descriptor, to wait on.
    borrowed: std::sync::atomic::AtomicBool,
}

/// The error of a call on an interface the program closed.
pub(crate) fn stopped() -> Error {
    Error::new(ErrorKind::Stopped, "the interface is closed")
}

impl Device {
    pub(crate) fn new(inner: sys::Device, kind: Kind) -> Device {
        Device {
            inner,
            kind,
            emulator: None,
            mtus: None,
            advertised: None,
            nonblocking: std::sync::atomic::AtomicBool::new(false),
            waker: None,
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "visionos"
            ))]
            link: None,
            id: crate::notify::id(),
            frames: Mutex::new(None),
            ended: std::sync::atomic::AtomicBool::new(false),
            closed: std::sync::atomic::AtomicBool::new(false),
            borrowed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Returns a TAP device that `emulator` runs over the TUN device
    /// `inner`.
    ///
    /// # Errors
    ///
    /// Fails where the system refuses to make the device non-blocking.
    pub(crate) fn emulated(inner: sys::Device, emulator: Arc<Mutex<Emulator>>) -> Result<Device> {
        // Without a waker, reads look for the emulator's frames every
        // `EMULATED_POLL`.
        let waker = sys::waker::Waker::for_device(&inner);
        Device {
            inner,
            kind: Kind::Tap,
            emulator: Some(emulator),
            mtus: None,
            advertised: None,
            nonblocking: std::sync::atomic::AtomicBool::new(false),
            waker,
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "visionos"
            ))]
            link: None,
            id: crate::notify::id(),
            frames: Mutex::new(None),
            ended: std::sync::atomic::AtomicBool::new(false),
            closed: std::sync::atomic::AtomicBool::new(false),
            borrowed: std::sync::atomic::AtomicBool::new(false),
        }
        .take_reads()
    }

    /// Has the device keep `link`, the connection to the helper that handed
    /// it over, open while it lives.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    ))]
    pub(crate) fn with_link(mut self, link: std::os::unix::net::UnixStream) -> Device {
        self.link = Some(link);
        self
    }

    /// Has the device hold to the route MTUs of `mtus`. Its descriptor
    /// becomes readable too while fragments wait to be read.
    ///
    /// # Errors
    ///
    /// Fails where the system refuses to make the device non-blocking.
    pub(crate) fn with_mtus(mut self, mtus: Arc<Mtus>) -> Result<Device> {
        if self.waker.is_none() {
            self.waker = sys::waker::Waker::for_device(&self.inner);
        }
        self.mtus = Some(mtus);
        self.take_reads()
    }

    /// Has the crate take the routes of the advertisements the program
    /// writes as `advertised` asks.
    pub(crate) fn with_advertised(mut self, advertised: Arc<Advertised>) -> Device {
        self.advertised = Some(advertised);
        self
    }

    /// Has every read, write and wait of the device end, those in progress
    /// included, before the interface goes.
    pub(crate) fn closing(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        self.forget_waits();
    }

    /// Ends every wait of an async task on the device, and wakes the tasks.
    fn forget_waits(&self) {
        self.wake();
        crate::notify::forget(self.id);
        #[cfg(windows)]
        self.inner.forget_waits();
    }

    /// Returns whether the program closed the interface.
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Lets go of the system's device, once [`Device::closing`] has ended
    /// what the program did with it.
    pub(crate) fn close(&self) -> std::io::Result<()> {
        self.inner
            .close(self.borrowed.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Returns `r`, which a call on the device gave, or
    /// [`ErrorKind::Stopped`] where the program closed the interface
    /// meanwhile: the device may have failed for it, or given nothing.
    fn unless_closed<T>(&self, r: Result<T>) -> Result<T> {
        if self.is_closed() { Err(stopped()) } else { r }
    }

    /// Returns where the IP packet of `data`, a packet or frame the system
    /// sent, starts: after the Ethernet header of a frame of IPv4 or IPv6,
    /// and nowhere in another frame.
    fn ip_start(&self, data: &[u8]) -> Option<usize> {
        match self.kind {
            Kind::Tun => Some(0),
            Kind::Tap => match data.get(12..14) {
                Some([0x08, 0x00] | [0x86, 0xdd]) => Some(14),
                _ => None,
            },
        }
    }

    /// Returns the longest packet or frame the system's device gives.
    fn largest(&self) -> usize {
        match self.kind {
            Kind::Tun => MAX_PACKET,
            Kind::Tap => MAX_FRAME,
        }
    }

    /// Reads one packet or frame, holding to the route MTUs of `mtus`.
    fn read_clamped(&self, mtus: &Mtus, buf: &mut [u8]) -> Result<usize> {
        let mut budget = LOOK_BUDGET;
        loop {
            if let Some(n) = self.next_held(mtus, buf) {
                return Ok(n);
            }
            match self.take_clamped(mtus, buf)? {
                Taken::Gave(n) => return Ok(n),
                Taken::Handled => self.spend(&mut budget)?,
                Taken::Empty => {
                    if self.nonblocking.load(std::sync::atomic::Ordering::Acquire) {
                        return Err(Error::new(ErrorKind::WouldBlock, "nothing to read"));
                    }
                    self.wait_for(Duration::from_secs(1), HELD_POLL)?;
                }
            }
        }
    }

    /// Counts one packet a non-blocking read answered or dropped itself
    /// against `budget`, and fails with [`ErrorKind::WouldBlock`] once it
    /// is spent, as a look gives its caller its turn back: an async read
    /// yields while such packets keep coming, and its task is woken to read
    /// on.
    fn spend(&self, budget: &mut u32) -> Result<()> {
        if !self.nonblocking.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        *budget -= 1;
        if *budget == 0 {
            // The device still has packets: a task waiting on it is told.
            // Cleared first, so that the wake is news to a waiter that
            // hears of changes alone, as an edge-triggered one does: one
            // already given is not given again.
            self.clear();
            self.wake();
            return Err(Error::new(
                ErrorKind::WouldBlock,
                "the read gives its turn back",
            ));
        }
        Ok(())
    }

    /// Gives into `buf` the next packet or fragment that `mtus` holds for
    /// the program, and returns its length, or `None` where it holds none.
    fn next_held(&self, mtus: &Mtus, buf: &mut [u8]) -> Option<usize> {
        let f = mtus.next();
        // Clear first. A reader that queues another fragment between
        // the check and the clear would otherwise lose its wake.
        self.clear();
        if mtus.waiting() {
            self.wake();
        }
        f.map(|f| give(&f, buf))
    }

    /// Takes one packet or frame from the system's device, without
    /// waiting, and holds it to the route MTUs of `mtus`.
    fn take_clamped(&self, mtus: &Mtus, buf: &mut [u8]) -> Result<Taken> {
        // A packet is judged whole: one cut to a short `buf` could not be,
        // and a limit set while the read waited holds for the packet it
        // gives, so the read takes room for the longest.
        let mut room = Vec::new();
        let direct = buf.len() >= self.largest();
        let n = {
            let into: &mut [u8] = if direct {
                buf
            } else {
                room.resize(self.largest(), 0);
                &mut room
            };
            match self.take(into)? {
                Some(n) => n,
                None => return Ok(Taken::Empty),
            }
        };
        let given = if direct {
            if n == 0 || !mtus.any() {
                return Ok(Taken::Gave(n));
            }
            let packet = buf[..n].to_vec();
            self.judged(mtus, &packet, buf)
        } else {
            if n == 0 || !mtus.any() {
                return Ok(Taken::Gave(give(&room[..n], buf)));
            }
            self.judged(mtus, &room[..n], buf)
        };
        Ok(given.map_or(Taken::Handled, Taken::Gave))
    }

    /// Takes one packet or frame from the system's device where one is
    /// there, and returns its length, or `None` where none is. It never
    /// waits, whatever the program's mode, and another reader that took
    /// the packet first leaves `None`: the crate's own reads, which judge
    /// each packet before the program's read, keep to the program's time.
    fn take(&self, buf: &mut [u8]) -> Result<Option<usize>> {
        if self.is_closed() {
            return Err(stopped());
        }
        // The descriptor of a device the crate reads for itself is
        // non-blocking, from `take_reads`.
        #[cfg(not(windows))]
        let r = self.inner.read(buf);
        #[cfg(windows)]
        let r = self.inner.try_read(buf);
        match r {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(self.failed("reading a packet", e)),
        }
    }

    /// Has the reads of the system's device that the crate makes for
    /// itself, on a device it reads for the program, never wait: the
    /// descriptor is made non-blocking, and the program's blocking read
    /// waits in this module instead. On Windows the crate reads with a call
    /// that never waits, and the device keeps the program's mode, which
    /// its writes follow.
    #[cfg_attr(
        windows,
        expect(
            clippy::unnecessary_wraps,
            reason = "the same signature as the systems that can fail here"
        )
    )]
    fn take_reads(self) -> Result<Device> {
        #[cfg(not(windows))]
        self.inner
            .set_nonblocking(true)
            .map_err(|e| Error::system("setting the device non-blocking", e))?;
        Ok(self)
    }

    /// Returns whether the crate reads the system's device for itself,
    /// for an emulated TAP interface or route MTUs, and keeps the
    /// program's blocking mode itself.
    fn reads_for_program(&self) -> bool {
        self.emulator.is_some() || self.mtus.is_some()
    }

    /// Waits at most `timeout` for the system's device to have something,
    /// or for a packet or frame the crate holds for the program; without a
    /// waker, it looks again after `poll` at the most.
    fn wait_for(&self, timeout: Duration, poll: Duration) -> Result<bool> {
        if let Some(w) = &self.waker {
            return w
                .wait(timeout)
                .map_err(|e| Error::system("waiting for a frame", e));
        }
        self.inner
            .readable(timeout.min(poll))
            .map_err(|e| Error::system("waiting for a packet", e))
    }

    /// Looks for a packet or frame that the route MTUs of `mtus` let
    /// through to the program, for at most `timeout`. Each packet the
    /// system sends meanwhile is taken and judged here, without waiting,
    /// so that a read after [`Look::Ready`] gives one at once: one answered
    /// or dropped leaves nothing for it.
    fn look_clamped(&self, mtus: &Mtus, timeout: Duration) -> Result<Look> {
        let end = crate::deadline(timeout);
        let mut packet = vec![0; self.largest()];
        let mut budget = LOOK_BUDGET;
        loop {
            if mtus.waiting() {
                return Ok(Look::Ready);
            }
            let Some(n) = self.take(&mut packet)? else {
                // What another reader's look left waiting keeps the waker
                // readable; nothing does now.
                self.clear();
                if mtus.waiting() {
                    self.wake();
                    return Ok(Look::Ready);
                }
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Ok(Look::Empty);
                }
                self.wait_for(left, HELD_POLL)?;
                continue;
            };
            packet.truncate(n);
            let given = if n == 0 || !mtus.any() {
                Some(vec![std::mem::take(&mut packet)])
            } else {
                self.given(mtus, &packet)
            };
            if let Some(given) = given {
                mtus.wait(given);
                self.wake();
                return Ok(Look::Ready);
            }
            packet.resize(self.largest(), 0);
            budget -= 1;
            if budget == 0 {
                if Instant::now() >= end {
                    return Ok(Look::Busy);
                }
                budget = LOOK_BUDGET;
            }
        }
    }

    /// Holds `packet`, a packet or frame the system sent, to the route MTUs
    /// of `mtus`, and returns the length of what it gives into `buf`: the
    /// packet, or its first fragment, the rest waiting to be read; or
    /// `None` where nothing is given, an answer going back to the system
    /// instead.
    fn judged(&self, mtus: &Mtus, packet: &[u8], buf: &mut [u8]) -> Option<usize> {
        let mut given = self.given(mtus, packet)?.into_iter();
        let first = given.next()?;
        mtus.wait(given);
        if mtus.waiting() {
            self.wake();
        }
        Some(give(&first, buf))
    }

    /// Holds `packet`, a packet or frame the system sent, to the route MTUs
    /// of `mtus`, and returns what goes to the program in its place: the
    /// packet, or its fragments; or `None` where nothing goes, an answer
    /// going back to the system instead.
    fn given(&self, mtus: &Mtus, packet: &[u8]) -> Option<Vec<Vec<u8>>> {
        let Some(at) = self.ip_start(packet) else {
            return Some(vec![packet.to_vec()]);
        };
        let header = &packet[..at];
        match mtus.judge(&packet[at..]) {
            Verdict::Pass => Some(vec![packet.to_vec()]),
            Verdict::Answer(a) => {
                // A frame's answer goes back from where the frame went.
                let mut answer = Vec::with_capacity(at + a.len());
                if at == 14 {
                    answer.extend_from_slice(&header[6..12]);
                    answer.extend_from_slice(&header[..6]);
                    answer.extend_from_slice(&header[12..14]);
                }
                answer.extend_from_slice(&a);
                self.answer(&answer);
                None
            }
            Verdict::Fragments(f) => {
                let f: Vec<Vec<u8>> = f.into_iter().map(|x| [header, &x].concat()).collect();
                (!f.is_empty()).then_some(f)
            }
            Verdict::Drop => None,
        }
    }

    /// Gives the system `packet`, an answer of the crate's own, such as
    /// ICMP's to a packet longer than its route's MTU, where the device
    /// takes it at once. It never waits, whatever the program's mode, so a
    /// look for a packet keeps to its time: an answer the device has no
    /// room for is lost, as a router's ICMP may be.
    fn answer(&self, packet: &[u8]) {
        // The descriptor of a device the crate reads for itself is
        // non-blocking, from `take_reads`; Windows keeps the program's mode,
        // and writes without waiting on its own call.
        #[cfg(not(windows))]
        let _ = self.inner.write(packet);
        #[cfg(windows)]
        let _ = self.inner.try_write(packet);
    }

    /// Makes the emulated device's descriptor readable, for a frame its
    /// emulator made, and wakes the task that waits for one.
    fn wake(&self) {
        if let Some(w) = self.signal() {
            crate::notify::wake(w);
        }
    }

    /// Makes the emulated device's descriptor readable, for a frame its
    /// emulator made, and returns the task that waits for one. Wake it once
    /// the emulator's lock is let go: its waker may poll the device again
    /// on this thread.
    #[must_use]
    fn signal(&self) -> Option<std::task::Waker> {
        if let Some(w) = &self.waker {
            w.wake();
        }
        self.frames
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Takes away what [`Device::wake`] gave.
    fn clear(&self) {
        if let Some(w) = &self.waker {
            w.clear();
            // A closed device stays readable, so that every reader hears.
            if self.is_closed() {
                w.wake();
            }
        }
    }

    fn emulator(emulator: &Mutex<Emulator>) -> Result<MutexGuard<'_, Emulator>> {
        emulator
            .lock()
            .map_err(|_| Error::new(ErrorKind::Other, "the TAP emulator was poisoned"))
    }

    /// Gives into `buf` the next frame the emulator has waiting, and
    /// returns its length, or `None` where it has none.
    fn next_frame(&self, emulator: &Mutex<Emulator>, buf: &mut [u8]) -> Result<Option<usize>> {
        let taken = {
            let mut e = Device::emulator(emulator)?;
            e.next_frame().map(|f| {
                // The descriptor stays readable while frames wait, and
                // follows the TUN device again once the last is read.
                let task = if e.has_frame() {
                    self.signal()
                } else {
                    self.clear();
                    None
                };
                (give(&f, buf), task)
            })
        };
        Ok(taken.map(|(n, task)| {
            if let Some(t) = task {
                t.wake();
            }
            n
        }))
    }

    /// Takes a packet the system sent into an emulated TAP interface, where
    /// one is there, without waiting, and gives it to the emulator, which
    /// makes of it the frames for the program, if any: a packet whose next
    /// hop's MAC is not known yet makes none until an answer comes. Returns
    /// whether it took one.
    fn pump(&self, emulator: &Mutex<Emulator>, packet: &mut [u8]) -> Result<bool> {
        let Some(n) = self.take(packet)? else {
            return Ok(false);
        };
        let packet = &packet[..n];
        let mut e = Device::emulator(emulator)?;
        match self.mtus.as_ref().map(|m| m.judge(packet)) {
            None | Some(Verdict::Pass) => e.system_sent(packet, Instant::now()),
            Some(Verdict::Answer(a)) => {
                drop(e);
                self.answer(&a);
                return Ok(true);
            }
            Some(Verdict::Fragments(f)) => e.system_sent_all(&f, Instant::now()),
            Some(Verdict::Drop) => {}
        }
        // The TUN may be empty after the look, while a frame waits in
        // the emulator. Signal under the lock and wake the task outside it.
        if e.has_frame() {
            let task = self.signal();
            drop(e);
            if let Some(task) = task {
                task.wake();
            }
        }
        Ok(true)
    }

    /// Returns whether the emulator has a frame waiting, after making the
    /// descriptor follow the TUN device again, unless a frame came
    /// meanwhile.
    fn settle(&self, emulator: &Mutex<Emulator>) -> Result<bool> {
        self.clear();
        if Device::emulator(emulator)?.has_frame() {
            self.wake();
            return Ok(true);
        }
        Ok(false)
    }

    /// Reads one frame of an emulated TAP interface: one the emulator has
    /// waiting, or one it makes of the next packet the system sends.
    fn read_emulated(&self, emulator: &Mutex<Emulator>, buf: &mut [u8]) -> Result<usize> {
        let mut packet = vec![0; MAX_PACKET];
        let mut budget = LOOK_BUDGET;
        loop {
            if let Some(n) = self.next_frame(emulator, buf)? {
                return Ok(n);
            }
            if self.pump(emulator, &mut packet)? {
                self.spend(&mut budget)?;
                continue;
            }
            if self.settle(emulator)? {
                continue;
            }
            if self.nonblocking.load(std::sync::atomic::Ordering::Acquire) {
                return Err(Error::new(ErrorKind::WouldBlock, "nothing to read"));
            }
            self.wait_for(Duration::from_secs(1), EMULATED_POLL)?;
        }
    }

    /// Looks for a frame of an emulated TAP interface for at most
    /// `timeout`. Each packet the system sends meanwhile is taken, without
    /// waiting, and given to the emulator here, so that a read after
    /// [`Look::Ready`] gives a frame at once: a packet that makes none
    /// leaves nothing for it.
    fn look_emulated(&self, emulator: &Mutex<Emulator>, timeout: Duration) -> Result<Look> {
        let end = crate::deadline(timeout);
        let mut packet = vec![0; MAX_PACKET];
        let mut budget = LOOK_BUDGET;
        loop {
            if Device::emulator(emulator)?.has_frame() {
                return Ok(Look::Ready);
            }
            if self.pump(emulator, &mut packet)? {
                budget -= 1;
                if budget == 0 {
                    if Instant::now() >= end {
                        return Ok(if Device::emulator(emulator)?.has_frame() {
                            Look::Ready
                        } else {
                            Look::Busy
                        });
                    }
                    budget = LOOK_BUDGET;
                }
                continue;
            }
            if self.settle(emulator)? {
                return Ok(Look::Ready);
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(Look::Empty);
            }
            self.wait_for(left, EMULATED_POLL)?;
        }
    }

    /// Looks for a packet or frame for the program for at most `timeout`.
    fn look(&self, timeout: Duration) -> Result<Look> {
        if let Some(emulator) = &self.emulator {
            return self.look_emulated(emulator, timeout);
        }
        if let Some(mtus) = &self.mtus {
            return self.look_clamped(mtus, timeout);
        }
        // The read says how the device failed, at once.
        if self.ended.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(Look::Ready);
        }
        let ready = self
            .inner
            .readable(timeout)
            .map_err(|e| Error::system("waiting for a packet", e))?;
        Ok(if ready { Look::Ready } else { Look::Empty })
    }

    /// Waits at most `timeout` for a packet or frame for the program, and
    /// reads it into `buf` without waiting, whatever the program's mode:
    /// the relay of a handover, which looks between reads whether it is to
    /// stop. Returns its length, or `None` where none came, or another
    /// reader took the one that came first.
    #[cfg_attr(
        not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            windows
        )),
        expect(dead_code, reason = "only the systems with a handover")
    )]
    pub(crate) fn relay_read(&self, buf: &mut [u8], timeout: Duration) -> Result<Option<usize>> {
        if !self.readable(timeout)? {
            return Ok(None);
        }
        if self.is_closed() {
            return Err(stopped());
        }
        let taken = self.take_now(buf);
        self.unless_closed(taken)
    }

    /// Reads a packet or frame for the program into `buf` without waiting,
    /// whatever the program's mode, as [`Device::relay_read`] does after its
    /// look.
    fn take_now(&self, buf: &mut [u8]) -> Result<Option<usize>> {
        if let Some(emulator) = &self.emulator {
            let mut packet = vec![0; MAX_PACKET];
            for _ in 0..LOOK_BUDGET {
                if let Some(n) = self.next_frame(emulator, buf)? {
                    return Ok(Some(n));
                }
                if !self.pump(emulator, &mut packet)? && !self.settle(emulator)? {
                    break;
                }
            }
            return Ok(None);
        }
        if let Some(mtus) = &self.mtus {
            for _ in 0..LOOK_BUDGET {
                if let Some(n) = self.next_held(mtus, buf) {
                    return Ok(Some(n));
                }
                match self.take_clamped(mtus, buf)? {
                    Taken::Gave(n) => return Ok(Some(n)),
                    Taken::Handled => {}
                    Taken::Empty => break,
                }
            }
            return Ok(None);
        }
        self.ended()?;
        // Windows reads without waiting on its own call. A plain device
        // elsewhere keeps the program's mode, so a read waits where another
        // reader took the packet `readable` saw: the relay is the device's
        // only reader while it runs, as `Handover::send` says.
        #[cfg(windows)]
        return self.take(buf);
        #[cfg(not(windows))]
        match self.inner.read(buf) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(self.failed("reading a packet", e)),
        }
    }

    /// Returns the descriptor to hand on, and how the system made it.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    ))]
    pub(crate) fn handover_parts(&self) -> Result<(std::os::fd::RawFd, u8)> {
        if self.emulator.is_some() {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "an emulated TAP interface's device cannot be handed on",
            ));
        }
        self.inner
            .handover()
            .map_err(|e| Error::system("handing the device on", e))
    }

    /// Returns whether a handover relays the device's packets rather than
    /// hand its descriptor on: where the crate does in this device what the
    /// system does not, an emulated TAP interface, route MTUs, routes from
    /// advertisements or keeping advertisements and redirects out, which an engine holding the bare descriptor
    /// would lose; on macOS, where a native TAP interface's BPF device
    /// could be bound to any other interface by whoever holds it; and on
    /// iOS, whose tunnel stays with its provider.
    #[cfg_attr(
        not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos"
        )),
        expect(dead_code, reason = "Windows relays every handover")
    )]
    pub(crate) fn relayed_on_handover(&self) -> bool {
        cfg!(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos"
        )) || self.emulator.is_some()
            || self.mtus.is_some()
            || self.advertised.as_ref().is_some_and(|a| a.filters())
    }

    /// Returns what the device carries.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Reads one packet or frame into `buf`, and returns its length.
    ///
    /// It waits until one arrives, unless the device is non-blocking. A packet
    /// longer than `buf` is cut to its length.
    ///
    /// # Errors
    ///
    /// Fails where the device fails, and with:
    ///
    /// - [`ErrorKind::WouldBlock`] where it is non-blocking and nothing is
    ///   there;
    /// - [`ErrorKind::Stopped`] where the interface was closed;
    /// - [`ErrorKind::InvalidInput`] for an empty `buf`, before anything is
    ///   read.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize> {
        if self.is_closed() {
            return Err(stopped());
        }
        // Some systems take a whole packet for a read of nothing, and others
        // none.
        if buf.is_empty() {
            return Err(Error::new(ErrorKind::InvalidInput, "an empty buffer"));
        }
        let read = self.read_open(buf);
        self.unless_closed(read)
    }

    /// Reads as [`Device::read`] does, from a device not closed yet.
    fn read_open(&self, buf: &mut [u8]) -> Result<usize> {
        if let Some(emulator) = &self.emulator {
            return self.read_emulated(emulator, buf);
        }
        if let Some(mtus) = &self.mtus {
            return self.read_clamped(mtus, buf);
        }
        self.ended()?;
        self.inner
            .read(buf)
            .map_err(|e| self.failed("reading a packet", e))
    }

    /// Returns the crate's error of `e`, which the system's device gave
    /// while doing `what`. A reset is what a relay's socket gives once its
    /// other end closed, as macOS's datagram socket says once: the device
    /// is gone, then and on every later call.
    fn failed(&self, what: &'static str, e: std::io::Error) -> Error {
        if e.kind() == std::io::ErrorKind::ConnectionReset {
            self.ended.store(true, std::sync::atomic::Ordering::Release);
        }
        Error::device(what, e)
    }

    /// Fails with [`ErrorKind::Gone`] where the other end of a relay closed.
    fn ended(&self) -> Result<()> {
        if self.ended.load(std::sync::atomic::Ordering::Acquire) {
            return Err(Error::new(
                ErrorKind::Gone,
                "the helper's end of the relay closed",
            ));
        }
        Ok(())
    }

    /// Writes one packet or frame.
    ///
    /// A router advertisement can make this wait for the system, even on a
    /// non-blocking device: with
    /// [`crate::RouterAdvertisements::RoutesOnly`] its routes are changed
    /// before the call returns.
    ///
    /// # Errors
    ///
    /// Fails where the device fails or refuses it, and with:
    ///
    /// - [`ErrorKind::WouldBlock`] where it is non-blocking and has no room;
    /// - [`ErrorKind::Stopped`] where the interface was closed;
    /// - [`ErrorKind::InvalidInput`] for what is not a packet or frame of the
    ///   device's kind, such as one longer than the longest IP packet, behind
    ///   its Ethernet header on a TAP interface.
    pub fn write(&self, packet: &[u8]) -> Result<()> {
        self.write_packet(packet, false)
    }

    /// The relay takes the same steps as a public write, but never loops
    /// waiting for room. It must return to the check for a stop.
    pub(crate) fn write_packet(&self, packet: &[u8], relay: bool) -> Result<()> {
        if self.is_closed() {
            return Err(stopped());
        }
        if packet.is_empty() {
            return Err(Error::new(ErrorKind::InvalidInput, "an empty packet"));
        }
        if packet.len() > self.largest() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                match self.kind {
                    Kind::Tun => "a packet longer than the longest IP packet",
                    Kind::Tap => "a frame longer than the longest IP packet's",
                },
            ));
        }
        match self.kind {
            Kind::Tun if !matches!(packet[0] >> 4, 4 | 6) => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "not an IPv4 or IPv6 packet",
                ));
            }
            Kind::Tap if packet.len() < 14 => {
                return Err(Error::new(ErrorKind::InvalidInput, "not an Ethernet frame"));
            }
            _ => {}
        }
        let written = self.write_open(packet, relay);
        self.unless_closed(written)
    }

    /// Writes `packet`, one of the device's kind, to a device not closed
    /// yet.
    fn write_open(&self, packet: &[u8], relay: bool) -> Result<()> {
        // A router advertisement or redirect goes no further where the
        // interface ignores it, or takes its routes alone, which the crate
        // then sets.
        if let Some(a) = &self.advertised {
            // On an emulated TAP interface, a frame to the system: to a
            // group, or to the emulator's MAC; one to another host's is not
            // the system's to take. A native adapter's own MAC is the
            // system's, which takes nothing of an advertisement here.
            let to_system = |f: &[u8]| {
                f[0] & 1 == 1
                    || self
                        .emulator
                        .as_ref()
                        .is_none_or(|e| e.lock().is_ok_and(|e| f[..6] == e.mac()))
            };
            let ip = match self.kind {
                Kind::Tun => Some(packet),
                Kind::Tap => ip_in(packet).filter(|_| to_system(packet)),
            };
            if ip.is_some_and(|ip| a.written(ip)) {
                return Ok(());
            }
        }
        if let Some(emulator) = &self.emulator {
            let (to_system, task) = {
                let mut e = Device::emulator(emulator)?;
                let to_system = match e.program_wrote(packet, Instant::now()) {
                    ToSystem::Packet(p) => Some(p.to_vec()),
                    ToSystem::Nothing => None,
                };
                // An answer the emulator made, such as to an ARP request,
                // wakes a reader.
                let task = if e.has_frame() { self.signal() } else { None };
                (to_system, task)
            };
            if let Some(t) = task {
                t.wake();
            }
            return match to_system {
                Some(p) => self.write_inner(&p, relay),
                None => Ok(()),
            };
        }
        self.write_inner(packet, relay)
    }

    /// Writes `packet` to the system's device, waiting for room where the
    /// program's mode blocks and the crate made the descriptor
    /// non-blocking for its own reads.
    fn write_inner(&self, packet: &[u8], relay: bool) -> Result<()> {
        self.ended()?;
        // Windows already bounds the wait for room in the ring or
        // for the adapter to finish a write.
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos"
        )))]
        let _ = relay;
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos"
        ))]
        loop {
            match self.inner.write(packet) {
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && !relay
                        && (self.reads_for_program() || cfg!(target_vendor = "apple"))
                        && !self.nonblocking.load(std::sync::atomic::Ordering::Acquire) =>
                {
                    use std::os::fd::AsRawFd;
                    sys::wait::writable(self.inner.as_fd().as_raw_fd(), Duration::from_secs(1))
                        .map_err(|e| Error::system("waiting to write a packet", e))?;
                    // Apple's systems call a relay's socket writable while
                    // its other end is full.
                    if cfg!(target_vendor = "apple") {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                r => return r.map_err(|e| self.failed("writing a packet", e)),
            }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos"
        )))]
        self.inner
            .write(packet)
            .map_err(|e| self.failed("writing a packet", e))
    }

    /// Waits at most `timeout` for a packet or frame, and returns whether
    /// the next [`Device::read`] will not wait: one is there, or the
    /// device has failed or was closed, and the read says how.
    ///
    /// It never waits past `timeout`, and a `timeout` of zero never waits. With
    /// more than one reader, another may still take the packet before the read.
    ///
    /// Some packets the crate handles itself, and they give a read nothing: one
    /// that breaks a route's MTU, answered or dropped where the crate holds to
    /// route MTUs, or one an emulated TAP interface holds until its next hop
    /// answers. Where the crate does either, this takes each packet the system
    /// sends while it waits. It returns `true` only for one the read will give,
    /// and keeps that one for the read.
    ///
    /// # Errors
    ///
    /// Fails where the wait fails, and where the device fails while this
    /// reads a packet the crate handles itself.
    pub fn readable(&self, timeout: Duration) -> Result<bool> {
        if self.is_closed() {
            return Err(stopped());
        }
        let looked = self.look(timeout);
        self.unless_closed(looked).map(|l| l == Look::Ready)
    }

    /// Returns [`Poll::Ready`](std::task::Poll::Ready) where the next
    /// [`Device::read`] will not wait, and otherwise has the task of `cx` woken
    /// once it will not.
    ///
    /// This is the device's side of an async read, the same on every system and
    /// with any runtime. It looks as [`Device::readable`] does.
    ///
    /// - **A task that is woken** looks again, and reads where this returns
    ///   `Ready`.
    /// - **One task at a time** waits on a device: a later call takes the place
    ///   of an earlier one's waker.
    /// - **Make the device non-blocking.** A read that another reader beat to the
    ///   packet then fails with [`ErrorKind::WouldBlock`], and the task waits
    ///   again.
    ///
    /// # Errors
    ///
    /// Fails where the wait fails.
    ///
    /// # Examples
    ///
    /// An async read, with no runtime's own types:
    ///
    /// ```no_run
    /// use nethertun::{Config, ErrorKind, Tun};
    ///
    /// async fn next_packet(tun: &Tun, buf: &mut [u8]) -> nethertun::Result<usize> {
    ///     loop {
    ///         std::future::poll_fn(|cx| tun.poll_readable(cx)).await?;
    ///         match tun.read(buf) {
    ///             Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
    ///             r => return r,
    ///         }
    ///     }
    /// }
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let tun = Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?))?;
    /// tun.device().set_nonblocking(true)?;
    /// # let _ = next_packet;
    /// # Ok(())
    /// # }
    /// ```
    pub fn poll_readable(&self, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<()>> {
        let polled = if self.is_closed() {
            std::task::Poll::Pending
        } else {
            self.poll_open(cx)
        };
        if self.is_closed() {
            // What was waited for since the interface closed is let go of.
            self.forget_waits();
            return std::task::Poll::Ready(Err(stopped()));
        }
        polled
    }

    /// Looks as [`Device::poll_readable`] does, at a device not closed yet.
    fn poll_open(&self, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<()>> {
        use std::task::Poll;
        match self.look(Duration::ZERO)? {
            Look::Ready => return Poll::Ready(Ok(())),
            // Packets are still there, and no event may come for them.
            Look::Busy => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Look::Empty => {}
        }
        // A packet or frame the crate keeps for the program, which another
        // reader's look may take from the system's device, says nothing to
        // the system's own readiness: the crate wakes the task for it.
        if self.reads_for_program() {
            *self
                .frames
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
        }
        self.register(cx.waker())
            .map_err(|e| Error::system("waiting for a packet", e))?;
        // What came between the look and the wait is seen now. A look
        // takes every packet the device holds, so the system's next one
        // wakes the wait.
        match self.look(Duration::ZERO)? {
            Look::Ready => Poll::Ready(Ok(())),
            Look::Busy => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Look::Empty => Poll::Pending,
        }
    }

    /// Has `waker` woken once the device has something to read.
    #[cfg(unix)]
    fn register(&self, waker: &std::task::Waker) -> std::io::Result<()> {
        use std::os::fd::{AsFd, AsRawFd};
        if let Some(w) = &self.waker {
            w.ready()?;
        }
        let fd = self.as_fd().as_raw_fd();
        crate::notify::register(self.id, crate::notify::Source::Raw(fd), waker, None)
    }

    /// Has `waker` woken once the device has something to read.
    #[cfg(windows)]
    fn register(&self, waker: &std::task::Waker) -> std::io::Result<()> {
        self.inner.register(waker)
    }

    #[cfg(not(any(unix, windows)))]
    fn register(&self, waker: &std::task::Waker) -> std::io::Result<()> {
        let at = Instant::now() + EMULATED_POLL;
        crate::notify::register(self.id, crate::notify::Source::At(at), waker, None)
    }

    /// Makes packet I/O return [`ErrorKind::WouldBlock`] at once when
    /// it would wait. A route change from an advertisement still waits
    /// for the system, as [`Device::write`] describes.
    ///
    /// The system's own descriptor may differ from what this sets:
    ///
    /// - **Where the crate reads the packets for the program**, as for an
    ///   emulated TAP interface or a route's MTU it holds to, the descriptor is
    ///   always non-blocking, and this sets the mode the crate keeps.
    /// - **On Unix** the mode belongs to the open file, which every duplicate of
    ///   the descriptor shares.
    /// - **In a phone's tunnel** the device duplicates the system's or the
    ///   provider's own descriptor. The crate makes it non-blocking for them
    ///   too, from the device's making on, and leaves it so once the device
    ///   drops. Android hands an app its tunnel non-blocking already.
    ///
    /// # Errors
    ///
    /// Fails where the system refuses it.
    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<()> {
        if self.is_closed() {
            return Err(stopped());
        }
        self.nonblocking
            .store(nonblocking, std::sync::atomic::Ordering::Release);
        // The descriptor of a device the crate reads for the program stays
        // non-blocking, and the mode is the crate's to keep.
        if cfg!(unix) && self.reads_for_program() {
            return Ok(());
        }
        self.inner
            .set_nonblocking(nonblocking)
            .map_err(|e| Error::system("setting the device non-blocking", e))
    }
}

/// A task that waits on the device is woken, and the wait lets go of the
/// device before it closes.
impl Drop for Device {
    fn drop(&mut self) {
        crate::notify::forget(self.id);
    }
}

/// The descriptor a runtime waits on: the device's own, or for an emulated
/// TAP interface its waker's, which is readable when the emulator has a
/// frame as well as when the TUN device has a packet.
#[cfg(unix)]
impl std::os::fd::AsFd for Device {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos"
        ))]
        if let Some(w) = &self.waker {
            return w.as_fd();
        }
        self.borrowed
            .store(true, std::sync::atomic::Ordering::Release);
        self.inner.as_fd()
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for Device {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsFd;
        self.as_fd().as_raw_fd()
    }
}

#[cfg(test)]
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
pub(crate) mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;

    use super::*;
    use crate::config::Route;

    /// Returns an IPv6 packet from `src` to `dst` with `payload`, whose
    /// first header is `next`, with the checksum of an ICMPv6 message that
    /// starts it.
    fn v6(src: &str, dst: &str, next: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        p.extend_from_slice(&[next, 255]);
        for a in [src, dst] {
            p.extend_from_slice(&a.parse::<std::net::Ipv6Addr>().unwrap().octets());
        }
        p.extend_from_slice(payload);
        if next == 58 {
            let mut sum = payload.len() + 58;
            for w in p[8..].chunks(2) {
                sum += usize::from(u16::from_be_bytes([w[0], w.get(1).copied().unwrap_or(0)]));
            }
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            p[42..44].copy_from_slice(&(!u16::try_from(sum).unwrap()).to_be_bytes());
        }
        p
    }

    /// The MACs random frames go to: the interface's, another's, a group's.
    const MACS: [[u8; 6]; 3] = [
        [2, 0, 0, 0, 0, 1],
        [2, 0, 0, 0, 0, 7],
        [0x33, 0x33, 0, 0, 0, 1],
    ];

    /// Returns the packets random traffic is made of, with options,
    /// extension headers, fragments, ICMP errors, a router's advertisement
    /// and a neighbour's among them, and for a TAP device an ARP reply.
    fn samples(tap: bool) -> Vec<Vec<u8>> {
        let mut route = vec![134, 0, 0, 0, 64, 0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0];
        route.extend_from_slice(&[24, 2, 48, 0, 0, 0, 7, 8, 0x20, 1, 0xd, 0xb8, 0, 5, 0, 0]);
        let mut answer = vec![136, 0, 0, 0, 0x60, 0, 0, 0];
        answer.extend_from_slice(&"fd00::9".parse::<std::net::Ipv6Addr>().unwrap().octets());
        answer.extend_from_slice(&[2, 1, 2, 0, 0, 0, 0, 9]);
        let mut optioned = v4([10, 9, 0, 5], 1400, false);
        optioned[0] = 0x48;
        optioned[20..32].copy_from_slice(&[0x82, 4, 1, 2, 7, 3, 9, 1, 0x83, 3, 4, 0]);
        let mut fragment = v4([10, 9, 0, 5], 1400, false);
        fragment[6..8].copy_from_slice(&[0x20, 0x10]);
        let mut error = v4([10, 9, 0, 5], 1400, true);
        error[9] = 1;
        error[20] = 3;
        let long = [&[17, 0, 1, 4, 0, 0, 0, 0][..], &[7; 1400]].concat();
        let mut packets = vec![
            v4([10, 0, 0, 9], 100, false),
            v4([10, 9, 0, 5], 1400, true),
            v4([224, 0, 0, 251], 60, false),
            optioned,
            fragment,
            error,
            v6("fd00::1", "fd00:9::5", 0, &long),
            v6("fd00::1", "fd00:9::5", 44, &long),
            v6("fd00::1", "fd00::9", 58, &[1; 60]),
            v6("fe80::1", "ff02::1", 58, &route),
            v6("fd00::9", "fd00::1", 58, &answer),
        ];
        if tap {
            let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 2, 2, 0, 0, 0, 0, 9, 10, 0, 0, 9];
            arp.extend_from_slice(&[2, 0, 0, 0, 0, 1, 10, 0, 0, 1]);
            packets.push(arp);
        }
        packets
    }

    /// Returns `p`, an IP or ARP packet, in a frame to one of [`MACS`]
    /// where `tap`, or alone.
    fn framed(rng: &mut crate::fuzz::Rng, p: &[u8], tap: bool) -> Vec<u8> {
        if !tap {
            return p.to_vec();
        }
        let ethertype = match p[0] >> 4 {
            4 => [0x08, 0x00],
            6 => [0x86, 0xdd],
            _ => [0x08, 0x06],
        };
        let to = MACS[rng.below(MACS.len())];
        [&to[..], &[2, 0, 0, 0, 0, 9], &ethertype, p].concat()
    }

    /// Returns `p` as [`framed`] does, mutated two times of three.
    fn mangled(rng: &mut crate::fuzz::Rng, p: &[u8], tap: bool) -> Vec<u8> {
        let f = framed(rng, p, tap);
        if rng.below(3) == 0 {
            f
        } else {
            crate::fuzz::mutate(rng, &f)
        }
    }

    /// Returns the IP packet of `data`, in a frame where `tap`.
    fn ip_of(data: &[u8], tap: bool) -> Option<&[u8]> {
        if !tap {
            return Some(data);
        }
        matches!(data.get(12..14), Some([0x08, 0x00] | [0x86, 0xdd])).then(|| &data[14..])
    }

    /// Writes, reads and changes the settings of a device at random, over a
    /// socket pair whose other end plays the system, and checks what each
    /// side is given.
    fn random_traffic(kind: Kind, emulated: bool, index: u32) {
        use crate::fuzz::{Rng, rounds};
        let _serial = crate::state::serial();
        let limits = mtus(&[("10.9.0.0/16", Some(600)), ("fd00:9::/32", Some(1280))]);
        let changes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let advertised = {
            let changes = changes.clone();
            Advertised::new(
                Arc::new(crate::iface::Live::new(String::new(), index)),
                Box::new(move |_, _, _| {
                    changes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(())
                }),
                Box::new(|_| false),
            )
        };
        let addresses = ["10.0.0.1/24", "fd00::1/64", "10.0.0.9/24"]
            .map(|a| a.parse::<crate::Prefix>().unwrap());
        let gateway = Route::new("10.9.0.0/16".parse().unwrap()).with_gateway([10, 0, 0, 9].into());
        let emulator = Arc::new(Mutex::new(Emulator::new(
            MACS[0],
            &addresses[..2],
            &[gateway],
        )));
        let (inner, system) = over_pair(if emulated { Kind::Tun } else { kind });
        system.set_nonblocking(true).unwrap();
        let device = if emulated {
            Device::emulated(inner, emulator.clone()).unwrap()
        } else {
            Device::new(inner, kind)
        }
        .with_mtus(limits.clone())
        .unwrap()
        .with_advertised(advertised.clone());

        let packets = samples(kind == Kind::Tap);
        let tap = kind == Kind::Tap;
        let mut rng = Rng::new(0x64 + u64::from(index));
        let mut buf = vec![0; MAX_FRAME];
        let (mut to_system, mut to_program) = (0, 0);
        for _ in 0..rounds() {
            changes.store(0, std::sync::atomic::Ordering::Relaxed);
            let p = &packets[rng.below(packets.len())];
            match rng.below(16) {
                0 => {
                    let shortest = [None, Some(48), Some(64)][rng.below(3)];
                    advertised
                        .set(shortest, None, &[], &mut Vec::new())
                        .unwrap();
                    let n = 2 + rng.below(2);
                    let routes = [gateway];
                    emulator.lock().unwrap().set(
                        MACS[rng.below(2)],
                        &addresses[..n],
                        &routes[..rng.below(2)],
                    );
                }
                1..=8 => {
                    let f = mangled(&mut rng, p, tap);
                    if let Err(e) = device.write_packet(&f, rng.below(2) == 0) {
                        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
                    }
                    // One advertisement's additions and withdrawals.
                    let changes = changes.load(std::sync::atomic::Ordering::Relaxed);
                    assert!(changes <= 32 + 256);
                }
                _ => {
                    let f = mangled(&mut rng, p, tap && !emulated);
                    if !f.is_empty() {
                        system.send(&f).unwrap();
                    }
                }
            }
            // All that waits is read: no more than a held queue of
            // fragments gives, each within the MTU of its route.
            let mut read = 0;
            while let Some(n) = device.relay_read(&mut buf, Duration::ZERO).unwrap() {
                read += 1;
                assert!(read <= 1024, "a packet that gives frames without end");
                if let Some(ip) = ip_of(&buf[..n], tap) {
                    assert_eq!(limits.judge(ip), Verdict::Pass);
                }
                if emulated {
                    assert_eq!(buf[6..12], emulator.lock().unwrap().mac());
                }
            }
            to_program += read;
            while let Ok(n) = system.recv(&mut buf) {
                to_system += 1;
                let Some(ip) = ip_of(&buf[..n], tap && !emulated) else {
                    continue;
                };
                // Nothing of an advertisement reaches the system.
                if advertised.active() {
                    let kind = crate::advert::icmpv6(ip).map(|(at, _)| ip[at]);
                    assert_ne!(kind, Some(134));
                }
            }
        }
        assert!(rounds() < 1000 || to_system > 0 && to_program > 0);
        advertised.retire();
        crate::state::gone(index);
    }

    #[test]
    fn a_priority_tag_hides_no_packet() {
        let mut f = vec![2; 12];
        f.extend_from_slice(&[0x08, 0x00, 0x45, 1, 2]);
        assert_eq!(ip_in(&f), Some(&[0x45, 1, 2][..]));
        for tags in [&[[0x81, 0x00]][..], &[[0x88, 0xa8], [0x81, 0x00]]] {
            let mut tagged = f.clone();
            for t in tags {
                // Priority 7, VLAN 0.
                tagged.splice(12..12, [t[0], t[1], 0xe0, 0]);
            }
            assert_eq!(ip_in(&tagged), Some(&[0x45, 1, 2][..]));
            for cut in 0..tagged.len() {
                let _ = ip_in(&tagged[..cut]);
            }
            // The outer tag names VLAN 1: the frame is that VLAN's.
            tagged[15] = 1;
            assert_eq!(ip_in(&tagged), None);
        }
        f[13] = 6;
        assert_eq!(ip_in(&f), None);
    }

    #[test]
    fn random_packets_through_a_tun_device_keep_every_bound() {
        random_traffic(Kind::Tun, false, 9_700_001);
    }

    #[test]
    fn random_frames_through_a_native_tap_device_keep_every_bound() {
        random_traffic(Kind::Tap, false, 9_700_002);
    }

    #[test]
    fn random_frames_through_an_emulated_tap_device_keep_every_bound() {
        random_traffic(Kind::Tap, true, 9_700_003);
    }

    #[test]
    fn a_relay_refuses_the_wrong_kind_before_sending() {
        for (kind, data) in [(Kind::Tun, &[0x30; 20][..]), (Kind::Tap, &[0; 13][..])] {
            let (inner, system) = over_pair(kind);
            let d = Device::new(inner, kind);
            assert_eq!(d.write(data).unwrap_err().kind(), ErrorKind::InvalidInput);
            system.set_nonblocking(true).unwrap();
            assert_eq!(
                system.recv(&mut [0; 32]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn a_full_device_gives_the_relay_its_turn_back() {
        let (inner, system) = over_pair(Kind::Tun);
        let device = Device::new(inner, Kind::Tun)
            .with_mtus(mtus(&[("10.9.0.0/16", Some(1280))]))
            .unwrap();
        let packet = v4([10, 9, 0, 1], 1000, false);
        while device.inner.write(&packet).is_ok() {}
        std::thread::scope(|s| {
            let writer = s.spawn(|| device.write_packet(&packet, true));
            let end = Instant::now() + Duration::from_secs(2);
            while !writer.is_finished() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            let finished = writer.is_finished();
            if !finished {
                system.set_nonblocking(true).unwrap();
                while system.recv(&mut [0; 2000]).is_ok() {}
            }
            assert!(writer.join().unwrap().is_err());
            assert!(finished);
        });
    }

    #[test]
    fn a_relay_never_waits_for_a_packet_another_reader_took() {
        let (inner, system) = over_pair(Kind::Tun);
        let device = Device::new(inner, Kind::Tun)
            .with_mtus(mtus(&[("10.9.0.0/16", Some(1280))]))
            .unwrap();
        let packet = v4([10, 9, 0, 1], 100, false);
        system.send(&packet).unwrap();
        // The look keeps the packet for a read, which another reader makes
        // before the relay's: the relay's finds nothing, at once, in the
        // program's blocking mode.
        assert!(device.readable(Duration::from_secs(1)).unwrap());
        let mut buf = vec![0u8; MAX_FRAME];
        assert_eq!(device.read(&mut buf).unwrap(), packet.len());
        let started = Instant::now();
        assert_eq!(device.take_now(&mut buf).unwrap(), None);
        assert_eq!(
            device
                .relay_read(&mut buf, Duration::from_millis(10))
                .unwrap(),
            None
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        system.send(&packet).unwrap();
        assert_eq!(
            device.relay_read(&mut buf, Duration::from_secs(1)).unwrap(),
            Some(packet.len())
        );
    }

    #[test]
    fn a_task_is_woken_for_a_packet_another_readers_look_kept() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Count(AtomicUsize);
        impl std::task::Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let (inner, system) = over_pair(Kind::Tun);
        let device = Device::new(inner, Kind::Tun)
            .with_mtus(mtus(&[("10.9.0.0/16", Some(1280))]))
            .unwrap();
        device.set_nonblocking(true).unwrap();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(Arc::clone(&count));
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(device.poll_readable(&mut cx).is_pending());
        // Another reader's look takes the packet the system sent and keeps
        // it for a read: the task is told, whatever the system's own
        // readiness says after, as on Windows, whose event one wait takes.
        system.send(&v4([10, 9, 0, 1], 100, false)).unwrap();
        assert!(device.readable(Duration::from_secs(1)).unwrap());
        assert!(count.0.load(Ordering::SeqCst) >= 1);
        crate::notify::forget(device.id);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_relay_whose_helper_closed_is_gone_for_good() {
        let (inner, system) = over_pair(Kind::Tun);
        let device = Device::new(inner, Kind::Tun);
        drop(system);
        let mut buf = [0u8; 64];
        assert_eq!(device.read(&mut buf).unwrap_err().kind(), ErrorKind::Gone);
        // macOS says it once; the device stays gone, and says so at once.
        assert!(device.readable(Duration::ZERO).unwrap());
        assert_eq!(device.read(&mut buf).unwrap_err().kind(), ErrorKind::Gone);
        let packet = v4([10, 9, 0, 1], 40, false);
        assert_eq!(device.write(&packet).unwrap_err().kind(), ErrorKind::Gone);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_write_to_a_full_relay_waits_or_would_block() {
        const PACKETS: usize = 5000;
        let packet = v4([10, 9, 0, 1], 1200, false);
        let (inner, system) = over_pair(Kind::Tun);
        let device = Device::new(inner, Kind::Tun);
        // Non-blocking, a full device says so. Bounded: the socket's buffer
        // holds far less than this.
        device.set_nonblocking(true).unwrap();
        let mut held = 0;
        let e = loop {
            assert!(held < 100_000, "the relay never filled");
            match device.write(&packet) {
                Ok(()) => held += 1,
                Err(e) => break e,
            }
        };
        assert_eq!(e.kind(), ErrorKind::WouldBlock, "{e}");
        // Blocking, a write waits for the reader, and no packet is lost.
        device.set_nonblocking(false).unwrap();
        system
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut buf = [0u8; 2000];
                for _ in 0..held + PACKETS {
                    assert_eq!(system.recv(&mut buf).unwrap(), packet.len());
                }
            });
            for _ in 0..PACKETS {
                device.write(&packet).unwrap();
            }
        });
    }

    /// Returns a TUN device over one end of a socket pair, as an engine's
    /// relayed device is, and the other end, which plays the system.
    pub(crate) fn over_pair(kind: Kind) -> (sys::Device, UnixDatagram) {
        let (device, system) = UnixDatagram::pair().unwrap();
        for s in [&device, &system] {
            sys::fdpass::grow(s).unwrap();
        }
        let inner = sys::Device::from_handover(OwnedFd::from(device), 3, kind).unwrap();
        (inner, system)
    }

    /// Returns route MTUs with the address 10.0.0.1/24 and `routes`, each
    /// a destination and its MTU.
    pub(crate) fn mtus(routes: &[(&str, Option<u32>)]) -> Arc<Mtus> {
        let m = Mtus::default();
        let routes: Vec<Route> = routes
            .iter()
            .map(|(dst, mtu)| {
                let r = Route::new(dst.parse().unwrap());
                mtu.map_or(r, |m| r.with_mtu(m))
            })
            .collect();
        m.set(&["10.0.0.1/24".parse().unwrap()], &routes);
        Arc::new(m)
    }

    /// Returns an IPv4 UDP packet of `len` bytes from 10.0.0.1 to `dst`,
    /// with its header's checksum.
    pub(crate) fn v4(dst: [u8; 4], len: usize, df: bool) -> Vec<u8> {
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        p.extend_from_slice(&[0x12, 0x34, if df { 0x40 } else { 0 }, 0, 64, 17, 0, 0]);
        p.extend_from_slice(&[10, 0, 0, 1]);
        p.extend_from_slice(&dst);
        p.resize(len, 0xab);
        let mut sum = 0u32;
        for w in p[..20].chunks(2) {
            sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let sum = !u16::try_from(sum).unwrap();
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p
    }

    #[test]
    fn a_packet_answered_for_its_mtu_leaves_the_device_unreadable() {
        let (inner, system) = over_pair(Kind::Tun);
        let device = Device::new(inner, Kind::Tun)
            .with_mtus(mtus(&[("10.9.0.0/16", Some(1000))]))
            .unwrap();
        // The only packet breaks its route's MTU and may not be cut: its
        // sender is told, and nothing is left for a read.
        system.send(&v4([10, 9, 0, 5], 1400, true)).unwrap();
        let start = Instant::now();
        assert!(!device.readable(Duration::from_millis(300)).unwrap());
        assert!(start.elapsed() < Duration::from_secs(2));
        let mut answer = [0u8; 2048];
        system
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let n = system.recv(&mut answer).unwrap();
        assert_eq!(answer[9], 1, "not ICMP: {:?}", &answer[..n]);
        // A packet within its MTU is readable, and the read gives it at once.
        let small = v4([10, 9, 0, 5], 600, true);
        system.send(&small).unwrap();
        assert!(device.readable(Duration::from_secs(1)).unwrap());
        device.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 1500];
        let n = device.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], &small[..]);
        let e = device.read(&mut buf).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::WouldBlock, "{e}");
    }

    #[test]
    fn a_look_never_waits_past_its_time_and_a_blocking_read_still_waits() {
        let (inner, system) = over_pair(Kind::Tun);
        let device = Device::new(inner, Kind::Tun)
            .with_mtus(mtus(&[("10.9.0.0/16", Some(1000))]))
            .unwrap();
        // The device blocks, as the program left it, but the crate's own
        // take of a packet never waits, whatever another reader took.
        let mut buf = vec![0u8; MAX_PACKET];
        let start = Instant::now();
        assert_eq!(device.take(&mut buf).unwrap(), None);
        assert_eq!(device.look(Duration::ZERO).unwrap(), Look::Empty);
        assert!(start.elapsed() < Duration::from_millis(500));
        // A blocking read waits for the next packet.
        std::thread::scope(|s| {
            let reader = s.spawn(|| {
                let mut buf = [0u8; 1500];
                let n = device.read(&mut buf).unwrap();
                buf[..n].to_vec()
            });
            std::thread::sleep(Duration::from_millis(200));
            let small = v4([10, 9, 0, 5], 100, true);
            system.send(&small).unwrap();
            assert_eq!(reader.join().unwrap(), small);
        });
        // Timed looks beside a reader that drains every packet each return
        // within their time.
        let stop = std::sync::atomic::AtomicBool::new(false);
        device.set_nonblocking(true).unwrap();
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut buf = [0u8; 1500];
                while !stop.load(std::sync::atomic::Ordering::Acquire) {
                    let _ = device.readable(Duration::from_millis(20));
                    let _ = device.read(&mut buf);
                }
            });
            for _ in 0..20 {
                system.send(&v4([10, 9, 0, 5], 100, true)).unwrap();
                let start = Instant::now();
                let _ = device.readable(Duration::from_millis(50)).unwrap();
                assert!(start.elapsed() < Duration::from_millis(1000));
            }
            stop.store(true, std::sync::atomic::Ordering::Release);
        });
    }

    #[test]
    fn a_zero_time_look_takes_every_answered_packet_before_the_one_for_the_program() {
        let (inner, system) = over_pair(Kind::Tun);
        let device = Device::new(inner, Kind::Tun)
            .with_mtus(mtus(&[("10.9.0.0/16", Some(1000))]))
            .unwrap();
        // Two packets answered for their MTU, then one for the program:
        // one look finds it.
        for _ in 0..2 {
            system.send(&v4([10, 9, 0, 5], 1400, true)).unwrap();
        }
        let small = v4([10, 9, 0, 5], 100, true);
        system.send(&small).unwrap();
        assert_eq!(device.look(Duration::ZERO).unwrap(), Look::Ready);
        let mut buf = [0u8; 1500];
        let n = device.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], &small[..]);
        // More answered packets than one look takes: it says the device is
        // busy rather than empty, and a later look finds the packet.
        for _ in 0..=LOOK_BUDGET {
            system.send(&v4([10, 9, 0, 5], 1400, true)).unwrap();
        }
        system.send(&small).unwrap();
        assert_eq!(device.look(Duration::ZERO).unwrap(), Look::Busy);
        assert_eq!(device.look(Duration::ZERO).unwrap(), Look::Ready);
        let n = device.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], &small[..]);
        // An async look that finds the device busy wakes its task at once.
        for _ in 0..=LOOK_BUDGET {
            system.send(&v4([10, 9, 0, 5], 1400, true)).unwrap();
        }
        system.send(&small).unwrap();
        let woken = Arc::new(Woken::default());
        let waker = std::task::Waker::from(Arc::clone(&woken));
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(device.poll_readable(&mut cx).is_pending());
        assert!(woken.0.load(std::sync::atomic::Ordering::Acquire));
        assert!(device.poll_readable(&mut cx).is_ready());
    }

    /// A waker that notes whether it was woken.
    #[derive(Default)]
    struct Woken(std::sync::atomic::AtomicBool);

    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::Release);
        }
    }

    #[test]
    fn a_packet_that_fills_the_buffer_is_judged_by_a_limit_set_while_the_read_waited() {
        let (inner, system) = over_pair(Kind::Tun);
        let limits = mtus(&[]);
        let device = Device::new(inner, Kind::Tun)
            .with_mtus(Arc::clone(&limits))
            .unwrap();
        std::thread::scope(|s| {
            let reader = s.spawn(|| {
                let mut buf = [0u8; 1500];
                let n = device.read(&mut buf).unwrap();
                buf[..n].to_vec()
            });
            std::thread::sleep(Duration::from_millis(100));
            limits.set(
                &["10.0.0.1/24".parse().unwrap()],
                &[Route::new("10.9.0.0/16".parse().unwrap()).with_mtu(1000)],
            );
            // An intact packet as long as the reader's buffer breaks the
            // new limit and does not reach the reader; the next does.
            system.send(&v4([10, 9, 0, 5], 1500, true)).unwrap();
            let small = v4([10, 9, 0, 5], 100, true);
            system.send(&small).unwrap();
            assert_eq!(reader.join().unwrap(), small);
        });
        // A packet longer than the buffer is cut to it, after judging.
        let long = v4([10, 8, 0, 5], 1400, true);
        system.send(&long).unwrap();
        let mut buf = [0u8; 1000];
        assert_eq!(device.read(&mut buf).unwrap(), 1000);
        assert_eq!(&buf[..], &long[..1000]);
    }

    #[test]
    fn a_packet_an_emulated_tap_holds_leaves_the_device_unreadable() {
        let (inner, system) = over_pair(Kind::Tun);
        let emulator = Emulator::new(
            [0x02, 0, 0, 0, 0, 1],
            &["10.0.0.1/24".parse().unwrap()],
            &[],
        );
        let device = Device::emulated(inner, Arc::new(Mutex::new(emulator))).unwrap();
        // The first packet to an unknown neighbour makes a request for its
        // MAC, the second within a second makes nothing.
        system.send(&v4([10, 0, 0, 9], 100, false)).unwrap();
        assert!(device.readable(Duration::from_secs(1)).unwrap());
        let ready = || device.waker.as_ref().unwrap().wait(Duration::ZERO).unwrap();
        assert!(ready());
        let mut buf = [0u8; 1514];
        let n = device.read(&mut buf).unwrap();
        assert!(!ready());
        assert_eq!(&buf[12..14], &[0x08, 0x06], "not ARP: {:?}", &buf[..n]);
        system.send(&v4([10, 0, 0, 9], 100, false)).unwrap();
        let start = Instant::now();
        assert!(!device.readable(Duration::from_millis(300)).unwrap());
        assert!(start.elapsed() < Duration::from_secs(2));
        device.set_nonblocking(true).unwrap();
        let e = device.read(&mut buf).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::WouldBlock, "{e}");
    }

    /// An edge-triggered registration, as mio's and tokio's are, hears of
    /// packets an emulated TAP's read left in the device each time the read
    /// gives its turn back, not only the first.
    #[cfg(target_os = "macos")]
    #[test]
    fn each_turn_given_back_tells_an_edge_triggered_waiter() {
        use std::os::fd::{AsFd, AsRawFd, FromRawFd};
        #[repr(C)]
        struct Kevent {
            ident: usize,
            filter: i16,
            flags: u16,
            fflags: u32,
            data: isize,
            udata: *mut std::ffi::c_void,
        }
        unsafe extern "C" {
            fn kqueue() -> i32;
            fn kevent(
                queue: i32,
                changes: *const Kevent,
                change_count: i32,
                events: *mut Kevent,
                event_count: i32,
                timeout: *const std::ffi::c_void,
            ) -> i32;
        }
        const EVFILT_READ: i16 = -1;
        const EV_ADD: u16 = 0x1;
        const EV_CLEAR: u16 = 0x20;
        let (inner, system) = over_pair(Kind::Tun);
        let emulator = Emulator::new(
            [0x02, 0, 0, 0, 0, 1],
            &["10.0.0.1/24".parse().unwrap()],
            &[],
        );
        let device = Device::emulated(inner, Arc::new(Mutex::new(emulator))).unwrap();
        // The first packet to a neighbour makes a request for its MAC; the
        // rest make nothing.
        system.send(&v4([10, 0, 0, 9], 100, false)).unwrap();
        let mut buf = [0u8; 1514];
        assert!(device.readable(Duration::from_secs(1)).unwrap());
        device.read(&mut buf).unwrap();
        for _ in 0..3 * LOOK_BUDGET {
            system.send(&v4([10, 0, 0, 9], 100, false)).unwrap();
        }
        device.set_nonblocking(true).unwrap();
        // SAFETY: takes nothing and returns a new descriptor or -1.
        let queue = unsafe { kqueue() };
        assert!(queue >= 0);
        // SAFETY: `kqueue` gave the descriptor, which nothing else owns.
        let queue = unsafe { OwnedFd::from_raw_fd(queue) };
        let change = Kevent {
            ident: usize::try_from(device.as_fd().as_raw_fd()).unwrap(),
            filter: EVFILT_READ,
            flags: EV_ADD | EV_CLEAR,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        let zero = [0i64; 2];
        let events = || {
            let mut out: [std::mem::MaybeUninit<Kevent>; 4] =
                [const { std::mem::MaybeUninit::uninit() }; 4];
            // SAFETY: writes at most four events into `out`, which has room
            // for four and whose values are never read; waits not at all.
            unsafe {
                kevent(
                    queue.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    out.as_mut_ptr().cast(),
                    4,
                    (&raw const zero).cast(),
                )
            }
        };
        // SAFETY: reads the one change at the pointer, live for the call,
        // and takes no events back.
        let added = unsafe {
            kevent(
                queue.as_raw_fd(),
                &raw const change,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        assert_eq!(added, 0);
        events();
        for turn in 0..2 {
            let e = device.read(&mut buf).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::WouldBlock, "{e}");
            assert!(events() > 0, "no event after turn {turn}");
        }
    }

    /// A waker that counts its wakes.
    struct Count(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl Count {
        fn get(&self) -> usize {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[test]
    fn a_device_that_goes_wakes_its_idle_task() {
        let _serial = crate::notify::tests::serial();
        let (inner, system) = over_pair(Kind::Tun);
        let device = Device::new(inner, Kind::Tun);
        device.set_nonblocking(true).unwrap();
        let count = Arc::new(Count(std::sync::atomic::AtomicUsize::new(0)));
        let waker = std::task::Waker::from(Arc::clone(&count));
        let mut cx = std::task::Context::from_waker(&waker);
        // A packet wakes the task that waits for one.
        assert!(device.poll_readable(&mut cx).is_pending());
        system.send(&v4([10, 0, 0, 9], 100, false)).unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while count.get() == 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(count.get(), 1);
        let mut buf = [0u8; 1514];
        assert_eq!(device.read(&mut buf).unwrap(), 100);
        // Waiting again with nothing sent, the task stays asleep until the
        // device goes, and then wakes: the drop alone woke it.
        assert!(device.poll_readable(&mut cx).is_pending());
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(count.get(), 1);
        drop(device);
        assert_eq!(count.get(), 2);
        drop(system);
    }
}
