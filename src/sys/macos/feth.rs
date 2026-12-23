//! Ethernet interfaces on macOS, which has no TAP device: a pair of `feth`
//! interfaces, each the other's peer, so that a frame sent on one arrives
//! on the other.
//!
//! The system's side takes the addresses, the MTU and the MAC. This
//! module reads and writes whole Ethernet frames on the other side, its
//! own, through
//! a BPF device: in promiscuous mode, with the headers as written
//! (`BIOCSHDRCMPLT`), each frame delivered as it arrives
//! (`BIOCIMMEDIATE`), and without the frames it wrote itself
//! (`BIOCSSEESENT` 0).
//!
//! `/sbin/ifconfig` creates and destroys the interfaces. The manual page
//! of `ifconfig` documents no way to make two `feth` interfaces peers, so
//! the peering is the driver's own ioctl, `SIOCSDRVSPEC` with the
//! command `IF_FAKE_S_CMD_SET_PEER`, sent through a system control socket,
//! which reaches the kernel and no network. Apple does not document the
//! `feth` driver, and promises nothing about it.
//!
//! The calls safe Rust cannot make are here, written by hand: the
//! `ioctl`s of the peering and of the BPF device. A BPF device can see and
//! send frames on any interface, so this module binds it to the interface
//! it made, and to no other.

use std::ffi::{c_int, c_ulong, c_void};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::Range;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Mutex;
use std::time::Duration;

use super::{IFCONFIG, control_socket, output, run};

unsafe extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

/// `SIOCSDRVSPEC`, `_IOW('i', 123, struct ifdrv)` in `<sys/sockio.h>`.
const SIOCSDRVSPEC: c_ulong = 0x8028_697b;
/// `SIOCGDRVSPEC`, `_IOWR('i', 123, struct ifdrv)`.
const SIOCGDRVSPEC: c_ulong = 0xc028_697b;
/// `IF_FAKE_S_CMD_SET_PEER` and `IF_FAKE_G_CMD_GET_PEER` of the `feth`
/// driver.
const IF_FAKE_S_CMD_SET_PEER: c_ulong = 1;
const IF_FAKE_G_CMD_GET_PEER: c_ulong = 1;
/// `BIOCGBLEN`, `_IOR('B', 102, u_int)` in `<net/bpf.h>`.
const BIOCGBLEN: c_ulong = 0x4004_4266;
/// `BIOCSBLEN`, `_IOWR('B', 102, u_int)`.
const BIOCSBLEN: c_ulong = 0xc004_4266;
/// `BIOCPROMISC`, `_IO('B', 105)`.
const BIOCPROMISC: c_ulong = 0x2000_4269;
/// `BIOCSETIF`, `_IOW('B', 108, struct ifreq)`.
const BIOCSETIF: c_ulong = 0x8020_426c;
/// `BIOCIMMEDIATE`, `_IOW('B', 112, u_int)`.
const BIOCIMMEDIATE: c_ulong = 0x8004_4270;
/// `BIOCSHDRCMPLT`, `_IOW('B', 117, u_int)`.
const BIOCSHDRCMPLT: c_ulong = 0x8004_4275;
/// `BIOCSSEESENT`, `_IOW('B', 119, u_int)`.
const BIOCSSEESENT: c_ulong = 0x8004_4277;

/// The size of the BPF device's buffer asked for: a frame of the largest
/// MTU, 9000 bytes, with its header, fits many times. The default, 4 KiB,
/// would cut such a frame.
const BUFFER: u32 = 65_536;

/// The most BPF devices tried, `/dev/bpf0` and on, while each is busy.
const MAX_DEVICES: u32 = 256;

/// The bytes of a `struct bpf_hdr` read: the time stamp, 8 bytes in a
/// 64-bit process, then `bh_caplen`, `bh_datalen` and `bh_hdrlen`.
const HEADER: usize = 18;

/// `BPF_ALIGNMENT`, the size of an `int32_t`, to which each record of a
/// read is aligned.
const ALIGNMENT: usize = 4;

/// The shortest Ethernet frame written: two MACs and the type.
const MIN_FRAME: usize = 14;

/// The largest buffer of a BPF device taken, 16 MiB, against a size the
/// kernel gives that no device has.
const MAX_BUFFER: usize = 1 << 24;

/// `struct ifdrv`.
#[repr(C)]
struct IfDrv {
    name: [u8; 16],
    cmd: c_ulong,
    len: usize,
    data: *mut c_void,
}

/// `struct if_fake_request`: reserved words, then the peer's name in a
/// union of 128 bytes.
#[repr(C)]
struct FakeRequest {
    reserved: [u64; 4],
    peer: [u8; 128],
}

/// `struct ifreq` as `BIOCSETIF` reads it: the name, and the rest of its
/// union, unused.
#[repr(C)]
struct IfReq {
    name: [u8; 16],
    rest: [u8; 16],
}

/// Returns `BPF_WORDALIGN(x)`.
fn word_align(x: usize) -> usize {
    x.saturating_add(ALIGNMENT - 1) & !(ALIGNMENT - 1)
}

/// Returns whether `name` is one `ifconfig` gave for a new `feth`
/// interface: `feth` and a number.
fn is_feth(name: &str) -> bool {
    name.strip_prefix("feth")
        .is_some_and(|n| (1..=5).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Returns `name` as the 16 bytes of an interface's name, ending in zero.
fn name_bytes(name: &str) -> io::Result<[u8; 16]> {
    let mut out = [0u8; 16];
    if name.len() >= out.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an interface name of at most 15 bytes",
        ));
    }
    out[..name.len()].copy_from_slice(name.as_bytes());
    Ok(out)
}

/// Returns the next whole frame in `buf`, the bytes of one read of a BPF
/// device, from the record at `*at`, and moves `*at` past it. A frame
/// the device cut is skipped, and so is a record too short to be a frame. Where a record's lengths run past the read,
/// the rest of it is dropped.
fn next_frame(buf: &[u8], at: &mut usize) -> Option<Range<usize>> {
    while let Some(h) = buf.get(*at..*at + HEADER) {
        let word = |i: usize| u32::from_ne_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
        let caplen = usize::try_from(word(8)).unwrap_or(usize::MAX);
        let datalen = usize::try_from(word(12)).unwrap_or(usize::MAX);
        let hdrlen = usize::from(u16::from_ne_bytes([h[16], h[17]]));
        let start = *at + hdrlen;
        let end = start.saturating_add(caplen);
        if hdrlen < HEADER || end > buf.len() {
            break;
        }
        *at = (*at + word_align(hdrlen + caplen)).min(buf.len());
        if caplen == datalen && caplen >= MIN_FRAME {
            return Some(start..end);
        }
    }
    *at = buf.len();
    None
}

/// The pairs this process holds: the system's side, then this module's.
static PAIRS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

/// Returns this module's side of the pair whose system's side is `system`.
pub(crate) fn peer_of(system: &str) -> Option<String> {
    PAIRS
        .lock()
        .ok()?
        .iter()
        .find(|(s, _)| s == system)
        .map(|(_, o)| o.clone())
}

/// Returns whether this process holds the pair whose sides are `system` and
/// `ours`.
pub(crate) fn holds(system: &str, ours: &str) -> bool {
    PAIRS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|(s, o)| s == system && o == ours)
}

/// A `feth` interface this module created, destroyed when it drops.
#[derive(Debug)]
struct Made {
    name: String,
    /// Whether the interface was told to go already.
    told: bool,
    /// Whether it stays when it drops, for the next run with the ledger
    /// line that names it.
    kept: bool,
}

impl Made {
    /// Creates a `feth` interface with the number the kernel picks.
    fn create() -> io::Result<Made> {
        let said = output(IFCONFIG, &["feth", "create"])?;
        let name = said.trim();
        if !is_feth(name) {
            return Err(io::Error::other(format!(
                "ifconfig named the new interface {name:?}"
            )));
        }
        Ok(Made {
            name: name.to_string(),
            told: false,
            kept: false,
        })
    }

    /// Destroys the interface, and returns whether it is gone: one the
    /// system could not say of is not, and a later call asks again.
    fn destroy(&mut self) -> bool {
        if !self.told {
            self.told = run(IFCONFIG, &[&self.name, "destroy"]).is_ok();
        }
        gone(&self.name)
    }

    /// Leaves the interface to the next run with the ledger line that
    /// names it, rather than destroy it when it drops.
    fn keep(&mut self) {
        self.kept = true;
    }
}

/// Returns whether the interface `name` is known to be gone, asking the
/// system a few times where it does not say.
fn gone(name: &str) -> bool {
    for _ in 0..3 {
        match crate::sys::apple::rtsock::lookup(name) {
            Ok(None) => return true,
            Ok(Some(_)) => return false,
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    false
}

impl Drop for Made {
    fn drop(&mut self) {
        if !self.kept {
            self.destroy();
        }
    }
}

/// Returns a MAC no other interface is likely to have, locally
/// administered and of one station, from the system's random numbers.
fn random_mac() -> io::Result<[u8; 6]> {
    let mut mac = [0u8; 6];
    File::open("/dev/urandom")?.read_exact(&mut mac)?;
    mac[0] = (mac[0] & 0xfc) | 0x02;
    Ok(mac)
}

/// Returns the name of the peer of the `feth` interface `name`, where it
/// has one, as the driver gives it.
fn peer_of_kernel(name: &str) -> io::Result<Option<String>> {
    let control = control_socket()?;
    let mut request = FakeRequest {
        reserved: [0; 4],
        peer: [0; 128],
    };
    let mut drv = IfDrv {
        name: name_bytes(name)?,
        cmd: IF_FAKE_G_CMD_GET_PEER,
        len: size_of::<FakeRequest>(),
        data: (&raw mut request).cast(),
    };
    // SAFETY: `SIOCGDRVSPEC` reads one `struct ifdrv` at the pointer, and
    // writes at most `ifd_len` bytes at its `ifd_data`; `drv` and `request`
    // are live, writable values of the kernel's layout for the whole call,
    // and `len` is `request`'s size.
    let r = unsafe { ioctl(control.as_raw_fd(), SIOCGDRVSPEC, &raw mut drv) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(peer_name(&request.peer))
}

/// Returns the name the driver wrote in a request's 128 bytes, where it is
/// a `feth` interface's.
fn peer_name(bytes: &[u8; 128]) -> Option<String> {
    let given = &bytes[..16];
    let end = given.iter().position(|b| *b == 0)?;
    let name = std::str::from_utf8(&given[..end]).ok()?;
    is_feth(name).then(|| name.to_string())
}

/// Destroys the pair a ledger names, `system` and `ours`, which another
/// process made and left, where it is still that pair: where `ours` has
/// the MAC `mark` that the process gave it, and `system` is its peer. A
/// pair of the same names that another program made since is left alone,
/// as is a pair that is gone already; neither is a failure. A name that is
/// not one `ifconfig` gives a `feth` interface is refused, so that nothing
/// else is destroyed.
pub(crate) fn destroy_left(system: &str, ours: &str, mark: [u8; 6]) -> io::Result<()> {
    for name in [system, ours] {
        if !is_feth(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name:?} is not a feth interface"),
            ));
        }
    }
    // The pair the ledger names is gone, or the name is another's now.
    // The side that carries the mark goes last, so with it gone the pair
    // is; one the system could not say of keeps its line.
    let link = match crate::sys::apple::rtsock::link_state(ours) {
        Ok(link) => link,
        Err(e) if crate::sys::apple::rtsock::is_gone(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    if link.mac != Some(mark) {
        return Ok(());
    }
    // The system's side first, while the marked side still tells that it
    // is the pair's: a destroy that fails, or a run that stops between,
    // leaves the pair for the next run to know.
    if peer_of_kernel(ours)?.as_deref() == Some(system) {
        destroy_one(system)?;
    }
    destroy_one(ours)
}

/// Destroys the `feth` interface `name`; one that is gone already is no
/// failure.
fn destroy_one(name: &str) -> io::Result<()> {
    let destroyed = run(IFCONFIG, &[name, "destroy"]);
    match crate::sys::apple::rtsock::lookup(name)? {
        None => Ok(()),
        Some(_) => Err(destroyed
            .err()
            .unwrap_or_else(|| io::Error::other(format!("{name} is still there")))),
    }
}

/// Returns a MAC as `ifconfig` and a ledger write it.
pub(crate) fn mac_text(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Reads a MAC a ledger wrote.
pub(crate) fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = text.split(':');
    for b in &mut mac {
        let p = parts.next()?;
        if p.len() != 2 {
            return None;
        }
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

/// What a read of the BPF device gave that is not yet taken.
#[derive(Debug)]
struct Received {
    buf: Vec<u8>,
    at: usize,
    end: usize,
}

/// An Ethernet interface: the BPF device on this module's side of a
/// `feth` pair, and the pair.
#[derive(Debug)]
pub(crate) struct Ethernet {
    bpf: Bpf,
    pair: Mutex<Pair>,
}

/// The two interfaces of a pair.
#[derive(Debug)]
struct Pair {
    ours: Made,
    system: Made,
    /// The MAC this module gave its side, which tells the pair from
    /// another of the same names after it is gone.
    mark: [u8; 6],
    /// Whether a ledger's line names the pair, by which the next run
    /// destroys what this one could not.
    recorded: bool,
    /// Whether the pair is gone: its names may be another pair's since.
    gone: bool,
}

/// A BPF device bound to this module's side of a pair, which reads and
/// writes whole frames: the pair's own, or one another process handed on,
/// which reads and writes the frames of a pair it does not hold.
#[derive(Debug)]
pub(crate) struct Bpf {
    file: File,
    /// The frames of the last read not yet taken. Its lock is held only
    /// while they are looked at, never across a read of the device, so
    /// that asking whether a frame is there never waits for a reader.
    received: Mutex<Received>,
    /// The buffer the device is read into, whose lock one reader at a
    /// time holds while it reads.
    reading: Mutex<Vec<u8>>,
}

/// Makes `system` the peer of the `feth` interface `ours`, and so `ours`
/// the peer of `system`.
fn peer(ours: &str, system: &str) -> io::Result<()> {
    let control = control_socket()?;
    let mut request = FakeRequest {
        reserved: [0; 4],
        peer: [0; 128],
    };
    request.peer[..16].copy_from_slice(&name_bytes(system)?);
    let mut drv = IfDrv {
        name: name_bytes(ours)?,
        cmd: IF_FAKE_S_CMD_SET_PEER,
        len: size_of::<FakeRequest>(),
        data: (&raw mut request).cast(),
    };
    // SAFETY: `SIOCSDRVSPEC` reads one `struct ifdrv` at the pointer, and
    // `ifd_len` bytes at its `ifd_data`; `drv` and `request` are live,
    // initialised values of the kernel's layout for the whole call, and
    // `len` is `request`'s size. The kernel writes neither.
    let r = unsafe { ioctl(control.as_raw_fd(), SIOCSDRVSPEC, &raw mut drv) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sends the BPF request `request`, which reads or writes one `u_int`, with
/// `value`.
fn bpf_u32(fd: RawFd, request: c_ulong, value: &mut u32) -> io::Result<()> {
    // SAFETY: each request passed here, `BIOCGBLEN`, `BIOCSBLEN`,
    // `BIOCIMMEDIATE`, `BIOCSHDRCMPLT` and `BIOCSSEESENT`, reads or writes
    // one `u_int` at the pointer, which is `value`, a live, writable `u32`
    // for the call.
    let r = unsafe { ioctl(fd, request, std::ptr::from_mut(value)) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Opens the first BPF device that is free.
fn open_bpf() -> io::Result<File> {
    for n in 0..MAX_DEVICES {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/dev/bpf{n}"))
        {
            Ok(file) => return Ok(file),
            // `EBUSY`: another program holds this one.
            Err(e) if e.raw_os_error() == Some(16) => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("every BPF device is busy"))
}

/// Returns the size of a BPF device's buffer the kernel gave, where it
/// holds a frame and is no larger than a device has.
fn buffer_size(size: u32) -> io::Result<usize> {
    let size = usize::try_from(size).map_err(|_| io::Error::other("the BPF buffer's size"))?;
    if !(HEADER + MIN_FRAME..=MAX_BUFFER).contains(&size) {
        return Err(io::Error::other(format!(
            "the BPF buffer's size, {size} bytes, is out of bounds"
        )));
    }
    Ok(size)
}

/// Opens a BPF device on the interface `name` for whole Ethernet frames,
/// and returns it and the size of its buffer.
fn bind_bpf(name: &str) -> io::Result<(File, usize)> {
    let bpf = open_bpf()?;
    let fd = bpf.as_raw_fd();
    // The size of the buffer is set before the device is bound, and the
    // kernel may give less than asked for.
    let mut asked = BUFFER;
    bpf_u32(fd, BIOCSBLEN, &mut asked)?;
    let mut req = IfReq {
        name: name_bytes(name)?,
        rest: [0; 16],
    };
    // SAFETY: `BIOCSETIF` reads one `struct ifreq` at the pointer, which is
    // `req`, live and of the kernel's layout for the call.
    let r = unsafe { ioctl(fd, BIOCSETIF, &raw mut req) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut size = 0;
    bpf_u32(fd, BIOCGBLEN, &mut size)?;
    let size = buffer_size(size)?;
    bpf_u32(fd, BIOCIMMEDIATE, &mut 1)?;
    bpf_u32(fd, BIOCSHDRCMPLT, &mut 1)?;
    bpf_u32(fd, BIOCSSEESENT, &mut 0)?;
    // SAFETY: `BIOCPROMISC` takes no argument and reads or writes no
    // memory of ours.
    let r = unsafe { ioctl(fd, BIOCPROMISC) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((bpf, size))
}

impl Ethernet {
    /// Creates the pair, gives this module's side a MAC of its own, peers
    /// the pair, calls `record` with the pair's ledger line, then brings
    /// this module's side up and binds a BPF device to it. Where a step
    /// fails, what was made is destroyed again. The line is written once
    /// the pair is peered, since the peer is how the next run tells the
    /// system's side from another interface of its name.
    ///
    /// `record` returns whether it wrote the line: only a pair a line names
    /// is left to the next run where it cannot be destroyed now.
    pub(crate) fn create(record: impl FnOnce(&str) -> io::Result<bool>) -> io::Result<Ethernet> {
        let mut system = Made::create()?;
        let mut ours = Made::create()?;
        let mut recorded = false;
        let made = (|| {
            let mark = random_mac()?;
            run(IFCONFIG, &[&ours.name, "lladdr", &mac_text(mark)])?;
            peer(&ours.name, &system.name)?;
            recorded = record(&format!(
                "feth {} {} {}",
                system.name,
                ours.name,
                mac_text(mark)
            ))?;
            run(IFCONFIG, &[&ours.name, "up"])?;
            let (bpf, size) = bind_bpf(&ours.name)?;
            Ok((mark, bpf, size))
        })();
        let (mark, bpf, size) = match made {
            Ok(made) => made,
            Err(e) => {
                // In the order the next run with a ledger line needs; with
                // no line, nothing would find the marked side later.
                if !system.destroy() && recorded {
                    ours.keep();
                }
                return Err(e);
            }
        };
        if let Ok(mut pairs) = PAIRS.lock() {
            pairs.push((system.name.clone(), ours.name.clone()));
        }
        Ok(Ethernet {
            bpf: Bpf::new(bpf, size),
            pair: Mutex::new(Pair {
                ours,
                system,
                mark,
                recorded,
                gone: false,
            }),
        })
    }

    fn pair(&self) -> std::sync::MutexGuard<'_, Pair> {
        self.pair
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns the pair's line in a ledger, which [`destroy_left`] reads.
    pub(crate) fn line(&self) -> String {
        self.pair().line()
    }

    /// Destroys the pair, as [`Pair::destroy`] does, and returns whether
    /// both of it are gone.
    pub(crate) fn destroy(&self) -> bool {
        let mut pair = self.pair();
        if !pair.gone && pair.destroy() {
            pair.gone = true;
            pair.forget();
        }
        pair.gone
    }

    /// Returns the name of the system's side.
    pub(crate) fn name(&self) -> String {
        self.pair().system.name.clone()
    }

    /// Returns the BPF device of the pair.
    pub(crate) fn bpf(&self) -> &Bpf {
        &self.bpf
    }
}

impl Pair {
    /// Takes the pair from those this process holds.
    fn forget(&self) {
        if let Ok(mut pairs) = PAIRS.lock() {
            pairs.retain(|(_, o)| *o != self.ours.name);
        }
    }

    /// Returns the pair's line in a ledger, which [`destroy_left`] reads.
    fn line(&self) -> String {
        format!(
            "feth {} {} {}",
            self.system.name,
            self.ours.name,
            mac_text(self.mark)
        )
    }

    /// Destroys the pair, and returns whether both of it are gone. Only
    /// the pair this module made goes, as a ledger's line is replayed: its
    /// side still carries the pair's mark, and the system's side goes only
    /// where that side names it as its peer, so that interfaces another
    /// program made under names the pair had, after something else
    /// destroyed it, stay. The system's side goes first: this module's
    /// side stays where the other could not be destroyed and a ledger's
    /// line names the pair, so that the next run with the line still knows
    /// it. Without a line it goes all the same, as nothing would find it
    /// later. A later call asks again of what the system could not say.
    fn destroy(&mut self) -> bool {
        // What happens to the two interfaces is decided here, never by
        // their names alone when they drop.
        self.ours.keep();
        self.system.keep();
        let link = match crate::sys::apple::rtsock::link_state(&self.ours.name) {
            Ok(link) => link,
            Err(e) if crate::sys::apple::rtsock::is_gone(&e) => return true,
            Err(_) => return self.unchecked(),
        };
        if link.mac != Some(self.mark) {
            return true;
        }
        let peered = match peer_of_kernel(&self.ours.name) {
            Ok(peer) => peer.as_deref() == Some(self.system.name.as_str()),
            Err(_) => return self.unchecked(),
        };
        if peered && !self.system.destroy() {
            if !self.recorded {
                self.ours.destroy();
            }
            return false;
        }
        self.ours.destroy()
    }

    /// Does what [`Pair::destroy`] does where the system cannot say
    /// whether the pair is still this module's: a pair a ledger's line
    /// names waits for the next run, which checks it; one no line names
    /// goes by its names, the system's side first, as nothing would find
    /// it later.
    fn unchecked(&mut self) -> bool {
        if self.recorded {
            return false;
        }
        let system = self.system.destroy();
        self.ours.destroy() && system
    }
}

impl Bpf {
    fn new(file: File, size: usize) -> Bpf {
        Bpf {
            file,
            received: Mutex::new(Received {
                buf: vec![0; size],
                at: 0,
                end: 0,
            }),
            reading: Mutex::new(vec![0; size]),
        }
    }

    fn received(&self) -> io::Result<std::sync::MutexGuard<'_, Received>> {
        self.received
            .lock()
            .map_err(|_| io::Error::other("the frames read were poisoned"))
    }

    /// Returns whether a frame is there to read within `timeout`: one left
    /// from the last read of the device, or the device's own.
    pub(crate) fn readable(&self, timeout: Duration) -> io::Result<bool> {
        if self.buffered()? {
            return Ok(true);
        }
        crate::sys::wait::readable(self.file.as_raw_fd(), timeout)
    }

    /// Returns whether a frame of the last read is not yet taken.
    fn buffered(&self) -> io::Result<bool> {
        let r = self.received()?;
        let mut at = r.at;
        Ok(next_frame(&r.buf[..r.end], &mut at).is_some())
    }

    /// Takes the next frame of the last read into `buf`, where there is
    /// one, and returns its length.
    fn take(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let mut guard = self.received()?;
        let r = &mut *guard;
        let mut at = r.at;
        let frame = next_frame(&r.buf[..r.end], &mut at);
        r.at = at;
        Ok(frame.map(|frame| {
            // A frame longer than `buf` is cut, as a read of a TAP device
            // on Linux cuts it.
            let len = frame.len().min(buf.len());
            buf[..len].copy_from_slice(&r.buf[frame.start..frame.start + len]);
            len
        }))
    }

    /// Reads one whole frame into `buf`. A read of the device may give
    /// several, which later calls return in turn.
    pub(crate) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(len) = self.take(buf)? {
                return Ok(len);
            }
            let mut reading = self
                .reading
                .lock()
                .map_err(|_| io::Error::other("the BPF device's reader was poisoned"))?;
            // Another reader may have read the device while this one
            // waited for its turn.
            if self.buffered()? {
                continue;
            }
            // A read of a BPF device must ask for its whole buffer.
            let n = (&self.file).read(&mut reading)?;
            if n == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let mut r = self.received()?;
            // No frame is left there: only a reader, holding the lock
            // this one holds, puts any.
            std::mem::swap(&mut r.buf, &mut *reading);
            r.at = 0;
            r.end = n.min(r.buf.len());
        }
    }

    /// Returns the BPF device, for a runtime that waits on it.
    pub(crate) fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd;
        self.file.as_fd()
    }

    /// Writes one whole frame, which leaves this module's side and arrives
    /// on the system's.
    pub(crate) fn write(&self, frame: &[u8]) -> io::Result<()> {
        if frame.len() < MIN_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an Ethernet frame",
            ));
        }
        let n = (&self.file).write(frame)?;
        if n != frame.len() {
            return Err(io::Error::other("the device took part of a frame"));
        }
        Ok(())
    }
}

impl Drop for Ethernet {
    fn drop(&mut self) {
        // In the order the next run with a ledger line needs, where the
        // pair was not destroyed already.
        if !self.destroy() {
            self.pair().forget();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns one record of a read: a header of `hdrlen` bytes, then
    /// `caplen` bytes of `fill`, padded to the alignment.
    fn record(hdrlen: u16, caplen: u32, datalen: u32, fill: u8) -> Vec<u8> {
        let mut r = vec![0u8; 8];
        r.extend_from_slice(&caplen.to_ne_bytes());
        r.extend_from_slice(&datalen.to_ne_bytes());
        r.extend_from_slice(&hdrlen.to_ne_bytes());
        r.resize(usize::from(hdrlen), 0);
        r.extend(std::iter::repeat_n(
            fill,
            usize::try_from(caplen).unwrap_or(0),
        ));
        r.resize(word_align(r.len()), 0);
        r
    }

    #[test]
    fn a_read_is_split_into_its_frames() {
        let mut buf = record(18, 60, 60, 1);
        // A frame the device cut is skipped.
        buf.extend(record(18, 20, 1514, 2));
        // So are records too short to be a frame, none at all among them.
        buf.extend(record(18, 0, 0, 4));
        buf.extend(record(18, 13, 13, 5));
        buf.extend(record(20, 42, 42, 3));
        let mut at = 0;
        let first = next_frame(&buf, &mut at).unwrap_or_default();
        assert_eq!(first, 18..78);
        assert_eq!(at, 80);
        let second = next_frame(&buf, &mut at).unwrap_or_default();
        assert_eq!(buf[second.clone()], [3; 42]);
        assert_eq!(next_frame(&buf, &mut at), None);
        assert_eq!(at, buf.len());
        // A record whose length runs past the read ends it.
        let mut short = record(18, 60, 60, 1);
        short.truncate(40);
        let mut at = 0;
        assert_eq!(next_frame(&short, &mut at), None);
        assert_eq!(at, 40);
        // So does a header shorter than its own fields.
        let bad = record(4, 60, 60, 1);
        let mut at = 0;
        assert_eq!(next_frame(&bad, &mut at), None);
    }

    #[test]
    fn the_kernels_layouts_hold() {
        assert_eq!(size_of::<IfDrv>(), 40);
        assert_eq!(size_of::<FakeRequest>(), 160);
        assert_eq!(size_of::<IfReq>(), 32);
        assert_eq!(word_align(18 + 60), 80);
        assert!(is_feth("feth0"));
        assert!(is_feth("feth12"));
        assert!(!is_feth("feth"));
        assert!(!is_feth("feth0; x"));
        assert!(!is_feth("utun3"));
    }

    #[test]
    fn a_blocked_read_keeps_no_one_from_asking_for_a_frame() {
        let (device, other) = std::os::unix::net::UnixStream::pair().unwrap();
        let bpf = std::sync::Arc::new(Bpf::new(
            File::from(std::os::fd::OwnedFd::from(device)),
            256,
        ));
        let reader = std::sync::Arc::clone(&bpf);
        let read = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            reader.read(&mut buf).map(|n| buf[..n].to_vec())
        });
        // Let the reader block on the device first.
        std::thread::sleep(Duration::from_millis(50));
        let asked = std::time::Instant::now();
        assert!(!bpf.readable(Duration::from_millis(10)).unwrap());
        assert!(asked.elapsed() < Duration::from_secs(2));
        // Two frames in one read: the reader takes the first, and the
        // second waits, readable, for the next call.
        let mut records = record(18, 20, 20, 5);
        records.extend(record(18, 16, 16, 6));
        (&other).write_all(&records).unwrap();
        assert_eq!(read.join().unwrap().unwrap(), [5; 20]);
        assert!(bpf.readable(Duration::ZERO).unwrap());
        let mut buf = [0u8; 64];
        assert_eq!(bpf.read(&mut buf).unwrap(), 16);
        assert_eq!(buf[..16], [6; 16]);
    }

    #[test]
    fn a_buffer_size_out_of_bounds_is_refused() {
        assert!(buffer_size(0).is_err());
        assert!(buffer_size(31).is_err());
        assert_eq!(buffer_size(32).unwrap(), 32);
        assert_eq!(buffer_size(65_536).unwrap(), 65_536);
        assert_eq!(buffer_size(1 << 24).unwrap(), 1 << 24);
        assert!(buffer_size((1 << 24) + 1).is_err());
        assert!(buffer_size(u32::MAX).is_err());
    }

    #[test]
    fn a_ledgers_mac_and_a_peers_name_are_read_whole() {
        let mac = [0x02, 0xab, 0x00, 0x10, 0xff, 0x7e];
        assert_eq!(mac_text(mac), "02:ab:00:10:ff:7e");
        assert_eq!(parse_mac("02:ab:00:10:ff:7e"), Some(mac));
        for bad in [
            "",
            "02:ab:00:10:ff",
            "02:ab:00:10:ff:7e:00",
            "2:ab:00:10:ff:7e",
            "zz:ab:00:10:ff:7e",
        ] {
            assert_eq!(parse_mac(bad), None, "{bad}");
        }
        let random = random_mac().unwrap();
        assert_eq!(random[0] & 0x03, 0x02);
        let mut peer = [0u8; 128];
        assert_eq!(peer_name(&peer), None);
        peer[..5].copy_from_slice(b"feth3");
        assert_eq!(peer_name(&peer).as_deref(), Some("feth3"));
        // A name the driver did not end within an interface name's bytes.
        let full = [b'7'; 128];
        assert_eq!(peer_name(&full), None);
        peer[..6].copy_from_slice(b"utun3\0");
        assert_eq!(peer_name(&peer), None);
    }

    #[test]
    fn a_left_pair_of_another_mac_is_left_alone() {
        // No interface has these names, so nothing is destroyed, and a pair
        // that is gone is no failure.
        assert!(destroy_left("feth65530", "feth65531", [2, 0, 0, 0, 0, 1]).is_ok());
        assert_eq!(
            destroy_left("en0", "feth65531", [2, 0, 0, 0, 0, 1])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    #[ignore = "changes the machine: run it in a virtual machine"]
    fn a_left_pair_is_known_until_its_marked_side_goes() {
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            eprintln!("skipped: changes the machine");
            return;
        }
        let gone = |name: &str| matches!(crate::sys::apple::rtsock::lookup(name), Ok(None));
        let left = |line: &str| {
            let words: Vec<&str> = line.split_whitespace().collect();
            destroy_left(words[1], words[2], parse_mac(words[3]).unwrap())
        };
        // A pair whose system's side went, as after a run that stopped
        // between the two destroys: the marked side still tells it.
        let mut line = String::new();
        let e = Ethernet::create(|l| {
            line = l.to_string();
            Ok(true)
        })
        .unwrap();
        let (system, ours) = (e.name(), e.pair().ours.name.clone());
        run(IFCONFIG, &[&system, "destroy"]).unwrap();
        left(&line).unwrap();
        assert!(gone(&ours) && gone(&system));
        assert!(e.destroy());
        drop(e);
        // A whole pair goes, the system's side first.
        let mut line = String::new();
        let e = Ethernet::create(|l| {
            line = l.to_string();
            Ok(true)
        })
        .unwrap();
        let (system, ours) = (e.name(), e.pair().ours.name.clone());
        // The pair is peered by the time its line is written.
        assert_eq!(
            peer_of_kernel(&ours).unwrap().as_deref(),
            Some(system.as_str())
        );
        left(&line).unwrap();
        assert!(gone(&ours) && gone(&system));
        drop(e);
    }

    #[test]
    fn peering_reaches_the_interfaces_of_the_kernel() {
        // Without root, and for an interface that does not exist, the
        // driver's ioctl is answered with `ENXIO`: the kernel looked for
        // the interface by its name, and changed nothing.
        let e = peer("feth65535", "feth65534").unwrap_err();
        assert_eq!(e.raw_os_error(), Some(6), "{e}");
    }
}
