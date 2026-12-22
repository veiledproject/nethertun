//! Passing a device's descriptor from one process to another over a Unix
//! socket (`SCM_RIGHTS`), with a short message of what it is; finding an
//! account's user id by its name; and the user id of a socket's peer.
//!
//! The calls safe Rust cannot make are here, written by hand: `sendmsg`
//! and `recvmsg` with their control messages, laid out as each system lays
//! them; `getpwnam_r`; and the peer's credentials, `SO_PEERCRED` on Linux and
//! `getpeereid` on Apple's systems. What arrives is read as untrusted: one
//! descriptor at most is kept, a truncated message is refused, and the
//! message is bounded.

use std::ffi::{CString, c_char, c_int, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

unsafe extern "C" {
    fn sendmsg(fd: c_int, message: *const MsgHdr, flags: c_int) -> isize;
    fn recvmsg(fd: c_int, message: *mut MsgHdr, flags: c_int) -> isize;
    fn getpwnam_r(
        name: *const c_char,
        entry: *mut Passwd,
        buffer: *mut c_char,
        length: usize,
        found: *mut *mut Passwd,
    ) -> c_int;
    fn geteuid() -> u32;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn getsockopt(
        fd: c_int,
        level: c_int,
        name: c_int,
        value: *mut c_void,
        length: *mut u32,
    ) -> c_int;
    #[cfg(target_vendor = "apple")]
    fn getpeereid(fd: c_int, uid: *mut u32, gid: *mut u32) -> c_int;
}

/// The most bytes of the message beside a descriptor.
pub(crate) const MAX_MESSAGE: usize = 256;

#[repr(C)]
struct IoVec {
    base: *mut c_void,
    len: usize,
}

/// `struct msghdr` of Linux.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[repr(C)]
struct MsgHdr {
    name: *mut c_void,
    namelen: u32,
    iov: *mut IoVec,
    iovlen: usize,
    control: *mut c_void,
    controllen: usize,
    flags: c_int,
}

/// `struct msghdr` of Apple's systems.
#[cfg(target_vendor = "apple")]
#[repr(C)]
struct MsgHdr {
    name: *mut c_void,
    namelen: u32,
    iov: *mut IoVec,
    iovlen: c_int,
    control: *mut c_void,
    controllen: u32,
    flags: c_int,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod layout {
    /// The type of a message's control length: `size_t`.
    pub(super) type Len = usize;
    pub(super) fn len(n: usize) -> Len {
        n
    }
    pub(super) fn back(l: Len) -> usize {
        l
    }
    /// `struct cmsghdr`: a `size_t` length, the level and the type; data
    /// at 16, aligned to eight bytes.
    pub(super) const DATA: usize = 16;
    pub(super) const SPACE: usize = 24;
    pub(super) const SOL_SOCKET: i32 = 1;
    /// `MSG_CTRUNC`.
    pub(super) const TRUNCATED: i32 = 0x8;
    /// `MSG_CMSG_CLOEXEC`: the descriptor arrives kept from programs the
    /// process starts.
    pub(super) const RECEIVE_FLAGS: i32 = 0x4000_0000;
    pub(super) fn write_len(control: &mut [u8], len: usize) {
        control[0..8].copy_from_slice(&u64::try_from(len).unwrap_or(0).to_ne_bytes());
    }
    pub(super) fn read_len(control: &[u8]) -> usize {
        let mut b = [0u8; 8];
        b.copy_from_slice(&control[0..8]);
        usize::try_from(u64::from_ne_bytes(b)).unwrap_or(0)
    }
    pub(super) const LEVEL: usize = 8;
}

#[cfg(target_vendor = "apple")]
mod layout {
    /// The type of a message's control length: `socklen_t`.
    pub(super) type Len = u32;
    pub(super) fn len(n: usize) -> Len {
        u32::try_from(n).unwrap_or(0)
    }
    pub(super) fn back(l: Len) -> usize {
        usize::try_from(l).unwrap_or(0)
    }
    /// `struct cmsghdr`: a `socklen_t` length, the level and the type;
    /// data at 12, aligned to four bytes.
    pub(super) const DATA: usize = 12;
    pub(super) const SPACE: usize = 16;
    pub(super) const SOL_SOCKET: i32 = 0xffff;
    /// `MSG_CTRUNC`.
    pub(super) const TRUNCATED: i32 = 0x20;
    pub(super) const RECEIVE_FLAGS: i32 = 0;
    pub(super) fn write_len(control: &mut [u8], len: usize) {
        control[0..4].copy_from_slice(&u32::try_from(len).unwrap_or(0).to_ne_bytes());
    }
    pub(super) fn read_len(control: &[u8]) -> usize {
        let mut b = [0u8; 4];
        b.copy_from_slice(&control[0..4]);
        usize::try_from(u32::from_ne_bytes(b)).unwrap_or(0)
    }
    pub(super) const LEVEL: usize = 4;
}

const SCM_RIGHTS: i32 = 1;

/// `MSG_NOSIGNAL`: no `SIGPIPE` where the other end has closed, which
/// would end a program that left the signal as it is. Apple's systems have
/// no such flag: [`send`] gives the socket `SO_NOSIGPIPE` there first.
#[cfg(any(target_os = "linux", target_os = "android"))]
const NO_SIGNAL: c_int = 0x4000;
#[cfg(target_vendor = "apple")]
const NO_SIGNAL: c_int = 0;

/// A control buffer, aligned as the system's control messages are, with
/// room for every descriptor one message can carry: Linux installs only
/// those that fit, but Apple's systems install every one before they cut
/// the message, and one that did not fit would stay open, unknown.
#[repr(C, align(8))]
struct Control([u8; CONTROL]);

/// The bytes of a control buffer, a page: more than one message's control
/// data may hold on either system, at most 2 KiB on Apple's and 253
/// descriptors on Linux.
const CONTROL: usize = 4096;

/// Sends `fd` over `stream`, with `message` beside it.
pub(crate) fn send(stream: &UnixStream, fd: RawFd, message: &[u8]) -> io::Result<()> {
    if message.is_empty() || message.len() > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a message of 1 to 256 bytes",
        ));
    }
    #[cfg(target_vendor = "apple")]
    {
        /// `SOL_SOCKET` and `SO_NOSIGPIPE`.
        const NOSIGPIPE: (c_int, c_int) = (0xffff, 0x1022);
        static ON: c_int = 1;
        // SAFETY: reads one `int`, `ON`, at the pointer, live for the call.
        let r = unsafe {
            setsockopt(
                stream.as_raw_fd(),
                NOSIGPIPE.0,
                NOSIGPIPE.1,
                (&raw const ON).cast(),
                4,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut data = message.to_vec();
    let mut iov = IoVec {
        base: data.as_mut_ptr().cast(),
        len: data.len(),
    };
    let mut control = Control([0; CONTROL]);
    layout::write_len(&mut control.0, layout::DATA + 4);
    control.0[layout::LEVEL..layout::LEVEL + 4].copy_from_slice(&layout::SOL_SOCKET.to_ne_bytes());
    control.0[layout::LEVEL + 4..layout::LEVEL + 8].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
    control.0[layout::DATA..layout::DATA + 4].copy_from_slice(&fd.to_ne_bytes());
    let header = MsgHdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &raw mut iov,
        iovlen: 1,
        control: control.0.as_mut_ptr().cast(),
        controllen: layout::len(layout::SPACE),
        flags: 0,
    };
    // SAFETY: `sendmsg` reads the header, the one `iovec` it points at and
    // `data`'s bytes, and `SPACE` bytes of the control buffer, all live for
    // the call; the control message names one open descriptor.
    let n = unsafe { sendmsg(stream.as_raw_fd(), &raw const header, NO_SIGNAL) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(n).unwrap_or(0) != message.len() {
        return Err(io::Error::other("the message was sent in part"));
    }
    Ok(())
}

/// Receives a descriptor and the message beside it, as [`send`] sends
/// them. A message without a descriptor, or with a control message that
/// was cut, fails.
pub(crate) fn receive(stream: &UnixStream) -> io::Result<(OwnedFd, Vec<u8>)> {
    receive_within(stream, CONTROL)
}

/// Receives as [`receive`] does, with `room` bytes for the control
/// messages, at most [`CONTROL`].
fn receive_within(stream: &UnixStream, room: usize) -> io::Result<(OwnedFd, Vec<u8>)> {
    let mut data = vec![0u8; MAX_MESSAGE];
    let mut iov = IoVec {
        base: data.as_mut_ptr().cast(),
        len: data.len(),
    };
    let mut control = Control([0; CONTROL]);
    let mut header = MsgHdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &raw mut iov,
        iovlen: 1,
        control: control.0.as_mut_ptr().cast(),
        controllen: layout::len(room.min(CONTROL)),
        flags: 0,
    };
    // SAFETY: `recvmsg` writes at most `data`'s and the control buffer's
    // lengths into them, and the lengths and flags into the header, all
    // live and writable for the call.
    let n = unsafe { recvmsg(stream.as_raw_fd(), &raw mut header, layout::RECEIVE_FLAGS) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let got = layout::back(header.controllen).min(control.0.len());
    let mut fd = None;
    // Every descriptor that arrived is taken, so none leaks, those of a
    // message that was cut included; the first is kept.
    for raw in rights(&control.0[..got]) {
        // SAFETY: the kernel put `raw` in this process for this message,
        // once, and nothing else holds it.
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        if fd.is_none() {
            fd = Some(owned);
        }
    }
    if header.flags & layout::TRUNCATED != 0 {
        return Err(io::Error::other("the descriptor's message was cut"));
    }
    let fd = fd.ok_or_else(|| io::Error::other("no descriptor arrived"))?;
    // Apple's systems take no `MSG_CMSG_CLOEXEC`, nor `SOCK_CLOEXEC` for
    // the socket it came on: a program another thread of the process
    // starts between the receipt and this inherits the descriptor, and
    // nothing the system offers closes that moment.
    #[cfg(target_vendor = "apple")]
    super::apple::cloexec(&fd)?;
    data.truncate(usize::try_from(n).unwrap_or(0));
    Ok((fd, data))
}

/// Returns the descriptors that `control`, a received message's control
/// buffer as far as the kernel filled it, names in each of its control
/// messages that is `SCM_RIGHTS`: each held to the message's own length,
/// since what follows it is not the message's, and to the buffer, which
/// the length of a message that was cut runs past.
fn rights(control: &[u8]) -> Vec<RawFd> {
    /// How a control message's length is rounded to where the next starts.
    const ALIGN: usize = if cfg!(target_vendor = "apple") { 4 } else { 8 };
    let word = |msg: &[u8], at: usize| -> Option<i32> {
        let b = msg.get(at..at.checked_add(4)?)?;
        Some(i32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
    };
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(msg) = control.get(at..).filter(|m| m.len() >= layout::DATA) {
        let len = layout::read_len(msg);
        // A length shorter than its header is no message, and ends the walk.
        if len < layout::DATA {
            break;
        }
        if word(msg, layout::LEVEL) == Some(layout::SOL_SOCKET)
            && word(msg, layout::LEVEL + 4) == Some(SCM_RIGHTS)
        {
            let end = len.min(msg.len());
            out.extend(
                (layout::DATA..end)
                    .step_by(4)
                    .filter(|at| at + 4 <= end)
                    .filter_map(|at| word(msg, at))
                    .filter(|raw| *raw >= 0),
            );
        }
        let Some(next) = len.checked_add(ALIGN - 1).map(|l| l & !(ALIGN - 1)) else {
            break;
        };
        at = match at.checked_add(next) {
            Some(n) => n,
            None => break,
        };
    }
    out
}

unsafe extern "C" {
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, length: u32)
    -> c_int;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const BUFFERS: (c_int, c_int, c_int) = (1, 7, 8);
#[cfg(target_vendor = "apple")]
const BUFFERS: (c_int, c_int, c_int) = (0xffff, 0x1001, 0x1002);
/// The size of each buffer of a relay's socket: room for a frame of the
/// largest MTU many times over, where macOS would otherwise refuse a
/// datagram longer than 2 KiB.
const RELAY_BUFFER: c_int = 1 << 20;

/// Gives a relay's socket buffers that take the largest frame.
pub(crate) fn grow(socket: &std::os::unix::net::UnixDatagram) -> io::Result<()> {
    set_buffers(socket, RELAY_BUFFER)
}

/// Asks for buffers of `size` bytes for `socket`, of which the system may
/// give less without saying so.
pub(crate) fn set_buffers(
    socket: &std::os::unix::net::UnixDatagram,
    size: c_int,
) -> io::Result<()> {
    let (level, send, receive) = BUFFERS;
    for name in [send, receive] {
        // SAFETY: reads one `int`, `size`, at the pointer, live for the
        // call.
        let r = unsafe { setsockopt(socket.as_raw_fd(), level, name, (&raw const size).cast(), 4) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The start of `struct passwd`, the same on Linux, Android and Apple's
/// systems with 64-bit pointers: the name, the password and the user id.
/// The rest differs by system, and is room enough for the longest, which
/// is Apple's.
#[repr(C)]
struct Passwd {
    name: *mut c_char,
    password: *mut c_char,
    uid: u32,
    gid: u32,
    rest: [usize; 8],
}

/// The room for an account's strings to start with, and the most given.
const ENTRY: usize = 1024;
const MAX_ENTRY: usize = 64 << 10;

/// `ERANGE`: the strings of the account need more room.
const ERANGE: c_int = 34;
/// `ENOENT` and `ESRCH`, which some systems answer for no such account.
const ENOENT: c_int = 2;
const ESRCH: c_int = 3;

/// Returns the user id of the account `name`, or the id itself where
/// `name` is one, as an Android app's processes name their account.
pub(crate) fn uid_of(name: &str) -> io::Result<u32> {
    if let Ok(uid) = name.parse::<u32>() {
        return Ok(uid);
    }
    let c = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "an account's name"))?;
    let none = || io::Error::new(io::ErrorKind::NotFound, format!("no account {name}"));
    let mut room = ENTRY;
    loop {
        let mut entry = Passwd {
            name: std::ptr::null_mut(),
            password: std::ptr::null_mut(),
            uid: 0,
            gid: 0,
            rest: [0; 8],
        };
        let mut strings = vec![0u8; room];
        let mut found: *mut Passwd = std::ptr::null_mut();
        // SAFETY: `getpwnam_r` reads a name ended with zero and writes the
        // account into `entry`, its strings into the `room` bytes of
        // `strings`, and into `found` a pointer to `entry` or null; all of
        // them are this call's own and live for it, so no other thread's
        // lookup writes them. `entry` is at least as long as the system's
        // `struct passwd`.
        let r = unsafe {
            getpwnam_r(
                c.as_ptr(),
                &raw mut entry,
                strings.as_mut_ptr().cast(),
                room,
                &raw mut found,
            )
        };
        match r {
            0 if found.is_null() => return Err(none()),
            0 => return Ok(entry.uid),
            ERANGE if room < MAX_ENTRY => room *= 2,
            ENOENT | ESRCH => return Err(none()),
            e => return Err(io::Error::from_raw_os_error(e)),
        }
    }
}

/// Returns this process's effective user id.
pub(crate) fn euid() -> u32 {
    // SAFETY: `geteuid` takes nothing, cannot fail, and returns the id.
    unsafe { geteuid() }
}

/// Returns the user id in `cred`, a `struct ucred` of which the kernel
/// wrote `len` bytes: a shorter one holds no user id, and the zero in its
/// place would read as root's.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn ucred_uid(cred: &[u32; 3], len: u32) -> io::Result<u32> {
    if len != 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the system gave {len} bytes of the peer's credentials, not 12"),
        ));
    }
    Ok(cred[1])
}

/// Returns the user id of the process at the other end of `stream`.
pub(crate) fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // `struct ucred`: the pid, the uid and the gid.
        let mut cred = [0u32; 3];
        let mut len: u32 = 12;
        // SAFETY: `SO_PEERCRED` (17) at `SOL_SOCKET` (1) writes one `struct
        // ucred`, twelve bytes, into `cred`, live and writable for the
        // call.
        let r = unsafe {
            getsockopt(
                stream.as_raw_fd(),
                1,
                17,
                cred.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        ucred_uid(&cred, len)
    }
    #[cfg(target_vendor = "apple")]
    {
        let (mut uid, mut gid) = (0u32, 0u32);
        // SAFETY: `getpeereid` writes the peer's uid and gid into the two
        // places, live for the call.
        if unsafe { getpeereid(stream.as_raw_fd(), &raw mut uid, &raw mut gid) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn a_control_message_is_read_as_untrusted() {
        let mut control = vec![0u8; layout::SPACE + 8];
        layout::write_len(&mut control, layout::DATA + 8);
        control[layout::LEVEL..layout::LEVEL + 4]
            .copy_from_slice(&layout::SOL_SOCKET.to_ne_bytes());
        control[layout::LEVEL + 4..layout::LEVEL + 8].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
        control[layout::DATA..layout::DATA + 4].copy_from_slice(&7i32.to_ne_bytes());
        control[layout::DATA + 4..layout::DATA + 8].copy_from_slice(&9i32.to_ne_bytes());
        assert_eq!(rights(&control), [7, 9]);
        // Cut: the descriptors within what is there, and no more, as of a
        // message the kernel cut to its buffer.
        assert_eq!(rights(&control[..layout::DATA + 4]), [7]);
        assert_eq!(rights(&control[..layout::DATA + 6]), [7]);
        for n in 0..control.len() {
            assert!(rights(&control[..n]).len() <= 2);
        }
        // Another level or kind names no descriptor.
        let mut other = control.clone();
        other[layout::LEVEL + 4] ^= 0xff;
        assert_eq!(rights(&other), []);
        // A length past the buffer is held to it, and one under the data
        // names none.
        let mut long = control.clone();
        layout::write_len(&mut long, 4096);
        assert_eq!(rights(&long).len(), (long.len() - layout::DATA) / 4);
        let mut short = control.clone();
        layout::write_len(&mut short, 3);
        assert_eq!(rights(&short), []);
        // Descriptors behind a control message of another kind are taken
        // too, so that none of them stays open unknown.
        let mut two = vec![0u8; layout::SPACE];
        layout::write_len(&mut two, layout::DATA + 4);
        two[layout::LEVEL..layout::LEVEL + 4].copy_from_slice(&layout::SOL_SOCKET.to_ne_bytes());
        two[layout::LEVEL + 4..layout::LEVEL + 8].copy_from_slice(&2i32.to_ne_bytes());
        two.extend_from_slice(&control);
        assert_eq!(rights(&two), [7, 9]);
        let mut rng = crate::fuzz::Rng::new(0x66);
        for _ in 0..crate::fuzz::rounds() {
            let cut = crate::fuzz::mutate(&mut rng, &two);
            assert!(rights(&cut).len() <= cut.len() / 4);
        }
    }

    #[test]
    fn a_descriptor_crosses_a_socket_pair() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut x, y) = UnixStream::pair().unwrap();
        send(&a, y.as_raw_fd(), b"one").unwrap();
        let (fd, message) = receive(&b).unwrap();
        assert_eq!(message, b"one");
        // The descriptor that arrived is the other end of `x`.
        let mut got = UnixStream::from(fd);
        x.write_all(b"ping").unwrap();
        let mut buf = [0; 4];
        got.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        assert_eq!(peer_uid(&a).unwrap(), peer_uid(&b).unwrap());
        assert!(send(&a, y.as_raw_fd(), &[]).is_err());
    }

    /// Sends `count` copies of `fd` over `stream` in one message.
    fn send_many(stream: &UnixStream, fd: RawFd, count: usize, message: &[u8]) {
        let mut data = message.to_vec();
        let mut iov = IoVec {
            base: data.as_mut_ptr().cast(),
            len: data.len(),
        };
        let mut control = Control([0; CONTROL]);
        let len = layout::DATA + 4 * count;
        layout::write_len(&mut control.0, len);
        control.0[layout::LEVEL..layout::LEVEL + 4]
            .copy_from_slice(&layout::SOL_SOCKET.to_ne_bytes());
        control.0[layout::LEVEL + 4..layout::LEVEL + 8].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
        for at in (layout::DATA..len).step_by(4) {
            control.0[at..at + 4].copy_from_slice(&fd.to_ne_bytes());
        }
        let header = MsgHdr {
            name: std::ptr::null_mut(),
            namelen: 0,
            iov: &raw mut iov,
            iovlen: 1,
            // Apple's systems refuse a buffer with no room for a message.
            control: if count == 0 {
                std::ptr::null_mut()
            } else {
                control.0.as_mut_ptr().cast()
            },
            controllen: layout::len(if count == 0 { 0 } else { len }),
            flags: 0,
        };
        // SAFETY: `sendmsg` reads the header, the one `iovec` it points at,
        // `data`'s bytes and the control message's, all live for the call;
        // the control message names one open descriptor, `count` times.
        let n = unsafe { sendmsg(stream.as_raw_fd(), &raw const header, NO_SIGNAL) };
        assert!(n >= 0, "{}", io::Error::last_os_error());
    }

    #[test]
    fn cut_control_data_is_refused_and_leaves_no_descriptor_open() {
        let mut rng = crate::fuzz::Rng::new(0x67);
        for _ in 0..crate::fuzz::rounds() {
            let (a, b) = UnixStream::pair().unwrap();
            let (mut x, y) = UnixStream::pair().unwrap();
            x.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let count = rng.below(6);
            let message = vec![7; 1 + rng.below(2 * MAX_MESSAGE)];
            send_many(&a, y.as_raw_fd(), count, &message);
            drop(y);
            // Apple's systems leave a descriptor they cut away open, which
            // is why `receive` has room for all of them: there, no more of
            // the buffer is taken away than leaves that room.
            let whole = layout::DATA + 4 * count;
            let least = if cfg!(target_vendor = "apple") {
                whole
            } else {
                0
            };
            let room = least + rng.below(48);
            let got = receive_within(&b, room);
            if count == 0 || room < whole {
                assert!(got.is_err(), "{count} in {room}");
            } else {
                let (_, data) = got.as_ref().unwrap();
                assert_eq!(data[..], message[..message.len().min(MAX_MESSAGE)]);
            }
            // With what arrived closed, the other end finds the last copy
            // of its peer gone, once a program that another test starts
            // meanwhile lets go of what it inherited.
            drop(got);
            assert_eq!(x.read(&mut [0; 1]).unwrap(), 0, "{count} in {room}");
        }
    }

    #[test]
    fn a_message_without_a_descriptor_is_refused() {
        let (mut a, b) = UnixStream::pair().unwrap();
        a.write_all(b"no descriptor").unwrap();
        assert!(receive(&b).is_err());
    }

    #[test]
    fn accounts_are_found_by_name() {
        assert_eq!(uid_of("root").unwrap(), 0);
        assert_eq!(
            uid_of("no-such-account-of-nethertun").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(uid_of("1234").unwrap(), 1234);
        assert!(uid_of("ro\0ot").is_err());
    }

    #[test]
    fn lookups_on_several_threads_keep_their_own_answers() {
        // Each thread asks for one account again and again while the
        // others ask for another: no answer is another thread's.
        let threads: Vec<_> = ["root", "nobody", "no-such-account-of-nethertun", "daemon"]
            .into_iter()
            .map(|name| {
                std::thread::spawn(move || {
                    let first = uid_of(name).ok();
                    for _ in 0..200 {
                        assert_eq!(uid_of(name).ok(), first, "{name}");
                    }
                    (name, first)
                })
            })
            .collect();
        let got: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(got[0], ("root", Some(0)));
        assert_eq!(got[2].1, None);
        if let (Some(a), Some(b)) = (got[1].1, got[3].1) {
            assert_ne!(a, b);
        }
    }

    #[test]
    fn a_short_credential_holds_no_user() {
        let cred = [77, 0, 0];
        assert_eq!(ucred_uid(&[77, 1000, 1000], 12).unwrap(), 1000);
        for len in [0, 4, 8, 11, 13, 16] {
            assert_eq!(
                ucred_uid(&cred, len).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{len}"
            );
        }
    }
}
