//! The routing socket of macOS (`route(4)`): the messages that add and
//! remove routes, the dump of the routing table through `sysctl`, and the
//! interfaces' state through `getifaddrs`.
//!
//! Every message is a `struct rt_msghdr` and the socket addresses its
//! `rtm_addrs` names, each padded to four bytes, in the machine's byte
//! order. The calls safe Rust cannot make are here, written by hand:
//! `socket`, `sysctl`, `getifaddrs` and `freeifaddrs`, and `if_nametoindex`.

#![cfg_attr(
    any(target_os = "ios", target_os = "tvos", target_os = "visionos"),
    expect(
        dead_code,
        reason = "what iOS lets no app do: make a utun, change routes"
    )
)]

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use crate::config::Prefix;

unsafe extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn sysctl(
        name: *const c_int,
        namelen: c_uint,
        old: *mut c_void,
        oldlen: *mut usize,
        new: *const c_void,
        newlen: usize,
    ) -> c_int;
    fn getifaddrs(list: *mut *mut IfAddrs) -> c_int;
    fn freeifaddrs(list: *mut IfAddrs);
    fn if_nametoindex(name: *const c_char) -> c_uint;
    fn if_indextoname(index: c_uint, name: *mut c_char) -> *mut c_char;
    fn getpid() -> c_int;
}

const PF_ROUTE: c_int = 17;
const SOCK_RAW: c_int = 3;
const CTL_NET: c_int = 4;
const NET_RT_DUMP: c_int = 1;
const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;
const AF_INET6: u8 = 30;
const RTM_VERSION: u8 = 5;
pub(crate) const RTM_ADD: u8 = 1;
pub(crate) const RTM_DELETE: u8 = 2;
pub(crate) const RTM_CHANGE: u8 = 3;
const RTA_DST: i32 = 0x1;
const RTA_GATEWAY: i32 = 0x2;
const RTA_NETMASK: i32 = 0x4;
const RTA_IFP: i32 = 0x10;
const RTA_IFA: i32 = 0x20;
const RTF_UP: i32 = 0x1;
pub(crate) const RTF_GATEWAY: i32 = 0x2;
/// `RTF_REJECT` and `RTF_BLACKHOLE`: routes that refuse or drop what they
/// match rather than forward it.
pub(crate) const RTF_REJECT: i32 = 0x8;
pub(crate) const RTF_BLACKHOLE: i32 = 0x1000;
const RTF_HOST: i32 = 0x4;
pub(crate) const RTF_STATIC: i32 = 0x800;
/// `RTF_CLONING`: the kernel makes a route of its own for each neighbour
/// the route reaches.
pub(crate) const RTF_CLONING: i32 = 0x100;
/// `RTF_LLINFO` and `RTF_WASCLONED`: routes the system makes for its
/// neighbours on a link and for each destination it sends to. A clone
/// keeps the flags of the route it came from, the crate's marks included,
/// so it is never taken for a route a program set.
const RTF_LLINFO: i32 = 0x400;
const RTF_WASCLONED: i32 = 0x2_0000;
/// The mark of the routes a description asked for: `RTF_PROTO1`, which
/// the kernel keeps. `RTF_PROTO3` it clears from a route at the first
/// lookup that finds it, as its own mark of routes it may expire.
pub(crate) const MARK_ROUTE: i32 = 0x8000;
/// The mark of the routes the crate adds to make a description hold, such
/// as the route to a point-to-point interface's network that an address
/// brings on other systems, and the host route to a gateway on the link.
pub(crate) const MARK_HELPER: i32 = 0x4000;
pub(crate) const RTF_IFSCOPE: i32 = 0x0100_0000;
/// The size of `struct rt_msghdr`, which a test checks.
const HEADER: usize = 92;
/// Where `struct rt_msghdr` holds `rtm_inits`, which says which metrics a
/// message sets, and the MTU among them, `rtm_rmx.rmx_mtu`.
const INITS: usize = 32;
const RMX_MTU: usize = 40;
/// The bit of `rtm_inits` for the MTU.
const RTV_MTU: u32 = 0x1;
/// The most bytes a dump of the routing table may take.
const MAX_DUMP: usize = 16 << 20;
/// The most messages looked through for the kernel's answer.
const MAX_ANSWERS: usize = 1024;
const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_POINTOPOINT: u32 = 0x10;
/// The most interfaces read.
pub(crate) const MAX_LINKS: usize = 4096;

/// `struct ifaddrs`.
#[repr(C)]
struct IfAddrs {
    next: *mut IfAddrs,
    name: *const c_char,
    flags: c_uint,
    addr: *const u8,
    netmask: *const u8,
    dstaddr: *const u8,
    data: *const u8,
}

/// Returns `n` padded to four bytes, as the kernel pads socket addresses;
/// an address of length 0 takes four.
fn round(n: usize) -> usize {
    if n == 0 { 4 } else { (n + 3) & !3 }
}

/// Returns the socket address of an IP address.
fn sockaddr(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(a) => {
            let mut s = vec![16, AF_INET, 0, 0];
            s.extend_from_slice(&a.octets());
            s.extend_from_slice(&[0; 8]);
            s
        }
        IpAddr::V6(a) => {
            let mut s = vec![28, AF_INET6, 0, 0, 0, 0, 0, 0];
            s.extend_from_slice(&a.octets());
            s.extend_from_slice(&[0; 4]);
            s
        }
    }
}

/// Returns the socket address of a link: interface `index`.
fn link(index: u16) -> Vec<u8> {
    let mut s = vec![20, AF_LINK];
    s.extend_from_slice(&index.to_ne_bytes());
    s.extend_from_slice(&[0; 16]);
    s
}

/// Returns the netmask of a prefix of `len` bits of the version of
/// `like`.
fn mask(like: IpAddr, len: u8) -> IpAddr {
    match like {
        IpAddr::V4(_) => {
            let m = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(m))
        }
        IpAddr::V6(_) => {
            let m = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(m))
        }
    }
}

/// How a route reaches its destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Via {
    /// On the link of interface `index`.
    Link(u16),
    /// Through `gateway`, on interface `index`.
    Gateway(IpAddr, u16),
}

/// Returns the message `kind` for a route to `dst` by `via`, with the extra
/// flags `flags`, numbered `seq`.
pub(crate) fn route_message(kind: u8, dst: Prefix, via: Via, flags: i32, seq: i32) -> Vec<u8> {
    let net = dst.network();
    let host = net.prefix_len() == if net.address().is_ipv4() { 32 } else { 128 };
    let mut addrs = RTA_DST;
    let mut body = Vec::new();
    let mut push = |s: Vec<u8>| {
        let n = round(s.len());
        body.extend_from_slice(&s);
        body.resize(body.len() + n - s.len(), 0);
    };
    push(sockaddr(net.address()));
    let mut flags = flags | RTF_UP | RTF_STATIC;
    match via {
        Via::Link(index) => {
            addrs |= RTA_GATEWAY;
            push(link(index));
        }
        Via::Gateway(gateway, index) => {
            addrs |= RTA_GATEWAY;
            flags |= RTF_GATEWAY;
            let mut s = sockaddr(gateway);
            // A link-local gateway carries its interface in its address's
            // second word, as the routing socket takes it.
            if let IpAddr::V6(g) = gateway
                && g.segments()[0] & 0xffc0 == 0xfe80
            {
                s[10..12].copy_from_slice(&index.to_be_bytes());
            }
            push(s);
        }
    }
    if host {
        flags |= RTF_HOST;
    } else {
        addrs |= RTA_NETMASK;
        push(sockaddr(mask(net.address(), net.prefix_len())));
    }
    if let Via::Gateway(_, index) = via {
        addrs |= RTA_IFP;
        push(link(index));
    }
    let len = u16::try_from(HEADER + body.len()).unwrap_or(u16::MAX);
    let mut m = Vec::with_capacity(HEADER + body.len());
    m.extend_from_slice(&len.to_ne_bytes());
    m.push(RTM_VERSION);
    m.push(kind);
    let index = match via {
        Via::Link(i) | Via::Gateway(_, i) => i,
    };
    m.extend_from_slice(&index.to_ne_bytes());
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&addrs.to_ne_bytes());
    // The kernel fills in the sender's process.
    m.extend_from_slice(&0i32.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.resize(HEADER, 0);
    m.extend_from_slice(&body);
    m
}

/// Names `address`, one of the interface's, as the source of what takes the
/// route a message of [`route_message`] adds.
pub(crate) fn set_source(message: &mut Vec<u8>, address: IpAddr) {
    let Some(addrs) = i32_at(message, 12).filter(|a| a & RTA_IFA == 0) else {
        return;
    };
    // The last of the addresses, as their order is that of their bits.
    let s = sockaddr(address);
    let end = message.len() + round(s.len());
    let Ok(len) = u16::try_from(end) else {
        return;
    };
    message.extend_from_slice(&s);
    message.resize(end, 0);
    message[..2].copy_from_slice(&len.to_ne_bytes());
    message[12..16].copy_from_slice(&(addrs | RTA_IFA).to_ne_bytes());
}

/// Sets the MTU of the route a message of [`route_message`] adds or
/// changes.
pub(crate) fn set_mtu(message: &mut [u8], mtu: u32) {
    if message.len() >= HEADER {
        message[INITS..INITS + 4].copy_from_slice(&RTV_MTU.to_ne_bytes());
        message[RMX_MTU..RMX_MTU + 4].copy_from_slice(&mtu.to_ne_bytes());
    }
}

/// A route of the routing table: the parts the crate reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) prefix: Prefix,
    pub(crate) index: u16,
    pub(crate) flags: i32,
    pub(crate) gateway: Option<IpAddr>,
    /// The route's MTU: macOS gives every route one, its interface's where
    /// none was set.
    pub(crate) mtu: Option<u32>,
    /// The process whose message it is, or 0 for the kernel's own, as the
    /// routing socket tells of a change.
    pub(crate) pid: i32,
}

impl Entry {
    /// Returns whether the system made the route itself, as a clone or a
    /// neighbour's.
    pub(crate) fn made_by_the_system(&self) -> bool {
        self.flags & (RTF_WASCLONED | RTF_LLINFO) != 0
    }
}

/// Returns this process's id, by which the routing socket tells its own
/// messages from others'.
pub(crate) fn own_pid() -> i32 {
    // SAFETY: `getpid` takes nothing and returns the process's id.
    unsafe { getpid() }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn i32_at(b: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Reads an IP address from a socket address, where it is one whole: an
/// address its length cuts short is none.
fn ip_of(s: &[u8]) -> Option<IpAddr> {
    match *s.get(1)? {
        AF_INET => {
            let a: [u8; 4] = s.get(4..8)?.try_into().ok()?;
            Some(IpAddr::from(a))
        }
        AF_INET6 => {
            let mut a: [u8; 16] = s.get(8..24)?.try_into().ok()?;
            // A link-local address carries its interface in its second word,
            // which is no part of the address.
            if a[0] == 0xfe && a[1] & 0xc0 == 0x80 {
                a[2] = 0;
                a[3] = 0;
            }
            Some(IpAddr::from(a))
        }
        _ => None,
    }
}

/// Returns whether a socket address names an IP family, whole or not.
fn is_ip(s: &[u8]) -> bool {
    matches!(s.get(1), Some(&(AF_INET | AF_INET6)))
}

/// Returns the length of a netmask held as an address: its leading ones.
/// The kernel trims a netmask's trailing zeros, so a short one is padded.
fn mask_len(s: &[u8], v6: bool) -> u8 {
    let (start, width) = if v6 { (8, 16) } else { (4, 4) };
    let mut ones = 0u32;
    for i in 0..width {
        let b = s.get(start + i).copied().unwrap_or(0);
        ones += b.leading_ones();
        if b != 0xff {
            break;
        }
    }
    u8::try_from(ones).unwrap_or(0)
}

/// A message that cannot be read as the kernel writes one: cut short, of
/// another version, or with an IP address its length cuts.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Malformed;

/// Reads one message of a dump or of the socket: the route it holds,
/// `None` for a route whose destination is of no IP family, which the crate
/// has no part in, or [`Malformed`] for a message that does not hold as the
/// kernel writes one, which a dump must not leave out quietly.
pub(crate) fn route_of(m: &[u8]) -> Result<Option<Entry>, Malformed> {
    if m.len() < HEADER || m[2] != RTM_VERSION {
        return Err(Malformed);
    }
    let index = u16_at(m, 4).ok_or(Malformed)?;
    let flags = i32_at(m, 8).ok_or(Malformed)?;
    let addrs = i32_at(m, 12).ok_or(Malformed)?;
    let mtu = i32_at(m, RMX_MTU)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|v| *v > 0);
    let mut at = HEADER;
    let mut dst = None;
    let mut other = false;
    let mut gateway = None;
    let mut netmask: Option<&[u8]> = None;
    for bit in 0..8 {
        if addrs & (1 << bit) == 0 {
            continue;
        }
        // A socket address that runs past the message is a malformed
        // message, not one to read in part.
        let len = usize::from(*m.get(at).ok_or(Malformed)?);
        let s = m
            .get(at..at.checked_add(len).ok_or(Malformed)?)
            .ok_or(Malformed)?;
        match 1 << bit {
            // A destination of an IP family must be whole; one of another
            // family is no route of the crate's.
            RTA_DST if is_ip(s) => dst = Some(ip_of(s).ok_or(Malformed)?),
            // One too short to say its family is no other family's.
            RTA_DST if s.len() < 2 => return Err(Malformed),
            RTA_DST => other = true,
            // A gateway of a link is no address; one of an IP family must
            // be whole.
            RTA_GATEWAY if is_ip(s) => gateway = Some(ip_of(s).ok_or(Malformed)?),
            RTA_NETMASK => netmask = Some(s),
            _ => {}
        }
        at += round(len);
    }
    let Some(dst) = dst else {
        // A message without a destination is no route; one of a route must
        // name it.
        return if other { Ok(None) } else { Err(Malformed) };
    };
    // A route without a netmask is a host route, as in BSD's routing: the
    // default route carries an empty one.
    let host = if dst.is_ipv4() { 32 } else { 128 };
    let len = if flags & RTF_HOST != 0 {
        host
    } else {
        netmask.map_or(host, |n| mask_len(n, dst.is_ipv6()))
    };
    Ok(Some(Entry {
        prefix: Prefix::new(dst, len).map_err(|_| Malformed)?.network(),
        index,
        flags,
        gateway,
        mtu,
        pid: i32_at(m, 16).unwrap_or(0),
    }))
}

/// Splits a dump into its messages, where every byte of it is one of
/// them: a dump cut short or with a length that does not hold is no table
/// to act on.
fn split_whole(buf: &[u8]) -> Option<Vec<&[u8]>> {
    let parts = split(buf);
    let taken: usize = parts.iter().map(|p| p.len()).sum();
    (taken == buf.len()).then_some(parts)
}

/// Returns the routes of a dump's messages: a message that does not hold
/// fails the whole dump, since a table with a route left out would read as
/// one without it.
fn table_of(parts: &[&[u8]]) -> io::Result<Vec<Entry>> {
    let mut table = Vec::with_capacity(parts.len());
    for m in parts {
        match route_of(m) {
            Ok(Some(e)) => table.push(e),
            Ok(None) => {}
            Err(Malformed) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the routing table's dump holds a malformed route",
                ));
            }
        }
    }
    Ok(table)
}

/// Splits what the socket gave into its messages.
pub(crate) fn split(buf: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(len) = u16_at(buf, at) {
        let len = usize::from(len);
        if len < 4 || at + len > buf.len() {
            break;
        }
        out.push(&buf[at..at + len]);
        at += len;
    }
    out
}

/// Opens a routing socket, which reaches the kernel alone.
pub(crate) fn open() -> io::Result<File> {
    // SAFETY: `socket` takes three integers and returns a new descriptor or
    // -1; it reads and writes no memory of ours.
    let fd = unsafe { socket(PF_ROUTE, SOCK_RAW, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a descriptor the kernel has just opened for us, that
    // nothing else holds, so the `OwnedFd` is its one owner.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    super::cloexec(&owned)?;
    Ok(File::from(owned))
}

/// Sends a route message, and returns the route the kernel removed for a
/// deletion, where its answer says. The kernel makes the change within the
/// write, which fails with its error where it refuses it: once the write
/// succeeds the change is made, whatever becomes of the answer, which the
/// kernel puts on the socket before the write returns.
pub(crate) fn send(message: &[u8]) -> io::Result<Option<Entry>> {
    let mut socket = open()?;
    socket.write_all(message)?;
    if message.get(3) != Some(&RTM_DELETE) {
        return Ok(None);
    }
    Ok(answer(&mut socket, i32_at(message, 20)))
}

/// Returns the route that the kernel's answer to this process's message
/// numbered `seq` names, among the messages `socket` holds now, those of
/// every process.
fn answer(socket: &mut File, seq: Option<i32>) -> Option<Entry> {
    // SAFETY: `getpid` takes nothing and returns the process's id.
    let pid = unsafe { getpid() };
    let mut buf = vec![0u8; 2048];
    for _ in 0..MAX_ANSWERS {
        if !crate::sys::wait::readable(socket.as_raw_fd(), Duration::ZERO).ok()? {
            return None;
        }
        let n = match socket.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        let m = &buf[..n];
        // The answer is a whole message, from this process, to this one.
        let whole = m.len() >= HEADER && usize::from(u16_at(m, 0).unwrap_or(0)) == m.len();
        if whole && i32_at(m, 16) == Some(pid) && i32_at(m, 20) == seq {
            return route_of(m).ok().flatten();
        }
    }
    None
}

/// Returns every route of the routing table.
pub(crate) fn dump() -> io::Result<Vec<Entry>> {
    let mib = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_DUMP, 0];
    let count = c_uint::try_from(mib.len()).unwrap_or(6);
    for _ in 0..3 {
        let mut len = 0usize;
        // SAFETY: with a null buffer, `sysctl` writes the size the dump needs
        // into `len`, a live `usize`; `mib` is read for `count` integers.
        let r = unsafe {
            sysctl(
                mib.as_ptr(),
                count,
                std::ptr::null_mut(),
                &raw mut len,
                std::ptr::null(),
                0,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        // Room for routes added between the two calls.
        let size = len.saturating_add(len / 4).saturating_add(4096);
        if size > MAX_DUMP {
            return Err(io::Error::other(format!(
                "the routing table is larger than {MAX_DUMP} bytes"
            )));
        }
        let mut buf = vec![0u8; size];
        let mut got = size;
        // SAFETY: `sysctl` writes at most `got` bytes into `buf`, which has
        // that many, and the length it wrote back into `got`.
        let r = unsafe {
            sysctl(
                mib.as_ptr(),
                count,
                buf.as_mut_ptr().cast(),
                &raw mut got,
                std::ptr::null(),
                0,
            )
        };
        if r < 0 {
            // ENOMEM: the table grew past the room; ask again.
            if io::Error::last_os_error().raw_os_error() == Some(12) {
                continue;
            }
            return Err(io::Error::last_os_error());
        }
        buf.truncate(got.min(size));
        let parts = split_whole(&buf).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "the routing table's dump is malformed",
            )
        })?;
        return table_of(&parts);
    }
    Err(io::Error::other(
        "the routing table kept growing during its dump",
    ))
}

/// What `getifaddrs` says of one interface.
#[derive(Debug, Default)]
pub(crate) struct Link {
    pub(crate) up: bool,
    pub(crate) mtu: u32,
    pub(crate) mac: Option<[u8; 6]>,
    pub(crate) addresses: Vec<Prefix>,
}

/// Reads the state, MTU, MAC and addresses of the interface `name`.
pub(crate) fn link_state(name: &str) -> io::Result<Link> {
    let mut list: *mut IfAddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` writes the head of a list it allocates into
    // `list`, a live pointer; the list is freed below, once.
    if unsafe { getifaddrs(&raw mut list) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Link::default();
    let mut found = false;
    let mut node = list;
    // A bound on the walk, against a list that does not end.
    let mut left = 100_000;
    while !node.is_null() && left > 0 {
        left -= 1;
        // SAFETY: `node` is an entry of the list `getifaddrs` gave, alive
        // until `freeifaddrs`, and of the system's layout.
        let entry = unsafe { &*node };
        node = entry.next;
        if entry.name.is_null() {
            continue;
        }
        // SAFETY: `name` points at the entry's name, a string the system
        // ends with zero, alive with the list.
        let this = unsafe { CStr::from_ptr(entry.name) };
        if this.to_bytes() != name.as_bytes() || entry.addr.is_null() {
            continue;
        }
        found = true;
        out.up = entry.flags & IFF_UP != 0;
        // SAFETY: a socket address starts with its length and family, two
        // bytes, which the system fills in for every address of the list.
        let head = unsafe { std::slice::from_raw_parts(entry.addr, 2) };
        let addr_len = usize::from(head[0]);
        // One whose length does not cover its own length and family is no
        // address to read.
        if addr_len < 2 {
            continue;
        }
        // SAFETY: the address is `addr_len` bytes long, as its first byte
        // says, at least the two read above.
        let addr = unsafe { std::slice::from_raw_parts(entry.addr, addr_len) };
        match addr[1] {
            AF_LINK => {
                if !entry.data.is_null() {
                    // SAFETY: the data of a link's entry is its `struct
                    // if_data`, whose MTU is the four bytes at offset 8.
                    let data = unsafe { std::slice::from_raw_parts(entry.data, 12) };
                    out.mtu = u32::from_ne_bytes([data[8], data[9], data[10], data[11]]);
                }
                // `struct sockaddr_dl`: the name's and the address's lengths
                // at 5 and 6, and the name then the address from 8.
                let (Some(&nlen), Some(&alen)) = (addr.get(5), addr.get(6)) else {
                    continue;
                };
                let (nlen, alen) = (usize::from(nlen), usize::from(alen));
                if alen == 6
                    && let Some(m) = addr.get(8 + nlen..8 + nlen + 6)
                {
                    out.mac = m.try_into().ok();
                }
            }
            AF_INET | AF_INET6 => {
                let Some(ip) = ip_of(addr) else { continue };
                let len = if entry.netmask.is_null() {
                    if ip.is_ipv4() { 32 } else { 128 }
                } else {
                    // SAFETY: as for the address, the netmask's length is
                    // its first byte.
                    let n = usize::from(unsafe { *entry.netmask });
                    // A netmask with no bytes past its header is one of no
                    // bits.
                    let m = if n < 2 {
                        &[][..]
                    } else {
                        // SAFETY: the netmask is `n` bytes long, as its
                        // first byte says.
                        unsafe { std::slice::from_raw_parts(entry.netmask, n) }
                    };
                    mask_len(m, ip.is_ipv6())
                };
                // A link-local address carries its interface in its second
                // pair of bytes, which the kernel keeps there.
                let ip = match ip {
                    IpAddr::V6(a) if a.is_unicast_link_local() => {
                        let mut o = a.octets();
                        o[2] = 0;
                        o[3] = 0;
                        IpAddr::from(o)
                    }
                    other => other,
                };
                if let Ok(p) = Prefix::new(ip, len) {
                    out.addresses.push(p);
                }
            }
            _ => {}
        }
    }
    // SAFETY: `list` is the list `getifaddrs` gave, freed once, after its
    // last use.
    unsafe { freeifaddrs(list) };
    if !found {
        return Err(io::Error::from_raw_os_error(6));
    }
    Ok(out)
}

/// Returns the system's interfaces, from the link entries of
/// `getifaddrs`.
pub(crate) fn system_interfaces() -> io::Result<Vec<crate::system::SystemInterface>> {
    use crate::system::{InterfaceKind, SystemInterface};
    let mut list: *mut IfAddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` writes the head of a list it allocates into
    // `list`, a live pointer; the list is freed below, once.
    if unsafe { getifaddrs(&raw mut list) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out: Vec<SystemInterface> = Vec::new();
    let mut node = list;
    // A bound on the walk, against a list that does not end.
    let mut left = 100_000;
    while !node.is_null() && left > 0 && out.len() < MAX_LINKS {
        left -= 1;
        // SAFETY: `node` is an entry of the list `getifaddrs` gave, alive
        // until `freeifaddrs`, and of the system's layout.
        let entry = unsafe { &*node };
        node = entry.next;
        if entry.name.is_null() || entry.addr.is_null() {
            continue;
        }
        // SAFETY: a socket address starts with its length and family, two
        // bytes, which the system fills in for every address of the list.
        let head = unsafe { std::slice::from_raw_parts(entry.addr, 2) };
        if head[1] != AF_LINK {
            continue;
        }
        let len = usize::from(head[0]);
        // A `struct sockaddr_dl` shorter than its 8 bytes of header is none.
        if len < 8 {
            continue;
        }
        // SAFETY: the address is `len` bytes long, as its first byte says.
        let addr = unsafe { std::slice::from_raw_parts(entry.addr, len) };
        // SAFETY: `name` points at the entry's name, a string the system
        // ends with zero, alive with the list.
        let name = unsafe { CStr::from_ptr(entry.name) }
            .to_string_lossy()
            .into_owned();
        if name.is_empty() || name.len() > 64 {
            continue;
        }
        // `struct sockaddr_dl`: the index at 2, then the lengths of the
        // name and of the address at 5 and 6, the name then the address
        // from 8.
        let index = u32::from(u16::from_ne_bytes([addr[2], addr[3]]));
        let (nlen, alen) = (usize::from(addr[5]), usize::from(addr[6]));
        let mac = if alen == 6 {
            addr.get(8 + nlen..8 + nlen + 6)
                .and_then(|m| <[u8; 6]>::try_from(m).ok())
        } else {
            None
        };
        let mtu = if entry.data.is_null() {
            0
        } else {
            // SAFETY: the data of a link's entry is its `struct if_data`,
            // whose MTU is the four bytes at offset 8.
            let data = unsafe { std::slice::from_raw_parts(entry.data, 12) };
            u32::from_ne_bytes([data[8], data[9], data[10], data[11]])
        };
        out.push(SystemInterface {
            name,
            index,
            mtu,
            up: entry.flags & IFF_UP != 0,
            kind: if entry.flags & IFF_LOOPBACK != 0 {
                InterfaceKind::Loopback
            } else if entry.flags & IFF_POINTOPOINT != 0 {
                InterfaceKind::PointToPoint
            } else if mac.is_some() {
                InterfaceKind::Ethernet
            } else {
                InterfaceKind::Other
            },
            mac,
        });
    }
    // SAFETY: `list` is the list `getifaddrs` gave, freed once, after its
    // last use.
    unsafe { freeifaddrs(list) };
    Ok(out)
}

/// Returns the names of the system's interfaces, each once.
pub(crate) fn interfaces() -> io::Result<Vec<String>> {
    let mut list: *mut IfAddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` writes the head of a list it allocates into
    // `list`, a live pointer; the list is freed below, once.
    if unsafe { getifaddrs(&raw mut list) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out: Vec<String> = Vec::new();
    let mut node = list;
    let mut left = 100_000;
    while !node.is_null() && left > 0 {
        left -= 1;
        // SAFETY: `node` is an entry of the list `getifaddrs` gave, alive
        // until `freeifaddrs`, and of the system's layout.
        let entry = unsafe { &*node };
        node = entry.next;
        if entry.name.is_null() {
            continue;
        }
        // SAFETY: `name` points at the entry's name, a string the system
        // ends with zero, alive with the list.
        let name = unsafe { CStr::from_ptr(entry.name) }
            .to_string_lossy()
            .into_owned();
        if !out.contains(&name) {
            out.push(name);
        }
    }
    // SAFETY: `list` is the list `getifaddrs` gave, freed once.
    unsafe { freeifaddrs(list) };
    Ok(out)
}

/// Returns the index of the interface `name`, or `None` where the system
/// has none of that name or does not say.
pub(crate) fn index_of(name: &str) -> Option<u32> {
    lookup(name).ok().flatten()
}

/// Returns the index of the interface `name`, `None` where the system has
/// none of that name, or the error where it could not look: what the
/// crate keeps of an interface only lets go of it once it is gone.
pub(crate) fn lookup(name: &str) -> io::Result<Option<u32>> {
    let Ok(name) = CString::new(name) else {
        // No interface's name holds a zero byte.
        return Ok(None);
    };
    // SAFETY: `if_nametoindex` reads the string at the pointer up to its
    // terminating zero, which `CString` guarantees, and keeps no pointer to
    // it; `name` lives for the whole call.
    let index = unsafe { if_nametoindex(name.as_ptr()) };
    if index != 0 {
        return Ok(Some(index));
    }
    let e = io::Error::last_os_error();
    if is_gone(&e) { Ok(None) } else { Err(e) }
}

/// Returns whether `e` says that there is no such interface, rather than
/// that the system could not look: `ENXIO` or `ENODEV`, or no error at
/// all from a lookup that found nothing.
pub(crate) fn is_gone(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(0 | 6 | 19))
}

/// Returns the name of the interface whose index is `index`, where the
/// system has one.
pub(crate) fn name_of(index: u32) -> Option<String> {
    /// `IF_NAMESIZE`: the most bytes of a name, with its terminating zero.
    const NAME: usize = 16;
    let mut name = [0u8; NAME];
    // SAFETY: `if_indextoname` writes at most `IF_NAMESIZE` bytes, the
    // name and its terminating zero, at the pointer, which is `name`'s 16
    // writable bytes, live for the call; it returns null where there is
    // no such interface.
    let found = unsafe { if_indextoname(index, name.as_mut_ptr().cast()) };
    if found.is_null() {
        return None;
    }
    let end = name.iter().position(|b| *b == 0)?;
    String::from_utf8(name[..end].to_vec()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads one message, where it is a route of an IP family that holds.
    fn entry(m: &[u8]) -> Option<Entry> {
        route_of(m).ok().flatten()
    }

    fn prefix(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn the_kernels_layouts_hold() {
        assert_eq!(round(0), 4);
        assert_eq!(round(16), 16);
        assert_eq!(round(17), 20);
        assert_eq!(round(28), 28);
        assert_eq!(size_of::<IfAddrs>(), 56);
    }

    #[test]
    fn a_route_message_reads_back_as_its_route() {
        let m = route_message(RTM_ADD, prefix("10.9.3.4/16"), Via::Link(7), MARK_ROUTE, 3);
        assert_eq!(usize::from(u16_at(&m, 0).unwrap()), m.len());
        assert_eq!((m[2], m[3]), (RTM_VERSION, RTM_ADD));
        let e = entry(&m).unwrap();
        assert_eq!(e.prefix, prefix("10.9.0.0/16"));
        assert_eq!(e.index, 7);
        assert!(e.flags & MARK_ROUTE != 0 && e.flags & RTF_GATEWAY == 0);
        assert_eq!(e.mtu, None);
        let mut m = m;
        set_mtu(&mut m, 1300);
        assert_eq!(entry(&m).unwrap().mtu, Some(1300));
        let gw: IpAddr = "10.0.0.1".parse().unwrap();
        let m = route_message(
            RTM_ADD,
            prefix("fd00:1::/32"),
            Via::Gateway("fd00::1".parse().unwrap(), 9),
            0,
            4,
        );
        let e = entry(&m).unwrap();
        assert_eq!(e.prefix, prefix("fd00:1::/32"));
        assert_eq!(e.gateway, Some("fd00::1".parse().unwrap()));
        assert!(e.flags & RTF_GATEWAY != 0);
        // A host route carries no netmask.
        let m = route_message(RTM_ADD, prefix("203.0.113.7/32"), Via::Gateway(gw, 4), 0, 5);
        assert_eq!(i32_at(&m, 12).unwrap() & RTA_NETMASK, 0);
        assert_eq!(entry(&m).unwrap().prefix, prefix("203.0.113.7/32"));
        // A default route is a netmask of zero length.
        let m = route_message(RTM_ADD, prefix("0.0.0.0/0"), Via::Gateway(gw, 4), 0, 6);
        assert!(entry(&m).unwrap().prefix.is_default());
    }

    #[test]
    fn an_address_cut_short_is_no_route() {
        // A header, then a destination of an IPv4 family with no address
        // bytes, in a message whose length is right.
        let mut m = route_message(RTM_ADD, prefix("10.9.0.0/16"), Via::Link(7), 0, 1);
        m.truncate(HEADER);
        m.extend_from_slice(&[16, AF_INET]);
        let len = u16::try_from(m.len()).unwrap();
        m[..2].copy_from_slice(&len.to_ne_bytes());
        m[12..16].copy_from_slice(&RTA_DST.to_ne_bytes());
        m[8..12].copy_from_slice(&RTF_HOST.to_ne_bytes());
        assert!(entry(&m).is_none());
        // A whole destination of the same message reads.
        m.truncate(HEADER);
        m.extend_from_slice(&[16, AF_INET, 0, 0, 192, 0, 2, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
        let len = u16::try_from(m.len()).unwrap();
        m[..2].copy_from_slice(&len.to_ne_bytes());
        assert_eq!(entry(&m).unwrap().prefix, prefix("192.0.2.9/32"));
        // An IP gateway cut short makes the route unreadable.
        let gw = route_message(
            RTM_ADD,
            prefix("fd00:1::/32"),
            Via::Gateway("fd00::1".parse().unwrap(), 9),
            0,
            4,
        );
        let at = HEADER + round(usize::from(gw[HEADER]));
        let mut cut = gw[..at + 10].to_vec();
        cut[at] = 28;
        let len = u16::try_from(cut.len()).unwrap();
        cut[..2].copy_from_slice(&len.to_ne_bytes());
        assert!(entry(&cut).is_none());
    }

    #[test]
    fn a_dump_cut_short_is_refused_whole() {
        let gw: IpAddr = "10.0.0.1".parse().unwrap();
        let mut dump = route_message(RTM_ADD, prefix("10.9.0.0/16"), Via::Gateway(gw, 4), 0, 1);
        dump.extend(route_message(RTM_ADD, prefix("::/0"), Via::Link(2), 0, 2));
        assert_eq!(split_whole(&dump).map(|p| p.len()), Some(2));
        for n in 1..dump.len() {
            let whole = split_whole(&dump[..n]);
            assert!(
                whole.is_none() || n == usize::from(u16_at(&dump, 0).unwrap()),
                "{n}"
            );
        }
        assert_eq!(split_whole(&[]).map(|p| p.len()), Some(0));
    }

    #[test]
    fn a_dump_with_a_malformed_route_is_refused_whole() {
        let good = route_message(RTM_ADD, prefix("10.9.0.0/16"), Via::Link(7), 0, 1);
        // A destination of an IPv4 family with no address bytes, in a
        // message whose length is right.
        let mut cut = good.clone();
        cut.truncate(HEADER);
        cut.extend_from_slice(&[16, AF_INET]);
        let len = u16::try_from(cut.len()).unwrap();
        cut[..2].copy_from_slice(&len.to_ne_bytes());
        cut[12..16].copy_from_slice(&RTA_DST.to_ne_bytes());
        let mut dump = good.clone();
        dump.extend_from_slice(&cut);
        let parts = split_whole(&dump).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(
            table_of(&parts).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // A route of another family is left out, and the rest read.
        let mut link = good.clone();
        link.truncate(HEADER);
        link.extend_from_slice(&[20, 18, 7, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let len = u16::try_from(link.len()).unwrap();
        link[..2].copy_from_slice(&len.to_ne_bytes());
        link[12..16].copy_from_slice(&RTA_DST.to_ne_bytes());
        assert_eq!(route_of(&link), Ok(None));
        let mut dump = good.clone();
        dump.extend_from_slice(&link);
        let table = table_of(&split_whole(&dump).unwrap()).unwrap();
        assert_eq!(table.len(), 1);
        assert_eq!(table[0].prefix, prefix("10.9.0.0/16"));
        // A destination too short to say its family is malformed too, and
        // fails the dump, rather than read as another family's.
        for short in [&[0u8, 0, 0, 0][..], &[1, 0, 0, 0]] {
            let mut cut = good.clone();
            cut.truncate(HEADER);
            cut.extend_from_slice(short);
            let len = u16::try_from(cut.len()).unwrap();
            cut[..2].copy_from_slice(&len.to_ne_bytes());
            cut[12..16].copy_from_slice(&RTA_DST.to_ne_bytes());
            assert_eq!(route_of(&cut), Err(Malformed), "{short:?}");
            let mut dump = good.clone();
            dump.extend_from_slice(&cut);
            assert!(table_of(&split_whole(&dump).unwrap()).is_err());
        }
        // A message of another version, or without a destination, is
        // malformed.
        let mut old = good.clone();
        old[2] = RTM_VERSION.wrapping_add(1);
        assert_eq!(route_of(&old), Err(Malformed));
        let mut bare = good.clone();
        bare.truncate(HEADER);
        let len = u16::try_from(bare.len()).unwrap();
        bare[..2].copy_from_slice(&len.to_ne_bytes());
        bare[12..16].copy_from_slice(&0i32.to_ne_bytes());
        assert_eq!(route_of(&bare), Err(Malformed));
    }

    #[test]
    fn a_route_without_a_netmask_is_a_host_route() {
        let host: Prefix = "10.9.8.7/32".parse().unwrap();
        let mut m = route_message(RTM_ADD, host, Via::Link(7), 0, 1);
        // Without the host flag too: no netmask says the same.
        let flags = i32_at(&m, 8).unwrap() & !RTF_HOST;
        m[8..12].copy_from_slice(&flags.to_ne_bytes());
        assert_eq!(route_of(&m).unwrap().unwrap().prefix, host);
    }

    #[test]
    fn a_trimmed_netmask_is_read() {
        // The kernel writes 255.255.0.0 as four bytes of header and two of
        // mask.
        assert_eq!(mask_len(&[6, AF_INET, 0, 0, 0xff, 0xff], false), 16);
        assert_eq!(mask_len(&[5, AF_INET, 0, 0, 0xf0], false), 4);
        assert_eq!(mask_len(&[0, 0], false), 0);
    }

    #[test]
    fn mangled_messages_never_panic() {
        let gw: IpAddr = "10.0.0.1".parse().unwrap();
        let mut buf = route_message(RTM_ADD, prefix("10.9.0.0/16"), Via::Gateway(gw, 4), 0, 1);
        buf.extend(route_message(RTM_ADD, prefix("::/0"), Via::Link(2), 0, 2));
        for n in 0..buf.len() {
            for m in split(&buf[..n]) {
                let _ = entry(m);
            }
        }
        for i in 0..buf.len() {
            for x in [0x01, 0x80, 0xff] {
                let mut c = buf.clone();
                c[i] ^= x;
                for m in split(&c) {
                    let _ = entry(m);
                }
                let _ = entry(&c);
            }
        }
    }

    #[test]
    fn random_messages_never_panic() {
        use crate::fuzz::{Rng, mutate, rounds};
        let mut rng = Rng::new(0x52);
        let gw: IpAddr = "10.0.0.1".parse().unwrap();
        let mut dump = route_message(RTM_ADD, prefix("10.9.0.0/16"), Via::Gateway(gw, 4), 0, 1);
        dump.extend(route_message(RTM_ADD, prefix("::/0"), Via::Link(2), 0, 2));
        dump.extend(route_message(
            RTM_ADD,
            prefix("fd00::/8"),
            Via::Gateway("fd00::1".parse().unwrap(), 3),
            0,
            3,
        ));
        for _ in 0..rounds() {
            let m = mutate(&mut rng, &dump);
            for part in split(&m) {
                if let Some(e) = entry(part) {
                    assert!(e.prefix.prefix_len() <= 128);
                }
            }
            let _ = entry(&m);
            let _ = mask_len(&m, rng.below(2) == 0);
        }
    }

    #[test]
    fn a_source_is_the_last_address_of_a_message() {
        let dst: Prefix = "10.7.1.0/24".parse().unwrap();
        let source: IpAddr = "10.7.1.5".parse().unwrap();
        let mut m = route_message(1, dst, Via::Link(7), 0, 1);
        let before = m.clone();
        set_source(&mut m, source);
        let grown = round(sockaddr(source).len());
        assert_eq!(m.len(), before.len() + grown);
        assert_eq!(
            usize::from(u16::from_ne_bytes([m[0], m[1]])),
            m.len(),
            "the length the kernel reads"
        );
        assert_eq!(
            i32_at(&m, 12).unwrap(),
            i32_at(&before, 12).unwrap() | RTA_IFA
        );
        assert_eq!(m[before.len()..][..16], sockaddr(source)[..16]);
        // Named once, and a message cut short is left as it is.
        let once = m.clone();
        set_source(&mut m, source);
        assert_eq!(m, once);
        let mut cut = before[..14].to_vec();
        set_source(&mut cut, source);
        assert_eq!(cut, before[..14]);
    }
}
