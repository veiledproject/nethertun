//! Linux: the device `/dev/net/tun` for TUN and TAP interfaces, and
//! netlink for their settings, the routes and the rules.
//!
//! The calls safe Rust cannot make are here, written by hand: the `ioctl`
//! that attaches the device to a new interface, the one that reads its
//! index through a socket that is never bound or connected (a Unix one on
//! Linux; on Android, whose policy grants it on no other, the datagram
//! socket the C library opens for `if_nametoindex`), `fcntl` for
//! non-blocking mode, the `socket` and `bind` of a netlink socket, and
//! `send` on a relay's socket. Each socket reaches the kernel alone.

use std::ffi::{c_int, c_ulong, c_void};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::Mutex;
use std::time::Duration;

use crate::Capability;
use crate::config::{Prefix, Route, RouterAdvertisements};
use crate::device::Kind;
use crate::iface::State;
#[cfg(target_os = "linux")]
use crate::route::DefaultRoute;
use crate::rule::Rule;

#[cfg(target_os = "android")]
pub(super) mod android;
mod netlink;
#[cfg(target_os = "linux")]
pub(crate) mod netns;
#[cfg(target_os = "linux")]
mod resolvconf;
#[cfg(target_os = "linux")]
mod resolved;

use netlink::Netlink;

unsafe extern "C" {
    // glibc takes the request as `unsigned long`, and bionic and musl as
    // `int`. On the 64-bit architectures built here, both pass an integer
    // argument in a register of 64 bits, and the kernel reads 32 of them,
    // which the requests here fit in, so the one declaration serves both.
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, address: *const c_void, length: u32) -> c_int;
    fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
}

// `TUNSETIFF`, `SOCK_CLOEXEC` and `O_NONBLOCK` have these values on the
// architectures that use the kernel's generic ioctl numbers and flags;
// MIPS, PowerPC, SPARC and others differ, and are not built. The layouts
// of the kernel's and the C library's structures are those of 64 bits.
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "loongarch64"
)))]
compile_error!(
    "Nethertun's kernel constants and layouts are checked only for 64-bit x86, ARM, RISC-V and LoongArch"
);

/// `TUNSETIFF`, `_IOW('T', 202, int)` in `<linux/if_tun.h>`.
const TUNSETIFF: c_ulong = 0x4004_54ca;
/// A TUN device, which carries IP packets.
const IFF_TUN: u16 = 0x0001;
/// A TAP device, which carries Ethernet frames.
const IFF_TAP: u16 = 0x0002;
/// No header of the device's own before each packet.
const IFF_NO_PI: u16 = 0x1000;
/// `IFF_VNET_HDR`: a header of the kernel's before each packet.
const IFF_VNET_HDR: u16 = 0x4000;
/// A new interface only: the ioctl fails where one of the name exists,
/// rather than attach to it.
const IFF_TUN_EXCL: u16 = 0x8000;
const AF_NETLINK: c_int = 16;
const SOCK_RAW: c_int = 3;
const SOCK_CLOEXEC: c_int = 0o2_000_000;
const NETLINK_ROUTE: c_int = 0;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const O_NONBLOCK: c_int = 0o4000;
/// `MSG_NOSIGNAL`: no `SIGPIPE` where the other end of a socket is closed.
const MSG_NOSIGNAL: c_int = 0x4000;
/// The netlink groups of changes to links, addresses and routes of both
/// versions: `RTMGRP_LINK`, `RTMGRP_IPV4_IFADDR`, `RTMGRP_IPV4_ROUTE`,
/// `RTMGRP_IPV6_IFADDR` and `RTMGRP_IPV6_ROUTE`.
#[cfg(target_os = "linux")]
const WATCHED: u32 = 0x1 | 0x10 | 0x40 | 0x100 | 0x400;
/// The shortest Ethernet frame written: two MACs and the type.
const MIN_FRAME: usize = 14;

/// `struct ifreq` as `TUNSETIFF` reads it: the name, the flags, and the
/// rest of its union, unused: 40 bytes in all on a 64-bit system, more
/// than the 32 of a 32-bit one.
#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: u16,
    rest: [u8; 22],
}

/// `struct sockaddr_nl`.
#[repr(C)]
struct SockaddrNl {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

#[cfg(target_os = "linux")]
pub(crate) fn supported(capability: Capability) -> bool {
    match capability {
        Capability::CreateTun
        | Capability::CreateEmulatedTap
        | Capability::CreateNativeTap
        | Capability::ChooseName
        | Capability::SetAddresses
        | Capability::SetMtu
        | Capability::SetMac
        | Capability::HandOverDevice
        | Capability::CleanUpAfterCrash
        | Capability::UndoRun
        | Capability::SetInterfaceForwarding
        | Capability::SetRoutes
        | Capability::RouteAllTraffic
        | Capability::UpdateWhileRunning
        | Capability::CloseInterface
        | Capability::PreferRoutes
        | Capability::ReserveRoutes
        | Capability::PreferNetworks
        | Capability::ScopeRoutes
        | Capability::SetRouteMtus
        | Capability::IgnoreAdvertisements
        | Capability::UseAdvertisedRoutes
        | Capability::BindSocket
        | Capability::ProtectSocket
        | Capability::ReadInterfaces
        | Capability::ReadAddresses
        | Capability::ReadRoutes
        | Capability::WatchChanges
        | Capability::ReadResolvers
        | Capability::ReadForwarding
        | Capability::ChangeRoutes
        | Capability::ChangeRouteMtus
        | Capability::ChangeAddresses
        | Capability::ChangeForwarding
        | Capability::UseRoutingRules => true,
        // Through systemd-resolved where it runs, otherwise through
        // `/etc/resolv.conf`, which holds servers for every name alone,
        // unless it is a link, which a resolver manager of the system's
        // own writes. Both are the machine's, and a program in another
        // network namespace has neither.
        Capability::SetResolvers | Capability::PreferResolvers | Capability::ChangeResolvers => {
            resolved::runs() || resolvconf::usable()
        }
        Capability::SetDomainResolvers
        | Capability::DisableLocalNames
        | Capability::ReadDomainResolvers
        | Capability::ChangeDomainResolvers => resolved::runs(),
    }
}

/// An Android app makes its tunnel through `VpnService`, and may change no
/// route of the system's.
#[cfg(target_os = "android")]
pub(crate) fn supported(capability: Capability) -> bool {
    match capability {
        Capability::CreateTun
        | Capability::CreateEmulatedTap
        | Capability::SetAddresses
        | Capability::SetMtu
        | Capability::SetMac
        | Capability::HandOverDevice
        | Capability::CleanUpAfterCrash
        | Capability::UndoRun
        | Capability::SetRoutes
        | Capability::RouteAllTraffic
        | Capability::UpdateWhileRunning
        | Capability::CloseInterface
        | Capability::PreferRoutes
        | Capability::ReserveRoutes
        | Capability::PreferNetworks
        | Capability::SetRouteMtus
        | Capability::IgnoreAdvertisements
        | Capability::UseAdvertisedRoutes
        | Capability::SetResolvers
        | Capability::PreferResolvers
        | Capability::BindSocket
        | Capability::ProtectSocket
        | Capability::ReadInterfaces
        | Capability::ReadAddresses
        | Capability::ReadRoutes
        | Capability::WatchChanges
        | Capability::ReadResolvers
        | Capability::ReadForwarding => true,
        // Only a socket held to the tunnel's interface reaches a route that
        // is not in the tunnel, which an app can do from Linux 5.7.
        Capability::ScopeRoutes => crate::sys::bind::apps_may(),
        // An app may change nothing of the system's, and a network holds
        // resolvers for every name alone.
        Capability::CreateNativeTap
        | Capability::ChooseName
        | Capability::SetInterfaceForwarding
        | Capability::DisableLocalNames
        | Capability::ReadDomainResolvers
        | Capability::ChangeRoutes
        | Capability::ChangeRouteMtus
        | Capability::ChangeAddresses
        | Capability::ChangeResolvers
        | Capability::ChangeDomainResolvers
        | Capability::ChangeForwarding
        | Capability::UseRoutingRules
        | Capability::SetDomainResolvers => false,
    }
}

/// The `VpnService` tunnels this process holds, by their interfaces'
/// indices: the device's descriptor and the settings established.
#[cfg(target_os = "android")]
static HANDED: Mutex<Vec<(u32, std::os::fd::RawFd, crate::sys::handed::Settings)>> =
    Mutex::new(Vec::new());

/// `TUNGETIFF`, `_IOR('T', 210, unsigned int)` in `<linux/if_tun.h>`.
const TUNGETIFF: c_ulong = 0x8004_54d2;
/// `SIOCGIFINDEX` in `<linux/sockios.h>`.
const SIOCGIFINDEX: c_ulong = 0x8933;
const SOCK_DGRAM: c_int = 2;

/// `struct ifreq` as `SIOCGIFINDEX` reads and writes it: the name, then
/// the index in its union, 40 bytes in all.
#[repr(C)]
struct IfReqIndex {
    name: [u8; 16],
    index: c_int,
    rest: [u8; 20],
}

const _: () = assert!(size_of::<IfReqIndex>() == 40);
// `TUNSETIFF` and `TUNGETIFF` read and write 40 bytes on Android too.
const _: () = assert!(size_of::<IfReq>() == 40);

/// Returns the index of the interface `name`, a name the kernel wrote,
/// ended with zero.
///
/// On Linux it asks the kernel through a netlink socket made for the call,
/// which the kernel answers such a request on as on any socket: the crate
/// needs one for every change, and a program may be kept from the others.
/// An index of 0 is no interface's.
#[cfg(target_os = "linux")]
fn index_of(name: [u8; 16]) -> io::Result<u32> {
    index_through(&netlink_socket(0)?, name)
}

/// Returns a datagram socket of `family`, which is never bound, connected
/// or sent on, for requests to the kernel's table of interfaces.
#[cfg(target_os = "android")]
fn request_socket(family: c_int) -> io::Result<OwnedFd> {
    // SAFETY: `socket` takes three integers and returns a new descriptor or
    // -1; it reads and writes no memory of ours.
    let fd = unsafe { socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a descriptor the kernel has just opened for us, that
    // nothing else holds, so the `OwnedFd` is its one owner.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Returns the index of the interface `name` through `owned`, a socket of
/// any family. An index of 0 is no interface's.
fn index_through(owned: &impl AsRawFd, name: [u8; 16]) -> io::Result<u32> {
    let mut req = IfReqIndex {
        name,
        index: 0,
        rest: [0; 20],
    };
    req.name[15] = 0;
    let ptr: *mut c_void = (&raw mut req).cast();
    // SAFETY: `SIOCGIFINDEX` reads the name of one `struct ifreq` at the
    // pointer and writes its index there; `req` is a live, writable
    // `IfReqIndex` with the kernel's layout, the name ended with zero.
    if unsafe { ioctl(owned.as_raw_fd(), SIOCGIFINDEX, ptr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    u32::try_from(req.index)
        .ok()
        .filter(|i| *i > 0)
        .ok_or_else(|| io::Error::from_raw_os_error(19))
}

/// Returns the index of the interface `name`, as on Linux.
///
/// Android's policy refuses an app this request on a Unix socket, and
/// grants it on a datagram socket of the Internet's family alone, which
/// the C library's `if_nametoindex` opens for the call, never binds,
/// connects or sends on, and closes: the request goes to the kernel's
/// table of interfaces, and nothing reaches a network. A lookup that
/// fails is an error, never index 0.
#[cfg(target_os = "android")]
fn index_of(name: [u8; 16]) -> io::Result<u32> {
    unsafe extern "C" {
        fn if_nametoindex(name: *const std::ffi::c_char) -> std::ffi::c_uint;
    }
    let mut name = name;
    name[15] = 0;
    // SAFETY: `name` is the name the kernel wrote, ended with zero, and
    // live for the call, which only reads it.
    let index = unsafe { if_nametoindex(name.as_ptr().cast()) };
    if index == 0 {
        let e = io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(0) {
            io::Error::from_raw_os_error(19)
        } else {
            e
        });
    }
    Ok(index)
}

/// The most bytes read of a setting of the kernel in `/proc/sys`.
const SMALL: u64 = 256;

/// Reads a setting of the kernel in `/proc/sys`, of which at most
/// [`SMALL`] bytes are taken.
fn read_small(path: &str) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?.take(SMALL).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Returns the name and index of the interface of a TUN device.
#[cfg(target_os = "android")]
pub(crate) fn name_index(file: &File) -> io::Result<(String, u32)> {
    name_index_through(file, None)
}

/// Returns a socket for [`name_index_through`], kept open so that a later
/// lookup needs no new descriptor: a datagram socket of the Internet's
/// family, the one Android's policy grants an app the request on, which
/// is never bound, connected or sent on.
#[cfg(target_os = "android")]
pub(crate) fn lookup_socket() -> Option<OwnedFd> {
    /// `AF_INET`.
    const AF_INET: c_int = 2;
    request_socket(AF_INET).ok()
}

/// Returns the name and index of the interface of a TUN device, the index
/// read through `lookup`, a socket [`lookup_socket`] made, where one is
/// given, and otherwise as [`index_of`] reads it.
#[cfg(target_os = "android")]
pub(crate) fn name_index_through(
    file: &File,
    lookup: Option<&OwnedFd>,
) -> io::Result<(String, u32)> {
    let name = raw_name(file.as_raw_fd())?;
    // A failed lookup is an error, never index 0, which would move what
    // the crate keeps of the interface to no interface.
    let index = match lookup {
        Some(socket) => index_through(socket, name)?,
        None => index_of(name)?,
    };
    Ok((text(&name), index))
}

/// Returns the name of the interface of the TUN device `fd`, or `None` where
/// the system took the interface away, or the number is closed or another
/// file's.
#[cfg(target_os = "android")]
pub(crate) fn tun_name(fd: std::os::fd::RawFd) -> Option<String> {
    raw_name(fd).ok().map(|name| text(&name))
}

/// Returns a name the kernel wrote, up to the zero that ends it.
#[cfg(target_os = "android")]
fn text(name: &[u8; 16]) -> String {
    let end = name.iter().position(|b| *b == 0).unwrap_or(16);
    String::from_utf8_lossy(&name[..end]).into_owned()
}

/// Reads the name of the interface of the TUN device `fd`, and fails where
/// the number is no such device's.
#[cfg(target_os = "android")]
fn raw_name(fd: std::os::fd::RawFd) -> io::Result<[u8; 16]> {
    let mut req = IfReq {
        name: [0; 16],
        flags: 0,
        rest: [0; 22],
    };
    let ptr: *mut c_void = (&raw mut req).cast();
    // SAFETY: `TUNGETIFF` writes one `struct ifreq` at the pointer it is
    // given; `req` is a live, writable `IfReq` with the kernel's layout. The
    // kernel refuses a number that is closed or another kind of file's.
    if unsafe { ioctl(fd, TUNGETIFF, ptr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(req.name)
}

/// Fails for a route in reserve of `config` that the tunnel the system
/// handed the app could not take, before a change is made.
#[cfg(target_os = "android")]
pub(crate) fn check_tunnel(config: &crate::Config) -> io::Result<()> {
    // A socket bound to the tunnel has no address to send from without one.
    let ipv4 = |p: Prefix| p.address().is_ipv4();
    if let Some(r) = config.routes.iter().find(|r| r.is_scoped())
        && !config.addresses.iter().any(|a| ipv4(*a))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a tunnel needs an address of the version of its scoped route {r}"),
        ));
    }
    android::check_reserve(&config.routes)
}

/// Fails with [`io::ErrorKind::AlreadyExists`] where the tunnel the system
/// handed the app is an interface already.
#[cfg(target_os = "android")]
pub(crate) fn check_free(_: &crate::SystemTunnel) -> io::Result<()> {
    android::check_free()
}

/// Wintun is Windows' alone; elsewhere a library handed over is not
/// needed, and is ignored.
#[expect(clippy::unnecessary_wraps, reason = "the same signature as Windows")]
pub(crate) fn use_wintun(_dll: &[u8]) -> io::Result<()> {
    Ok(())
}

/// Linux has its own TAP device and needs no driver.
#[cfg(target_os = "linux")]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the systems that need a driver"
)]
pub(crate) fn install_tap_driver(_inf: &std::path::Path) -> io::Result<()> {
    Ok(())
}

/// Android has no native TAP interface, and nothing to install for one.
#[cfg(target_os = "android")]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the systems that need a driver"
)]
pub(crate) fn install_tap_driver(_inf: &std::path::Path) -> io::Result<()> {
    Ok(())
}

/// Opens a netlink socket to the kernel's routing tables, joined to
/// `groups`, the groups of changes it hears of, where they are not 0. It
/// reaches the kernel alone: a netlink socket has no address on any
/// network.
fn netlink_socket(groups: u32) -> io::Result<File> {
    // SAFETY: `socket` takes three integers and returns a new descriptor or
    // -1; it reads and writes no memory of ours.
    let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a descriptor the kernel has just opened for us, that
    // nothing else holds, so the `OwnedFd` is its one owner and closes it
    // once, on every path below.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    if groups != 0 {
        let address = SockaddrNl {
            family: u16::try_from(AF_NETLINK).unwrap_or(16),
            pad: 0,
            pid: 0,
            groups,
        };
        let length = u32::try_from(size_of::<SockaddrNl>()).unwrap_or(12);
        // SAFETY: `bind` reads `length` bytes of the address at the
        // pointer, which is `address`, live for the call and of the
        // kernel's layout; it writes nothing of ours.
        let r = unsafe { bind(owned.as_raw_fd(), (&raw const address).cast(), length) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(File::from(owned))
}

/// Makes a TUN or TAP interface named `name`, and returns its device, its
/// name and its index.
pub(crate) fn create(
    config: &crate::Config,
    kind: Kind,
    system: Option<&crate::SystemTunnel>,
) -> io::Result<(Device, String, u32)> {
    let name = config.name.as_str();
    #[cfg(target_os = "android")]
    if let Some(crate::tunnel::Handed::Android { vm, service }) = system.map(|s| s.0) {
        if kind == Kind::Tap {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a native TAP interface is not supported on android",
            ));
        }
        // The tunnel starts without the routes in reserve: the crate puts
        // each in while the system has no route to its destination, since
        // a tunnel's routes are taken over the system's. Each is held to
        // what the tunnel can take before anything is established.
        android::check_reserve(&config.routes)?;
        let mut settings = crate::sys::handed::Settings::of(config);
        settings
            .routes
            .retain(|r| r.preference() != Some(crate::Preference::Reserve) && !r.is_scoped());
        // A tunnel keeps no route MTU, which the crate holds to itself:
        // the routes are given without one, as every later change gives
        // them, so that a change finds and removes each.
        let routes = std::mem::take(&mut settings.routes);
        for r in routes {
            settings.add_route(&r.without_mtu());
        }
        let fd = android::establish(vm, service, name, &settings)?;
        // SAFETY: `fd` is the descriptor `establish` detached from its
        // `ParcelFileDescriptor`, which nothing else holds now.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let (name, index) = name_index(&file)?;
        if let Ok(mut h) = HANDED.lock() {
            h.retain(|(i, _, _)| *i != index);
            h.push((index, fd, settings));
        }
        return Ok((
            Device {
                file,
                kind: Kind::Tun,
                nonblocking: std::sync::atomic::AtomicBool::new(false),
                relay: false,
            },
            name,
            index,
        ));
    }
    // An app makes no interface itself; the system makes its tunnel.
    #[cfg(target_os = "android")]
    if system.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "on android an app makes no interface itself: give nethertun::setup the tunnel of its VpnService first",
        ));
    }
    if system.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "this system tunnel is not supported on {}",
                std::env::consts::OS
            ),
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    let mode = match kind {
        Kind::Tun => IFF_TUN,
        Kind::Tap => IFF_TAP,
    };
    let mut req = IfReq {
        name: [0; 16],
        flags: mode | IFF_NO_PI | IFF_TUN_EXCL,
        rest: [0; 22],
    };
    // The caller has checked the name: at most 15 bytes, so a zero ends it.
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    let ptr: *mut c_void = (&raw mut req).cast();
    // SAFETY: `TUNSETIFF` reads and writes one `struct ifreq` at the pointer
    // it is given; `req` is a live, writable `IfReq` with the kernel's
    // layout, and the descriptor is open for as long as the call runs.
    let r = unsafe { ioctl(file.as_raw_fd(), TUNSETIFF, ptr) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    let end = req.name.iter().position(|b| *b == 0).unwrap_or(16);
    let name = String::from_utf8_lossy(&req.name[..end]).into_owned();
    let index = index_of(req.name)?;
    #[cfg(target_os = "linux")]
    if kind == Kind::Tap {
        answer_for_itself(&name)?;
    }
    Ok((
        Device {
            file,
            kind,
            nonblocking: std::sync::atomic::AtomicBool::new(false),
            relay: false,
        },
        name,
        index,
    ))
}

/// Has the native TAP interface `name` answer ARP for its own addresses
/// alone, and ask from an address of its own. By itself Linux answers on
/// any link for every address of the machine, and may ask with another
/// interface's, which tells whoever is on the link what other addresses the
/// machine has.
///
/// Where the process may not write the kernel's settings, as in an ordinary
/// container, the interface keeps the kernel's own.
#[cfg(target_os = "linux")]
fn answer_for_itself(name: &str) -> io::Result<()> {
    if !conf_name_ok(name) {
        return Ok(());
    }
    let conf = |s: &str| format!("/proc/sys/net/ipv4/conf/{name}/{s}");
    match write_settings(&[(conf("arp_ignore"), "1"), (conf("arp_announce"), "2")]) {
        Err(e) if unwritable(&e) => Ok(()),
        other => other,
    }
}

/// Opens the lock file of `tag`, which one running process at a time
/// holds; `None` on Android, where an app's tunnel is its own.
#[cfg(target_os = "linux")]
pub(crate) fn tag_lock(tag: u8) -> io::Result<Option<File>> {
    super::ledger::lock_file(tag)
}

#[cfg(target_os = "android")]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the systems that keep one"
)]
pub(crate) fn tag_lock(_tag: u8) -> io::Result<Option<File>> {
    Ok(None)
}

/// Opens a netlink socket for a change without an [`Interface`]: an index
/// names an interface of the calling thread's network namespace, and the
/// change fails where that is another than the one this process changes.
fn changes() -> io::Result<Netlink> {
    #[cfg(target_os = "linux")]
    netns::here()?;
    Netlink::open()
}

/// Removes every route that carries the protocol number `tag`, which a run
/// that was killed left. Its interfaces went with it. The caller holds the
/// tag's lock.
#[cfg(target_os = "linux")]
pub(crate) fn cleanup(tag: u8) -> io::Result<()> {
    let mut netlink = changes()?;
    // Each step is taken whichever fails, and the first failure returned.
    let mut failed = netlink.remove_tagged(tag).err();
    // A setting a process killed while it removed an address left on.
    let recovered = netlink::promotion_turn().and_then(|_turn| netlink::promotion::recover());
    if let Err(e) = recovered {
        failed.get_or_insert(e);
    }
    // Addresses and forwarding on interfaces that stayed. A line
    // leaves the ledger once what it
    // names is taken back, so one that fails is there for the next run.
    {
        // Lines that may be of a namespace that ended name nothing here.
        if !netns::owns_records()? {
            crate::sys::ledger::remove_where(tag, |_| true)?;
        }
        let names = netlink.names()?;
        for line in crate::sys::ledger::read(tag)? {
            match undo(&mut netlink, &names, tag, &line) {
                // An interface that has gone took what it had with it.
                Err(e) if e.raw_os_error() != Some(ENODEV_CODE) => {
                    failed.get_or_insert(e);
                }
                _ => crate::sys::ledger::remove(tag, &line)?,
            }
        }
        // What systemd-resolved's links held before a run with the tag
        // that ended set them, which no process took on since.
        if let Err(e) = resolved::recover(tag) {
            failed.get_or_insert(e);
        }
        // The list names each writer. An old ledger line names only
        // an interface, whose current set may be under another tag.
        if let Err(e) = resolvconf::recover(tag) {
            failed.get_or_insert(e);
        }
    }
    failed.map_or(Ok(()), Err)
}

/// An app's tunnel on Android is its own, and goes with the app: nothing
/// of a run with a tag outlives it, and an app may change no route or rule
/// of the system's, so there is nothing to clean.
#[cfg(target_os = "android")]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the systems that clean"
)]
pub(crate) fn cleanup(_tag: u8) -> io::Result<()> {
    Ok(())
}

/// Takes back what `line` of the ledger of `tag` names. A line names an interface by
/// its index and its name: where the index is another interface's by
/// `names`, the system's interfaces, the one named has gone with what it
/// had, and the other is left alone. A line that cannot be read names
/// nothing.
#[cfg(target_os = "linux")]
fn undo(
    netlink: &mut Netlink,
    names: &std::collections::BTreeMap<u32, String>,
    tag: u8,
    line: &str,
) -> io::Result<()> {
    let same = |index: u32, name: &str| names.get(&index).is_some_and(|n| n == name);
    match line.split(' ').collect::<Vec<_>>()[..] {
        // An address the run made: it goes, unless the system holds it now
        // with another's mark, as added again by another since.
        ["address", index, name, address] => match (index.parse(), address.parse()) {
            (Ok(index), Ok(address)) if same(index, name) => {
                match netlink.address_mark(index, address)? {
                    Some(mark) if mark != tag => Ok(()),
                    _ => netlink.remove_address(index, address),
                }
            }
            _ => Ok(()),
        },
        // An address the run made with the tag's mark, or was adding when
        // it was killed: it goes only where the system holds it with that
        // mark, which tells it as the run's own; one without a mark was
        // there before, or another put it in its place since.
        ["address-new", index, name, address] => match (index.parse(), address.parse()) {
            (Ok(index), Ok(address)) if same(index, name) => {
                if netlink.address_mark(index, address)? == Some(tag) {
                    netlink.remove_address(index, address)
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        },
        // Each phase of the putting back is kept in the ledger in the place
        // of the line: what is left once it is done goes, and a putting back
        // cut short leaves the line of where it got to.
        ["forwarding", ..] => match Forwarding::parse(line) {
            Some(before) => {
                let mut kept = line.to_string();
                before.restore(&mut |target| {
                    let next = target.record()?;
                    crate::sys::ledger::replace_line(tag, &kept, &next)?;
                    kept = next;
                    Ok(())
                })?;
                crate::sys::ledger::remove(tag, &kept)
            }
            None => Ok(()),
        },
        _ => Ok(()),
    }
}

/// The longest token of a process read, which holds the longest
/// [`owner_of`] gives.
#[cfg(target_os = "linux")]
const MAX_OWNER: usize = 64;

/// Returns this process's token among those that share the files beside
/// the ledgers: its process ID, the time it started, so that another
/// process given the ID later is not taken for it, and the number of its
/// process namespace, in which the ID is its own.
#[cfg(target_os = "linux")]
pub(super) fn owner() -> io::Result<String> {
    owner_of("self")?.ok_or_else(|| io::Error::other("this process's start cannot be read"))
}

/// Returns the token of the process `pid` of this process's namespace, as
/// [`owner`] gives it: `None` where none runs with the ID.
#[cfg(target_os = "linux")]
fn owner_of(pid: &str) -> io::Result<Option<String>> {
    Ok(match started(pid)? {
        Some(process) => Some(format!("{process}.{}", pid_namespace()?)),
        None => None,
    })
}

/// Returns the number of this process's process namespace.
#[cfg(target_os = "linux")]
fn pid_namespace() -> io::Result<u64> {
    netns::number("/proc/self/ns/pid").ok_or_else(|| {
        io::Error::other("the process's process namespace cannot be read from /proc")
    })
}

/// Returns whether the process whose token is `token`, as [`owner`] gives
/// it, still runs: not where no process has its ID, or the one that has
/// it started at another time. `None` for one of another process
/// namespace, as another container's, which cannot be seen.
///
/// # Errors
///
/// Fails where the process's record cannot be read, which tells neither:
/// a claim of a process that may run is not taken for one that ended.
#[cfg(target_os = "linux")]
pub(super) fn owner_runs(token: &str) -> io::Result<Option<bool>> {
    let Some((process, namespace)) = token.rsplit_once('.') else {
        return Ok(Some(false));
    };
    let Some(pid) = process
        .strip_prefix('p')
        .and_then(|t| t.split_once('.'))
        .map(|(pid, _)| pid)
        .filter(|pid| {
            !pid.is_empty() && pid.len() <= 10 && pid.bytes().all(|b| b.is_ascii_digit())
        })
    else {
        return Ok(Some(false));
    };
    let Ok(namespace) = namespace.parse::<u64>() else {
        return Ok(Some(false));
    };
    if namespace != pid_namespace()? {
        return Ok(None);
    }
    Ok(Some(started(pid)?.as_deref() == Some(process)))
}

/// Returns the ID and the start of the process `pid`, `self` for this one,
/// from `/proc/<pid>/stat`: `p<pid>.<start>`, or `None` where no process
/// has the ID, the one that has it ended, or its record names none.
#[cfg(target_os = "linux")]
fn started(pid: &str) -> io::Result<Option<String>> {
    let mut bytes = Vec::new();
    let file = match File::open(format!("/proc/{pid}/stat")) {
        Ok(f) => f,
        // `ESRCH`: the process ended as its record was opened.
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(3) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    // The process's name may hold any byte, UTF-8 or not; the ID and the
    // start time around it are digits.
    match file.take(4096).read_to_end(&mut bytes) {
        Ok(_) => Ok(token_of(&String::from_utf8_lossy(&bytes))),
        Err(e) if e.raw_os_error() == Some(3) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Reads the ID and the start of a process from its `stat` record, as
/// untrusted input: its ID, then after the name in parentheses, which may
/// hold any byte, its state, the number of its threads, the 20th field,
/// and its start time, the 22nd. `None` for one that ended and that its
/// parent has not waited for yet. A process whose first thread alone ended
/// has that state too, with other threads left, and still runs.
#[cfg(target_os = "linux")]
fn token_of(stat: &str) -> Option<String> {
    let (pid, _) = stat.split_once(' ')?;
    let (_, rest) = stat.rsplit_once(')')?;
    let fields: Vec<&str> = rest.split_whitespace().take(20).collect();
    let (state, threads, start) = (*fields.first()?, *fields.get(17)?, *fields.get(19)?);
    if matches!(state, "X" | "x") || (state == "Z" && matches!(threads, "0" | "1")) {
        return None;
    }
    let digits = |s: &str| !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit());
    (digits(pid) && digits(start)).then(|| format!("p{pid}.{start}"))
}

/// Returns the name of interface `index`.
#[cfg(target_os = "linux")]
fn name_of(index: u32) -> io::Result<String> {
    Netlink::open()?
        .names()?
        .remove(&index)
        .ok_or_else(|| io::Error::from_raw_os_error(ENODEV_CODE))
}

/// `ENODEV`: an interface that is not there.
const ENODEV_CODE: i32 = 19;

/// Writes a setting of the kernel in `/proc/sys`, and reads it back. A
/// system without the setting, such as one without IPv6, holds it off:
/// turning it off there writes nothing, and turning it on fails with
/// [`io::ErrorKind::Unsupported`].
fn write_setting(path: &str, value: &str) -> io::Result<()> {
    let written = std::fs::write(path, value);
    match read_small(path) {
        Ok(now) if now.trim() == value => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound && value == "0" => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("the system has no {path} to turn on"),
        )),
        Ok(now) => {
            let held = format!("{path} holds {} where {value} was written", now.trim());
            Err(match written {
                Ok(()) => io::Error::other(held),
                Err(e) => io::Error::new(e.kind(), format!("{held}: {e}")),
            })
        }
        Err(e) => Err(e),
    }
}

/// Returns whether `e`, of [`write_setting`], says that the process may not
/// write the setting: `/proc/sys` is read-only in an ordinary container, and
/// a security module may refuse the write.
#[cfg(target_os = "linux")]
fn unwritable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ReadOnlyFilesystem | io::ErrorKind::PermissionDenied
    )
}

/// Writes each `(path, value)` of `writes` in turn with [`write_setting`],
/// and where one fails, puts back those already written as they were, so
/// that a failure changes none of them.
fn write_settings(writes: &[(String, &str)]) -> io::Result<()> {
    let mut done: Vec<(&str, String)> = Vec::new();
    for (path, value) in writes {
        // What the setting held, where it holds a value that can be
        // written back: one without it was off, and stays off.
        let held = read_small(path)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && v.len() <= 4 && v.bytes().all(|b| b.is_ascii_digit()));
        if let Err(e) = written_here(path).and_then(|()| write_setting(path, value)) {
            let mut back = Ok(());
            for (path, value) in done.iter().rev() {
                if let Err(u) = write_setting(path, value) {
                    back = back.and(Err(u));
                }
            }
            return Err(match back {
                Ok(()) => e,
                Err(u) => io::Error::new(
                    e.kind(),
                    format!("{e}; putting the settings back failed: {u}"),
                ),
            });
        }
        if let Some(held) = held {
            done.push((path, held));
        }
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// The setting whose write a test has fail, on this thread, once.
    static FAIL_WRITE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Fails the write of `path` where a test asks; never outside the crate's
/// own tests.
#[cfg(test)]
fn written_here(path: &str) -> io::Result<()> {
    FAIL_WRITE.with_borrow_mut(|f| {
        if f.as_deref() == Some(path) {
            *f = None;
            Err(io::Error::other("failed, as the test asked"))
        } else {
            Ok(())
        }
    })
}

#[cfg(not(test))]
#[expect(clippy::unnecessary_wraps, reason = "fails in the crate's own tests")]
fn written_here(_path: &str) -> io::Result<()> {
    Ok(())
}

/// Reads whether a setting of the kernel in `/proc/sys` is on; a system
/// without it has it off.
#[cfg(not(target_os = "android"))]
fn setting_on(path: &str) -> io::Result<bool> {
    match read_small(path) {
        Ok(s) => Ok(s.trim() != "0"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Returns whether the system forwards IPv4 and IPv6 for every interface.
pub(crate) fn system_forwarding() -> io::Result<(bool, bool)> {
    #[cfg(target_os = "android")]
    return Netlink::open()?.forwarding(None);
    #[cfg(not(target_os = "android"))]
    Ok((
        setting_on("/proc/sys/net/ipv4/ip_forward")?,
        setting_on("/proc/sys/net/ipv6/conf/all/forwarding")?,
    ))
}

/// Sets whether the system forwards for every interface, recording what
/// each version did before for `tag`, once, so that a later run puts it
/// back. A record goes when the program itself sets its version back.
///
/// Linux's global setting of each version writes more than itself: IPv4's,
/// where it changes, sets every interface's own forwarding, the default
/// for new interfaces and the redirects all interfaces take; IPv6's, at
/// every write, sets every interface's forwarding and the default, and
/// turned off, `force_forwarding`. So a version's global setting is
/// written only where it changes, and its first change records those of
/// every interface too, as [`Forwarding`] says: putting the global setting
/// back puts each of those back with it, as the program or a later run
/// does. Each version has a record of its own, so that what one tag did
/// not change of the other version is never put back for it.
///
/// A version that fails to change after the other did puts the other
/// back, so that the failure changes nothing. A change is refused before
/// it is made where an interface has a name that no record keeps, as one
/// that is not UTF-8, since its setting could not be put back.
pub(crate) fn set_system_forwarding(ipv4: bool, ipv6: bool, tag: u8) -> io::Result<()> {
    #[cfg(target_os = "android")]
    {
        let _ = (ipv4, ipv6, tag);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "forwarding is not supported on android",
        ))
    }
    #[cfg(not(target_os = "android"))]
    {
        netns::here()?;
        // A version the system does not have cannot forward: refused
        // before anything is recorded or written, so that the refusal
        // changes nothing.
        for (on, version) in [(ipv4, Version::V4), (ipv6, Version::V6)] {
            if on && !std::path::Path::new(version.global()).exists() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("the system has no {} to turn on", version.global()),
                ));
            }
        }
        let mut changed = Vec::new();
        for (on, version) in [(ipv4, Version::V4), (ipv6, Version::V6)] {
            match set_version(version, on, tag) {
                Ok(Some(c)) => changed.push(c),
                Ok(None) => {}
                Err(e) => {
                    for (before, recorded) in changed.into_iter().rev() {
                        let record = Record::of(before.version, tag);
                        // A record the call forgot is kept again before the
                        // change it records is made again, and one it made
                        // is forgotten only once the change is undone, so
                        // that a run killed between the two leaves the
                        // line that puts the system back.
                        let back = match recorded {
                            Recorded::Made(line) => before
                                .restore(&mut |_| Ok(()))
                                .and_then(|()| record.forget(&line)),
                            Recorded::Forgot(line) => record
                                .keep(&line)
                                .and_then(|()| before.restore(&mut |_| Ok(()))),
                            Recorded::Kept => before.restore(&mut |_| Ok(())),
                        };
                        if let Err(u) = back {
                            return Err(io::Error::new(
                                e.kind(),
                                format!(
                                    "{e}; putting {} forwarding back failed: {u}",
                                    before.version.word()
                                ),
                            ));
                        }
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }
}

/// What a call did to the record of a version: made it, forgot it, or
/// left it as it was.
#[cfg(target_os = "linux")]
enum Recorded {
    Made(String),
    Forgot(String),
    Kept,
}

/// Sets the global forwarding of `version` to `on` for `tag`, and returns
/// what it held before, with what the call did to the record, where it
/// wrote anything: what a failure of the other version puts back.
#[cfg(target_os = "linux")]
fn set_version(version: Version, on: bool, tag: u8) -> io::Result<Option<(Forwarding, Recorded)>> {
    let record = Record::of(version, tag);
    let mut kept = false;
    if let Some(line) = record.read()? {
        match Forwarding::parse(&line).filter(|f| f.version == version) {
            // Back to what the system did before the first change: every
            // setting that change wrote goes back, even where the global
            // setting holds its value already, as after a putting back
            // cut short.
            Some(before) if before.on == on => {
                // What a failure of the other version puts back, which no
                // record keeps: an interface whose name a record cannot
                // keep is left out, and gets the global setting, rather
                // than keep the program from turning back.
                let now = Forwarding::read_within(version, false)?;
                let mut kept = line;
                before.restore(&mut |target| {
                    let next = target.record()?;
                    record.replace(&kept, &next)?;
                    kept = next;
                    Ok(())
                })?;
                record.forget(&kept)?;
                return Ok(Some((now, Recorded::Forgot(kept))));
            }
            Some(_) => kept = true,
            None => record.forget(&line)?,
        }
    }
    // A write of the value held changes nothing of the global setting,
    // and would set IPv6's on every interface again.
    if setting_on(version.global())? == on {
        return Ok(None);
    }
    let before = Forwarding::read(version)?;
    let line = before.record()?;
    let made = if kept {
        Recorded::Kept
    } else {
        record.keep(&line)?;
        Recorded::Made(line)
    };
    let bit = if on { "1" } else { "0" };
    if let Err(e) = write_setting(version.global(), bit) {
        let back = before.restore(&mut |_| Ok(())).and_then(|()| match &made {
            Recorded::Made(line) => record.forget(line),
            _ => Ok(()),
        });
        return Err(match back {
            Ok(()) => e,
            Err(u) => io::Error::new(e.kind(), format!("{e}; putting it back failed: {u}")),
        });
    }
    Ok(Some((before, made)))
}

/// What the system's forwarding of each version held before a change
/// without a tag, as the line [`Forwarding::line`] writes: the process puts
/// it back when the program sets that version back.
#[cfg(target_os = "linux")]
static UNTAGGED_FORWARDING: Mutex<[Option<String>; 2]> = Mutex::new([None, None]);

/// Where the record of one version's forwarding for one tag is kept: the
/// ledger of the tag, or for no tag, the process.
#[cfg(target_os = "linux")]
struct Record {
    version: Version,
    tag: u8,
}

#[cfg(target_os = "linux")]
impl Record {
    fn of(version: Version, tag: u8) -> Record {
        Record { version, tag }
    }

    fn untagged<T>(&self, f: impl FnOnce(&mut Option<String>) -> T) -> T {
        let mut all = UNTAGGED_FORWARDING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut all[usize::from(self.version == Version::V6)])
    }

    fn read(&self) -> io::Result<Option<String>> {
        if self.tag == crate::iface::UNTAGGED {
            return Ok(self.untagged(|r| r.clone()));
        }
        crate::sys::ledger::first(self.tag, self.version.prefix())
    }

    fn keep(&self, line: &str) -> io::Result<()> {
        if self.tag == crate::iface::UNTAGGED {
            self.untagged(|r| *r = Some(line.to_string()));
            return Ok(());
        }
        crate::sys::ledger::add_first(self.tag, self.version.prefix(), line)
    }

    /// Puts `line` in the place of `old`, in one write.
    fn replace(&self, old: &str, line: &str) -> io::Result<()> {
        if self.tag == crate::iface::UNTAGGED {
            self.untagged(|r| *r = Some(line.to_string()));
            return Ok(());
        }
        crate::sys::ledger::replace_line(self.tag, old, line)
    }

    fn forget(&self, line: &str) -> io::Result<()> {
        if self.tag == crate::iface::UNTAGGED {
            self.untagged(|r| {
                if r.as_deref() == Some(line) {
                    *r = None;
                }
            });
            return Ok(());
        }
        crate::sys::ledger::remove(self.tag, line)
    }
}

/// A version of IP, of which the system has a global forwarding setting.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Version {
    V4,
    V6,
}

#[cfg(target_os = "linux")]
impl Version {
    /// Returns the path of the global setting.
    fn global(self) -> &'static str {
        match self {
            Version::V4 => "/proc/sys/net/ipv4/ip_forward",
            Version::V6 => "/proc/sys/net/ipv6/conf/all/forwarding",
        }
    }

    fn word(self) -> &'static str {
        match self {
            Version::V4 => "ipv4",
            Version::V6 => "ipv6",
        }
    }

    /// Returns what the record of this version starts with.
    fn prefix(self) -> &'static str {
        match self {
            Version::V4 => "forwarding ipv4 ",
            Version::V6 => "forwarding ipv6 ",
        }
    }

    /// Returns the keys of the two settings beside the global one in a
    /// record.
    fn keys(self) -> [&'static str; 2] {
        match self {
            Version::V4 => ["r", "d"],
            Version::V6 => ["d", "f"],
        }
    }

    /// Returns how many settings of each interface a record keeps.
    fn per_link(self) -> usize {
        match self {
            Version::V4 => 1,
            Version::V6 => 2,
        }
    }
}

/// A setting of the kernel's in `/proc/sys`, as read: digits, or `None`
/// where the system has no such setting.
#[cfg(target_os = "linux")]
type Value = Option<String>;

/// The settings the global forwarding of one version writes when it
/// changes, as they were before the program's first change: the global
/// setting; for IPv4 the redirects all interfaces take and the default for
/// new interfaces, and for IPv6 the default's forwarding and
/// `force_forwarding`; and each interface's own, by its index and name.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct Forwarding {
    version: Version,
    on: bool,
    /// The two settings beside the global one, in the order of
    /// [`Version::keys`].
    beside: [Value; 2],
    /// Each interface: its index, its name, and its forwarding, then for
    /// IPv6 its `force_forwarding`; IPv4's second is always `None`.
    links: Vec<(u32, String, [Value; 2])>,
}

/// The path of the IPv4 setting `what` of `of`: `all`, `default` or an
/// interface's name.
#[cfg(target_os = "linux")]
fn conf4(of: &str, what: &str) -> String {
    format!("/proc/sys/net/ipv4/conf/{of}/{what}")
}

/// The path of the IPv6 setting `what` of `of`.
#[cfg(target_os = "linux")]
fn conf6(of: &str, what: &str) -> String {
    format!("/proc/sys/net/ipv6/conf/{of}/{what}")
}

/// Returns whether `value` is one a setting of forwarding or redirects
/// holds, which can be written back as it is.
#[cfg(target_os = "linux")]
fn value_ok(value: &str) -> bool {
    (1..=4).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
}

/// Returns whether `name`, a name of an interface, names one setting's
/// folder in `/proc/sys`, and no other, and can be kept in a record of
/// forwarding. The kernel's names hold no `/`, `:` or space, which a record
/// keeps apart by; a comma or an equals sign, which a name may hold, is
/// read back from where it stands.
fn conf_name_ok(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && !matches!(name, "." | ".." | "all" | "default")
        && !name.contains(|c: char| {
            // A name the kernel gave that was not UTF-8 reads with the
            // character that stands for what could not be read, and names
            // no setting's folder.
            c == '/' || c == ':' || c == '\u{fffd}' || c.is_whitespace()
        })
}

/// Reads a setting as a [`Value`]: `None` where there is none.
#[cfg(target_os = "linux")]
fn value_at(path: &str) -> io::Result<Value> {
    match read_small(path) {
        Ok(v) if value_ok(v.trim()) => Ok(Some(v.trim().to_string())),
        Ok(v) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{path} holds {}, which cannot be put back", v.trim()),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(target_os = "linux")]
impl Forwarding {
    /// Reads what the system holds now of `version`.
    fn read(version: Version) -> io::Result<Forwarding> {
        Forwarding::read_within(version, true)
    }

    /// Reads what the system holds now of `version`, and where `whole`,
    /// fails for an interface whose name no record keeps; otherwise such
    /// an interface is left out.
    fn read_within(version: Version, whole: bool) -> io::Result<Forwarding> {
        let on = setting_on(version.global())?;
        let mut links = Vec::new();
        for (index, name) in Netlink::open()?.names()? {
            // The global setting writes every interface's own: one whose
            // name no record keeps could not be put back, so the change is
            // refused before it is made.
            if !conf_name_ok(&name) {
                if !whole {
                    continue;
                }
                return Err(io::Error::other(format!(
                    "the interface {index} has the name {name:?}, which a record of forwarding cannot keep to put its setting back"
                )));
            }
            let values = match version {
                Version::V4 => [value_at(&conf4(&name, "forwarding"))?, None],
                Version::V6 => [
                    value_at(&conf6(&name, "forwarding"))?,
                    value_at(&conf6(&name, "force_forwarding"))?,
                ],
            };
            links.push((index, name, values));
        }
        let beside = match version {
            Version::V4 => [
                value_at(&conf4("all", "accept_redirects"))?,
                value_at(&conf4("default", "forwarding"))?,
            ],
            Version::V6 => [
                value_at(&conf6("default", "forwarding"))?,
                value_at(&conf6("default", "force_forwarding"))?,
            ],
        };
        Ok(Forwarding {
            version,
            on,
            beside,
            links,
        })
    }

    /// Returns the line that records this, and fails where the line would
    /// not read back as this, as on a system of more interfaces than a
    /// record keeps: the change is then refused before it is made, rather
    /// than made with a record no later run can put back.
    fn record(&self) -> io::Result<String> {
        let line = self.line();
        if Forwarding::parse(&line).as_ref() == Some(self) {
            return Ok(line);
        }
        Err(io::Error::other(format!(
            "the system's {} interfaces are more than the {MAX_FORWARDING_LINKS} a record of forwarding keeps",
            self.links.len()
        )))
    }

    /// Returns the line of a ledger that keeps this: `forwarding`, the
    /// version, its global setting, the two settings beside it as
    /// `key=value`, `-` for one the system did not have, and each interface
    /// as `index:name=value`, two values apart by a comma for IPv6.
    fn line(&self) -> String {
        use std::fmt::Write;
        let v = |v: &Value| v.clone().unwrap_or_else(|| "-".to_string());
        let [a, b] = self.version.keys();
        let mut out = format!(
            "{}{} {a}={} {b}={}",
            self.version.prefix(),
            u8::from(self.on),
            v(&self.beside[0]),
            v(&self.beside[1]),
        );
        for (index, name, [first, second]) in &self.links {
            let _ = match self.version {
                Version::V4 => write!(out, " {index}:{name}={}", v(first)),
                Version::V6 => write!(out, " {index}:{name}={},{}", v(first), v(second)),
            };
        }
        out
    }

    /// Reads the line [`Forwarding::line`] wrote, as untrusted input:
    /// `None` where it cannot be read.
    fn parse(line: &str) -> Option<Forwarding> {
        let mut words = line.split(' ');
        if words.next()? != "forwarding" {
            return None;
        }
        let version = match words.next()? {
            "ipv4" => Version::V4,
            "ipv6" => Version::V6,
            _ => return None,
        };
        let value = |w: &str| -> Option<Value> {
            match w {
                "-" => Some(None),
                w if value_ok(w) => Some(Some(w.to_string())),
                _ => None,
            }
        };
        let on = match words.next()? {
            "1" => true,
            "0" => false,
            _ => return None,
        };
        let mut beside = [None, None];
        for (key, slot) in version.keys().into_iter().zip(&mut beside) {
            *slot = value(words.next()?.strip_prefix(key)?.strip_prefix('=')?)?;
        }
        let mut links = Vec::new();
        for word in words {
            // The value holds no `=`, and the name may.
            let (key, val) = word.rsplit_once('=')?;
            let (index, name) = key.split_once(':')?;
            let mut vals = val.split(',');
            let first = value(vals.next()?)?;
            let second = match version.per_link() {
                2 => value(vals.next()?)?,
                _ => None,
            };
            if vals.next().is_some() || !conf_name_ok(name) || links.len() >= MAX_FORWARDING_LINKS {
                return None;
            }
            links.push((index.parse().ok()?, name.to_string(), [first, second]));
        }
        Some(Forwarding {
            version,
            on,
            beside,
            links,
        })
    }

    /// Returns each setting a write of the global setting to `by` writes
    /// beside it: its path, what it held before the first change, and what
    /// that write puts there, where it puts something. An interface the
    /// system no longer has by its index and name, as `names` gives them,
    /// is left out.
    fn beside_written(
        &self,
        by: bool,
        names: &std::collections::BTreeMap<u32, String>,
    ) -> Vec<(String, Value, Option<&'static str>)> {
        let bit = |on: bool| if on { "1" } else { "0" };
        let links = self
            .links
            .iter()
            .filter(|(i, n, _)| names.get(i).is_some_and(|m| m == n));
        let mut out = Vec::new();
        match self.version {
            // IPv4's writes itself on each interface and the default, and
            // its opposite on the redirects.
            Version::V4 => {
                out.push((
                    conf4("all", "accept_redirects"),
                    self.beside[0].clone(),
                    Some(bit(!by)),
                ));
                out.push((
                    conf4("default", "forwarding"),
                    self.beside[1].clone(),
                    Some(bit(by)),
                ));
                for (_, n, [a, _]) in links {
                    out.push((conf4(n, "forwarding"), a.clone(), Some(bit(by))));
                }
            }
            // IPv6's writes itself on each interface and the default, and
            // turned off, clears `force_forwarding` too.
            Version::V6 => {
                let force = if by { None } else { Some("0") };
                out.push((
                    conf6("default", "forwarding"),
                    self.beside[0].clone(),
                    Some(bit(by)),
                ));
                out.push((
                    conf6("default", "force_forwarding"),
                    self.beside[1].clone(),
                    force,
                ));
                for (_, n, [a, b]) in links {
                    out.push((conf6(n, "forwarding"), a.clone(), Some(bit(by))));
                    out.push((conf6(n, "force_forwarding"), b.clone(), force));
                }
            }
        }
        out
    }

    /// Puts back the global setting, and every setting its writes put
    /// beside it: each as it was, where it still holds what the last write
    /// of the global setting put there, and as another set it since
    /// otherwise.
    ///
    /// The last write is the change to what the global setting holds now,
    /// or where it holds what it held before already, as a putting back
    /// that a killed process or an error cut short leaves it, the write of
    /// that. Before the global setting is written, `keep` is given what
    /// each setting is to hold after, in the place of this record: the
    /// write sets every interface's own, which then no longer tells which
    /// another set since, so a putting back cut short is finished by the
    /// next from that.
    fn restore(&self, keep: &mut dyn FnMut(&Forwarding) -> io::Result<()>) -> io::Result<()> {
        let names = Netlink::open()?.names()?;
        let now = setting_on(self.version.global())?;
        // Turning global IPv6 forwarding off clears force_forwarding
        // even on links created since the snapshot. Include their
        // explicit overrides in the same recovery record.
        let mut target = self.clone();
        if self.version == Version::V6 && now && !self.on {
            for (index, name) in &names {
                if conf_name_ok(name)
                    && !self.links.iter().any(|(i, n, _)| i == index && n == name)
                    && setting_on(&conf6(name, "force_forwarding"))?
                {
                    target
                        .links
                        .push((*index, name.clone(), [Some("0".to_string()), None]));
                }
            }
        }
        let mut held: Vec<(String, Value, Value)> = Vec::new();
        for (path, before, wrote) in target.beside_written(now, &names) {
            let current = value_at(&path)?;
            let back = match (wrote, &current) {
                (Some(w), Some(c)) if c == w => before,
                _ => current.clone(),
            };
            held.push((path, current, back));
        }
        let moved = now != self.on;
        if moved {
            keep(&target.targets(&held, &names))?;
            write_setting(self.version.global(), if self.on { "1" } else { "0" })?;
        }
        let mut failed = None;
        // Each interface's own IPv6 forwarding goes back too, since the
        // global write set it, and nothing else puts back what an
        // administrator set there. The kernel drops the default routes
        // learned from router advertisements at a write of 1, as at the
        // program's own global write of 1, but keeps those of an interface
        // that takes advertisements while it forwards; while the global
        // setting had every interface forward, no other learned any, so the
        // write takes nothing the system holds.
        for (path, current, back) in held {
            // A setting the write above did not touch is written only
            // where it changes.
            if let Some(v) = back
                && (moved || current.as_ref() != Some(&v))
                && let Err(e) = write_setting(&path, &v)
            {
                failed.get_or_insert(e);
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Returns the record of what each setting is to hold once the global
    /// setting is back, from `held`, each setting [`Forwarding::beside_written`]
    /// gives with what it holds and what it is to hold, in its order.
    fn targets(
        &self,
        held: &[(String, Value, Value)],
        names: &std::collections::BTreeMap<u32, String>,
    ) -> Forwarding {
        let at = |i: usize| held.get(i).and_then(|(_, _, back)| back.clone());
        let per = self.version.per_link();
        let links = self
            .links
            .iter()
            .filter(|(i, n, _)| names.get(i).is_some_and(|m| m == n))
            .enumerate()
            .map(|(k, (i, n, _))| {
                let first = 2 + k * per;
                let second = if per == 2 { at(first + 1) } else { None };
                (*i, n.clone(), [at(first), second])
            })
            .collect();
        Forwarding {
            version: self.version,
            on: self.on,
            beside: [at(0), at(1)],
            links,
        }
    }
}

/// The most interfaces a record of forwarding keeps.
#[cfg(target_os = "linux")]
const MAX_FORWARDING_LINKS: usize = 4096;

/// Sets the resolvers of interface `index`, or with `None` takes back what
/// was set, recorded for `tag`.
pub(crate) fn set_resolvers_of(
    index: u32,
    resolvers: Option<&crate::Resolvers>,
    tag: u8,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        netns::here()?;
        // An interface that has gone has no name to give; where the system
        // does not say whether it is there, nothing is changed.
        let name = match name_of(index) {
            Ok(name) => Some(name),
            Err(e) if e.raw_os_error() == Some(ENODEV_CODE) => None,
            Err(e) => return Err(e),
        };
        self::resolvers(index, name.as_deref(), resolvers, tag)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (index, resolvers, tag);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "resolvers of another interface are not supported on android",
        ))
    }
}

/// Gives interface `index` an address, and returns whether this call made
/// it, recorded for `tag` where it did: an address the interface held
/// already is another's, which the next run with the tag must not remove.
///
/// A tagged address is recorded before it is made, as one being added,
/// and made with the tag's mark: a run killed between the two leaves a
/// line the next run reads, and the mark tells it whether the address
/// there is the run's own or was there before. Where the kernel keeps the
/// mark, as read back once the address is made, that line stays as the
/// record of it, and the address goes, then or at the next run, only
/// where the system holds it with that mark: one another program put in
/// its place since, marked or not, stays. Where the kernel keeps no mark,
/// the line is replaced by one that names the address as made, in one
/// write of the ledger. A change that fails part way leaves the line of
/// the address being added, which the mark keeps right for the next run.
/// An address given again with the same tag, which the system holds with
/// the tag's mark, keeps the line of the call that made it.
pub(crate) fn add_address_of(index: u32, address: Prefix, tag: u8) -> io::Result<bool> {
    let mut netlink = changes()?;
    #[cfg(target_os = "linux")]
    if tag != crate::iface::UNTAGGED {
        let name = name_of(index)?;
        let adding = format!("address-new {index} {name} {address}");
        crate::sys::ledger::add(tag, &adding)?;
        let made = match netlink.add_address_marked(index, address, Some(tag)) {
            Ok(made) => made,
            Err(e) => {
                // Where the system holds no such address with the tag's
                // mark, the refusal made nothing, and the line goes, so that
                // refusals do not fill the ledger; where it cannot say, the
                // line stays for the next run, which the mark keeps right.
                if matches!(netlink.address_mark(index, address), Ok(m) if m != Some(tag)) {
                    let _ = crate::sys::ledger::remove(tag, &adding);
                }
                return Err(e);
            }
        };
        // The line of the address being added names it, with the mark
        // that tells it as the run's own, where the kernel keeps the mark.
        if made && matches!(netlink.address_mark(index, address), Ok(Some(m)) if m == tag) {
            return Ok(true);
        }
        if made {
            let made = format!("address {index} {name} {address}");
            if let Err(e) = crate::sys::ledger::replace_line(tag, &adding, &made) {
                // An address the program is not told of is taken back;
                // where it cannot be, the line of the address being
                // added still names it for the next run.
                return Err(match netlink.remove_address(index, address) {
                    Ok(()) => {
                        let _ = crate::sys::ledger::remove(tag, &adding);
                        e
                    }
                    Err(u) => io::Error::new(
                        e.kind(),
                        format!("{e}; taking the address back failed: {u}"),
                    ),
                });
            }
            return Ok(true);
        }
        // One the interface held is another's: the line goes, and one left
        // by a failure to remove it takes the address away at the next run
        // only where it carries the tag's mark, as one the tag made. One
        // that carries the mark already is the tag's own, given again: the
        // line is the record of an earlier call, and stays.
        if !matches!(netlink.address_mark(index, address), Ok(Some(m)) if m == tag) {
            let _ = crate::sys::ledger::remove(tag, &adding);
        }
        return Ok(false);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = tag;
    netlink.add_address(index, address)
}

/// Takes an address of interface `index` back, unless the system holds it
/// now with another's mark: added again by another since this process's
/// went, it is the other's. One made with the tag's mark, as the kernel
/// kept it, goes only where the system holds it with that mark still, so
/// that one another program put in its place without a mark stays too.
pub(crate) fn remove_address_of(index: u32, address: Prefix, tag: u8) -> io::Result<()> {
    let mut netlink = changes()?;
    #[cfg(target_os = "linux")]
    let theirs = {
        let mark = netlink.address_mark(index, address)?;
        let (i, a) = (index.to_string(), address.to_string());
        let marked = tag != crate::iface::UNTAGGED
            && crate::sys::ledger::read(tag)?.iter().any(|l| {
                matches!(
                    l.split(' ').collect::<Vec<_>>()[..],
                    ["address-new", li, _, la] if li == i && la == a
                )
            });
        if marked {
            mark != Some(tag)
        } else {
            matches!(mark, Some(m) if m != tag)
        }
    };
    #[cfg(not(target_os = "linux"))]
    let theirs = false;
    if !theirs {
        netlink.remove_address(index, address)?;
    }
    // Whatever name the interface had when the address was recorded.
    #[cfg(target_os = "linux")]
    if tag != crate::iface::UNTAGGED {
        let (index, address) = (index.to_string(), address.to_string());
        crate::sys::ledger::remove_where(tag, |l| {
            matches!(
                l.split(' ').collect::<Vec<_>>()[..],
                ["address" | "address-new", i, _, a] if i == index && a == address
            )
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = tag;
    Ok(())
}

/// Returns the name servers the system asks.
pub(crate) fn system_resolvers() -> io::Result<Vec<crate::resolver::SystemResolvers>> {
    #[cfg(target_os = "linux")]
    return resolved::system();
    #[cfg(target_os = "android")]
    android::system::system_resolvers()
}

#[cfg(target_os = "linux")]
pub(crate) fn default_routes() -> io::Result<Vec<DefaultRoute>> {
    Netlink::open()?.default_routes()
}

#[cfg(target_os = "linux")]
pub(crate) fn system_routes() -> io::Result<Vec<crate::route::SystemRoute>> {
    Netlink::open()?.system_routes()
}

#[cfg(target_os = "linux")]
pub(crate) fn system_addresses() -> io::Result<Vec<crate::system::SystemAddress>> {
    Netlink::open()?.system_addresses()
}

#[cfg(target_os = "linux")]
pub(crate) fn system_interfaces() -> io::Result<Vec<crate::system::SystemInterface>> {
    Netlink::open()?.system_interfaces()
}

#[cfg(target_os = "android")]
pub(crate) use crate::sys::poll::Watch;

/// Returns what wakes the watch at each change of the system's networks:
/// Android tells an app of no change through netlink, so the crate's own
/// network callback does.
#[cfg(target_os = "android")]
pub(crate) fn change_socket() -> io::Result<std::sync::Arc<File>> {
    android::watch::socket()
}
/// An Android app reads no routing table of the kernel's, and the system
/// shows it the routes through Java.
#[cfg(target_os = "android")]
pub(crate) use android::system::{
    default_routes, hold_service, release_service, remember, system_addresses, system_interfaces,
    system_routes,
};

pub(crate) fn rule(add: bool, rule: &Rule, tag: u8) -> io::Result<()> {
    changes()?.rule(add, rule, tag)
}

/// Returns the system's rules that look a route up in a table.
pub(crate) fn rules() -> io::Result<Vec<Rule>> {
    Netlink::open()?.rules()
}

/// Adds `route` through interface `index`, tagged `tag`. One the system
/// holds already is no failure.
pub(crate) fn add_route(index: u32, route: &Route, tag: u8) -> io::Result<()> {
    changes()?.add_route(index, route, tag)
}

/// Puts `route` through interface `index`, tagged `tag`, in place of the
/// route to its destination with its metric.
pub(crate) fn replace_route(index: u32, route: &Route, tag: u8) -> io::Result<()> {
    changes()?.replace_route(index, route, tag)
}

/// Removes `route` through interface `index`, tagged `tag`. One already
/// gone is no failure.
pub(crate) fn remove_route(index: u32, route: &Route, tag: u8) -> io::Result<()> {
    changes()?.remove_route(index, route, tag)
}

/// Returns the routes through interface `index` tagged `tag`, in every
/// table.
pub(crate) fn routes_of(index: u32, tag: u8) -> io::Result<Vec<Route>> {
    Netlink::open()?.routes_of(index, tag)
}

/// The device of a TUN or TAP interface.
#[derive(Debug)]
pub(crate) struct Device {
    file: File,
    kind: Kind,
    /// Whether the program made the device non-blocking.
    nonblocking: std::sync::atomic::AtomicBool,
    /// Whether the device is one end of a relay's pair of sockets, not a
    /// device of the kernel's.
    relay: bool,
}

impl Device {
    /// Reads one packet or frame. A device that blocks waits for one even
    /// where its descriptor does not block, as a tunnel Android hands over
    /// does not.
    pub(crate) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(target_os = "android")]
        let mut before = android::renewals();
        loop {
            match (&self.file).read(buf) {
                // The helper relays no empty packet: an empty read of a
                // relay's socket is the helper's end closed.
                Ok(0) if self.relay => return Err(io::ErrorKind::UnexpectedEof.into()),
                // Linux passes the open file itself to an engine. Its
                // mode follows either holder's fcntl, even after handover.
                Err(e)
                    if cfg!(target_os = "android")
                        && e.kind() == io::ErrorKind::WouldBlock
                        && !self.nonblocking.load(std::sync::atomic::Ordering::Acquire) =>
                {
                    crate::sys::wait::readable(self.file.as_raw_fd(), Duration::from_secs(1))?;
                }
                // A change of the tunnel's settings takes the old tunnel
                // down before the new one has the device's number.
                #[cfg(target_os = "android")]
                Err(e) if e.kind() != io::ErrorKind::WouldBlock && !self.relay => {
                    self.again(&mut before, e)?;
                }
                other => return other,
            }
        }
    }

    pub(crate) fn write(&self, packet: &[u8]) -> io::Result<()> {
        let fits = match self.kind {
            Kind::Tun => matches!(packet.first().map(|b| b >> 4), Some(4 | 6)),
            Kind::Tap => packet.len() >= MIN_FRAME,
        };
        if !fits {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                match self.kind {
                    Kind::Tun => "not an IPv4 or IPv6 packet",
                    Kind::Tap => "not an Ethernet frame",
                },
            ));
        }
        let n = if self.relay {
            // SAFETY: `send` reads `packet.len()` bytes at the pointer,
            // which is `packet`, live for the call, and keeps nothing.
            let n = unsafe {
                send(
                    self.file.as_raw_fd(),
                    packet.as_ptr().cast(),
                    packet.len(),
                    MSG_NOSIGNAL,
                )
            };
            // A negative count is the call's failure.
            usize::try_from(n).map_err(|_| io::Error::last_os_error())?
        } else {
            self.put(packet)?
        };
        if n != packet.len() {
            return Err(io::Error::other("the device took part of a packet"));
        }
        Ok(())
    }

    /// Returns where a call that failed with `e` is to be made again, since a
    /// change of the tunnel's settings took the tunnel down beneath it, and
    /// `e` where it is not. A non-blocking device waits for no change.
    #[cfg(target_os = "android")]
    fn again(&self, before: &mut u64, e: io::Error) -> io::Result<()> {
        let waits = !self.nonblocking.load(std::sync::atomic::Ordering::Acquire);
        let end = (!waits).then(std::time::Instant::now);
        match android::renewed_since(before, end) {
            Some(true) => Ok(()),
            Some(false) => Err(e),
            None => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    /// Writes `packet` to the kernel's device, into the new tunnel where a
    /// change of its settings took the old one down.
    fn put(&self, packet: &[u8]) -> io::Result<usize> {
        #[cfg(target_os = "android")]
        {
            let mut before = android::renewals();
            loop {
                match (&self.file).write(packet) {
                    Err(e) if e.kind() != io::ErrorKind::WouldBlock => {
                        self.again(&mut before, e)?;
                    }
                    other => return other,
                }
            }
        }
        #[cfg(not(target_os = "android"))]
        (&self.file).write(packet)
    }

    pub(crate) fn readable(&self, timeout: Duration) -> io::Result<bool> {
        let fd = self.file.as_raw_fd();
        #[cfg(target_os = "android")]
        {
            let mut before = android::renewals();
            let end = crate::deadline(timeout);
            loop {
                let left = end.saturating_duration_since(std::time::Instant::now());
                let ready = crate::sys::wait::readable(fd, left)?;
                // A tunnel that a change of its settings took down reads as
                // ready, with nothing in the new one to read.
                if !ready || self.relay {
                    return Ok(ready);
                }
                if android::renewals() == before && !crate::sys::wait::failed(fd)? {
                    // Asked again, as the new one may have come between.
                    if android::renewals() == before {
                        return Ok(true);
                    }
                }
                match android::renewed_since(&mut before, Some(end)) {
                    Some(true) => {}
                    Some(false) => return Ok(true),
                    None => return Ok(false),
                }
            }
        }
        #[cfg(not(target_os = "android"))]
        crate::sys::wait::readable(fd, timeout)
    }

    pub(crate) fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.nonblocking
            .store(nonblocking, std::sync::atomic::Ordering::Release);
        let fd = self.file.as_raw_fd();
        // SAFETY: `fcntl` with `F_GETFL` takes the descriptor alone and
        // returns its flags; it touches no memory of ours.
        let flags = unsafe { fcntl(fd, F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = if nonblocking {
            flags | O_NONBLOCK
        } else {
            flags & !O_NONBLOCK
        };
        // SAFETY: `fcntl` with `F_SETFL` takes the descriptor and an integer
        // of flags, and touches no memory of ours.
        if unsafe { fcntl(fd, F_SETFL, flags) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }

    /// Lets go of the kernel's device while this one still lives. On Linux
    /// [`Interface::let_go`] has taken the interface, which leaves the
    /// descriptor without one; where the process may no longer do that, and
    /// on Android always, the interface goes with its last descriptor.
    pub(crate) fn close(&self, _borrowed: bool) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if self.relay || tun_flags(&self.file).is_err() {
            return Ok(());
        }
        crate::sys::wait::replace(self.file.as_raw_fd())
    }

    /// Returns the descriptor to hand on, of the one form Linux has.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the same signature as the systems that can fail here"
    )]
    pub(crate) fn handover(&self) -> io::Result<(std::os::fd::RawFd, u8)> {
        Ok((self.file.as_raw_fd(), 0))
    }

    /// Takes a descriptor another process handed on, after the kernel
    /// confirms it is a TUN or TAP device of `kind` without the header of
    /// the device's own.
    pub(crate) fn from_handover(fd: OwnedFd, flavor: u8, kind: Kind) -> io::Result<Device> {
        let file = File::from(fd);
        if flavor == 3 {
            // A relay's socket, whose datagrams are the helper's frames or
            // packets, and which reads and writes as a device does.
            use std::os::unix::fs::FileTypeExt;
            /// `SOCK_SEQPACKET`, the type of a relay's ends on Linux.
            const SOCK_SEQPACKET: c_int = 5;
            // A socket that keeps each message whole, as a relay's does; a
            // stream would run packets together.
            if !file.metadata()?.file_type().is_socket()
                || !matches!(socket_type(&file)?, SOCK_SEQPACKET | SOCK_DGRAM)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the descriptor is not a relay's socket",
                ));
            }
            return Ok(Device {
                file,
                kind,
                nonblocking: std::sync::atomic::AtomicBool::new(false),
                relay: true,
            });
        }
        let flags = tun_flags(&file)?;
        let mode = match kind {
            Kind::Tun => IFF_TUN,
            Kind::Tap => IFF_TAP,
        };
        // A header of the kernel's before each packet, as `IFF_VNET_HDR`
        // asks, would be read as the packet's own bytes.
        if flavor != 0
            || flags & (IFF_TUN | IFF_TAP) != mode
            || flags & IFF_NO_PI == 0
            || flags & IFF_VNET_HDR != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the descriptor is not a device of the kind named",
            ));
        }
        Ok(Device {
            file,
            kind,
            nonblocking: std::sync::atomic::AtomicBool::new(false),
            relay: false,
        })
    }
}

/// Returns the type of the socket `file`, as `SO_TYPE` reads it.
fn socket_type(file: &File) -> io::Result<c_int> {
    unsafe extern "C" {
        fn getsockopt(
            fd: c_int,
            level: c_int,
            name: c_int,
            value: *mut c_void,
            len: *mut u32,
        ) -> c_int;
    }
    /// `SOL_SOCKET` and `SO_TYPE`.
    const SO_TYPE: (c_int, c_int) = (1, 3);
    let mut kind: c_int = 0;
    let mut len = u32::try_from(size_of::<c_int>()).unwrap_or(4);
    // SAFETY: `getsockopt` writes at most `len` bytes, one `int`, into
    // `kind`, and the length into `len`, both live and writable for the
    // call.
    let r = unsafe {
        getsockopt(
            file.as_raw_fd(),
            SO_TYPE.0,
            SO_TYPE.1,
            (&raw mut kind).cast(),
            &raw mut len,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(kind)
}

/// Returns the flags of the TUN device `file`, as `TUNGETIFF` gives them.
fn tun_flags(file: &File) -> io::Result<u16> {
    let mut req = IfReq {
        name: [0; 16],
        flags: 0,
        rest: [0; 22],
    };
    let ptr: *mut c_void = (&raw mut req).cast();
    // SAFETY: `TUNGETIFF` writes one `struct ifreq` at the pointer it is
    // given; `req` is a live, writable `IfReq` with the kernel's layout. On
    // a descriptor that is no TUN device, it fails and writes nothing.
    if unsafe { ioctl(file.as_raw_fd(), TUNGETIFF, ptr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(req.flags)
}

/// Refuses a change whose undo would write over a new lease.
#[cfg(target_os = "linux")]
pub(crate) fn check_resolver_move(index: u32, given: &crate::order::Given) -> io::Result<()> {
    if !resolved::gone() {
        resolved::check_resolver_move(index, given)?;
    }
    if given.own.is_none() && given.others.is_empty() {
        resolvconf::check_release(index)?;
    }
    Ok(())
}

/// Sets the resolvers of interface `index`, named `name` where it is
/// there, or with `None` takes back what the crate set: through
/// systemd-resolved where it runs, which puts back what the link held
/// before; otherwise in `/etc/resolv.conf`, whose journal outlives
/// the interface. Taking back where the crate set nothing changes nothing.
///
/// Fails from a thread in another network namespace than the one this
/// process changes, a taking back too: `resolvectl` finds a link's index in
/// the namespace it runs in. What was set stays the crate's then, for a
/// later call to take back.
#[cfg(target_os = "linux")]
fn resolvers(
    index: u32,
    name: Option<&str>,
    resolvers: Option<&crate::Resolvers>,
    tag: u8,
) -> io::Result<()> {
    netns::here()?;
    if resolvers.is_some() {
        if resolved::runs() {
            return resolved::set(index, name, resolvers, tag);
        }
        let name = name.ok_or_else(|| io::Error::from_raw_os_error(ENODEV_CODE))?;
        return resolvconf::set(index, Some(name), resolvers, tag);
    }
    // Whichever held them when they were set: systemd-resolved may have
    // started or stopped since.
    resolved::set(index, name, None, tag)?;
    resolvconf::set(index, name, None, tag)
}

/// The settings of an interface, through netlink.
///
/// Its socket is of the network namespace the interface was made in, which
/// is the one this process changes, whichever thread uses it. What goes
/// through `/proc/sys` or a system program follows the calling thread, and
/// fails from another namespace.
#[derive(Debug)]
pub(crate) struct Interface {
    index: u32,
    /// The name it was opened with.
    #[cfg(target_os = "linux")]
    name: String,
    netlink: Option<Mutex<Netlink>>,
    /// What the kernel's settings for router advertisements and redirects
    /// held before the crate first changed them, in the order
    /// [`Interface::set_router_advertisements`] writes them, `None` for one
    /// that held no number.
    advertisements: Mutex<Option<Vec<Option<String>>>>,
    /// How systemd-resolved looked local names up on the interface before the
    /// crate turned that off.
    #[cfg(target_os = "linux")]
    local_names: Mutex<Option<resolved::LocalNames>>,
    /// The addresses of the description that the crate made on the
    /// interface: those alone go when the description drops them, or a
    /// change that fails is undone. One the interface held before, such as
    /// one an administrator added, is another's, and so is one the crate
    /// never reached.
    made: Mutex<Vec<Prefix>>,
    /// Whether the interface was taken back already.
    #[cfg(target_os = "linux")]
    gone: std::sync::atomic::AtomicBool,
    /// The `VpnService` tunnel the interface is, on Android.
    #[cfg(target_os = "android")]
    handed: Option<android::Tunnel>,
}

/// The resolvers `/etc/resolv.conf` holds for the interface go with it,
/// as systemd-resolved's go with the link, and so does the interface.
///
/// The crate never makes its interface persistent, so it goes when the
/// last descriptor of its device closes. A holder of a descriptor handed
/// on keeps it while it holds the descriptor, and may make it persistent,
/// which the kernel lets it do without a capability, before or after this
/// drop. So the interface is removed here, whatever its flags: once it has
/// gone, a descriptor of it can no longer make it persistent, and no
/// account given the packets keeps an interface on the machine after the
/// helper's goes.
///
/// All of it goes through the interface's own socket, so that a drop on a
/// thread in another network namespace takes back the same.
#[cfg(target_os = "linux")]
impl Drop for Interface {
    fn drop(&mut self) {
        let _ = self.let_go();
    }
}

#[cfg(target_os = "linux")]
impl Interface {
    /// Takes the interface back, with its resolvers, once: a later
    /// interface may get its name. Each read that waits on its device ends
    /// as the interface goes.
    ///
    /// # Errors
    ///
    /// Fails where its resolvers stay in `/etc/resolv.conf`. A later call
    /// goes on with them, and with an interface the kernel refused to
    /// remove, which goes with its device all the same.
    pub(crate) fn let_go(&self) -> io::Result<()> {
        use std::sync::atomic::Ordering;
        let Some(netlink) = &self.netlink else {
            return Ok(());
        };
        let mut netlink = netlink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.gone.load(Ordering::Acquire) {
            return Ok(());
        }
        let released = resolvconf::release(self.index, &self.name, || netlink.names());
        let away = match netlink.is_tun(self.index, Some(&self.name)) {
            Ok(false) => true,
            Ok(true) => {
                let removed = netlink.remove_link(self.index).is_ok();
                if removed {
                    resolved::forget(self.index);
                }
                removed
            }
            Err(_) => false,
        };
        self.gone.store(away && released.is_ok(), Ordering::Release);
        released
    }

    /// Fails where the interface is gone, though another has its index:
    /// nothing of this one is to be given to that one.
    pub(crate) fn check_there(&self) -> io::Result<()> {
        if self.netlink()?.is_tun(self.index, None)? {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(ENODEV_CODE))
        }
    }

    /// Returns whether the system has the interface still, in its own
    /// network namespace.
    pub(crate) fn is_there(&self) -> io::Result<bool> {
        Ok(self.netlink()?.names()?.contains_key(&self.index))
    }
}

/// How an interface looks local names up, and how it did before the crate's
/// first change of that, where there was one.
#[cfg(target_os = "linux")]
pub(crate) type LookupsHeld = (resolved::LocalNames, Option<resolved::LocalNames>);

/// Returns early with what a `VpnService` tunnel does, where the interface
/// is one.
macro_rules! handed {
    ($self:ident, $t:ident => $e:expr) => {
        #[cfg(target_os = "android")]
        if let Some($t) = &$self.handed {
            return $e;
        }
    };
}

impl Interface {
    pub(crate) fn open(
        name: &str,
        index: u32,
        _kind: Kind,
        system: Option<&crate::SystemTunnel>,
    ) -> io::Result<Interface> {
        #[cfg(target_os = "android")]
        if let Some(crate::tunnel::Handed::Android { vm, service }) = system.map(|s| s.0) {
            // Taken out, as each tunnel is opened once.
            let found = {
                let mut handed = HANDED
                    .lock()
                    .map_err(|_| io::Error::other("the tunnels were poisoned"))?;
                handed
                    .iter()
                    .position(|(i, _, _)| *i == index)
                    .map(|at| handed.remove(at))
                    .map(|(_, fd, s)| (fd, s))
            };
            let (fd, settings) = found.ok_or_else(|| io::Error::from_raw_os_error(19))?;
            return Ok(Interface {
                index,
                netlink: None,
                advertisements: Mutex::new(None),
                #[cfg(target_os = "linux")]
                local_names: Mutex::new(None),
                made: Mutex::new(Vec::new()),
                handed: Some(android::Tunnel::new(vm, service, name, index, fd, settings)),
            });
        }
        #[cfg(target_os = "android")]
        let _ = name;
        let _ = system;
        Ok(Interface {
            index,
            #[cfg(target_os = "linux")]
            name: name.to_string(),
            netlink: Some(Mutex::new(Netlink::open()?)),
            advertisements: Mutex::new(None),
            #[cfg(target_os = "linux")]
            local_names: Mutex::new(None),
            made: Mutex::new(Vec::new()),
            #[cfg(target_os = "linux")]
            gone: std::sync::atomic::AtomicBool::new(false),
            #[cfg(target_os = "android")]
            handed: None,
        })
    }

    fn netlink(&self) -> io::Result<std::sync::MutexGuard<'_, Netlink>> {
        self.netlink
            .as_ref()
            .ok_or_else(|| io::Error::other("the interface has no netlink socket"))?
            .lock()
            .map_err(|_| io::Error::other("the netlink socket was poisoned"))
    }

    /// Refuses a smaller MTU while the kernel has IPv6 state to lose.
    /// Check before the change, leaving any undo free to restore the
    /// previous MTU after a failed attempt to enable IPv6.
    #[cfg(target_os = "linux")]
    pub(crate) fn check_ipv4_only(&self) -> io::Result<()> {
        let mut netlink = self.netlink()?;
        if netlink.addresses(self.index)?.iter().any(Prefix::is_ipv6)
            || netlink
                .system_routes()?
                .iter()
                .any(|r| r.index == self.index && r.route.destination().is_ipv6())
        {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "the interface still holds IPv6 addresses or routes",
            ));
        }
        Ok(())
    }

    pub(crate) fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        handed!(self, t => t.set_mtu(mtu));
        self.netlink()?.set_mtu(self.index, mtu)
    }

    /// Sets a native TAP interface's MAC, and returns whether the system
    /// cleared what the interface was given, as Windows does when it
    /// restarts an adapter for one.
    pub(crate) fn set_mac(&self, mac: [u8; 6]) -> io::Result<bool> {
        handed!(self, _t => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a MAC of a VpnService tunnel is not supported on android",
        )));
        self.netlink()?.set_mac(self.index, mac).map(|()| false)
    }

    pub(crate) fn set_up(&self, up: bool) -> io::Result<()> {
        handed!(self, _t => Ok(()));
        self.netlink()?.set_up(self.index, up)
    }

    /// Gives the interface an address of its description. One it holds
    /// already is no failure, and stays another's: neither dropping it from
    /// the description nor undoing a change takes it away.
    pub(crate) fn add_address(&self, address: Prefix, bare: bool) -> io::Result<()> {
        handed!(self, t => t.add_address(address, bare));
        let mut netlink = self.netlink()?;
        let added = if bare {
            netlink.add_bare_address(self.index, address)?
        } else {
            netlink.add_address(self.index, address)?
        };
        if !added {
            return Ok(());
        }
        // A previous address made separately must have gone.
        crate::system::disown(self.index, address, None);
        let mut made = self
            .made
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !made.contains(&address) {
            if made.len() >= 2 * crate::MAX_ENTRIES {
                // An address the crate could not take back again is not
                // left made.
                netlink.remove_address(self.index, address)?;
                return Err(io::Error::other(
                    "the interface holds the most addresses the crate keeps",
                ));
            }
            made.push(address);
        }
        Ok(())
    }

    /// Takes an address of the description away, where the crate made it.
    pub(crate) fn remove_address(&self, address: Prefix) -> io::Result<()> {
        handed!(self, t => t.remove_address(address));
        // The removal of the first address of a network turns a setting on.
        #[cfg(target_os = "linux")]
        netns::here()?;
        // The netlink socket first, then the list, as an addition takes them.
        let mut netlink = self.netlink()?;
        let mut made = self
            .made
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(at) = made.iter().position(|a| *a == address) else {
            return Ok(());
        };
        // A replacement may have the same address. The description
        // never marks its addresses, and one added separately is its
        // caller's even on a kernel that keeps no mark.
        if !crate::system::owned(self.index, address, None)
            && netlink.address_mark(self.index, address)?.is_none()
        {
            netlink.remove_address(self.index, address)?;
        }
        made.remove(at);
        Ok(())
    }

    pub(crate) fn add_route(&self, route: &Route, tag: u8) -> io::Result<()> {
        handed!(self, t => t.add_route(route));
        self.netlink()?.add_route(self.index, route, tag)
    }

    /// Adds again the routing rules of this process's routes that another
    /// program removed.
    #[cfg(target_os = "linux")]
    pub(crate) fn restore_rules(&self) -> io::Result<()> {
        self.netlink()?.restore_rules()
    }

    pub(crate) fn remove_route(&self, route: &Route, tag: u8) -> io::Result<()> {
        handed!(self, t => t.remove_route(route));
        self.netlink()?.remove_route(self.index, route, tag)
    }

    /// Adds `route` to a `VpnService` tunnel, or with `false` removes it,
    /// and has the system take that change alone, at once.
    #[cfg(target_os = "android")]
    pub(crate) fn route_now(&self, route: &Route, add: bool) -> io::Result<()> {
        handed!(self, t => t.route_now(route, add));
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "an interface outside a VpnService tunnel is not supported on android",
        ))
    }

    /// Ends the changes of a `VpnService` tunnel: the interface is going,
    /// and its device closes next.
    #[cfg(target_os = "android")]
    #[expect(clippy::unnecessary_wraps, reason = "the same signature as macOS")]
    pub(crate) fn close(&self) -> io::Result<()> {
        if let Some(t) = &self.handed {
            t.close();
        }
        Ok(())
    }

    /// Nothing is left to take back: the tunnel goes with its descriptor.
    #[cfg(target_os = "android")]
    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as Linux"
    )]
    pub(crate) fn let_go(&self) -> io::Result<()> {
        Ok(())
    }

    /// Each change of the kernel's took effect as it was made; a
    /// `VpnService` tunnel is established anew.
    #[cfg_attr(
        target_os = "linux",
        expect(
            clippy::unused_self,
            clippy::unnecessary_wraps,
            reason = "the same signature as the systems that apply a batch"
        )
    )]
    pub(crate) fn commit(&self) -> io::Result<()> {
        handed!(self, t => t.commit());
        Ok(())
    }

    /// Returns the settings a change in progress has given a `VpnService`
    /// tunnel so far, where the interface is one.
    #[cfg(target_os = "android")]
    pub(crate) fn pending(&self) -> Option<crate::sys::handed::Settings> {
        self.handed.as_ref().and_then(android::Tunnel::pending)
    }

    /// Puts `settings` back as what a change in progress has given a
    /// `VpnService` tunnel, where the interface is one.
    #[cfg(target_os = "android")]
    pub(crate) fn put_back(&self, settings: crate::sys::handed::Settings) {
        if let Some(t) = &self.handed {
            t.put_back(settings);
        }
    }

    /// Sets the name servers the system asks while the interface is up, or
    /// with `None` takes back those set; settings that outlive the
    /// interface carry `tag`.
    pub(crate) fn set_resolvers(
        &self,
        resolvers: Option<&crate::Resolvers>,
        tag: u8,
    ) -> io::Result<()> {
        handed!(self, t => t.set_resolvers(resolvers));
        #[cfg(target_os = "linux")]
        return self::resolvers(self.index, Some(&self.name), resolvers, tag);
        #[cfg(not(target_os = "linux"))]
        let _ = tag;
        #[cfg(not(target_os = "linux"))]
        match resolvers {
            None => Ok(()),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "resolvers are not supported outside a VpnService tunnel on android",
            )),
        }
    }

    /// Keeps a socket out of the interface: a `VpnService` tunnel's.
    #[cfg_attr(
        target_os = "linux",
        expect(clippy::unused_self, reason = "the same signature as Android")
    )]
    pub(crate) fn protect(&self, socket: i64) -> io::Result<()> {
        handed!(self, t => t.protect(
            i32::try_from(socket).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?
        ));
        let _ = socket;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "keeping a socket out of an interface is not supported on linux; system::bind binds it to another",
        ))
    }

    /// Returns the name the interface has now, which the kernel's settings
    /// of it in `/proc/sys` go by: once an administrator renamed it, the
    /// name it was opened with may be another's.
    ///
    /// # Errors
    ///
    /// Fails with `ENODEV` where the interface has gone, where its name
    /// names no setting's folder of its own, as `all`, and from a thread in
    /// another network namespace, whose settings `/proc/sys` holds there.
    fn name_now(&self) -> io::Result<String> {
        #[cfg(target_os = "linux")]
        netns::here()?;
        let name = self
            .netlink()?
            .names()?
            .remove(&self.index)
            .ok_or_else(|| io::Error::from_raw_os_error(ENODEV_CODE))?;
        if !conf_name_ok(&name) {
            return Err(io::Error::other(format!(
                "the interface's name {name:?} is not one its settings are found by"
            )));
        }
        Ok(name)
    }

    /// Writes the interface's settings for router advertisements and
    /// redirects, and reads each back.
    pub(crate) fn set_router_advertisements(&self, mode: RouterAdvertisements) -> io::Result<()> {
        // An app cannot write the settings of its tunnel's interface. The
        // crate keeps the advertisements the program writes from the
        // system, and takes their routes into the tunnel's settings, where
        // asked: see `crate::advert`.
        handed!(self, _t => {
            let _ = mode;
            Ok(())
        });
        let name = self.name_now()?;
        let v6 = |s: &str| format!("/proc/sys/net/ipv6/conf/{name}/{s}");
        let v4 = |s: &str| format!("/proc/sys/net/ipv4/conf/{name}/{s}");
        let paths = [
            v6("accept_ra_defrtr"),
            v6("autoconf"),
            v6("accept_ra_pinfo"),
            v6("accept_ra"),
            v6("accept_redirects"),
            v4("accept_redirects"),
        ];
        let mut before = self
            .advertisements
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if mode == RouterAdvertisements::System {
            // The system's own handling: what the settings held before
            // the crate's first change of them.
            if let Some(held) = before.as_ref() {
                let writes: Vec<(String, &str)> = paths
                    .iter()
                    .zip(held)
                    .filter_map(|(p, v)| Some((p.clone(), v.as_deref()?)))
                    .collect();
                write_settings(&writes)?;
            }
            *before = None;
            return Ok(());
        }
        if before.is_none() {
            let number = |v: String| {
                let v = v.trim().to_string();
                (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())).then_some(v)
            };
            *before = Some(paths.iter().map(|p| number(read_small(p).ok()?)).collect());
        }
        // The kernel takes nothing from advertisements; for `RoutesOnly`
        // the crate takes their routes from those the program writes, as on
        // every system, since a kernel takes routes alone only where it was
        // built with `CONFIG_IPV6_ROUTE_INFO`.
        let writes: Vec<(String, &str)> = paths.iter().map(|p| (p.clone(), "0")).collect();
        write_settings(&writes)
    }

    /// Has systemd-resolved look local names up on the interface, as it did
    /// before the crate's first change, or with `false` not at all.
    pub(crate) fn set_local_names(&self, on: bool) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let mut before = self
                .local_names
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if on {
                if let Some(held) = before.as_ref()
                    && !resolved::gone()
                {
                    resolved::restore_local_names(self.index, held)?;
                }
                *before = None;
                return Ok(());
            }
            if before.is_none() {
                *before = Some(resolved::local_names(self.index)?);
            }
            resolved::set_local_names(self.index, &resolved::LocalNames::off())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (self, on);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "an app cannot turn off lookups of local names on its tunnel",
            ))
        }
    }

    /// Fails with [`io::ErrorKind::Unsupported`] where the lookups of local
    /// names cannot be put back: while systemd-resolved is stopped it keeps
    /// the interface's settings for when it starts, and asking it to change
    /// them would start it. Once it is gone, there are none to put back.
    #[cfg(target_os = "linux")]
    pub(crate) fn check_local_names_back(&self) -> io::Result<()> {
        let held = self
            .local_names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        if !held || resolved::runs() || resolved::gone() {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "systemd-resolved, which keeps them, does not run",
        ))
    }

    /// Returns how systemd-resolved looks local names up on the interface,
    /// and how it did before the crate's first change.
    #[cfg(target_os = "linux")]
    pub(crate) fn local_names(&self) -> io::Result<LookupsHeld> {
        let before = *self
            .local_names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok((resolved::local_names(self.index)?, before))
    }

    /// Puts back what [`Interface::local_names`] returned.
    #[cfg(target_os = "linux")]
    pub(crate) fn put_local_names(&self, held: &LookupsHeld) -> io::Result<()> {
        let mut before = self
            .local_names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *before = held.1;
        resolved::set_local_names(self.index, &held.0)
    }

    /// Returns whether the resolvers the crate set for the interface are gone
    /// from the system, with nothing of another program's in their place.
    ///
    /// `/etc/resolv.conf` with other servers is another program's.
    #[cfg_attr(
        target_os = "android",
        expect(
            clippy::unnecessary_wraps,
            clippy::unused_self,
            reason = "the same signature as Linux"
        )
    )]
    pub(crate) fn resolvers_gone(&self, _tag: u8) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        return resolved::emptied(self.index);
        #[cfg(not(target_os = "linux"))]
        Ok(false)
    }

    /// Returns whether systemd-resolved looks no local name up on the
    /// interface.
    #[cfg_attr(
        target_os = "android",
        expect(clippy::unnecessary_wraps, reason = "the same signature as Linux")
    )]
    pub(crate) fn local_names_off(&self) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        return Ok(resolved::local_names(self.index)? == resolved::LocalNames::off());
        #[cfg(not(target_os = "linux"))]
        {
            let _ = self;
            Ok(false)
        }
    }

    /// Sets whether the interface forwards IPv4 and IPv6, and reads each
    /// setting back. The kernel forwards the IPv6 packets an interface
    /// receives where forwarding is on for all interfaces, or where the
    /// interface's `force_forwarding` is on, which Linux 6.17 added; on a
    /// kernel without it, IPv6 is forwarded for the interface only where
    /// the system forwards it for all, as [`Interface::forwarding`] reads.
    ///
    /// The interface's own IPv6 `forwarding` is never written: it lets no
    /// packet through by itself, and the kernel, at every write of a value
    /// other than zero there, removes the default routes that every
    /// interface learned from router advertisements.
    ///
    /// Where a write fails, those before it are put back.
    pub(crate) fn set_forwarding(&self, ipv4: bool, ipv6: bool) -> io::Result<()> {
        handed!(self, _t => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "forwarding is not supported on android",
        )));
        let bit = |on: bool| if on { "1" } else { "0" };
        let name = self.name_now()?;
        let v6 = |s: &str| format!("/proc/sys/net/ipv6/conf/{name}/{s}");
        let v4 = format!("/proc/sys/net/ipv4/conf/{name}/forwarding");
        // A version the interface does not have, as IPv6 where it is off,
        // is refused before either is written.
        for (on, path) in [(ipv4, v4.clone()), (ipv6, v6("forwarding"))] {
            if on && !std::path::Path::new(&path).exists() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("the system has no {path} to turn on"),
                ));
            }
        }
        let mut writes = vec![(v4, bit(ipv4))];
        let force = v6("force_forwarding");
        if std::path::Path::new(&force).exists() {
            writes.push((force, bit(ipv6)));
        }
        write_settings(&writes)
    }

    /// Reads whether the kernel forwards what the interface receives:
    /// IPv4 where the interface's own setting is on, which `ip_forward`
    /// sets for every interface at once; IPv6 where the setting for all
    /// interfaces or the interface's `force_forwarding` is on.
    pub(crate) fn forwarding(&self) -> io::Result<(bool, bool)> {
        handed!(self, t => Netlink::open()?.forwarding(Some(t.index())));
        let name = self.name_now()?;
        let on = |path: &str| -> io::Result<bool> {
            match read_small(path) {
                Ok(s) => Ok(s.trim() != "0"),
                // A system without the setting, such as one without IPv6,
                // has it off.
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        };
        let v4 = on(&format!("/proc/sys/net/ipv4/conf/{name}/forwarding"))?;
        let v6 = on("/proc/sys/net/ipv6/conf/all/forwarding")?
            || on(&format!("/proc/sys/net/ipv6/conf/{name}/force_forwarding"))?;
        Ok((v4, v6))
    }

    /// Returns whether the kernel takes IPv4 redirects on the interface: on
    /// one that does not forward, where its own `accept_redirects` or the
    /// one of `all` is on; on one that forwards, where both are
    /// (`ip-sysctl`).
    pub(crate) fn accepts_redirects(&self) -> io::Result<bool> {
        handed!(self, _t => Ok(false));
        let on = |s: &str| -> io::Result<bool> { Ok(read_small(s)?.trim() != "0") };
        let name = self.name_now()?;
        let conf = |s: &str| format!("/proc/sys/net/ipv4/conf/{name}/{s}");
        let all = on("/proc/sys/net/ipv4/conf/all/accept_redirects")?;
        let own = on(&conf("accept_redirects"))?;
        Ok(if on(&conf("forwarding"))? {
            all && own
        } else {
            all || own
        })
    }

    /// Returns whether the kernel answers ARP on the interface for its own
    /// addresses alone, and asks from them alone. The larger of the
    /// interface's setting and the one for all interfaces holds: `arp_ignore`
    /// of 1, 2 or 8 answers for no other interface's address, and
    /// `arp_announce` of 2 asks from the interface's own.
    #[cfg(target_os = "linux")]
    pub(crate) fn answers_only_for_itself(&self) -> io::Result<bool> {
        let name = self.name_now()?;
        let holds = |s: &str| -> io::Result<u32> {
            let read = |of: &str| -> io::Result<u32> {
                let said = read_small(&format!("/proc/sys/net/ipv4/conf/{of}/{s}"))?;
                said.trim().parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("{s} holds no number"))
                })
            };
            Ok(read("all")?.max(read(&name)?))
        };
        Ok(matches!(holds("arp_ignore")?, 1 | 2 | 8) && holds("arp_announce")? == 2)
    }

    pub(crate) fn state(&self, tag: u8) -> io::Result<State> {
        handed!(self, t => t.state());
        let mut n = self.netlink()?;
        let link = n.link(self.index)?;
        Ok(State {
            mtu: link.mtu,
            up: link.up,
            mac: link.mac,
            addresses: n.addresses(self.index)?,
            routes: n.routes_of(self.index, tag)?,
            mtus_differ: false,
            moved: None,
        })
    }
}

/// A netlink socket that hears of changes to links, addresses and routes.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) struct Watch {
    socket: File,
}

#[cfg(target_os = "linux")]
impl Watch {
    pub(crate) fn new() -> io::Result<Watch> {
        let socket = netlink_socket(WATCHED)?;
        // Reads never wait: another reader of the watch may take the
        // message a look found.
        crate::sys::wait::set_nonblocking(socket.as_raw_fd())?;
        Ok(Watch { socket })
    }

    /// Has `waker` woken, as the wait `id`, once a change comes.
    pub(crate) fn register(&self, id: u64, waker: &std::task::Waker) -> io::Result<()> {
        let fd = self.socket.as_raw_fd();
        crate::notify::register(id, crate::notify::Source::Raw(fd), waker, None)
    }

    /// Waits at most `timeout` for a change, then reads away every message
    /// that is there, so that one wait reports any number of changes once.
    pub(crate) fn changed(&self, timeout: Duration) -> io::Result<bool> {
        // A bounded number of reads: changes that keep coming are reported
        // by the next call. The kernel had more changes than the socket
        // could hold where it says ENOBUFS, and dropped some: a change all
        // the same.
        crate::sys::wait::changed(&self.socket, timeout, 64, |e| {
            e.raw_os_error() == Some(ENOBUFS)
        })
    }
}

/// `ENOBUFS`.
#[cfg(target_os = "linux")]
const ENOBUFS: i32 = 105;

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn an_index_is_read_without_a_socket_of_the_internet() {
        let name = |n: &str| {
            let mut z = [0u8; 16];
            z[..n.len()].copy_from_slice(n.as_bytes());
            z
        };
        let lo = index_of(name("lo")).unwrap();
        assert!(lo > 0);
        // No interface has the name: an error, never index 0.
        assert!(index_of(name("nt-none-such")).is_err());
        // A name of all 16 bytes is cut to 15, ended with zero.
        assert!(index_of([b'x'; 16]).is_err());
    }

    #[test]
    fn settings_written_together_go_back_together() {
        let dir = std::env::temp_dir().join(format!("nethertun-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |n: &str| dir.join(n).to_string_lossy().into_owned();
        for n in ["a", "b", "c"] {
            std::fs::write(path(n), "0\n").unwrap();
        }
        let writes: Vec<(String, &str)> = ["a", "b", "c"].iter().map(|n| (path(n), "1")).collect();
        // The third write fails: the two before it go back.
        FAIL_WRITE.with_borrow_mut(|f| *f = Some(path("c")));
        assert!(write_settings(&writes).is_err());
        for n in ["a", "b", "c"] {
            assert_eq!(read_small(&path(n)).unwrap().trim(), "0", "{n}");
        }
        write_settings(&writes).unwrap();
        for n in ["a", "b", "c"] {
            assert_eq!(read_small(&path(n)).unwrap().trim(), "1", "{n}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn an_address_the_crate_did_not_make_is_never_taken_away() {
        if std::env::var_os("NETHERTUN_CONTAINER").is_none() {
            eprintln!("skipped: changes the machine");
            return;
        }
        let ip = |args: &[&str]| {
            let out = std::process::Command::new("ip")
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "ip {args:?}: {out:?}");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        ip(&["link", "add", "nt-made0", "type", "dummy"]);
        let index = Netlink::open()
            .unwrap()
            .names()
            .unwrap()
            .into_iter()
            .find(|(_, n)| n == "nt-made0")
            .unwrap()
            .0;
        let iface = Interface::open("nt-made0", index, Kind::Tun, None).unwrap();
        let theirs: Prefix = "192.0.2.27/24".parse().unwrap();
        let mine: Prefix = "192.0.2.28/24".parse().unwrap();
        ip(&["address", "add", "192.0.2.27/24", "dev", "nt-made0"]);
        // Taken away as the undoing of a change that never reached it
        // takes it, and given and taken away as a description does: it
        // stays the administrator's.
        iface.remove_address(theirs).unwrap();
        let untouched = ip(&["address", "show", "dev", "nt-made0"]);
        iface.add_address(theirs, false).unwrap();
        iface.remove_address(theirs).unwrap();
        // One the crate made goes.
        iface.add_address(mine, false).unwrap();
        let made = ip(&["address", "show", "dev", "nt-made0"]);
        iface.remove_address(mine).unwrap();
        let after = ip(&["address", "show", "dev", "nt-made0"]);
        drop(iface);
        ip(&["link", "del", "nt-made0"]);
        assert!(untouched.contains("192.0.2.27/24"), "{untouched}");
        assert!(made.contains("192.0.2.28/24"), "{made}");
        assert!(after.contains("192.0.2.27/24"), "{after}");
        assert!(!after.contains("192.0.2.28/24"), "{after}");
    }

    #[test]
    fn a_setting_the_system_lacks_is_off_and_cannot_be_turned_on() {
        let path = std::env::temp_dir()
            .join("nethertun-none-such")
            .join("forwarding");
        let path = path.to_str().unwrap();
        assert!(write_setting(path, "0").is_ok());
        assert_eq!(
            write_setting(path, "1").unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn a_process_is_told_by_its_id_and_start() {
        let stat = "4242 (a (b) c) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 777 19 20";
        assert_eq!(token_of(stat), Some("p4242.777".to_string()));
        for n in 0..stat.len() {
            let _ = token_of(&stat[..n]);
        }
        assert_eq!(token_of("x (y) S"), None);
        // One that ended, and waits for its parent, is no process that
        // runs; one whose first thread alone ended is.
        let ended = "7 (a) Z 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 1 18 777 19";
        assert_eq!(token_of(ended), None);
        assert_eq!(token_of(&ended.replace(") Z", ") X")), None);
        assert_eq!(
            token_of(&ended.replace("16 1 18", "16 2 18")),
            Some("p7.777".to_string())
        );
        // A name that is not UTF-8, whole or cut inside a character, as the
        // kernel cuts it at 15 bytes.
        for name in [&b"caf\xe9"[..], b"tunnel-servic-\xc3"] {
            let mut raw = b"4242 (".to_vec();
            raw.extend_from_slice(name);
            raw.extend_from_slice(b") S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 777 19 20");
            assert_eq!(
                token_of(&String::from_utf8_lossy(&raw)),
                Some("p4242.777".to_string())
            );
        }
        let mut rng = crate::fuzz::Rng::new(0x73);
        for _ in 0..crate::fuzz::rounds() {
            let cut = crate::fuzz::mutate(&mut rng, stat.as_bytes());
            if let Some(token) = token_of(&String::from_utf8_lossy(&cut)) {
                assert!(token.len() <= 43 && token.starts_with('p'), "{token}");
            }
        }
        let me = owner().unwrap();
        assert!(me.len() <= MAX_OWNER);
        assert_eq!(owner_runs(&me).unwrap(), Some(true));
        let here = pid_namespace().unwrap();
        for ended in ["p1.0", "x", "p/../1.0"] {
            assert_eq!(owner_runs(ended).unwrap(), Some(false));
            assert_eq!(owner_runs(&format!("{ended}.{here}")).unwrap(), Some(false));
        }
        // No process has the ID.
        let none = format!("p4294967294.1.{here}");
        assert_eq!(owner_runs(&none).unwrap(), Some(false));
        // One of another process namespace cannot be seen.
        let other = format!("p4294967294.1.{}", here + 1);
        assert_eq!(owner_runs(&other).unwrap(), None);
    }

    #[test]
    fn a_process_that_ended_and_was_not_waited_for_runs_no_more() {
        let mut child = std::process::Command::new("sleep")
            .arg("0.2")
            .spawn()
            .unwrap();
        let pid = child.id().to_string();
        let token = owner_of(&pid).unwrap().unwrap();
        assert_eq!(owner_runs(&token).unwrap(), Some(true));
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while owner_runs(&token).unwrap() == Some(true) && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        let ran = owner_runs(&token).unwrap() == Some(true);
        let there = std::path::Path::new(&format!("/proc/{pid}/stat")).exists();
        child.wait().unwrap();
        assert!(there && !ran);
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn without_a_cookie_a_ledger_is_dropped_and_not_acted_on() {
        const TAG: u8 = 234;
        if std::env::var_os("NETHERTUN_CONTAINER").is_none() {
            eprintln!("skipped: changes the machine");
            return;
        }
        let _serial = crate::state::serial();
        let tun = crate::Tun::create(&crate::Config::new("nt-old0")).unwrap();
        let setting = "/proc/sys/net/ipv4/conf/nt-old0/promote_secondaries";
        let address: Prefix = "10.97.80.5/24".parse().unwrap();
        // Whether the next run with the tag acts on what one before it, or
        // one of a namespace that had this one's number, recorded.
        let acts = |no_cookie: bool| {
            let index = tun.index();
            Netlink::open()
                .unwrap()
                .add_address(index, address)
                .unwrap();
            std::fs::write(setting, "1").unwrap();
            crate::sys::ledger::add(TAG, &format!("address {index} nt-old0 {address}")).unwrap();
            let promote = crate::sys::ledger::records().unwrap().join("promote");
            crate::sys::ledger::replace(&promote, format!("{index} nt-old0 0\n").as_bytes())
                .unwrap();
            netns::NO_COOKIE.set(no_cookie);
            let cleaned = cleanup(TAG);
            netns::NO_COOKIE.set(false);
            cleaned.unwrap();
            assert_eq!(crate::sys::ledger::read(TAG).unwrap(), Vec::<String>::new());
            assert!(!promote.exists());
            let held = Netlink::open().unwrap().addresses(index).unwrap();
            (
                !held.contains(&address),
                read_small(setting).unwrap().trim() == "0",
            )
        };
        assert_eq!(acts(true), (false, false));
        assert_eq!(acts(false), (true, true));
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn a_putting_back_of_forwarding_cut_short_keeps_what_another_set() {
        const GLOBAL: &str = "/proc/sys/net/ipv4/ip_forward";
        if std::env::var_os("NETHERTUN_CONTAINER").is_none() {
            eprintln!("skipped: changes the machine");
            return;
        }
        let ip = |args: &[&str]| {
            let _ = std::process::Command::new("ip").args(args).output();
        };
        let own = |n: &str| conf4(n, "forwarding");
        let global_before = read_small(GLOBAL).unwrap();
        for n in ["nt-fwd8", "nt-fwd9"] {
            ip(&["tuntap", "add", "dev", n, "mode", "tun"]);
        }
        write_setting(GLOBAL, "0").unwrap();
        // Two interfaces forward of their own while the system does not.
        write_setting(&own("nt-fwd8"), "1").unwrap();
        write_setting(&own("nt-fwd9"), "1").unwrap();
        let before = Forwarding::read(Version::V4).unwrap();
        // The program's change sets every interface's; then another turns
        // nt-fwd9's off.
        write_setting(GLOBAL, "1").unwrap();
        write_setting(&own("nt-fwd9"), "0").unwrap();
        // The putting back is cut short just after its write of the global
        // setting, which sets every interface's off.
        let mut kept = None;
        let cut = before.restore(&mut |target| {
            kept = Some(target.clone());
            Err(io::Error::other("cut short"))
        });
        assert!(cut.is_err());
        write_setting(GLOBAL, "0").unwrap();
        // The next run finishes it from what was kept: nt-fwd8 forwards
        // again, and nt-fwd9 keeps what the other set.
        let kept = Forwarding::parse(&kept.unwrap().record().unwrap()).unwrap();
        kept.restore(&mut |_| Ok(())).unwrap();
        let held8 = read_small(&own("nt-fwd8")).unwrap();
        let held9 = read_small(&own("nt-fwd9")).unwrap();
        write_setting(GLOBAL, global_before.trim()).unwrap();
        for n in ["nt-fwd8", "nt-fwd9"] {
            ip(&["tuntap", "del", "dev", n, "mode", "tun"]);
        }
        assert_eq!(held8.trim(), "1");
        assert_eq!(held9.trim(), "0");
    }

    #[test]
    fn the_record_of_forwarding_is_read_as_untrusted() {
        let v6 = Forwarding {
            version: Version::V6,
            on: true,
            beside: [None, Some("0".to_string())],
            links: vec![(3, "eth1".to_string(), [Some("1".to_string()), None])],
        };
        let v4 = Forwarding {
            version: Version::V4,
            on: false,
            beside: [Some("1".to_string()), Some("0".to_string())],
            links: vec![(3, "eth1".to_string(), [Some("1".to_string()), None])],
        };
        for f in [&v4, &v6] {
            let line = f.record().unwrap();
            assert!(line.starts_with(f.version.prefix()), "{line}");
            assert_eq!(Forwarding::parse(&line).as_ref(), Some(f));
        }
        assert_eq!(
            v4.line(),
            "forwarding ipv4 0 r=1 d=0 3:eth1=1",
            "one value for each interface of IPv4"
        );
        assert_eq!(v6.line(), "forwarding ipv6 1 d=- f=0 3:eth1=1,-");
        // A name may hold a comma or an equals sign, which reads back.
        let odd = Forwarding {
            links: vec![
                (
                    4,
                    "lan,1".to_string(),
                    [Some("1".to_string()), Some("0".to_string())],
                ),
                (5, "a=b,c".to_string(), [None, Some("1".to_string())]),
            ],
            ..v6.clone()
        };
        assert_eq!(
            Forwarding::parse(&odd.record().unwrap()).as_ref(),
            Some(&odd)
        );
        for name in ["a b", "a/b", "a:b", "all", "..", "a\u{fffd}"] {
            assert!(!conf_name_ok(name), "{name}");
        }
        for bad in [
            "forwarding",
            "forwarding ipv4",
            "forwarding ipv5 1 r=1 d=0",
            "forwarding ipv4 2 r=1 d=0",
            "forwarding ipv4 1 r=x d=0",
            "forwarding ipv4 1 d=0 r=1",
            "forwarding ipv4 1 r=1",
            "forwarding ipv4 1 r=1 d=0 3:../x=1",
            "forwarding ipv4 1 r=1 d=0 3:all=1",
            "forwarding ipv4 1 r=1 d=0 3:eth1=1,0",
            "forwarding ipv6 1 d=1 f=0 3:eth1=1",
            "forwarding ipv6 1 d=1 f=0 3:eth1=1,0,0",
            "forwarding ipv4 1 r=1 d=0 x:eth1=1",
            "forwarding ipv4 1 r=1 d=0 q=1",
            // The form of an earlier run, of both versions in one line.
            "forwarding 1 0 r=1 d4=0 d6=0 f6=0",
            "resolvers 1 0",
        ] {
            assert_eq!(Forwarding::parse(bad), None, "{bad}");
        }
        let line = v6.line();
        for n in 0..line.len() {
            let _ = Forwarding::parse(&line[..n]);
        }
        let mut rng = crate::fuzz::Rng::new(0x74);
        for _ in 0..crate::fuzz::rounds() {
            let cut = crate::fuzz::mutate(&mut rng, line.as_bytes());
            let _ = Forwarding::parse(&String::from_utf8_lossy(&cut));
        }
        // A system of more interfaces than a record keeps has its change
        // refused before it is made, rather than recorded where no later
        // run could read it.
        let many = Forwarding {
            links: (0..=MAX_FORWARDING_LINKS)
                .map(|i| (u32::try_from(i).unwrap() + 1, format!("l{i}"), [None, None]))
                .collect(),
            ..v4.clone()
        };
        assert!(many.record().is_err());
        let most = Forwarding {
            links: many.links[..MAX_FORWARDING_LINKS].to_vec(),
            ..v4
        };
        assert!(most.record().is_ok());
    }
}
