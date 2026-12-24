//! Binding a socket to an interface, whatever the routes say: the call a
//! program makes on a connection that must keep to the uplink, such as a
//! VPN client's to its server, while everything else goes through a
//! gateway. Each system has its own option for it, set by hand and read
//! back:
//!
//! - Linux: `SO_BINDTOIFINDEX`, from Linux 5.1, which needs `CAP_NET_RAW`
//!   before Linux 5.7, and from then on for a socket bound already;
//! - macOS and iOS: `IP_BOUND_IF` and `IPV6_BOUND_IF`, by the socket's
//!   family;
//! - Android: `android_setsocknetwork`, to the network on the interface,
//!   and through the app's own tunnel `SO_BINDTOIFINDEX` as well, since a
//!   socket kept to a VPN's network leaves by the one beneath where the
//!   tunnel has no route. Linux lets an app do that from 5.7, once for a
//!   socket;
//! - Windows: `IP_UNICAST_IF`, its index in network order, and
//!   `IPV6_UNICAST_IF`.

use std::io;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
use std::ffi::{c_int, c_void};

#[cfg(any(target_os = "linux", target_os = "android"))]
unsafe extern "C" {
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, len: *mut u32)
    -> c_int;
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
unsafe extern "C" {
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, len: *mut u32)
    -> c_int;
    fn getsockname(fd: c_int, address: *mut u8, len: *mut u32) -> c_int;
}

#[cfg(windows)]
#[link(name = "ws2_32")]
unsafe extern "system" {
    fn setsockopt(s: usize, level: i32, name: i32, value: *const u8, len: i32) -> i32;
    fn getsockopt(s: usize, level: i32, name: i32, value: *mut u8, len: *mut i32) -> i32;
    fn WSAGetLastError() -> i32;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const SOL_SOCKET: c_int = 1;
#[cfg(any(target_os = "linux", target_os = "android"))]
const SO_BINDTOIFINDEX: c_int = 62;
#[cfg(any(target_os = "linux", target_os = "android"))]
const SO_DOMAIN: c_int = 39;
#[cfg(any(target_os = "linux", target_os = "android"))]
const AF_INET6_LINUX: c_int = 10;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
const IPPROTO_IP: c_int = 0;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
const IPPROTO_IPV6: c_int = 41;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
const IP_BOUND_IF: c_int = 25;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
const IPV6_BOUND_IF: c_int = 125;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
const AF_INET6_MACOS: u8 = 30;

#[cfg(windows)]
const IPPROTO_IP: i32 = 0;
#[cfg(windows)]
const IPPROTO_IPV6: i32 = 41;
#[cfg(windows)]
const IP_UNICAST_IF: i32 = 31;
#[cfg(windows)]
const IPV6_UNICAST_IF: i32 = 31;
#[cfg(windows)]
const AF_INET6_WINDOWS: i32 = 23;
#[cfg(windows)]
const SOL_SOCKET: i32 = 0xffff;
/// `SO_PROTOCOL_INFOW`, which gives a socket's `WSAPROTOCOL_INFOW`, whose
/// `iAddressFamily` is at byte 76 of its 628.
#[cfg(windows)]
const SO_PROTOCOL_INFOW: i32 = 0x2005;
#[cfg(windows)]
const FAMILY_AT: usize = 76;

/// Sets an option of an `int` on `fd`, and reads it back.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
fn set_int(fd: c_int, level: c_int, name: c_int, value: c_int) -> io::Result<()> {
    let len = u32::try_from(size_of::<c_int>()).unwrap_or(4);
    // SAFETY: reads `len` bytes of the option from `value`, an `int`.
    if unsafe { setsockopt(fd, level, name, (&raw const value).cast(), len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut now: c_int = 0;
    let mut got = len;
    // SAFETY: writes at most `got` bytes of the option into `now`, an
    // `int`, and its length into `got`.
    if unsafe { getsockopt(fd, level, name, (&raw mut now).cast(), &raw mut got) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if got != len || now != value {
        return Err(io::Error::other(
            "the socket does not hold the interface set",
        ));
    }
    Ok(())
}

/// Returns whether the kernel lets an app hold a socket to an interface with
/// [`SO_BINDTOIFINDEX`]: Linux 5.7 or later.
#[cfg(target_os = "android")]
pub(crate) fn apps_may() -> bool {
    static MAY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *MAY.get_or_init(|| {
        unsafe extern "C" {
            fn uname(names: *mut u8) -> c_int;
        }
        // `struct utsname`: six strings of 65 bytes, the third the release.
        let mut names = [0u8; 6 * 65];
        // SAFETY: writes one `struct utsname` into `names`, of its size.
        let told = unsafe { uname(names.as_mut_ptr()) } == 0;
        let release: Vec<u8> = names[130..195]
            .iter()
            .copied()
            .take_while(|b| *b != 0)
            .collect();
        told && since(&String::from_utf8_lossy(&release), (5, 7))
    })
}

/// Returns whether the kernel release `release`, such as `6.6.66-android15`,
/// is of `version` or later.
#[cfg(any(target_os = "android", test))]
fn since(release: &str, version: (u32, u32)) -> bool {
    let mut numbers = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|n| n.parse::<u32>().ok());
    match (numbers.next().flatten(), numbers.next().flatten()) {
        (Some(major), Some(minor)) => (major, minor) >= version,
        _ => false,
    }
}

/// Returns the index of the interface `fd` is bound to, or 0 where it is
/// bound to none or the kernel, before Linux 5.1, cannot tell.
#[cfg(target_os = "android")]
pub(crate) fn index_held(fd: c_int) -> u32 {
    let mut now: c_int = 0;
    let mut len = u32::try_from(size_of::<c_int>()).unwrap_or(4);
    // SAFETY: writes at most `len` bytes of the option into `now`, an
    // `int`, and its length into `len`.
    let got = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_BINDTOIFINDEX,
            (&raw mut now).cast(),
            &raw mut len,
        )
    };
    if got < 0 {
        return 0;
    }
    u32::try_from(now).unwrap_or(0)
}

/// Returns whether the socket `fd` is of IPv6.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn is_ipv6(fd: i64) -> io::Result<bool> {
    let fd = c_int::try_from(fd).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut family: c_int = 0;
    let mut len = u32::try_from(size_of::<c_int>()).unwrap_or(4);
    // SAFETY: writes at most `len` bytes of the option into `family`, an
    // `int`, and its length into `len`.
    if unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_DOMAIN,
            (&raw mut family).cast(),
            &raw mut len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(family == AF_INET6_LINUX)
}

/// Binds the socket `fd` to interface `index`.
#[cfg(target_os = "linux")]
pub(crate) fn bind(fd: i64, index: u32) -> io::Result<()> {
    let fd = c_int::try_from(fd).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    to_index(fd, index)
}

/// Binds the socket `fd` to the interface `index` itself.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn to_index(fd: c_int, index: u32) -> io::Result<()> {
    let index = c_int::try_from(index).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    set_int(fd, SOL_SOCKET, SO_BINDTOIFINDEX, index)
}

/// Returns whether the socket `fd` is of IPv6.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
pub(crate) fn is_ipv6(fd: i64) -> io::Result<bool> {
    let fd = c_int::try_from(fd).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut address = [0u8; 128];
    let mut len = 128u32;
    // SAFETY: writes at most `len` bytes of the socket's address into
    // `address`, which has that many, and its length into `len`.
    if unsafe { getsockname(fd, address.as_mut_ptr(), &raw mut len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // A `struct sockaddr` starts with its length, then its family.
    if len < 2 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(address[1] == AF_INET6_MACOS)
}

/// Binds the socket `fd` to interface `index`, by its family.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
pub(crate) fn bind(fd: i64, index: u32) -> io::Result<()> {
    let v6 = is_ipv6(fd)?;
    let fd = c_int::try_from(fd).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let index = c_int::try_from(index).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    if v6 {
        set_int(fd, IPPROTO_IPV6, IPV6_BOUND_IF, index)
    } else {
        set_int(fd, IPPROTO_IP, IP_BOUND_IF, index)
    }
}

/// Returns the calling thread's last error of Windows Sockets.
#[cfg(windows)]
fn wsa_error() -> io::Error {
    // SAFETY: reads the calling thread's last error of Windows Sockets.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

/// Returns whether the socket `s` is of IPv6, from its protocol's
/// description, which a socket that is not bound yet has too.
#[cfg(windows)]
pub(crate) fn is_ipv6(s: i64) -> io::Result<bool> {
    let s = usize::try_from(s).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut info = [0u8; 640];
    let mut len = 640i32;
    // SAFETY: writes at most `len` bytes of the socket's
    // `WSAPROTOCOL_INFOW` into `info`, which has that many, and its length
    // into `len`.
    if unsafe {
        getsockopt(
            s,
            SOL_SOCKET,
            SO_PROTOCOL_INFOW,
            info.as_mut_ptr(),
            &raw mut len,
        )
    } != 0
    {
        return Err(wsa_error());
    }
    let family = info
        .get(FAMILY_AT..FAMILY_AT + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map_or(0, i32::from_ne_bytes);
    Ok(family == AF_INET6_WINDOWS)
}

/// Binds the socket `s` to interface `index`, by its family.
#[cfg(windows)]
pub(crate) fn bind(s: i64, index: u32) -> io::Result<()> {
    let v6 = is_ipv6(s)?;
    let s = usize::try_from(s).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let error = wsa_error;
    // IPv4 takes the index in network order, IPv6 in the host's.
    let (level, name, value) = if v6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index.to_ne_bytes())
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be_bytes())
    };
    // SAFETY: reads the 4 bytes of the option from `value`.
    if unsafe { setsockopt(s, level, name, value.as_ptr(), 4) } != 0 {
        return Err(error());
    }
    let mut now = [0u8; 4];
    let mut got = 4i32;
    // SAFETY: writes at most `got` bytes of the option into `now`, which
    // has that many, and its length into `got`.
    if unsafe { getsockopt(s, level, name, now.as_mut_ptr(), &raw mut got) } != 0 {
        return Err(error());
    }
    // Windows takes IPv4's index in network order and gives it back in the
    // host's, so either holds.
    if now != value && u32::from_ne_bytes(now) != index {
        return Err(io::Error::other(
            "the socket does not hold the interface set",
        ));
    }
    Ok(())
}

/// Binds the socket `fd` to the system's network on interface `index`:
/// on Android, a socket keeps to a network, not to an interface.
#[cfg(target_os = "android")]
pub(crate) fn bind(fd: i64, index: u32) -> io::Result<()> {
    super::linux::android::system::bind(fd, index)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos",
    windows
)))]
pub(crate) fn is_ipv6(_: i64) -> io::Result<bool> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos",
    windows
)))]
pub(crate) fn bind(_: i64, _: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "binding a socket to an interface is not supported on {}",
            std::env::consts::OS
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::since;

    #[test]
    fn a_kernels_release_is_compared_by_its_numbers() {
        for new in [
            "5.7.0",
            "5.10.198-android13",
            "6.6.66-android15-8-gd0c43a",
            "10.0",
        ] {
            assert!(since(new, (5, 7)), "{new}");
        }
        for old in [
            "5.6.19",
            "4.19.113",
            "3.18",
            "5",
            "",
            "x.y",
            "99999999999.1",
        ] {
            assert!(!since(old, (5, 7)), "{old}");
        }
    }
}
