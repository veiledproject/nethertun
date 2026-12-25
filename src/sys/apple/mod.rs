//! What macOS and iOS share: the routing socket and the routing table, in
//! `rtsock`; a utun device; and the settings of a Network Extension's
//! packet tunnel, in `ne`.
//!
//! The calls safe Rust cannot make are here, written by hand: `fcntl`,
//! which keeps a descriptor from programs the process starts and sets
//! non-blocking mode, and the adoption of a utun's descriptor that a
//! packet tunnel provider holds.

#![cfg_attr(
    any(target_os = "ios", target_os = "tvos", target_os = "visionos"),
    expect(
        dead_code,
        reason = "what iOS lets no app do: make a utun, change routes"
    )
)]

use std::ffi::c_int;
use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::time::Duration;

use crate::tunnel::{Handed, SystemTunnel};

pub(crate) mod ne;
pub(crate) mod rtsock;
pub(crate) mod table;
pub(crate) mod tunnel;

unsafe extern "C" {
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
    fn sysctlbyname(
        name: *const std::ffi::c_char,
        old: *mut std::ffi::c_void,
        old_len: *mut usize,
        new: *const std::ffi::c_void,
        new_len: usize,
    ) -> c_int;
}

/// Reads an integer setting of the kernel by its name.
fn setting(name: &std::ffi::CStr) -> io::Result<i32> {
    let mut value = 0i32;
    let mut len = size_of::<i32>();
    // SAFETY: writes at most `len` bytes of the setting into `value`, an
    // `i32` of that size, and the length back into `len`; reads the name,
    // ended with zero.
    let r = unsafe {
        sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast(),
            &raw mut len,
            std::ptr::null(),
            0,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

/// Returns the kernel's id of this start of the machine, another at each,
/// which names a folder of the crate's.
///
/// # Errors
///
/// Fails where the kernel gives none, or one of another form.
#[cfg(target_os = "macos")]
pub(crate) fn boot() -> io::Result<String> {
    let mut id = [0u8; 64];
    let mut len = id.len();
    // SAFETY: writes at most `len` bytes of the setting into `id`, which
    // has as many, and the length back into `len`; reads the name, ended
    // with zero.
    let r = unsafe {
        sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            id.as_mut_ptr().cast(),
            &raw mut len,
            std::ptr::null(),
            0,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    id.get(..len)
        .and_then(|b| std::ffi::CStr::from_bytes_with_nul(b).ok())
        .and_then(|s| s.to_str().ok())
        .filter(|s| is_boot(s))
        .map(str::to_string)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "the kernel gives no id of this start of the machine",
            )
        })
}

/// Returns whether `id` has the form of the kernel's id of a start of the
/// machine: a UUID as text, and not the one of zeros alone, which names
/// none.
#[cfg(target_os = "macos")]
pub(crate) fn is_boot(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
        && id.bytes().any(|b| !matches!(b, b'0' | b'-'))
}

/// Writes an integer setting of the kernel by its name, and reads it back.
/// An app on iOS sets none.
#[cfg(target_os = "macos")]
fn set_setting(name: &std::ffi::CStr, value: i32) -> io::Result<()> {
    // SAFETY: reads the name, ended with zero, and the new value, an `i32`
    // of the length given; writes nothing back.
    let r = unsafe {
        sysctlbyname(
            name.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            (&raw const value).cast(),
            size_of::<i32>(),
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    if setting(name)? != value {
        return Err(io::Error::other(format!(
            "{} does not hold {value}",
            name.to_string_lossy()
        )));
    }
    Ok(())
}

/// The kernel's settings of forwarding, IPv4's then IPv6's.
const FORWARDING: [&std::ffi::CStr; 2] = [c"net.inet.ip.forwarding", c"net.inet6.ip6.forwarding"];

/// Sets whether the system forwards IPv4 and IPv6, for every interface.
/// Where one family fails, both are put back as they were, so a failed call
/// changes neither.
#[cfg(target_os = "macos")]
pub(crate) fn set_forwarding(ipv4: bool, ipv6: bool) -> io::Result<()> {
    set_both(
        [i32::from(ipv4), i32::from(ipv6)],
        |i| setting(FORWARDING[i]),
        |i, value| set_setting(FORWARDING[i], value),
    )
}

/// Sets the two settings `read` and `write` reach by their place to
/// `values`, and where a write fails, writes back each one's earlier value,
/// the failed one's too, since a write can take before its check fails.
/// Says where putting one back failed too.
#[cfg_attr(
    not(any(target_os = "macos", test)),
    expect(dead_code, reason = "an app on iOS sets no forwarding")
)]
fn set_both(
    values: [i32; 2],
    read: impl Fn(usize) -> io::Result<i32>,
    write: impl Fn(usize, i32) -> io::Result<()>,
) -> io::Result<()> {
    let before = [read(0)?, read(1)?];
    for (i, value) in values.into_iter().enumerate() {
        let Err(e) = write(i, value) else {
            continue;
        };
        let undone: Vec<String> = (0..=i)
            .filter(|j| read(*j).ok() != Some(before[*j]))
            .filter_map(|j| write(j, before[j]).err())
            .map(|e| e.to_string())
            .collect();
        if undone.is_empty() {
            return Err(e);
        }
        return Err(io::Error::new(
            e.kind(),
            format!(
                "{e}; putting forwarding back as it was failed too: {}",
                undone.join("; ")
            ),
        ));
    }
    Ok(())
}

/// Returns whether the system forwards IPv4 and IPv6 at all, which Apple's
/// systems set for every interface at once.
pub(crate) fn forwarding() -> io::Result<(bool, bool)> {
    Ok((setting(FORWARDING[0])? != 0, setting(FORWARDING[1])? != 0))
}

const F_SETFD: c_int = 2;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const FD_CLOEXEC: c_int = 1;
const O_NONBLOCK: c_int = 0x4;
/// The protocol families before each packet, `AF_INET` and `AF_INET6`.
const FAMILY_INET: u32 = 2;
const FAMILY_INET6: u32 = 30;

/// Keeps a descriptor from the programs the process starts.
pub(crate) fn cloexec(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: `fcntl` with `F_SETFD` takes the descriptor and an integer of
    // flags, and touches no memory of ours.
    if unsafe { fcntl(fd.as_raw_fd(), F_SETFD, FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sets or clears non-blocking mode on a descriptor.
pub(crate) fn set_nonblocking(fd: RawFd, nonblocking: bool) -> io::Result<()> {
    // SAFETY: `fcntl` with `F_GETFL` takes the descriptor alone and returns
    // its flags; it touches no memory of ours.
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let flags = if nonblocking {
        flags | O_NONBLOCK
    } else {
        flags & !O_NONBLOCK
    };
    // SAFETY: `fcntl` with `F_SETFL` takes the descriptor and an integer of
    // flags, and touches no memory of ours.
    if unsafe { fcntl(fd, F_SETFL, flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A utun device: one the crate made, or the crate's own descriptor of
/// one a packet tunnel provider holds, which it closes when it drops.
#[derive(Debug)]
pub(crate) struct Utun {
    file: File,
    /// The provider's tunnel, which no other device takes while this one
    /// lives.
    claim: std::sync::Mutex<Option<Claim>>,
    /// Whether the utun is a provider's, not one the crate made.
    lent: bool,
}

/// The providers whose tunnel is a device now, by the provider's address.
static CLAIMED: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(Vec::new());

/// A provider's tunnel taken as a device, given back when it drops: two
/// interfaces of one tunnel would each hand the provider settings of its
/// own, and the first to go would clear the other's. It holds the tunnel,
/// so that no other provider comes to the address while it is claimed.
#[derive(Debug)]
pub(crate) struct Claim(SystemTunnel);

/// Returns the address of the provider of `system`, or 0 where it has none.
fn provider_of(system: &SystemTunnel) -> usize {
    match system.0 {
        Handed::Apple { provider, .. } => provider,
        Handed::Android { .. } => 0,
    }
}

/// Fails where `claimed` holds `provider`, whose tunnel is a device then.
fn unclaimed(claimed: &[usize], provider: usize) -> io::Result<()> {
    if claimed.contains(&provider) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the packet tunnel provider's tunnel is an interface already",
        ));
    }
    Ok(())
}

/// Fails with [`io::ErrorKind::AlreadyExists`] where the tunnel the system
/// handed the app is an interface already.
pub(crate) fn check_free(system: &SystemTunnel) -> io::Result<()> {
    let claimed = CLAIMED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    unclaimed(&claimed, provider_of(system))
}

impl Claim {
    /// Takes the tunnel of the provider of `system`, which no device may
    /// hold already.
    pub(crate) fn take(system: &SystemTunnel) -> io::Result<Claim> {
        let provider = provider_of(system);
        // A message to nil does nothing: each change would wait in vain
        // for its answer.
        if provider == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the packet tunnel provider is null",
            ));
        }
        let mut claimed = CLAIMED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        unclaimed(&claimed, provider)?;
        claimed.push(provider);
        Ok(Claim(system.clone()))
    }

    /// Keeps the provider of `system` claimed beside the device that claimed
    /// it, until both let go.
    pub(crate) fn join(system: &SystemTunnel) -> Claim {
        CLAIMED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(provider_of(system));
        Claim(system.clone())
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut claimed = CLAIMED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(i) = claimed.iter().position(|p| *p == provider_of(&self.0)) {
            claimed.swap_remove(i);
        }
    }
}

impl Utun {
    /// Returns the device of a utun the crate made.
    pub(crate) fn owned(file: File) -> Utun {
        Utun {
            file,
            claim: std::sync::Mutex::new(None),
            lent: false,
        }
    }

    /// Returns the device of a packet tunnel provider's utun, from a
    /// descriptor of the crate's own, while it holds the provider's
    /// `claim`.
    pub(crate) fn lent(fd: OwnedFd, claim: Claim) -> Utun {
        Utun {
            file: File::from(fd),
            claim: std::sync::Mutex::new(Some(claim)),
            lent: true,
        }
    }

    pub(crate) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        // The family before the packet is read beside it, so that the packet
        // comes straight into `buf`: one longer than `buf` is cut, as a read of
        // a TUN device on Linux cuts it.
        let mut family = [0; 4];
        loop {
            let mut into = [IoSliceMut::new(&mut family), IoSliceMut::new(buf)];
            let n = (&self.file).read_vectored(&mut into)?;
            // Nothing at all is the end of the tunnel, not a packet to skip.
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the utun ended",
                ));
            }
            if n > 4 {
                return Ok((n - 4).min(buf.len()));
            }
        }
    }

    pub(crate) fn write(&self, packet: &[u8]) -> io::Result<()> {
        let family = match packet.first().map(|b| b >> 4) {
            Some(4) => FAMILY_INET,
            Some(6) => FAMILY_INET6,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not an IPv4 or IPv6 packet",
                ));
            }
        };
        let family = family.to_be_bytes();
        let n = (&self.file).write_vectored(&[IoSlice::new(&family), IoSlice::new(packet)])?;
        if n != packet.len() + 4 {
            return Err(io::Error::other("the device took part of a packet"));
        }
        Ok(())
    }

    pub(crate) fn readable(&self, timeout: Duration) -> io::Result<bool> {
        crate::sys::wait::readable(self.file.as_raw_fd(), timeout)
    }

    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }

    /// Lets go of the utun while the device still lives: one the crate made
    /// goes, and a provider's may be taken as an interface again. Each read
    /// that waits on one the crate made ends; the crate never waits in a
    /// read of a provider's, whose socket the provider shares.
    ///
    /// `borrowed` says whether the program took the descriptor: its runtime
    /// is then given a moment to hear that the utun ended, since closing a
    /// descriptor takes the event back from a `kqueue`.
    pub(crate) fn close(&self, borrowed: bool) -> io::Result<()> {
        unsafe extern "C" {
            fn shutdown(socket: c_int, how: c_int) -> c_int;
        }
        const SHUT_RD: c_int = 0;
        /// How long a runtime has to hear of the end.
        const HEARD: Duration = Duration::from_millis(50);
        if !self.lent {
            // SAFETY: `shutdown` takes the descriptor and an integer, and
            // touches no memory of ours.
            unsafe { shutdown(self.file.as_raw_fd(), SHUT_RD) };
            if borrowed {
                std::thread::sleep(HEARD);
            }
        }
        crate::sys::wait::replace(self.file.as_raw_fd())?;
        drop(
            self.claim
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
        Ok(())
    }
}

/// Returns the end of a relay another process handed on as `fd`, of the
/// `flavor` its message names: the one these systems send, a socket.
pub(crate) fn relay_end(fd: OwnedFd, flavor: u8) -> io::Result<std::os::unix::net::UnixDatagram> {
    use std::os::unix::fs::FileTypeExt;
    let file = File::from(fd);
    if flavor != crate::handover::wire::RELAYED || !file.metadata()?.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the descriptor is not a device of the kind named",
        ));
    }
    Ok(OwnedFd::from(file).into())
}

/// Writes `packet` to a relay's `socket`. A full one fails with
/// `ENOBUFS`, in blocking mode too, rather than wait for its reader: that is
/// told as `WouldBlock`, as every other full device tells it.
pub(crate) fn relay_send(
    socket: &std::os::unix::net::UnixDatagram,
    packet: &[u8],
) -> io::Result<()> {
    const ENOBUFS: i32 = 55;
    match socket.send(packet) {
        Ok(_) => Ok(()),
        Err(e) if e.raw_os_error() == Some(ENOBUFS) => Err(io::ErrorKind::WouldBlock.into()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_relay_would_block() {
        let (ours, theirs) = std::os::unix::net::UnixDatagram::pair().unwrap();
        // Bounded: a socket's buffer holds far less than this.
        let e = (0..100_000)
            .find_map(|_| relay_send(&ours, &[0x45; 1200]).err())
            .unwrap();
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
        // Room again once the other end reads.
        theirs.recv(&mut [0; 2000]).unwrap();
        relay_send(&ours, &[0x45; 1200]).unwrap();
    }

    /// Two settings in memory, whose writes fail in turn as `fails` says:
    /// the next write of the setting first named fails, at the write or at
    /// its check after the value took.
    struct Settings {
        held: std::cell::RefCell<[i32; 2]>,
        fails: std::cell::RefCell<Vec<(usize, bool)>>,
    }

    impl Settings {
        fn new(start: [i32; 2], fails: Vec<(usize, bool)>) -> Settings {
            Settings {
                held: std::cell::RefCell::new(start),
                fails: std::cell::RefCell::new(fails),
            }
        }

        fn set(&self, values: [i32; 2]) -> io::Result<()> {
            set_both(
                values,
                |i| Ok(self.held.borrow()[i]),
                |i, v| self.write(i, v),
            )
        }

        fn write(&self, i: usize, value: i32) -> io::Result<()> {
            let mut fails = self.fails.borrow_mut();
            if fails.first().is_some_and(|(j, _)| *j == i) {
                let (_, took) = fails.remove(0);
                if took {
                    self.held.borrow_mut()[i] = value;
                }
                return Err(io::Error::other("refused"));
            }
            self.held.borrow_mut()[i] = value;
            Ok(())
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn only_a_whole_id_names_a_start_of_the_machine() {
        let id = boot().unwrap();
        assert_eq!(boot().unwrap(), id);
        assert!(is_boot(&id));
        for n in 0..id.len() {
            assert!(!is_boot(&id[..n]), "{n}");
        }
        for bad in [
            format!("{id}0"),
            "../52B-15D2-496F-8B6B-1316E7D9B707xx".to_string(),
            "EDE7452B/15D2-496F-8B6B-1316E7D9B707".to_string(),
            "EDE7452B-15D2-496F-8B6B-1316E7D9B70.".to_string(),
            "00000000-0000-0000-0000-000000000000".to_string(),
        ] {
            assert!(!is_boot(&bad), "{bad}");
        }
    }

    #[test]
    fn a_failed_family_leaves_forwarding_as_it_was() {
        let s = Settings::new([0, 0], vec![]);
        s.set([1, 1]).unwrap();
        assert_eq!(*s.held.borrow(), [1, 1]);
        // IPv6's write fails, or takes and then fails its check.
        for took in [false, true] {
            let s = Settings::new([0, 0], vec![(1, took)]);
            s.set([1, 1]).unwrap_err();
            assert_eq!(*s.held.borrow(), [0, 0]);
        }
        // IPv4's check fails after it took.
        let s = Settings::new([0, 1], vec![(0, true)]);
        s.set([1, 0]).unwrap_err();
        assert_eq!(*s.held.borrow(), [0, 1]);
        // Putting IPv4 back fails too, and the error says so.
        let s = Settings::new([0, 0], vec![(1, false), (0, false)]);
        let e = s.set([1, 1]).unwrap_err();
        assert!(e.to_string().contains("back"), "{e}");
        assert_eq!(*s.held.borrow(), [1, 0]);
    }

    #[test]
    fn a_providers_tunnel_is_one_device_at_a_time() {
        let system = |provider| {
            SystemTunnel::unheld(Handed::Apple {
                provider,
                remote: std::net::Ipv4Addr::LOCALHOST.into(),
            })
        };
        let first = Claim::take(&system(0x5eed)).unwrap();
        assert_eq!(
            Claim::take(&system(0x5eed)).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            check_free(&system(0x5eed)).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let other = Claim::take(&system(0x5eee)).unwrap();
        drop(first);
        check_free(&system(0x5eed)).unwrap();
        let again = Claim::take(&system(0x5eed)).unwrap();
        drop((again, other));
        assert_eq!(
            Claim::take(&system(0)).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_claimed_provider_lives_as_long_as_its_claim() {
        let provider = ne::fake::provider();
        // SAFETY: the provider is live.
        let system = unsafe { SystemTunnel::apple(provider) };
        let claim = Claim::take(&system).unwrap();
        drop(system);
        assert_eq!(ne::fake::retains(provider), 2);
        drop(claim);
        assert_eq!(ne::fake::retains(provider), 1);
        ne::fake::release_object(provider);
    }
}
