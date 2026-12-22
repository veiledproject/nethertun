//! Which network namespace this process is in, and whether it is the
//! machine's own: the one its first process is in, whose resolvers
//! systemd-resolved and `/etc/resolv.conf` hold.
//!
//! An interface's index and name, a kernel setting and a record of any of
//! them mean something in one network namespace alone, while a process of
//! another may see the same files, as under `ip netns exec` or a service
//! with `PrivateNetwork=yes`. All is read for the calling thread, whose
//! namespace each socket it opens and each program it starts gets.
//!
//! What the crate keeps for the process, such as its routes by the index
//! of their interface, and the tags it holds, tells no namespace. So the
//! process changes one alone, [`home`], and [`here`] refuses a change from
//! a thread in another.

use std::io::{self, BufRead, Read};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

/// The sockets the system's manager, systemd, listens on, in the network
/// namespace it and systemd-resolved run in. It makes the first anew when
/// it runs itself again, while it keeps the second.
const MANAGER: [&str; 2] = ["/run/systemd/private", "/run/systemd/notify"];

/// The most bytes of the kernel's list of Unix sockets read.
const MAX_SOCKETS: u64 = 64 << 20;

/// Returns the number of the namespace `link`, such as `/proc/1/ns/net`,
/// leads to: `None` where this process may not read it, as that of another
/// account's process. The link's text tells it: on some kernels a link
/// that may not be followed reads as empty and opens another file.
pub(super) fn number(link: &str) -> Option<u64> {
    parse(std::fs::read_link(link).ok()?.to_str()?)
}

/// Reads the text of a namespace's link, `net:[4026531840]`.
fn parse(text: &str) -> Option<u64> {
    let digits = text.split_once(":[")?.1.strip_suffix(']')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Returns the name of this network namespace among those of one start of
/// the machine: its number, which one namespace has at a time, and its
/// cookie, which the kernel gives no other, or 0 where the kernel, before
/// Linux 5.14, has none.
///
/// # Errors
///
/// Fails where the namespace cannot be read, as without `/proc`.
pub(crate) fn id() -> io::Result<String> {
    let number = number("/proc/thread-self/ns/net").ok_or_else(unread)?;
    Ok(format!("{number}.{}", cookie()?))
}

/// The namespace this process changes, by its [`id`], once it changed one.
static HOME: Mutex<Option<String>> = Mutex::new(None);

/// Returns the [`id`] of the network namespace this process changes: that
/// of the thread that asks first, for its first change.
///
/// # Errors
///
/// Fails as [`id`] does.
pub(crate) fn home() -> io::Result<String> {
    let mut home = HOME.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(id) = &*home {
        return Ok(id.clone());
    }
    let id = id()?;
    *home = Some(id.clone());
    Ok(id)
}

/// Fails unless the calling thread is in the network namespace this process
/// changes, with [`io::ErrorKind::ResourceBusy`] where it is in another.
pub(crate) fn here() -> io::Result<()> {
    if home()? == id()? {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::ResourceBusy,
        "this thread is in another network namespace than the one this process makes its changes in, that of its first",
    ))
}

/// The number of the machine's first process namespace, the same on every
/// kernel (`PROC_PID_INIT_INO`).
const FIRST_PIDS: u64 = 0xEFFF_FFFC;

/// Returns whether the records kept under this namespace's [`id`] are its
/// own for sure. Without a cookie, a namespace given the number of one that
/// ended finds the other's records under its name. The machine's own has
/// its number while the machine runs, and `/run` starts empty with it. A
/// process of the machine's first process namespace tells it: by the first
/// process, or where it may not read that one's, by the system's manager. A
/// container's own first process and manager tell nothing.
pub(super) fn owns_records() -> io::Result<bool> {
    #[cfg(test)]
    let cookie = if NO_COOKIE.get() { 0 } else { cookie()? };
    #[cfg(not(test))]
    let cookie = cookie()?;
    if cookie != 0 {
        return Ok(true);
    }
    if number("/proc/self/ns/pid") != Some(FIRST_PIDS) {
        return Ok(false);
    }
    let own = number("/proc/thread-self/ns/net").ok_or_else(unread)?;
    number("/proc/1/ns/net").map_or_else(has_manager, |first| Ok(first == own))
}

#[cfg(test)]
thread_local! {
    /// Whether [`owns_records`] finds no cookie on this thread, as before
    /// Linux 5.14.
    pub(super) static NO_COOKIE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Reads the cookie of this network namespace through a socket that is
/// never bound or connected: a netlink one, which a program that changes
/// routes may open, where it may be kept from any other kind.
fn cookie() -> io::Result<u64> {
    unsafe extern "C" {
        fn getsockopt(
            fd: std::ffi::c_int,
            level: std::ffi::c_int,
            name: std::ffi::c_int,
            value: *mut std::ffi::c_void,
            len: *mut u32,
        ) -> std::ffi::c_int;
    }
    const SOL_SOCKET: std::ffi::c_int = 1;
    const SO_NETNS_COOKIE: std::ffi::c_int = 71;
    const ENOPROTOOPT: i32 = 92;
    let socket = super::netlink_socket(0)?;
    let mut value = 0u64;
    let mut len = 8u32;
    // SAFETY: `getsockopt` writes at most `len` bytes, the eight of
    // `value`, and the length into `len`, both live and writable for the
    // call, on a descriptor open while `socket` lives.
    let r = unsafe {
        getsockopt(
            socket.as_raw_fd(),
            SOL_SOCKET,
            SO_NETNS_COOKIE,
            (&raw mut value).cast(),
            &raw mut len,
        )
    };
    if r < 0 {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(ENOPROTOOPT) {
            Ok(0)
        } else {
            Err(e)
        };
    }
    Ok(value)
}

/// Returns whether the system's manager listens in this network
/// namespace. The kernel lists a Unix socket in the namespace it was made
/// in alone, and to every account, so this tells a service that may not
/// read the first process's namespace too. The list is read as text, in
/// which a process of this namespace may write what it likes, so it only
/// adds to what [`apart`] reads of the first process.
///
/// # Errors
///
/// Fails where the list cannot be read, as by a process that has no
/// descriptor left, which tells neither.
pub(super) fn has_manager() -> io::Result<bool> {
    lists_manager(std::fs::File::open("/proc/thread-self/net/unix")?.take(MAX_SOCKETS))
}

/// Returns whether `list`, as `/proc/net/unix` reads, names a socket of
/// the manager's: its path is the eighth word of a line.
fn lists_manager(list: impl Read) -> io::Result<bool> {
    let mut list = io::BufReader::new(list);
    let mut line = Vec::new();
    loop {
        line.clear();
        if list.read_until(b'\n', &mut line)? == 0 {
            return Ok(false);
        }
        let line = String::from_utf8_lossy(&line);
        if line
            .split_whitespace()
            .nth(7)
            .is_some_and(|p| MANAGER.contains(&p))
        {
            return Ok(true);
        }
    }
}

/// Returns whether this process is in another network namespace than the
/// machine's, whose files it may still see: the first process is in
/// another, or the manager whose sockets are in `/run` listens in another,
/// as for a container given the machine's `/run`. A process that may not
/// read the first process's namespace, on a system without systemd, is
/// taken to be in the machine's.
///
/// # Errors
///
/// Fails where this thread's own namespace or the list of sockets cannot be
/// read.
pub(super) fn apart() -> io::Result<bool> {
    let own = number("/proc/thread-self/ns/net").ok_or_else(unread)?;
    Ok(number("/proc/1/ns/net").is_some_and(|first| first != own)
        || (MANAGER.iter().any(|p| Path::new(p).exists()) && !has_manager()?))
}

/// Returns the error of a namespace that cannot be read.
fn unread() -> io::Error {
    io::Error::other("the process's network namespace cannot be read from /proc")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_namespaces_link_is_read_as_untrusted() {
        assert_eq!(parse("net:[4026531840]"), Some(4_026_531_840));
        for bad in [
            "",
            "net:[]",
            "net:[1",
            "net:1]",
            "net:[+1]",
            "net:[99999999999999999999999]",
            "/proc/1/ns",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_namespace_has_one_name() {
        let one = id().unwrap();
        assert_eq!(one, id().unwrap());
        assert!(!one.contains('/') && one.split('.').count() == 2, "{one}");
    }

    #[test]
    fn the_managers_socket_is_found_by_its_whole_path() {
        struct Unread;
        impl Read for Unread {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("unread"))
            }
        }
        let head = "Num       RefCount Protocol Flags    Type St Inode Path\n";
        let line = |path: &str| {
            format!("000000001f1dc4dd: 00000002 00000000 00010000 0001 01  2719 {path}\n")
        };
        let list = format!("{head}{}{}", line(""), line("/run/systemd/private"));
        assert!(lists_manager(list.as_bytes()).unwrap());
        for other in [
            "",
            "@/run/systemd/private",
            "/run/systemd/private2",
            "/tmp/x",
        ] {
            assert!(!lists_manager(format!("{head}{}", line(other)).as_bytes()).unwrap());
        }
        // Cut anywhere before the path's end, it names no manager.
        for n in 0..list.len() - 1 {
            assert!(!lists_manager(&list.as_bytes()[..n]).unwrap(), "{n}");
        }
        // A list that cannot be read tells neither.
        assert!(lists_manager(head.as_bytes().chain(Unread)).is_err());
        assert!(!lists_manager(&b"\xff\xfe \0\n"[..]).unwrap());
    }
}
