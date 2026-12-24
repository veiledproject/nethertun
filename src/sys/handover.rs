//! The handover on Linux, Android and Apple's systems: the helper listens on a Unix
//! socket that only the engine's account may open, and passes the
//! device's descriptor, or one end of a relay, beside a short message.
//!
//! A handover by name listens in a folder of the crate's own that only the
//! system's account may write, `/run/nethertun-handover` on Linux and
//! `/var/db/nethertun-handover` on macOS. Both sides take the folder
//! only where it is a folder of the system's account that no one else may
//! write, never a link, and the engine takes a device there from the
//! system's account alone. On Android, where the processes of an app share
//! no folder they all know, it listens at an abstract name, which no file
//! holds. On iOS, where the only place an app and its extension share is the
//! folder of an app group, it listens in the folder the setup gave.
//!
//! A handover at a path is for a helper with a folder of its own, which no
//! other account may write: both sides refuse any other. A helper
//! without the system's account can give its socket to no other account,
//! so it hands a device to its own account alone, in a folder it owns.

use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::device::Device;
use crate::error::{Error, ErrorKind, Result};
use crate::handover::wire::{self, Channel, RELAYED};

/// The folder of the handovers by name, which only the system's account
/// may write. On macOS it is not in `/var/run`, which the group `daemon`
/// may write: a process of that group could put another folder of the
/// system's account in its place, which the helper would then open to
/// everyone. `/var/db` is kept over a restart, and a socket left there is
/// replaced as any that no helper holds the lock of.
#[cfg(not(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
)))]
const FOLDER: &str = if cfg!(target_os = "macos") {
    "/var/db/nethertun-handover"
} else {
    "/run/nethertun-handover"
};

/// Returns the abstract name of the handover `name` on Android.
#[cfg(target_os = "android")]
fn abstract_name(name: &str) -> Result<std::os::unix::net::SocketAddr> {
    use std::os::android::net::SocketAddrExt;
    std::os::unix::net::SocketAddr::from_abstract_name(format!("nethertun-{name}"))
        .map_err(|e| Error::system(format!("naming the handover {name}"), e))
}

/// Returns the path of the handover `name` between an app and its extension
/// on iOS and macOS, in the folder the setup gave. The path of an app group's folder leaves a socket's name 19 of the
/// 103 bytes a socket's path may have, so the file is named by the FNV-1a
/// hash of `name`, 16 bytes.
#[cfg(any(
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos",
    target_os = "macos"
))]
fn named_path(name: &str) -> Result<PathBuf> {
    let folder = crate::setup::handover_folder().ok_or_else(|| {
        Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "the handover {name}: an app hands a device on by name only in a folder its processes share, which Setup::with_handover_folder gives"
            ),
        )
    })?;
    let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    Ok(folder.join(format!("{hash:016x}")))
}

/// The helper's socket, which removes its file, where it has one, when
/// dropped.
#[derive(Debug)]
pub(crate) struct Listener {
    socket: UnixListener,
    /// The socket's file, by a path that names it whatever the folder the
    /// process works in, and what the system knows it by, so that a drop
    /// removes it alone.
    file: Option<(PathBuf, (u64, u64))>,
    /// The lock beside the socket that this helper holds while it listens,
    /// so that no other listens at the same path meanwhile.
    _lock: Option<std::fs::File>,
    uid: u32,
}

impl Listener {
    /// Listens for the handover `name`, a name [`crate::handover`] checked.
    pub(crate) fn named(name: &str, account: &str) -> Result<Listener> {
        #[cfg(target_os = "android")]
        {
            let uid = crate::sys::fdpass::uid_of(account)
                .map_err(|e| Error::system(format!("finding the account {account}"), e))?;
            // An abstract name has no lock beside it: the system's own
            // refusal of a name bound already is another helper there.
            let socket = UnixListener::bind_addr(&abstract_name(name)?)
                .map_err(|e| Error::listening(format!("listening for the handover {name}"), e))?;
            socket
                .set_nonblocking(true)
                .map_err(|e| Error::system("listening", e))?;
            Ok(Listener {
                socket,
                file: None,
                _lock: None,
                uid,
            })
        }
        #[cfg(any(target_os = "ios", target_os = "tvos", target_os = "visionos"))]
        return Listener::new(&named_path(name)?, account);
        // An app's sandbox keeps it out of the system's folder.
        #[cfg(target_os = "macos")]
        if crate::sys::shut_out() {
            return Listener::new(&named_path(name)?, account);
        }
        #[cfg(not(any(
            target_os = "android",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos"
        )))]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            match std::fs::DirBuilder::new().mode(0o755).create(FOLDER) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(Error::system(
                        format!(
                            "making {FOLDER}, where a helper with the system's rights listens by name; another helper listens at a path of its own"
                        ),
                        e,
                    ));
                }
            }
            let folder = named_folder()?;
            // Made under a mask that closes it, the folder would keep
            // every engine out, on this run and on each after it. The
            // mode is set through the folder opened and checked above, so
            // a link put in its place since gets none.
            if crate::sys::fdpass::euid() == 0 {
                folder
                    .set_permissions(std::fs::Permissions::from_mode(0o755))
                    .map_err(|e| Error::system(format!("opening {FOLDER} to the engines"), e))?;
            }
            let listener = Listener::new(&Path::new(FOLDER).join(name), account)?;
            // The folder at the path is still the one checked: a socket
            // bound in another put in its place is not the handover's.
            if !same_folder(&folder, Path::new(FOLDER)) {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    format!("{FOLDER} was replaced while the helper started listening"),
                ));
            }
            Ok(listener)
        }
    }

    pub(crate) fn new(path: &Path, account: &str) -> Result<Listener> {
        let shown = path.display().to_string();
        let uid = crate::sys::fdpass::uid_of(account)
            .map_err(|e| Error::system(format!("finding the account {account}"), e))?;
        let name = path.file_name().ok_or_else(|| {
            Error::new(ErrorKind::InvalidInput, format!("{shown}: names no file"))
        })?;
        // A path no socket may have fails before the lock is made beside it.
        // Linux and Android bind through the folder held, whose path is short.
        #[cfg(target_vendor = "apple")]
        sockaddr(&Address::Path(path))
            .map_err(|e| Error::system(format!("listening at {shown}"), e))?;
        // The folder is held open from its check to the end: what the
        // helper makes, removes, closes and gives away is in the folder it
        // checked, whatever another account puts at the path meanwhile,
        // where a folder above is that account's.
        let held = Held::open(folder_path(path), name)
            .map_err(|e| Error::system(format!("reading the folder of {shown}"), e))?;
        let folder = held
            .folder
            .metadata()
            .map_err(|e| Error::system(format!("reading the folder of {shown}"), e))?;
        let euid = crate::sys::fdpass::euid();
        // Only the system's account gives a file to another. A helper
        // without it hands a device to its own account alone, and in a
        // folder of its own: the engine takes a device from the system's
        // account or from the folder's owner, so in a folder of the
        // system's it would refuse this helper.
        if euid != 0 && uid != euid {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "{shown}: a helper without the system's account hands a device only to its own account, not to {account}"
                ),
            ));
        }
        if euid != 0 && folder.uid() != euid {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "{shown}: a helper without the system's account listens in a folder of its own, where the engine takes it as the helper"
                ),
            ));
        }
        check_folder(&folder, &shown)?;
        // Every helper takes the lock beside the path before it binds there,
        // and holds it while it listens: one that holds it now listens, and
        // a socket left there while none holds it is a helper's that ended.
        let lock = lock_beside(&held.at(path), &shown)?;
        if held.entry().is_ok_and(|e| e.socket) {
            held.remove()
                .map_err(|e| Error::system(format!("removing the old socket {shown}"), e))?;
        }
        let listener = UnixListener::bind(held.at(path))
            .map_err(|e| Error::system(format!("listening at {shown}"), e))?;
        // Until the listener is whole, a failure takes away the socket this
        // helper made in the folder held, which its drop would otherwise.
        let discard = |e: Error| {
            if held
                .entry()
                .is_ok_and(|m| m.socket && m.uid == euid && m.links == 1)
            {
                let _ = held.remove();
            }
            e
        };
        // The socket is in the folder checked, the helper's own and alone
        // under its name, or the folder at the path was replaced: nothing
        // there is closed or given away then. A link to the folder held is
        // the folder held.
        let made = held
            .entry()
            .map_err(|e| discard(Error::system(format!("finding the socket {shown}"), e)))?;
        let at_path = std::fs::symlink_metadata(path)
            .map_err(|e| discard(Error::system(format!("finding the socket {shown}"), e)))?;
        if !made.socket
            || made.uid != euid
            || made.links != 1
            || made.id != (at_path.dev(), at_path.ino())
            || !reaches(&held.folder, folder_path(path))
        {
            return Err(discard(Error::new(
                ErrorKind::PermissionDenied,
                format!("{shown}: its folder was replaced while the helper started listening"),
            )));
        }
        // A drop removes the socket by a path that holds when the process
        // has moved to another folder, and only while it is this one.
        let file = std::fs::canonicalize(folder_path(path))
            .map(|at| (at.join(name), made.id))
            .map_err(|e| discard(Error::system(format!("finding the socket {shown}"), e)))?;
        let listener = Listener {
            socket: listener,
            file: Some(file),
            _lock: Some(lock),
            uid,
        };
        // The socket is made as the process's mask leaves it, which may
        // open it to every account or close it to its owner's group. Only
        // its owner connects: no one else may put another file in its
        // place in the folder held, by the folder's rule above, so the
        // entry checked is the socket.
        held.close()
            .map_err(|e| Error::system(format!("closing {shown} to other accounts"), e))?;
        // The socket itself, never a link put in its place, goes to the
        // account, whose process may then connect; the account's check in
        // `send` refuses any other. A helper's own account has it already.
        if uid != euid {
            held.give(uid)
                .map_err(|e| Error::system(format!("giving {shown} to {account}"), e))?;
        }
        listener
            .socket
            .set_nonblocking(true)
            .map_err(|e| Error::system("listening", e))?;
        Ok(listener)
    }

    pub(crate) fn send(
        &self,
        device: &Device,
        timeout: Duration,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<()> {
        // What the crate does in this device stays here, so its packets or
        // frames are relayed through a pair of datagram sockets, one end of
        // which the engine takes as its device.
        let relayed = if device.relayed_on_handover() {
            let (ours, theirs) = relay_pair().map_err(|e| Error::system("making the relay", e))?;
            for s in [&ours, &theirs] {
                crate::sys::fdpass::grow(s).map_err(|e| Error::system("making the relay", e))?;
            }
            // A write to an engine that reads nothing waits a moment at a
            // time, so the relay still sees a stop.
            ours.set_write_timeout(Some(wire::RELAY_POLL))
                .map_err(|e| Error::system("making the relay", e))?;
            Some((ours, theirs))
        } else {
            None
        };
        let (fd, flavor) = match &relayed {
            Some((_, theirs)) => (theirs.as_raw_fd(), RELAYED),
            None => device.handover_parts()?,
        };
        let (stream, left) = self.accept(timeout, stop)?;
        stream
            .set_nonblocking(false)
            .and_then(|()| stream.set_write_timeout(Some(left.max(Duration::from_millis(1)))))
            .map_err(|e| Error::system("sending the device", e))?;
        crate::sys::fdpass::send(&stream, fd, &wire::hello(device.kind(), flavor))
            .map_err(|e| Error::system("sending the device", e))?;
        match relayed {
            Some((ours, theirs)) => {
                drop(theirs);
                wire::relay(device, &ours, stop)
            }
            None => wait_for_close(device, &stream, stop),
        }
    }

    /// Waits at most `timeout` for a process of the account, and returns
    /// its connection with the time left. Another account's is closed.
    fn accept(
        &self,
        timeout: Duration,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<(UnixStream, Duration)> {
        let end = crate::deadline(timeout);
        loop {
            if stop.load(std::sync::atomic::Ordering::Acquire) {
                return Err(stopped());
            }
            let left = end.saturating_duration_since(Instant::now());
            let ready =
                crate::sys::wait::readable(self.socket.as_raw_fd(), left.min(wire::RELAY_POLL))
                    .map_err(|e| Error::system("waiting for the engine", e))?;
            if !ready && left > wire::RELAY_POLL {
                continue;
            }
            if !ready {
                return Err(Error::new(
                    ErrorKind::TimedOut,
                    "no process of the account came in time",
                ));
            }
            let stream = match self.socket.accept() {
                Ok((stream, _)) => Some(stream),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
                Err(e) => return Err(Error::system("accepting the engine", e)),
            };
            if let Some(stream) = stream {
                let peer = crate::sys::fdpass::peer_uid(&stream)
                    .map_err(|e| Error::system("reading the engine's account", e))?;
                if peer == self.uid {
                    return Ok((stream, left));
                }
            }
            // One deadline for every turn: processes of other accounts
            // that keep connecting never hold the wait past it.
            if left.is_zero() {
                return Err(Error::new(
                    ErrorKind::TimedOut,
                    "no process of the account came in time",
                ));
            }
        }
    }
}

/// Returns the error of a handover stopped before an engine came.
fn stopped() -> Error {
    Error::new(
        ErrorKind::Stopped,
        "the handover was stopped before an engine came",
    )
}

/// Waits until the engine closes the device it was handed, which holds its
/// end of `stream`, or until `stop` is set.
fn wait_for_close(
    device: &Device,
    stream: &UnixStream,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    use std::io::Read;
    let mut byte = [0u8; 1];
    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        if device.is_closed() {
            return Err(crate::device::stopped());
        }
        let ready = crate::sys::wait::readable(stream.as_raw_fd(), wire::RELAY_POLL)
            .map_err(|e| Error::system("waiting for the engine", e))?;
        if ready {
            // The engine sends nothing: whatever wakes the read is its end
            // closed, or an end of the connection that comes to the same.
            match (&*stream).read(&mut byte) {
                Ok(0) | Err(_) => return Ok(()),
                Ok(_) => {}
            }
        }
    }
    Ok(())
}

impl Drop for Listener {
    fn drop(&mut self) {
        // Only the socket this listener made goes: whatever else is at the
        // path now stays. The lock is let go after.
        if let Some((path, id)) = &self.file
            && std::fs::symlink_metadata(path)
                .is_ok_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == *id)
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// A folder held open, and the name of the helper's socket in it: what
/// the helper makes, removes, closes and gives away under the name is in
/// this folder, whatever another account puts at its path.
struct Held {
    folder: std::fs::File,
    name: std::ffi::OsString,
}

/// What the system holds under the socket's name in the folder held.
struct Entry {
    socket: bool,
    uid: u32,
    links: u64,
    id: (u64, u64),
}

impl Held {
    /// Opens `folder`, following a link to it, to hold it, for the name
    /// `name` in it.
    fn open(folder: &Path, name: &std::ffi::OsStr) -> std::io::Result<Held> {
        Ok(Held {
            folder: std::fs::File::open(folder)?,
            name: name.to_os_string(),
        })
    }

    /// Returns the path of the name in the folder held, through the
    /// folder's descriptor, which the system's own folder of descriptors
    /// gives on Linux and Android.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn through(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.folder.as_raw_fd())).join(&self.name)
    }

    /// Returns the path to bind and lock beside, `path` itself: on Linux
    /// and Android through the folder held, and elsewhere `path`, which the
    /// caller checks names the folder held once it bound there.
    #[cfg_attr(
        target_vendor = "apple",
        expect(clippy::unused_self, reason = "the same call as Linux's")
    )]
    fn at(&self, path: &Path) -> PathBuf {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let _ = path;
            self.through()
        }
        #[cfg(target_vendor = "apple")]
        path.to_path_buf()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn entry(&self) -> std::io::Result<Entry> {
        let m = std::fs::symlink_metadata(self.through())?;
        Ok(Entry {
            socket: m.file_type().is_socket(),
            uid: m.uid(),
            links: m.nlink(),
            id: (m.dev(), m.ino()),
        })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn remove(&self) -> std::io::Result<()> {
        std::fs::remove_file(self.through())
    }

    /// Opens the socket to its owner alone.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn close(&self) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        // The entry is the helper's socket, checked, and no other account
        // may put another in its place in the folder held.
        std::fs::set_permissions(self.through(), std::fs::Permissions::from_mode(0o600))
    }

    /// Gives the socket to the account `uid`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn give(&self, uid: u32) -> std::io::Result<()> {
        std::os::unix::fs::lchown(self.through(), Some(uid), None)
    }

    #[cfg(target_vendor = "apple")]
    fn name(&self) -> std::io::Result<std::ffi::CString> {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(self.name.as_bytes())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))
    }

    #[cfg(target_vendor = "apple")]
    fn entry(&self) -> std::io::Result<Entry> {
        let name = self.name()?;
        let mut st = held::Stat::default();
        // SAFETY: `fstatat` reads the string at `name`, alive and ended by
        // a zero, and writes one `struct stat` into `st`, of the system's
        // layout, live and writable for the call; the folder's descriptor
        // is open.
        let r = unsafe {
            held::fstatat(
                self.folder.as_raw_fd(),
                name.as_ptr(),
                &raw mut st,
                held::AT_SYMLINK_NOFOLLOW,
            )
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Entry {
            socket: st.mode & held::S_IFMT == held::S_IFSOCK,
            uid: st.uid,
            links: u64::from(st.nlink),
            // Widened with its sign, as the standard library widens the
            // device number it gives for the path, which this is compared
            // with.
            id: (i64::from(st.dev).cast_unsigned(), st.ino),
        })
    }

    #[cfg(target_vendor = "apple")]
    fn remove(&self) -> std::io::Result<()> {
        let name = self.name()?;
        // SAFETY: `unlinkat` reads the string at `name`, alive and ended by
        // a zero; the folder's descriptor is open.
        if unsafe { held::unlinkat(self.folder.as_raw_fd(), name.as_ptr(), 0) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Opens the socket to its owner alone, never through a link.
    #[cfg(target_vendor = "apple")]
    fn close(&self) -> std::io::Result<()> {
        let name = self.name()?;
        // SAFETY: `fchmodat` reads the string at `name`, alive and ended by
        // a zero; the folder's descriptor is open.
        let r = unsafe {
            held::fchmodat(
                self.folder.as_raw_fd(),
                name.as_ptr(),
                0o600,
                held::AT_SYMLINK_NOFOLLOW,
            )
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Gives the socket to the account `uid`, never through a link.
    #[cfg(target_vendor = "apple")]
    fn give(&self, uid: u32) -> std::io::Result<()> {
        let name = self.name()?;
        // SAFETY: `fchownat` reads the string at `name`, alive and ended by
        // a zero; the folder's descriptor is open; a group of all ones
        // leaves the group as it is.
        let r = unsafe {
            held::fchownat(
                self.folder.as_raw_fd(),
                name.as_ptr(),
                uid,
                u32::MAX,
                held::AT_SYMLINK_NOFOLLOW,
            )
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

/// The calls of macOS that act on a name in a folder held open.
#[cfg(target_vendor = "apple")]
mod held {
    use std::ffi::{c_char, c_int};

    /// `struct stat` of macOS, with 64-bit inode numbers: the fields read
    /// here, then the rest of its 144 bytes.
    #[repr(C)]
    #[derive(Default)]
    pub(super) struct Stat {
        pub(super) dev: i32,
        pub(super) mode: u16,
        pub(super) nlink: u16,
        pub(super) ino: u64,
        pub(super) uid: u32,
        pub(super) gid: u32,
        rest: [u64; 15],
    }

    const _: () = assert!(size_of::<Stat>() == 144);

    /// `AT_SYMLINK_NOFOLLOW`: a link is not followed.
    pub(super) const AT_SYMLINK_NOFOLLOW: c_int = 0x20;
    pub(super) const S_IFMT: u16 = 0o170_000;
    pub(super) const S_IFSOCK: u16 = 0o140_000;

    unsafe extern "C" {
        #[cfg_attr(target_arch = "x86_64", link_name = "fstatat$INODE64")]
        pub(super) fn fstatat(fd: c_int, path: *const c_char, buf: *mut Stat, flag: c_int)
        -> c_int;
        pub(super) fn unlinkat(fd: c_int, path: *const c_char, flag: c_int) -> c_int;
        pub(super) fn fchmodat(fd: c_int, path: *const c_char, mode: u16, flag: c_int) -> c_int;
        pub(super) fn fchownat(
            fd: c_int,
            path: *const c_char,
            owner: u32,
            group: u32,
            flag: c_int,
        ) -> c_int;
    }
}

/// Takes the lock of the socket at `path`, a file beside it named for it,
/// and holds it in the file returned; `shown` names the socket in errors. Fails with [`ErrorKind::NameInUse`]
/// where another helper holds it, as one that listens there does.
fn lock_beside(path: &Path, shown: &str) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    /// `LOCK_EX | LOCK_NB`, the same on Linux, Android and macOS.
    const EXCLUSIVE_NOW: i32 = 2 | 4;
    let name = path
        .file_name()
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, format!("{shown}: names no file")))?;
    let mut lock_name = std::ffi::OsString::from(".");
    lock_name.push(name);
    lock_name.push(".lock");
    let at = folder_path(path).join(lock_name);
    let failed = |e| Error::system(format!("locking {shown}"), e);
    let not_ours = || {
        Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "{}: not a file of the helper's account or the system's with no other name",
                at.display()
            ),
        )
    };
    // Made anew, never through a link; or else the file there, opened
    // without following a link and without waiting, as for a FIFO another
    // account put there, and taken only where it is a file of this
    // account's or the system's and what was opened. One with another name
    // is a file from elsewhere, linked here while others could still write
    // the folder: whoever holds a lock on it would keep the helper out.
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(NOFOLLOW | NONBLOCK)
        .open(&at)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let f = match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(NOFOLLOW | NONBLOCK)
                .open(&at)
            {
                Ok(f) => f,
                // A link in the file's place.
                Err(e) if e.raw_os_error() == Some(ELOOP) => return Err(not_ours()),
                Err(e) => return Err(failed(e)),
            };
            let opened = f.metadata().map_err(failed)?;
            let there = std::fs::symlink_metadata(&at).map_err(failed)?;
            let euid = crate::sys::fdpass::euid();
            if !opened.file_type().is_file()
                || !(opened.uid() == euid || opened.uid() == 0)
                || opened.nlink() != 1
                || (opened.dev(), opened.ino()) != (there.dev(), there.ino())
            {
                return Err(not_ours());
            }
            f
        }
        Err(e) => return Err(failed(e)),
    };
    // SAFETY: `flock` takes the descriptor, open for the call, and an
    // integer; it touches no memory of ours.
    if unsafe { flock(file.as_raw_fd(), EXCLUSIVE_NOW) } < 0 {
        let e = std::io::Error::last_os_error();
        return Err(if e.kind() == std::io::ErrorKind::WouldBlock {
            Error::new(
                ErrorKind::NameInUse,
                format!("{shown}: another helper listens there"),
            )
        } else {
            failed(e)
        });
    }
    Ok(file)
}

/// `O_NOFOLLOW`: opening fails where the last part of the path is a link.
#[cfg(target_vendor = "apple")]
const NOFOLLOW: i32 = 0x100;
#[cfg(all(
    not(target_vendor = "apple"),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const NOFOLLOW: i32 = 0o100_000;
#[cfg(all(
    not(target_vendor = "apple"),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const NOFOLLOW: i32 = 0o400_000;
/// `O_NONBLOCK`: opening a FIFO put in a file's place returns at once.
#[cfg(target_vendor = "apple")]
const NONBLOCK: i32 = 0x4;
#[cfg(not(target_vendor = "apple"))]
const NONBLOCK: i32 = 0o4000;
/// `ELOOP`: what an open with [`NOFOLLOW`] fails with at a link.
#[cfg(target_vendor = "apple")]
const ELOOP: i32 = 62;
#[cfg(not(target_vendor = "apple"))]
const ELOOP: i32 = 40;

/// Returns the folder of `path`, the working folder for a bare name.
fn folder_path(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Returns the two ends of a relay, each message one packet or frame. On
/// Linux and Android a datagram pair tells neither end that the other
/// closed, so the relay is a pair of sequenced packet sockets, which keep
/// each message whole and end with an empty read; macOS tells a datagram
/// pair's end of its peer's close.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn relay_pair() -> std::io::Result<(UnixDatagram, UnixDatagram)> {
    use std::os::fd::{FromRawFd, OwnedFd};
    unsafe extern "C" {
        fn socketpair(domain: i32, kind: i32, protocol: i32, ends: *mut i32) -> i32;
    }
    /// `AF_UNIX`.
    const UNIX: i32 = 1;
    /// `SOCK_SEQPACKET | SOCK_CLOEXEC`.
    const SEQPACKET: i32 = 5 | 0o2_000_000;
    let mut ends = [-1i32; 2];
    // SAFETY: `socketpair` writes two descriptors into `ends`, live and
    // writable for the call, or fails.
    if unsafe { socketpair(UNIX, SEQPACKET, 0, ends.as_mut_ptr()) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the call above made this descriptor, which nothing else owns.
    let ours = unsafe { OwnedFd::from_raw_fd(ends[0]) };
    // SAFETY: as above, for the other end.
    let theirs = unsafe { OwnedFd::from_raw_fd(ends[1]) };
    Ok((UnixDatagram::from(ours), UnixDatagram::from(theirs)))
}

#[cfg(target_vendor = "apple")]
fn relay_pair() -> std::io::Result<(UnixDatagram, UnixDatagram)> {
    UnixDatagram::pair()
}

/// Opens the folder of the handovers by name, and fails unless it is a
/// folder of the system's account that no one else may write: whoever
/// else made it, or may write it, could listen there in the helper's
/// place. A link in its place is not followed.
#[cfg(not(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
)))]
fn named_folder() -> Result<std::fs::File> {
    let refused = || {
        Error::new(
            ErrorKind::PermissionDenied,
            format!("{FOLDER} is not a folder of the system's account that no one else may write"),
        )
    };
    let reading = |e| Error::system(format!("reading {FOLDER}"), e);
    let at = std::fs::symlink_metadata(FOLDER).map_err(reading)?;
    if !at.is_dir() || at.uid() != 0 || at.mode() & 0o022 != 0 {
        return Err(refused());
    }
    // What is opened is what was checked, not something put in its place
    // between the two.
    let folder = std::fs::File::open(FOLDER).map_err(reading)?;
    let opened = folder.metadata().map_err(reading)?;
    if (opened.dev(), opened.ino()) != (at.dev(), at.ino()) {
        return Err(refused());
    }
    Ok(folder)
}

/// Returns whether the folder at `path` is `folder`, opened before, and
/// no link.
#[cfg(any(
    not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    )),
    all(
        test,
        any(target_os = "ios", target_os = "tvos", target_os = "visionos")
    )
))]
fn same_folder(folder: &std::fs::File, path: &Path) -> bool {
    match (folder.metadata(), std::fs::symlink_metadata(path)) {
        (Ok(opened), Ok(at)) => at.is_dir() && (opened.dev(), opened.ino()) == (at.dev(), at.ino()),
        _ => false,
    }
}

/// Returns whether `path`, followed through any link, is the folder
/// `folder`, opened before.
fn reaches(folder: &std::fs::File, path: &Path) -> bool {
    match (folder.metadata(), std::fs::metadata(path)) {
        (Ok(opened), Ok(at)) => at.is_dir() && (opened.dev(), opened.ino()) == (at.dev(), at.ino()),
        _ => false,
    }
}

/// Fails with [`ErrorKind::InvalidInput`] unless `folder`, the folder of
/// the socket `shown`, belongs to the system's account or to this
/// process's and only its owner may write it. Anyone else who may write it
/// could put another file in the socket's place, or, where the sticky bit
/// prevents that, take the socket's or its lock's name first and keep the
/// helper from listening.
///
/// On Android the folders of an app may be open to their group, which is
/// the app's own: the system's policy closes them to every other app.
fn check_folder(folder: &std::fs::Metadata, shown: &str) -> Result<()> {
    let euid = crate::sys::fdpass::euid();
    if !folder.is_dir() || !(folder.uid() == 0 || folder.uid() == euid) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("{shown}: its folder must belong to the system's account or to this process's"),
        ));
    }
    let sandboxed = cfg!(target_os = "android") && euid != 0 && folder.uid() == euid;
    let others = if sandboxed { 0o002 } else { 0o022 };
    if folder.mode() & others != 0 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!(
                "{shown}: other accounts may write its folder, whose mode is {:04o}: close it with `chmod go-w`, or use a folder made with mode 0700",
                folder.mode() & 0o7777
            ),
        ));
    }
    Ok(())
}

/// Returns what the system holds of the folder of `path`.
fn folder_of(path: &Path) -> Result<std::fs::Metadata> {
    let folder = folder_path(path);
    std::fs::metadata(folder)
        .map_err(|e| Error::system(format!("reading the folder of {}", path.display()), e))
}

/// Connects to the helper of the handover `name`, a name
/// [`crate::handover`] checked, and receives its device.
pub(crate) fn receive_named(name: &str, timeout: Duration) -> Result<Device> {
    #[cfg(target_os = "android")]
    {
        let end = crate::deadline(timeout);
        let stream = connect(&Address::Abstract(&format!("nethertun-{name}")), end)
            .map_err(|e| Error::system(format!("connecting to the handover {name}"), e))?;
        // Anyone may take an abstract name first: only a process of the
        // system's account or of the app's own user is taken as the helper.
        let helper = crate::sys::fdpass::peer_uid(&stream)
            .map_err(|e| Error::system("reading the helper's account", e))?;
        if helper != 0 && helper != crate::sys::fdpass::euid() {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                format!("{name}: the process listening there is not the helper"),
            ));
        }
        take(&stream, end)
    }
    #[cfg(any(target_os = "ios", target_os = "tvos", target_os = "visionos"))]
    return receive(&named_path(name)?, timeout);
    #[cfg(target_os = "macos")]
    if crate::sys::shut_out() {
        return receive(&named_path(name)?, timeout);
    }
    #[cfg(not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    )))]
    {
        let end = crate::deadline(timeout);
        // A folder another account made or may write holds no helper's
        // socket, whoever listens in it.
        let folder = named_folder()?;
        let path = Path::new(FOLDER).join(name);
        let stream = connect(&Address::Path(&path), end)
            .map_err(|e| Error::system(format!("connecting to the handover {name}"), e))?;
        // By name, the helper is a process of the system's account, and
        // nothing else: the folder's owner is no measure of it.
        let helper = crate::sys::fdpass::peer_uid(&stream)
            .map_err(|e| Error::system("reading the helper's account", e))?;
        if helper != 0 || !same_folder(&folder, Path::new(FOLDER)) {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                format!("{name}: the process listening there is not the helper"),
            ));
        }
        take(&stream, end)
    }
}

pub(crate) fn receive(path: &Path, timeout: Duration) -> Result<Device> {
    let end = crate::deadline(timeout);
    let shown = path.display().to_string();
    // No helper listens in a folder that others may write.
    let folder = folder_of(path)?;
    check_folder(&folder, &shown)?;
    let stream = connect(&Address::Path(path), end)
        .map_err(|e| Error::system(format!("connecting to {shown}"), e))?;
    // Whoever binds the path while no helper listens could serve a device
    // of its own: only the system's account, or the folder's owner, which
    // `Listener::new` requires a helper without the system's account to
    // be, is taken.
    let helper = crate::sys::fdpass::peer_uid(&stream)
        .map_err(|e| Error::system("reading the helper's account", e))?;
    if helper != 0 && helper != folder.uid() {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!("{shown}: the process listening there is not the helper"),
        ));
    }
    take(&stream, end)
}

/// Receives the device the helper at the end of `stream` sends, waiting
/// until `end` at most.
fn take(stream: &UnixStream, end: Instant) -> Result<Device> {
    let left = end.saturating_duration_since(Instant::now());
    stream
        .set_read_timeout(Some(left.max(Duration::from_millis(1))))
        .map_err(|e| Error::system("receiving the device", e))?;
    // The socket's read timeout ends the wait as a read that would block.
    let (fd, message) = crate::sys::fdpass::receive(stream).map_err(|e| {
        if e.kind() == std::io::ErrorKind::WouldBlock {
            Error::new(ErrorKind::TimedOut, "the helper sent nothing in time")
        } else {
            Error::system("receiving the device", e)
        }
    })?;
    let (kind, flavor) = wire::read_hello(&message)?;
    let inner = crate::sys::Device::from_handover(fd, flavor, kind)
        .map_err(|e| Error::system("taking the device the helper sent", e))?;
    let device = Device::new(inner, kind);
    if flavor == RELAYED {
        // The relay's end tells the helper when the device closes.
        return Ok(device);
    }
    // The device holds the connection, whose end tells the helper that the
    // device closed, as a relay's end does.
    let link = stream
        .try_clone()
        .map_err(|e| Error::system("keeping the connection to the helper", e))?;
    Ok(device.with_link(link))
}

/// Where the engine connects: the path of a helper's socket, or on
/// Android an abstract name.
enum Address<'a> {
    Path(&'a Path),
    #[cfg(target_os = "android")]
    Abstract(&'a str),
}

/// Returns `address` as the system's `struct sockaddr_un`, as bytes.
fn sockaddr(address: &Address<'_>) -> std::io::Result<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    /// The size of `sun_path`.
    const PATH: usize = if cfg!(target_vendor = "apple") {
        104
    } else {
        108
    };
    let (name, hidden) = match address {
        Address::Path(p) => (p.as_os_str().as_bytes(), false),
        #[cfg(target_os = "android")]
        Address::Abstract(n) => (n.as_bytes(), true),
    };
    if name.is_empty() || name.contains(&0) || name.len() >= PATH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a path a socket may have",
        ));
    }
    // `sun_len` and `sun_family` on Apple's systems, `sun_family` alone on
    // Linux and Android; `AF_UNIX` is 1 on each.
    let mut a: Vec<u8> = if cfg!(target_vendor = "apple") {
        vec![0, 1]
    } else {
        1u16.to_ne_bytes().to_vec()
    };
    // An abstract name starts with a zero byte, and a path ends with one.
    if hidden {
        a.push(0);
        a.extend_from_slice(name);
    } else {
        a.extend_from_slice(name);
        a.push(0);
    }
    if cfg!(target_vendor = "apple") {
        a[0] = u8::try_from(a.len()).unwrap_or(u8::MAX);
    }
    Ok(a)
}

/// Connects to the helper at `address`, waiting until `end` at most where
/// its queue is full: a helper serving another engine leaves the next
/// waiting, and a connection the system makes wait would otherwise wait
/// without end.
fn connect(address: &Address<'_>, end: Instant) -> std::io::Result<UnixStream> {
    use std::ffi::{c_int, c_void};
    use std::os::fd::{FromRawFd, OwnedFd};
    unsafe extern "C" {
        fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
        fn connect(fd: c_int, address: *const c_void, length: u32) -> c_int;
        fn getsockopt(
            fd: c_int,
            level: c_int,
            name: c_int,
            value: *mut c_void,
            length: *mut u32,
        ) -> c_int;
    }
    /// `SOCK_STREAM`, with `SOCK_CLOEXEC` where the system takes it there.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const STREAM: c_int = 1 | 0o2_000_000;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const STREAM: c_int = 1;
    /// `EAGAIN`, `EINPROGRESS`, `SOL_SOCKET` and `SO_ERROR`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const CODES: (i32, i32, c_int, c_int) = (11, 115, 1, 4);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const CODES: (i32, i32, c_int, c_int) = (35, 36, 0xffff, 0x1007);
    let timed_out = || {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "the helper took no connection in time",
        )
    };
    let address = sockaddr(address)?;
    let length = u32::try_from(address.len()).unwrap_or(u32::MAX);
    loop {
        // SAFETY: `socket` takes three integers and returns a new
        // descriptor or -1; it reads and writes no memory of ours.
        let fd = unsafe { socket(1, STREAM, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a descriptor the kernel has just opened for us,
        // that nothing else holds.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        #[cfg(target_vendor = "apple")]
        crate::sys::apple::cloexec(&owned)?;
        crate::sys::wait::set_nonblocking(owned.as_raw_fd())?;
        // SAFETY: `connect` reads `length` bytes of the address at the
        // pointer, which `address` holds, live for the call.
        let r = unsafe { connect(owned.as_raw_fd(), address.as_ptr().cast(), length) };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                // The helper's queue is full: a moment later it may not be.
                Some(c) if c == CODES.0 => {
                    let left = end.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(timed_out());
                    }
                    std::thread::sleep(left.min(Duration::from_millis(10)));
                    continue;
                }
                Some(c) if c == CODES.1 => {
                    while !crate::sys::wait::writable(
                        owned.as_raw_fd(),
                        end.saturating_duration_since(Instant::now()),
                    )? {
                        if Instant::now() >= end {
                            return Err(timed_out());
                        }
                    }
                    let mut error: c_int = 0;
                    let mut size = u32::try_from(size_of::<c_int>()).unwrap_or(4);
                    // SAFETY: `getsockopt` writes at most `size` bytes into
                    // `error`, live and writable for the call, and the size
                    // it wrote into `size`.
                    let got = unsafe {
                        getsockopt(
                            owned.as_raw_fd(),
                            CODES.2,
                            CODES.3,
                            (&raw mut error).cast(),
                            &raw mut size,
                        )
                    };
                    if got < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if usize::try_from(size) != Ok(size_of::<c_int>()) {
                        return Err(std::io::ErrorKind::InvalidData.into());
                    }
                    if error != 0 {
                        return Err(std::io::Error::from_raw_os_error(error));
                    }
                }
                _ => return Err(e),
            }
        }
        let stream = UnixStream::from(owned);
        stream.set_nonblocking(false)?;
        return Ok(stream);
    }
}

impl Channel for UnixDatagram {
    fn readable(&self, timeout: Duration) -> std::io::Result<bool> {
        crate::sys::wait::readable(self.as_raw_fd(), timeout)
    }

    fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.recv(buf)? {
            // The engine sends no empty frame: an empty read is its end
            // closed.
            0 => Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => Ok(n),
        }
    }

    fn write(&self, packet: &[u8]) -> std::io::Result<()> {
        self.send(packet).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the folder of the tests' own: the simulator's for an app is
    /// too long a path for a socket's.
    #[cfg(not(target_os = "android"))]
    fn temporary() -> PathBuf {
        if cfg!(any(
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos"
        )) {
            PathBuf::from("/private/tmp")
        } else {
            std::env::temp_dir()
        }
    }

    #[cfg(not(target_os = "android"))]
    fn folder(test: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = temporary().join(format!("nethertun-{test}-{}-{mode:o}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        dir
    }

    // Android's policy keeps its shell from binding a socket in its
    // temporary folder; the suite in a VPN app checks the rule there.
    #[cfg(not(target_os = "android"))]
    #[test]
    fn a_folder_others_may_write_is_refused_and_a_private_one_taken() {
        let me = crate::sys::fdpass::euid().to_string();
        // The sticky bit, as `/tmp` has, opens a folder to no helper.
        for mode in [0o777, 0o775, 0o757, 0o1777, 0o1775] {
            let dir = folder("rule", mode);
            // A group numbered as the account is a group all the same.
            // Only root may give a folder to a group it is not in, and an
            // account may have no such group.
            let _ = std::os::unix::fs::chown(&dir, None, me.parse().ok());
            let path = dir.join("s.sock");
            let e = Listener::new(&path, &me).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{mode:o}: {e}");
            assert!(e.to_string().contains("chmod go-w"), "{e}");
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
            // The engine takes nothing there either, whoever listens.
            let _listening = UnixListener::bind(&path).unwrap();
            let e = receive(&path, Duration::from_secs(5)).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{mode:o}: {e}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // A folder that others may read and not write, and a private one.
        for mode in [0o755, 0o700] {
            let dir = folder("rule", mode);
            let path = dir.join("s.sock");
            let listener = Listener::new(&path, &me).unwrap();
            assert!(
                std::fs::symlink_metadata(&path)
                    .unwrap()
                    .file_type()
                    .is_socket()
            );
            drop(listener);
            assert!(!path.exists(), "the socket stays after the listener");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn a_second_helper_at_a_path_is_refused_and_the_first_keeps_it() {
        let me = crate::sys::fdpass::euid().to_string();
        let dir = folder("twice", 0o700);
        let path = dir.join("s.sock");
        let first = Listener::new(&path, &me).unwrap();
        let e = Listener::new(&path, &me).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameInUse, "{e}");
        assert!(
            UnixStream::connect(&path).is_ok(),
            "the first lost its socket"
        );
        // The socket a listener made goes with it, and the next takes the
        // path; what another put in its place stays.
        drop(first);
        assert!(!path.exists());
        let next = Listener::new(&path, &me).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"another's").unwrap();
        drop(next);
        assert_eq!(std::fs::read(&path).unwrap(), b"another's");
        // A socket that no helper holds the lock of was left by one that
        // ended, and is taken.
        std::fs::remove_file(&path).unwrap();
        drop(UnixListener::bind(&path).unwrap());
        drop(Listener::new(&path, &me).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn a_receive_keeps_to_one_time_for_the_whole_handover() {
        let dir = folder("late", 0o700);
        let path = dir.join("s.sock");
        // A helper that takes the connection and sends nothing.
        let _quiet = UnixListener::bind(&path).unwrap();
        let start = Instant::now();
        let e = receive(&path, Duration::from_millis(300)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut, "{e}");
        assert!(start.elapsed() < Duration::from_secs(3));
        // Nowhere to connect fails at once.
        let e = receive(&dir.join("none.sock"), Duration::from_secs(30)).unwrap_err();
        assert_ne!(e.kind(), ErrorKind::TimedOut, "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn socket_addresses_are_written_and_bounded() {
        let a = sockaddr(&Address::Path(Path::new("/run/x"))).unwrap();
        assert_eq!(&a[2..], b"/run/x\0");
        let long = "/".repeat(200);
        assert!(sockaddr(&Address::Path(Path::new(&long))).is_err());
        assert!(sockaddr(&Address::Path(Path::new(""))).is_err());
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn a_helper_without_the_systems_account_hands_over_to_its_own_alone() {
        use std::os::unix::fs::PermissionsExt;
        let euid = crate::sys::fdpass::euid();
        let dir = folder("own", 0o700);
        let path = dir.join("s.sock");
        // To its own account, named by its id: the socket is the
        // account's alone, whatever mask the process has, and the engine
        // takes its device, here a pair's end.
        let listener = Listener::new(&path, &euid.to_string()).unwrap();
        let held = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(held.uid(), euid);
        assert_eq!(held.permissions().mode() & 0o777, 0o600);
        let stream = UnixStream::connect(&path).unwrap();
        let (accepted, _) = listener
            .accept(
                Duration::from_secs(5),
                &std::sync::atomic::AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(crate::sys::fdpass::peer_uid(&stream).unwrap(), euid);
        drop((accepted, stream, listener));
        if euid != 0 {
            // Another account's name is refused before anything is made,
            // and so is a folder of the system's, which the engine would
            // not take this helper in.
            let e = Listener::new(&path, "root").unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
            assert!(!path.exists());
            let shared = temporary();
            if std::fs::metadata(&shared).is_ok_and(|m| m.uid() != euid) {
                let at = shared.join(format!("nethertun-shared-{}", std::process::id()));
                let e = Listener::new(&at, &euid.to_string()).unwrap_err();
                assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
                assert!(!at.exists());
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(any(target_os = "ios", target_os = "tvos", target_os = "visionos"))]
    #[test]
    fn a_handover_by_name_meets_in_the_folder_the_setup_gave() {
        let me = crate::sys::fdpass::euid().to_string();
        // Without one there is no place that both processes know.
        let e = Listener::named("n", &me).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
        let e = receive_named("n", Duration::from_millis(10)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
        let dir = PathBuf::from(format!("/tmp/nt-named-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        crate::setup(&crate::Setup::new().with_handover_folder(&dir)).unwrap();
        // The longest name still fits a socket's path.
        let name = "n".repeat(crate::MAX_HANDOVER_NAME);
        let listener = Listener::named(&name, &me).unwrap();
        let e = Listener::named(&name, &me).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameInUse, "{e}");
        let other = Listener::named("another", &me).unwrap();
        drop((listener, other));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    )))]
    #[test]
    fn a_handover_by_name_takes_only_the_systems_own_folder() {
        // The folder is there only once a helper with the system's rights
        // made it: whatever is at its path, it is taken only as a folder
        // of the system's account that no one else may write, and never
        // made or changed by a process without those rights.
        let before = std::fs::symlink_metadata(FOLDER).ok();
        match &before {
            Some(m) if m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0 => {
                assert!(same_folder(&named_folder().unwrap(), Path::new(FOLDER)));
            }
            Some(_) => {
                let e = named_folder().unwrap_err();
                assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
            }
            None => assert!(named_folder().is_err()),
        }
        if crate::sys::fdpass::euid() != 0 {
            let me = crate::sys::fdpass::euid().to_string();
            assert!(Listener::named("nethertun-test", &me).is_err());
            let e = receive_named("nethertun-test", Duration::from_millis(10)).unwrap_err();
            assert_ne!(e.kind(), ErrorKind::TimedOut, "{e}");
            let after = std::fs::symlink_metadata(FOLDER).ok();
            assert_eq!(before.map(|m| m.mode()), after.map(|m| m.mode()));
        }
        // A folder is the one opened only while it is at its path, and a
        // link to it is not it.
        let dir = folder("named", 0o755);
        let opened = std::fs::File::open(&dir).unwrap();
        assert!(same_folder(&opened, &dir));
        let link = dir.with_extension("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(!same_folder(&opened, &link));
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!same_folder(&opened, &dir));
    }

    #[test]
    fn a_relay_tells_each_end_that_the_other_closed() {
        let (ours, theirs) = relay_pair().unwrap();
        theirs.send(b"packet").unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(Channel::read(&ours, &mut buf).unwrap(), 6);
        drop(theirs);
        assert!(ours.readable(Duration::from_secs(1)).unwrap());
        // An empty read on Linux, a reset on macOS: either ends the relay.
        let e = Channel::read(&ours, &mut buf).unwrap_err().kind();
        assert!(
            matches!(
                e,
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ),
            "{e:?}"
        );
    }

    /// Runs a relay of `device` to one end of a relay's pair, as `send`
    /// makes it, and gives `test` the engine's end and the flag that stops
    /// the relay; returns how the relay ended, and how long it took after
    /// `test` returned.
    ///
    /// A relay that has not ended 10 seconds after `test` returned fails
    /// the test: its end is shut, which ends any relay, so the test never
    /// waits without bound.
    fn relaying(
        device: &Device,
        test: impl FnOnce(UnixDatagram, &std::sync::atomic::AtomicBool),
    ) -> (Result<()>, Duration) {
        let (ours, theirs) = relay_pair().unwrap();
        for s in [&ours, &theirs] {
            crate::sys::fdpass::grow(s).unwrap();
        }
        ours.set_write_timeout(Some(wire::RELAY_POLL)).unwrap();
        theirs
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let (ours, stop) = (&ours, &stop);
        let (sent, ended) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(move || {
                let _ = sent.send(wire::relay(device, ours, stop));
            });
            test(theirs, stop);
            let after = Instant::now();
            let ended = ended.recv_timeout(Duration::from_secs(10));
            if ended.is_err() {
                stop.store(true, std::sync::atomic::Ordering::Release);
                let _ = ours.shutdown(std::net::Shutdown::Both);
            }
            let took = after.elapsed();
            (ended.expect("the relay did not end in time"), took)
        })
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn a_helper_listens_in_a_folder_named_through_a_link() {
        let me = crate::sys::fdpass::euid().to_string();
        let dir = folder("linked", 0o700);
        let link = dir.with_extension("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let listener = Listener::new(&link.join("s.sock"), &me).unwrap();
        assert!(dir.join("s.sock").exists());
        drop(listener);
        assert!(!dir.join("s.sock").exists());
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn a_held_folder_is_the_one_checked_whatever_takes_its_path() {
        use std::os::unix::fs::PermissionsExt;
        let dir = folder("held", 0o700);
        let held = Held::open(&dir, std::ffi::OsStr::new("s.sock")).unwrap();
        // Another folder put at the path: a socket made there is not in the
        // folder held, and nothing of the folder held is touched through
        // the path.
        let aside = dir.with_extension("aside");
        let _ = std::fs::remove_dir_all(&aside);
        std::fs::rename(&dir, &aside).unwrap();
        std::fs::create_dir(&dir).unwrap();
        let stranger = UnixListener::bind(dir.join("s.sock")).unwrap();
        assert!(held.entry().is_err());
        assert!(!same_folder(&held.folder, &dir));
        drop(stranger);
        // A socket in the folder held is found, closed and removed there.
        let ours = UnixListener::bind(aside.join("s.sock")).unwrap();
        let e = held.entry().unwrap();
        assert!(e.socket && e.links == 1 && e.uid == crate::sys::fdpass::euid());
        held.close().unwrap();
        let mode = std::fs::symlink_metadata(aside.join("s.sock"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        held.remove().unwrap();
        assert!(held.entry().is_err());
        drop(ours);
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&aside).unwrap();
    }

    #[test]
    fn a_refused_relay_thread_fails_the_relay_and_closes_nothing_else() {
        use crate::device::tests::over_pair;
        let (inner, _system) = over_pair(crate::device::Kind::Tun);
        let device = Device::new(inner, crate::device::Kind::Tun);
        let (ours, theirs) = relay_pair().unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        wire::REFUSE.set(true);
        let e = wire::relay(&device, &ours, &stop).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Other, "{e}");
        // The engine's end finds the helper's closed once it drops.
        drop(ours);
        assert!(theirs.readable(Duration::from_secs(1)).unwrap());
        let mut buf = [0u8; 16];
        let e = Channel::read(&theirs, &mut buf).unwrap_err().kind();
        assert!(
            matches!(
                e,
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ),
            "{e:?}"
        );
    }

    #[test]
    fn a_relay_drops_a_message_too_long_for_a_frame_whole() {
        use crate::device::tests::{over_pair, v4};
        // A TAP device, whose write takes a frame as long as the longest
        // frame: one cut to that length would reach the system.
        let (inner, system) = over_pair(crate::device::Kind::Tap);
        let device = Device::new(inner, crate::device::Kind::Tap);
        system
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let frame = |len: usize| {
            let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00];
            f.extend_from_slice(&v4([10, 0, 0, 9], 100, false));
            f.resize(len, 0);
            f
        };
        let (ended, _) = relaying(&device, |engine, stop| {
            // One byte longer than the longest frame, then a frame: only
            // the frame reaches the system, and nothing cut.
            engine.send(&frame(crate::device::MAX_FRAME + 1)).unwrap();
            let packet = frame(114);
            engine.send(&packet).unwrap();
            let mut buf = vec![0u8; 70_000];
            let n = system.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], &packet[..]);
            assert!(system.recv(&mut buf).is_err());
            stop.store(true, std::sync::atomic::Ordering::Release);
        });
        ended.unwrap();
    }

    #[test]
    fn a_relay_whose_socket_takes_no_packet_so_long_says_so() {
        use crate::device::tests::{over_pair, v4};
        let (inner, system) = over_pair(crate::device::Kind::Tun);
        let device = Device::new(inner, crate::device::Kind::Tun);
        let (ours, _engine) = relay_pair().unwrap();
        // As where an administrator lowered the system's largest buffer.
        crate::sys::fdpass::set_buffers(&ours, 8 << 10).unwrap();
        ours.set_write_timeout(Some(wire::RELAY_POLL)).unwrap();
        system.send(&v4([10, 0, 0, 9], 60_000, false)).unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let e = wire::relay(&device, &ours, &stop).unwrap_err();
        assert!(e.to_string().contains("60000 bytes"), "{e}");
    }

    fn emulated() -> (Device, UnixDatagram) {
        let (inner, system) = crate::device::tests::over_pair(crate::device::Kind::Tun);
        let emulator = crate::emulate::Emulator::new(
            [0x02, 0, 0, 0, 0, 1],
            &["10.0.0.1/24".parse().unwrap()],
            &[],
        );
        let device =
            Device::emulated(inner, std::sync::Arc::new(std::sync::Mutex::new(emulator))).unwrap();
        (device, system)
    }

    #[test]
    fn a_relay_ends_on_a_stop_after_a_packet_an_emulated_tap_holds() {
        use crate::device::tests::v4;
        let (device, system) = emulated();
        let (ended, took) = relaying(&device, |engine, stop| {
            // The first packet makes a request for the neighbour's MAC,
            // which the engine reads and leaves unanswered; the second
            // makes nothing.
            system.send(&v4([10, 0, 0, 9], 100, false)).unwrap();
            let mut frame = [0u8; 1514];
            engine.recv(&mut frame).unwrap();
            assert_eq!(&frame[12..14], &[0x08, 0x06]);
            system.send(&v4([10, 0, 0, 9], 100, false)).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            stop.store(true, std::sync::atomic::Ordering::Release);
        });
        ended.unwrap();
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn a_relay_ends_when_the_engine_closes_after_a_packet_answered_for_its_mtu() {
        use crate::device::tests::{mtus, over_pair, v4};
        let (inner, system) = over_pair(crate::device::Kind::Tun);
        let device = Device::new(inner, crate::device::Kind::Tun)
            .with_mtus(mtus(&[("10.9.0.0/16", Some(1000))]))
            .unwrap();
        let (ended, took) = relaying(&device, |engine, _| {
            system.send(&v4([10, 9, 0, 5], 1400, true)).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            drop(engine);
        });
        ended.unwrap();
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn a_relay_ends_on_a_stop_while_the_engine_reads_nothing() {
        use crate::device::tests::{over_pair, v4};
        let (inner, system) = over_pair(crate::device::Kind::Tun);
        let device = Device::new(inner, crate::device::Kind::Tun);
        system.set_nonblocking(true).unwrap();
        let (ended, took) = relaying(&device, |_engine, stop| {
            // More than every buffer between the system and the engine
            // holds, and the engine reads none of it.
            let packet = v4([10, 0, 0, 9], 60_000, false);
            let end = Instant::now() + Duration::from_secs(2);
            let mut sent = 0;
            while sent < 4 << 20 && Instant::now() < end {
                match system.send(&packet) {
                    Ok(n) => sent += n,
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
            stop.store(true, std::sync::atomic::Ordering::Release);
        });
        ended.unwrap();
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn a_relay_ends_when_the_interface_closes() {
        use crate::device::tests::{over_pair, v4};
        let packet = v4([10, 0, 0, 9], 60_000, false);
        // Behind an engine that reads nothing, and before one that sends
        // without a pause.
        for sends in [false, true] {
            let (inner, system) = over_pair(crate::device::Kind::Tun);
            let device = Device::new(inner, crate::device::Kind::Tun);
            system.set_nonblocking(true).unwrap();
            let (ended, took) = relaying(&device, |engine, _| {
                let end = Instant::now() + Duration::from_secs(1);
                while !sends && Instant::now() < end {
                    if system.send(&packet).is_err() {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                if sends {
                    let _ = engine.set_write_timeout(Some(Duration::from_secs(1)));
                    std::thread::spawn(move || while engine.send(&[0x45; 40]).is_ok() {});
                }
                device.closing();
            });
            assert_eq!(ended.unwrap_err().kind(), ErrorKind::Stopped);
            assert!(took < Duration::from_secs(2), "{took:?}");
        }
    }

    #[test]
    fn a_relay_carries_a_frame_of_the_longest_packet_whole() {
        use crate::device::tests::v4;
        let (device, system) = emulated();
        let (ended, _) = relaying(&device, |engine, stop| {
            // A multicast packet needs no neighbour's MAC.
            let packet = v4([224, 0, 0, 251], crate::MAX_MTU as usize, false);
            system.send(&packet).unwrap();
            let mut frame = vec![0u8; 70_000];
            let n = engine.recv(&mut frame).unwrap();
            assert_eq!(n, packet.len() + 14);
            assert_eq!(&frame[14..n], &packet[..]);
            stop.store(true, std::sync::atomic::Ordering::Release);
        });
        ended.unwrap();
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn a_lock_file_another_put_there_is_refused_at_once() {
        unsafe extern "C" {
            fn mkfifo(path: *const std::ffi::c_char, mode: u32) -> i32;
        }
        let me = crate::sys::fdpass::euid().to_string();
        let dir = folder("lockfile", 0o700);
        let path = dir.join("s.sock");
        let lock = dir.join(".s.sock.lock");
        // A FIFO, which a plain open would wait on for a writer, and a
        // link to a file elsewhere: each fails at once, and nothing is
        // made at the path.
        let at = std::ffi::CString::new(lock.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `mkfifo` reads the path, a string ending in a zero byte
        // that `at` holds for the call, and takes the mode by value, a
        // 32-bit integer as passed on every system here, the 16-bit
        // `mode_t` of Apple's systems included.
        assert_eq!(unsafe { mkfifo(at.as_ptr(), 0o600) }, 0);
        let start = Instant::now();
        let e = Listener::new(&path, &me).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!path.exists());
        std::fs::remove_file(&lock).unwrap();
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, b"").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &lock).unwrap();
        let e = Listener::new(&path, &me).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
        assert!(!path.exists());
        // A file with another name elsewhere, whose lock others may hold.
        std::fs::remove_file(&lock).unwrap();
        std::fs::hard_link(&elsewhere, &lock).unwrap();
        let e = Listener::new(&path, &me).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
        assert!(!path.exists());
        // A file of this account's is the lock.
        std::fs::remove_file(&lock).unwrap();
        std::fs::write(&lock, b"").unwrap();
        drop(Listener::new(&path, &me).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
