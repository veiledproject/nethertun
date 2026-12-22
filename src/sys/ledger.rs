//! What a tagged run added to the system that outlives its process, kept in
//! a file of its tag, so that the next run with the tag removes it. On
//! macOS: the `feth` pairs of TAP interfaces, routes through interfaces that
//! stay, and addresses given to them; Linux keeps the tag with each route
//! in the kernel, and here the addresses and resolvers set on interfaces
//! that stay.
//!
//! The file is `tag-<n>` in a folder only its owner may open, emptied when
//! the machine starts, as what it lists is. On Linux it is
//! `/run/nethertun/net-<namespace>`, one folder for each network
//! namespace, since what the records name is that namespace's alone. On
//! macOS it is a folder of `/var/db/nethertun` named by the kernel's id of
//! this start, so that what an earlier start recorded is never acted on:
//! `/var/run`, which macOS empties, may be written by the group `daemon`,
//! which could put an older folder of root's back in the place of this one,
//! while root alone may write every folder above `/var/db/nethertun`. The
//! lock of each tag, and the turns the processes take at what they share,
//! are kept there too.
//! The folder is used only where it is this account's own and closed to
//! every other, as the folder held open tells, and its files are reached
//! through that descriptor, never its path again, so that a folder put in
//! its place is never the one used; a link put in a file's place there is
//! never followed:
//! what a ledger lists, a process with the system's rights takes back.
//! What it holds is read as untrusted input: bounded, and a line the
//! caller cannot read is left out. On Linux a line names an interface by
//! its index and its name, so that another interface the system gave the
//! index to is left alone.

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The most bytes of a ledger read; a longer one is cut there.
const MAX: u64 = 1 << 20;

/// `O_NOFOLLOW`: opening fails where the last part of the path is a link.
#[cfg(target_os = "macos")]
pub(crate) const NOFOLLOW: i32 = 0x100;
#[cfg(all(not(target_os = "macos"), target_arch = "aarch64"))]
pub(crate) const NOFOLLOW: i32 = 0o100_000;
#[cfg(all(not(target_os = "macos"), not(target_arch = "aarch64")))]
pub(crate) const NOFOLLOW: i32 = 0o400_000;

/// `O_NONBLOCK`: opening a FIFO put in a file's place returns at once.
#[cfg(target_os = "macos")]
pub(crate) const NONBLOCK: i32 = 0x4;
#[cfg(not(target_os = "macos"))]
pub(crate) const NONBLOCK: i32 = 0o4000;

/// `O_DIRECTORY`: opening fails where the path is not a folder.
#[cfg(target_os = "macos")]
const DIRECTORY: i32 = 0x0010_0000;
#[cfg(all(not(target_os = "macos"), target_arch = "aarch64"))]
const DIRECTORY: i32 = 0o40_000;
#[cfg(all(not(target_os = "macos"), not(target_arch = "aarch64")))]
const DIRECTORY: i32 = 0o200_000;

/// `O_CLOEXEC`, `O_CREAT` and `O_EXCL`.
#[cfg(target_os = "macos")]
const CLOEXEC: i32 = 0x0100_0000;
#[cfg(not(target_os = "macos"))]
const CLOEXEC: i32 = 0o2_000_000;
#[cfg(target_os = "macos")]
const CREAT: i32 = 0x200;
#[cfg(not(target_os = "macos"))]
const CREAT: i32 = 0o100;
#[cfg(target_os = "macos")]
const EXCL: i32 = 0x800;
#[cfg(not(target_os = "macos"))]
const EXCL: i32 = 0o200;
const RDONLY: i32 = 0;
const WRONLY: i32 = 1;
const RDWR: i32 = 2;

unsafe extern "C" {
    fn openat(
        dir: std::ffi::c_int,
        path: *const std::ffi::c_char,
        flags: std::ffi::c_int,
        ...
    ) -> std::ffi::c_int;
    fn renameat(
        from_dir: std::ffi::c_int,
        from: *const std::ffi::c_char,
        to_dir: std::ffi::c_int,
        to: *const std::ffi::c_char,
    ) -> std::ffi::c_int;
    fn unlinkat(
        dir: std::ffi::c_int,
        path: *const std::ffi::c_char,
        flags: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

/// A private folder, held open: the files in it are opened, made,
/// renamed and removed through this descriptor, never by the folder's
/// path again, so that a folder put in its place after it was checked is
/// never the one written.
struct Folder(fs::File);

impl Folder {
    /// Opens `folder`, and fails unless the folder opened is this
    /// account's own and closed to every other, as [`owned`] tells: with
    /// [`io::ErrorKind::NotFound`] where there is none, and with
    /// [`io::ErrorKind::PermissionDenied`] for a link or another's.
    fn open(folder: &Path) -> io::Result<Folder> {
        let path = c_path(folder.as_os_str())?;
        // SAFETY: `openat` reads the path at the pointer, ended with zero
        // and live for the call, and returns a new descriptor or -1.
        let fd = unsafe {
            openat(
                AT_FDCWD,
                path.as_ptr(),
                RDONLY | DIRECTORY | NOFOLLOW | CLOEXEC,
            )
        };
        let dir = Folder(fs::File::from(owned_fd(fd).map_err(|e| {
            // A link in the folder's place is another's.
            if e.raw_os_error() == Some(ELOOP) || e.raw_os_error() == Some(ENOTDIR) {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} is not a folder", folder.display()),
                )
            } else {
                e
            }
        })?));
        let held = dir.0.metadata()?;
        if held.is_dir()
            && held.uid() == crate::sys::fdpass::euid()
            && held.mode().trailing_zeros() >= 6
        {
            Ok(dir)
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is not a folder of this account that no one else may open",
                    folder.display()
                ),
            ))
        }
    }

    /// Opens the file `name` in the folder with `flags`, made with `mode`
    /// where `flags` say to make it.
    fn file(&self, name: &std::ffi::OsStr, flags: i32, mode: u32) -> io::Result<fs::File> {
        let name = c_name(name)?;
        // SAFETY: `openat` takes the folder's descriptor, open while
        // `self` lives, reads the name at the pointer, ended with zero and
        // live for the call, and takes the mode as an integer; it returns
        // a new descriptor or -1.
        let fd = unsafe {
            openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                flags | NOFOLLOW | CLOEXEC,
                mode,
            )
        };
        owned_fd(fd).map(fs::File::from)
    }

    /// Removes the file `name` from the folder; one that is not there is
    /// no failure.
    fn remove(&self, name: &std::ffi::OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        // SAFETY: `unlinkat` takes the folder's descriptor, open while
        // `self` lives, and reads the name at the pointer, ended with zero
        // and live for the call.
        if unsafe { unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
        Ok(())
    }

    /// Renames the file `from` in the folder to `to`, in place of any
    /// file of that name.
    fn rename(&self, from: &std::ffi::OsStr, to: &std::ffi::OsStr) -> io::Result<()> {
        let (from, to) = (c_name(from)?, c_name(to)?);
        // SAFETY: `renameat` takes the folder's descriptor twice, open
        // while `self` lives, and reads both names at their pointers, each
        // ended with zero and live for the call.
        if unsafe {
            renameat(
                self.0.as_raw_fd(),
                from.as_ptr(),
                self.0.as_raw_fd(),
                to.as_ptr(),
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// `AT_FDCWD`: a path taken from the working folder, or whole.
#[cfg(target_os = "macos")]
const AT_FDCWD: std::ffi::c_int = -2;
#[cfg(not(target_os = "macos"))]
const AT_FDCWD: std::ffi::c_int = -100;
/// `ELOOP` and `ENOTDIR`.
#[cfg(target_os = "macos")]
const ELOOP: i32 = 62;
#[cfg(not(target_os = "macos"))]
const ELOOP: i32 = 40;
const ENOTDIR: i32 = 20;

/// Returns the owner of `fd`, a descriptor the kernel has just returned,
/// or the error -1 stands for.
fn owned_fd(fd: std::ffi::c_int) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a descriptor the kernel has just opened for us, that
    // nothing else holds.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// Returns `path` ended with zero.
fn c_path(path: &std::ffi::OsStr) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// Returns `name`, a file's name within a folder, ended with zero: one
/// with a separator, or `.` and `..`, names no file of the folder.
fn c_name(name: &std::ffi::OsStr) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    c_path(name)
}

/// Returns the folder of `path` and its file's name.
fn split(path: &Path) -> io::Result<(&Path, &std::ffi::OsStr)> {
    match (path.parent(), path.file_name()) {
        (Some(folder), Some(name)) => Ok((folder, name)),
        _ => Err(io::Error::from(io::ErrorKind::InvalidInput)),
    }
}

/// Serialises the writers of this process.
static LOCK: Mutex<()> = Mutex::new(());

/// The crate's folder, which only its owner may open. It holds a folder for
/// each network namespace on Linux, and for each start of the machine on
/// macOS.
#[cfg(target_os = "macos")]
const TOP: &str = "/var/db/nethertun";
#[cfg(target_os = "linux")]
const TOP: &str = "/run/nethertun";

/// Returns the crate's folder, which only its owner may open.
pub(crate) fn folder() -> PathBuf {
    PathBuf::from(TOP)
}

/// Returns the folder of the ledgers and the turns, in [`folder`]: on Linux
/// that of the network namespace this process changes, whichever thread
/// asks, so that no process acts on a record of another namespace's
/// interfaces and settings.
///
/// # Errors
///
/// Fails where the namespace cannot be read.
#[cfg(target_os = "linux")]
pub(crate) fn records() -> io::Result<PathBuf> {
    Ok(folder().join(format!("net-{}", crate::sys::netns::home()?)))
}

/// Returns the folder of the ledgers and the turns, in [`folder`]: on macOS
/// that of this start of the machine.
///
/// # Errors
///
/// Fails where the kernel gives no id of this start, as no other name
/// tells its records from those of an earlier one, and with
/// [`io::ErrorKind::PermissionDenied`] where the crate's folder is not
/// this account's own and closed to every other.
#[cfg(target_os = "macos")]
pub(crate) fn records() -> io::Result<PathBuf> {
    records_in(&folder(), &crate::sys::apple::boot()?)
}

/// Returns the folder of the start `boot` in `top`, as [`records`] does.
#[cfg(target_os = "macos")]
fn records_in(top: &Path, boot: &str) -> io::Result<PathBuf> {
    match owned(top) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(top.join(boot)),
    }
}

/// Makes the folder of the ledgers where it is missing, as [`private`]
/// does, and returns it.
pub(crate) fn made() -> io::Result<PathBuf> {
    let folder = records()?;
    private(&folder)?;
    Ok(folder)
}

/// Removes the folders of earlier starts of the machine from `base`, all but
/// `current`, that of this one. One that cannot be removed holds nothing the crate
/// reads, and stays for the next start to try again.
#[cfg(target_os = "macos")]
fn drop_ended(base: &Path, current: &Path) {
    for e in entries(base) {
        let earlier = e.file_name().to_str().is_some_and(|n| {
            crate::sys::apple::is_boot(n) && current.file_name() != Some(n.as_ref())
        });
        if earlier && is_folder(&e) {
            clear(&e.path(), true);
        }
    }
}

/// Removes `folder` with its files, and with `deeper` the folders in it,
/// which is as deep as the crate makes them. A link goes, never what it
/// names.
#[cfg(target_os = "macos")]
fn clear(folder: &Path, deeper: bool) {
    for e in entries(folder) {
        if !is_folder(&e) {
            let _ = fs::remove_file(e.path());
        } else if deeper {
            clear(&e.path(), false);
        }
    }
    let _ = fs::remove_dir(folder);
}

/// Returns what `folder` holds, at most a bounded number of entries.
#[cfg(target_os = "macos")]
fn entries(folder: &Path) -> Vec<fs::DirEntry> {
    const MOST: usize = 4096;
    fs::read_dir(folder)
        .map(|all| all.take(MOST).flatten().collect())
        .unwrap_or_default()
}

/// Returns whether `e` is a folder, and no link to one.
#[cfg(target_os = "macos")]
fn is_folder(e: &fs::DirEntry) -> bool {
    e.file_type().is_ok_and(|t| t.is_dir())
}

fn path(tag: u8) -> io::Result<PathBuf> {
    Ok(records()?.join(format!("tag-{tag}")))
}

/// Fails unless `folder` is a folder of this process's account that no one
/// else may open: with [`io::ErrorKind::NotFound`] where there is none, and
/// with [`io::ErrorKind::PermissionDenied`] for a link, a file, another
/// account's folder, or one its group or others may open. What such a
/// folder holds is another's to write, and nothing in it is read or
/// written.
fn owned(folder: &Path) -> io::Result<()> {
    let held = fs::symlink_metadata(folder)?;
    let closed = held.mode().trailing_zeros() >= 6;
    if held.is_dir() && held.uid() == crate::sys::fdpass::euid() && closed {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not a folder of this account that no one else may open",
                folder.display()
            ),
        ))
    }
}

/// Makes `folder` where it is missing, for its owner alone, and fails
/// unless it then is a folder of this process's account that no one else
/// may open, as [`owned`] tells. The folder that holds it is the system's,
/// and is not made: it would be closed to every other account. That of the
/// records, as [`records`] names it, lies in the crate's own, which is made
/// and held to the same first; making it removes those that ended.
pub(crate) fn private(folder: &Path) -> io::Result<()> {
    let base = Some(self::folder()).filter(|b| folder.parent() == Some(b.as_path()));
    if let Some(base) = &base {
        private(base)?;
    }
    match fs::DirBuilder::new().mode(0o700).create(folder) {
        Ok(()) => {
            if let Some(base) = &base {
                drop_ended(base, folder);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        // Not as an interface that is not there, which this error's own
        // kind reads as.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(io::Error::other(format!(
                "{} cannot be made: the folder that is to hold it is missing",
                folder.display()
            )));
        }
        Err(e) => return Err(e),
    }
    owned(folder)
}

/// Removes from `base` the folders of the network namespaces that had the
/// number of `new`'s before it, `net-<number>.<cookie>`: the kernel gives
/// a number again only once the namespace that had it is gone, with all
/// its records name. So there are never more folders than there were
/// namespaces at one time. One that cannot be removed only stays.
#[cfg(target_os = "linux")]
fn drop_ended(base: &Path, new: &Path) {
    let name = |p: &Path| Some(p.file_name()?.to_str()?.to_string());
    let Some(new) = name(new) else { return };
    let Some((number, _)) = new.split_once('.') else {
        return;
    };
    let Ok(all) = fs::read_dir(base) else { return };
    for entry in all.flatten() {
        if name(&entry.path())
            .is_some_and(|n| n != new && n.split_once('.').is_some_and(|(o, _)| o == number))
        {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// Opens the lock file of `tag` beside the ledgers, which one process at a
/// time holds.
///
/// # Errors
///
/// Fails with [`io::ErrorKind::PermissionDenied`] where the folder of the
/// ledgers is not this account's own, as for a service of another account
/// than root's where root made it: such a process cannot hold the tag
/// against the others, which may hold it and its routes, so it may not
/// run with the tag at all.
pub(crate) fn lock_file(tag: u8) -> io::Result<Option<fs::File>> {
    let folder = made().map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "a tag is held through {TOP}, which must be this account's own and closed to every other"
                ),
            )
        } else {
            e
        }
    })?;
    Folder::open(&folder)?
        .file(format!("tag-{tag}.lock").as_ref(), RDWR | CREAT, 0o600)
        .map(Some)
}

/// Opens the file at `path` in a private folder for reading: `None` where
/// the folder or the file is not there, or the folder is not this
/// account's. A link in the file's place fails, and so does anything that
/// is not a file, which is opened without waiting for it.
pub(crate) fn open(path: &Path) -> io::Result<Option<fs::File>> {
    let none = |e: &io::Error| {
        matches!(
            e.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
        )
    };
    let (folder, name) = split(path)?;
    let folder = match Folder::open(folder) {
        Ok(f) => f,
        Err(e) if none(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let file = match folder.file(name, RDONLY | NONBLOCK, 0) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a file", path.display()),
        ));
    }
    Ok(Some(file))
}

/// Writes `bytes` as the file at `path` in a private folder, which it
/// makes where it is missing. The file is written whole beside `path`,
/// made anew so that nothing put there is written through, and renamed
/// over it, so that a process killed while writing leaves the file as it
/// was. On Linux the folder is written out too, so that a machine that
/// loses its power after this has the new file: what is kept of
/// `/etc/resolv.conf` must be there whenever the crate's own file is. The
/// ledgers of both systems go at a restart, and in Linux's `/run`, which is
/// in memory, this costs nothing.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (folder, name) = split(path)?;
    private(folder)?;
    let folder = Folder::open(folder)?;
    let mut next = name.to_owned();
    next.push(".next");
    folder.remove(&next)?;
    let mut f = folder.file(&next, WRONLY | CREAT | EXCL, 0o600)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    folder.rename(&next, name)?;
    #[cfg(target_os = "linux")]
    folder.0.sync_all()?;
    Ok(())
}

/// Removes the file at `path` in a private folder; one that is not there,
/// or whose folder is not this account's, is no failure.
pub(crate) fn remove_file(path: &Path) -> io::Result<()> {
    let (folder, name) = split(path)?;
    match Folder::open(folder) {
        Ok(folder) => folder.remove(name),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// One process's turn at what the processes on the crate share, held
/// until it is dropped.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) struct Turn(#[expect(dead_code, reason = "held for its lock")] fs::File);

/// Waits at most `wait` for the turn named `name`, a lock on a file of
/// that name in the folder of the ledgers.
///
/// # Errors
///
/// Fails with [`io::ErrorKind::TimedOut`] where another process holds the
/// turn past `wait`, as one that was stopped while it held it, and with
/// [`io::ErrorKind::PermissionDenied`] where the folder is not this
/// account's own: the caller then changes nothing it shares with the other
/// processes, since what it read before a change could be stale by the
/// time it made it. A later call may take the turn.
#[cfg(target_os = "linux")]
pub(crate) fn turn(name: &str, wait: std::time::Duration) -> io::Result<Turn> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn flock(fd: std::ffi::c_int, operation: std::ffi::c_int) -> std::ffi::c_int;
    }
    /// `LOCK_EX | LOCK_NB`.
    const LOCK: std::ffi::c_int = 2 | 4;
    let folder = made()?;
    let file = Folder::open(&folder)?.file(name.as_ref(), WRONLY | CREAT | NONBLOCK, 0o600)?;
    let end = crate::deadline(wait);
    loop {
        // SAFETY: `flock` takes the descriptor of the file opened above
        // and an integer, and touches no memory of ours.
        if unsafe { flock(file.as_raw_fd(), LOCK) } == 0 {
            return Ok(Turn(file));
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::WouldBlock && e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
        if std::time::Instant::now() >= end {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("another process held the turn {name} past {wait:?}"),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Checks the other tags' ledgers through the open folder. Only a
/// complete line can name an address the next cleanup will remove.
#[cfg(target_os = "macos")]
pub(crate) fn other_address(
    tag: u8,
    mut find: impl FnMut(&str) -> io::Result<Option<crate::Prefix>>,
) -> io::Result<Option<(crate::Prefix, u8)>> {
    let dir = match Folder::open(&records()?) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    super::other_ledger(
        tag,
        MAX,
        |name| dir.file(name.as_ref(), RDONLY | NONBLOCK, 0),
        |bytes| {
            for line in String::from_utf8_lossy(complete(bytes)).lines() {
                if let Some(address) = find(line)? {
                    return Ok(Some(address));
                }
            }
            Ok(None)
        },
    )
}

/// Reads the lines of the ledger of `tag`; none where it has none, or
/// where the folder of the ledgers is another account's, which holds no
/// ledger of this one.
///
/// # Errors
///
/// Fails with [`io::ErrorKind::InvalidData`] for a ledger longer than
/// [`MAX`], which the crate never writes: a change written back from what
/// was read would lose what lies past the bound. Such a ledger is no
/// ledger of the crate's own, and is moved aside as `tag-<n>.long`, where
/// an administrator finds it, so that the tag starts with no ledger after
/// this call, as on Windows.
fn lines(tag: u8) -> io::Result<Vec<String>> {
    let mut bytes = Vec::new();
    if let Some(f) = open(&path(tag)?)? {
        f.take(MAX + 1).read_to_end(&mut bytes)?;
    }
    if bytes.len() as u64 > MAX {
        let name = format!("tag-{tag}");
        let aside = format!("{name}.long");
        let folder = records()?;
        Folder::open(&folder)?.rename(name.as_ref(), aside.as_ref())?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "a ledger of more than {MAX} bytes, which the crate never writes, was moved to {}",
                folder.join(aside).display()
            ),
        ));
    }
    Ok(complete_lines(&bytes))
}

/// Leaves out a last line without its end, since a line cut short
/// could read as another.
fn complete(bytes: &[u8]) -> &[u8] {
    bytes
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(&bytes[..0], |end| &bytes[..=end])
}

/// A damaged byte spoils its line alone, which no caller then reads.
fn complete_lines(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(complete(bytes))
        .lines()
        .map(str::to_string)
        .collect()
}

/// Writes `lines` as the ledger of `tag`, or removes it where there are
/// none.
///
/// # Errors
///
/// Fails where the ledger would be longer than its reader takes, which
/// would cut it.
fn write(tag: u8, lines: &[String]) -> io::Result<()> {
    if lines.is_empty() {
        return remove_file(&path(tag)?);
    }
    let mut text = String::new();
    for l in lines {
        text.push_str(l);
        text.push('\n');
    }
    if text.len() as u64 > MAX {
        return Err(io::Error::other(format!(
            "the ledger of tag {tag} would be longer than {MAX} bytes"
        )));
    }
    replace(&path(tag)?, text.as_bytes())
}

/// Adds `line` to the ledger of `tag`.
pub(crate) fn add(tag: u8, line: &str) -> io::Result<()> {
    let _guard = LOCK
        .lock()
        .map_err(|_| io::Error::other("the ledger was poisoned"))?;
    let mut all = lines(tag)?;
    if !all.iter().any(|l| l == line) {
        all.push(line.to_string());
    }
    write(tag, &all)
}

/// Adds `line` to the ledger of `tag` where no line there starts with
/// `prefix`: the first value recorded is the one to put back.
pub(crate) fn add_first(tag: u8, prefix: &str, line: &str) -> io::Result<()> {
    let _guard = LOCK
        .lock()
        .map_err(|_| io::Error::other("the ledger was poisoned"))?;
    let mut all = lines(tag)?;
    if !all.iter().any(|l| l.starts_with(prefix)) {
        all.push(line.to_string());
    }
    write(tag, &all)
}

/// Removes `line` from the ledger of `tag`.
pub(crate) fn remove(tag: u8, line: &str) -> io::Result<()> {
    let _guard = LOCK
        .lock()
        .map_err(|_| io::Error::other("the ledger was poisoned"))?;
    let mut all = lines(tag)?;
    all.retain(|l| l != line);
    write(tag, &all)
}

/// Puts `line` in the place of `old` in the ledger of `tag`, in one write,
/// so that the ledger holds one or the other at every moment.
#[cfg(target_os = "linux")]
pub(crate) fn replace_line(tag: u8, old: &str, line: &str) -> io::Result<()> {
    let _guard = LOCK
        .lock()
        .map_err(|_| io::Error::other("the ledger was poisoned"))?;
    let mut all = lines(tag)?;
    all.retain(|l| l != old && l != line);
    all.push(line.to_string());
    write(tag, &all)
}

/// Returns the first line of the ledger of `tag` that starts with
/// `prefix`.
#[cfg(target_os = "linux")]
pub(crate) fn first(tag: u8, prefix: &str) -> io::Result<Option<String>> {
    let _guard = LOCK
        .lock()
        .map_err(|_| io::Error::other("the ledger was poisoned"))?;
    Ok(lines(tag)?.into_iter().find(|l| l.starts_with(prefix)))
}

/// Removes from the ledger of `tag` every line that `gone` names.
#[cfg(target_os = "linux")]
pub(crate) fn remove_where(tag: u8, gone: impl Fn(&str) -> bool) -> io::Result<()> {
    let _guard = LOCK
        .lock()
        .map_err(|_| io::Error::other("the ledger was poisoned"))?;
    let mut all = lines(tag)?;
    all.retain(|l| !gone(l));
    write(tag, &all)
}

/// Returns the lines of the ledger of `tag`, which stay in it: the caller
/// removes each once it has taken back what the line names, so that a
/// line whose undoing fails, or a run killed part way, leaves the rest
/// for the next run.
pub(crate) fn read(tag: u8) -> io::Result<Vec<String>> {
    let _guard = LOCK
        .lock()
        .map_err(|_| io::Error::other("the ledger was poisoned"))?;
    lines(tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_ledger_cut_mid_line_loses_that_line_alone() {
        assert_eq!(complete_lines(b"a 1\nb 2\n"), ["a 1", "b 2"]);
        assert_eq!(complete_lines(b"a 1\nb 2"), ["a 1"]);
        assert_eq!(complete_lines(b"a 1"), Vec::<String>::new());
        assert_eq!(complete_lines(b"a \xff\nb\n"), ["a \u{fffd}", "b"]);
        // Cut anywhere, a ledger gives whole lines of its own alone.
        let all = ["address 3 eth0 10.0.0.1/24", "forwarding ipv4 0 r=1 d=0"];
        let text = format!("{}\n{}\n", all[0], all[1]);
        for n in 0..text.len() {
            for line in complete_lines(&text.as_bytes()[..n]) {
                assert!(all.contains(&line.as_str()), "{line}");
            }
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nethertun-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn only_a_folder_of_this_account_closed_to_others_is_private() {
        let dir = scratch("private");
        // The folder it lies in is another's to make, open to the accounts
        // that use it.
        let folder = dir.join("b");
        assert_ne!(
            private(&folder).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(!dir.exists());
        fs::create_dir(&dir).unwrap();
        // Made for its owner alone, whatever the mask.
        private(&folder).unwrap();
        assert_eq!(
            fs::metadata(&folder).unwrap().permissions().mode() & 0o777,
            0o700
        );
        private(&folder).unwrap();
        // One that its group or others may open is refused, and nothing in
        // it is read.
        fs::write(folder.join("file"), "line\n").unwrap();
        for mode in [0o750, 0o705, 0o777] {
            fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
            let e = private(&folder).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{mode:o}");
            assert!(open(&folder.join("file")).unwrap().is_none(), "{mode:o}");
            assert!(replace(&folder.join("file"), b"x").is_err(), "{mode:o}");
            remove_file(&folder.join("file")).unwrap();
            assert!(folder.join("file").exists(), "{mode:o}");
        }
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(open(&folder.join("file")).unwrap().is_some());
        // Another account's folder holds no file of this one's, as the
        // folder root made holds none of a service's own account. Only
        // root can give a folder away to try it.
        if crate::sys::fdpass::euid() == 0 {
            std::os::unix::fs::chown(&folder, Some(65_534), None).unwrap();
            let e = private(&folder).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            assert!(open(&folder.join("file")).unwrap().is_none());
            std::os::unix::fs::chown(&folder, Some(0), None).unwrap();
        }
        // A link to a private folder is not one, nor is a file.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&folder, &link).unwrap();
        for not in [&link, &folder.join("file")] {
            let e = private(not).unwrap_err();
            assert_ne!(e.kind(), io::ErrorKind::NotFound, "{}", not.display());
        }
        assert!(open(&link.join("file")).unwrap().is_none());
        // A folder that is not there holds nothing.
        assert!(open(&dir.join("none").join("file")).unwrap().is_none());
        remove_file(&dir.join("none").join("file")).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_start_of_the_machine_never_reads_an_earlier_ones_folder() {
        const NOW: &str = "EDE7452B-15D2-496F-8B6B-1316E7D9B707";
        const BEFORE: &str = "00000000-15D2-496F-8B6B-1316E7D9B707";
        let top = scratch("starts");
        let before = records_in(&top, BEFORE).unwrap();
        let held = before.join("held");
        for folder in [&top, &before, &held] {
            private(folder).unwrap();
        }
        fs::write(before.join("tag-7"), "line\n").unwrap();
        fs::write(held.join("12"), "process 12 1 1\n").unwrap();
        // A link in an earlier folder, or named as one, leads nowhere.
        let kept = scratch("starts-kept");
        fs::create_dir(&kept).unwrap();
        fs::write(kept.join("file"), "another's\n").unwrap();
        std::os::unix::fs::symlink(&kept, before.join("link")).unwrap();
        let named = top.join("11111111-15D2-496F-8B6B-1316E7D9B707");
        std::os::unix::fs::symlink(&kept, &named).unwrap();
        fs::write(top.join("other"), "").unwrap();
        let now = records_in(&top, NOW).unwrap();
        private(&now).unwrap();
        fs::write(now.join("tag-7"), "ours\n").unwrap();
        drop_ended(&top, &now);
        assert!(!before.exists());
        assert!(now.join("tag-7").exists() && top.join("other").exists());
        assert!(kept.join("file").exists());
        // Beside folders another account may write, none is this one's.
        fs::set_permissions(&top, fs::Permissions::from_mode(0o770)).unwrap();
        let e = records_in(&top, NOW).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        fs::remove_dir_all(&top).unwrap();
        fs::remove_dir_all(&kept).unwrap();
    }

    #[test]
    fn a_folder_put_in_the_checked_ones_place_is_never_written() {
        let dir = scratch("swapped");
        fs::create_dir(&dir).unwrap();
        let folder = dir.join("ledgers");
        private(&folder).unwrap();
        let held = Folder::open(&folder).unwrap();
        // Another renames the checked folder away and puts one of its own
        // in its place: the file goes to the folder that was checked.
        fs::rename(&folder, dir.join("moved")).unwrap();
        fs::create_dir(&folder).unwrap();
        let mut f = held
            .file("tag-7".as_ref(), WRONLY | CREAT | EXCL, 0o600)
            .unwrap();
        f.write_all(b"line\n").unwrap();
        held.rename("tag-7".as_ref(), "tag-8".as_ref()).unwrap();
        assert!(dir.join("moved").join("tag-8").exists());
        assert!(!folder.join("tag-8").exists() && !folder.join("tag-7").exists());
        held.remove("tag-8".as_ref()).unwrap();
        assert!(!dir.join("moved").join("tag-8").exists());
        // A name that leaves the folder names none of its files.
        assert!(held.file("../x".as_ref(), RDONLY, 0).is_err());
        assert!(held.remove("..".as_ref()).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_link_or_a_pipe_in_a_files_place_is_never_followed() {
        unsafe extern "C" {
            fn mkfifo(path: *const std::ffi::c_char, mode: u32) -> i32;
        }
        let dir = scratch("files");
        private(&dir).unwrap();
        let outside = scratch("outside");
        fs::create_dir(&outside).unwrap();
        let target = outside.join("target");
        fs::write(&target, "another's\n").unwrap();
        // Reading through a link fails, and so does writing: the link is
        // replaced, and its target keeps what it held.
        let file = dir.join("tag-1");
        std::os::unix::fs::symlink(&target, &file).unwrap();
        assert!(open(&file).is_err());
        std::os::unix::fs::symlink(&target, dir.join("tag-1.next")).unwrap();
        replace(&file, b"ours\n").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "another's\n");
        assert!(fs::symlink_metadata(&file).unwrap().is_file());
        let mut text = String::new();
        open(&file)
            .unwrap()
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "ours\n");
        // A pipe no one writes is refused at once, not waited on.
        let pipe = dir.join("pipe");
        let c = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
        // SAFETY: `mkfifo` reads a path ended with zero, live for the call.
        assert_eq!(unsafe { mkfifo(c.as_ptr(), 0o600) }, 0);
        let e = open(&pipe).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_turn_is_one_process_at_a_time_and_bounded() {
        // Where the folder of the ledgers is not this account's to make,
        // as without the system's rights, there is no turn, and the caller
        // changes nothing; where it is, a second turn waits for the first,
        // and fails past its wait.
        let wait = std::time::Duration::from_millis(50);
        let Ok(first) = turn(".test-turn", wait) else {
            let e = turn(".test-turn", wait).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            return;
        };
        let start = std::time::Instant::now();
        let e = turn(".test-turn", wait).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= wait);
        drop(first);
        assert!(turn(".test-turn", wait).is_ok());
        let _ = fs::remove_file(records().unwrap().join(".test-turn"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_records_of_a_namespace_that_ended_go_with_its_number() {
        let dir = scratch("ended");
        for name in ["net-7.1", "net-7.2", "net-71.1", "net-8.1", "tag-7"] {
            fs::create_dir_all(dir.join(name).join("held")).unwrap();
        }
        drop_ended(&dir, &dir.join("net-7.2"));
        let mut left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["net-7.2", "net-71.1", "net-8.1", "tag-7"]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
