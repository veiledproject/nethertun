//! The routes that other programs on the machine hold through the crate,
//! so that two programs keep one order of their routes to a destination
//! on macOS and Windows, as Linux keeps it by their metrics: by
//! preference, then the route of the program that came to the destination
//! first.
//!
//! Each process publishes the routes it holds in a file of its own,
//! named by its process id, in a folder that only the system's
//! administrators may write, beside the ledgers. A process reads the
//! others' files as untrusted input: a bounded number, each bounded, and a
//! line that cannot be read is left out. The file of a process that ended
//! is removed by the reader that takes up what it left.
//!
//! The folder is taken only as the crate makes it: a folder, no link, that
//! belongs to this process's account and that no other account may open,
//! and the folder it is in likewise. On macOS both are opened once and
//! checked through their descriptors, and every file is listed, opened,
//! made, renamed and removed through the folder's descriptor, never its
//! path again, so that a folder put in its place after the check is never
//! the one read. Each file is opened without following a link and
//! without waiting, and read only where it is a regular file, so that
//! nothing put there has the crate read or write elsewhere, or wait.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{Prefix, Route};

/// The most files of other processes read.
const MAX_PEERS: usize = 64;
/// The most names of the folder looked at, files of processes or not.
const MAX_NAMES: usize = 4096;
/// The most lines of one file, its first included: one for each route the
/// crate keeps, three times as many again for the lines a system keeps
/// beside them, as macOS keeps a line for the system's route a route
/// displaced, one for the unscoped row it added and one for the row scoped
/// to an interface, and the first. A process publishes no more, and a file
/// with more is read as none.
const MAX_LINES: usize = 1 + 4 * 4 * crate::MAX_ENTRIES;
/// The most bytes of one file, at 192 bytes a line, more than the longest
/// line a process writes, a Windows `raised` line of an IPv6 route at
/// about 161; a process publishes no more, and a longer file is read as
/// none.
const MAX_BYTES: usize = 192 * MAX_LINES;

/// A route another program holds to a destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    pub(crate) index: u32,
    pub(crate) gateway: Option<IpAddr>,
    /// Its place in the order of [`crate::prefer::rank`].
    pub(crate) rank: u8,
    /// When its program came to the destination, with the program's
    /// process id to break a tie: the lower comes first.
    pub(crate) since: (u64, u32),
}

/// When this process came to each destination it holds a route to.
static SINCE: Mutex<Vec<(Prefix, u64)>> = Mutex::new(Vec::new());

/// Returns when this process came to `dst`, with its process id; where
/// it holds no route there yet, after every other program.
pub(crate) fn since(dst: Prefix) -> (u64, u32) {
    let own = std::process::id();
    SINCE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(d, _)| *d == dst)
        .map_or((u64::MAX, own), |(_, t)| (*t, own))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Publishes the routes this process holds, with `extra`, lines a system
/// keeps beside them, such as the system's routes it displaced; where it
/// holds none, removes its file.
///
/// A route that `lent` names is left out: one the system held before the
/// program asked for it, which stays the system's own.
///
/// # Errors
///
/// Fails where the folder or the file cannot be written, and where the
/// system does not say when this process started, which the file must
/// name for its readers to know it from a process given its id later.
pub(crate) fn publish(extra: &[String], lent: &dyn Fn(u32, &Route) -> bool) -> io::Result<()> {
    let routes: Vec<(u32, Route, u8)> = crate::prefer::all()
        .into_iter()
        .filter(|(i, r, _)| !r.is_scoped() && !lent(*i, r))
        .map(|(i, r, p)| (i, r, crate::prefer::rank(p, true)))
        .collect();
    let mut since = SINCE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    since.retain(|(d, _)| routes.iter().any(|(_, r, _)| r.destination() == *d));
    let now = now();
    for (_, r, _) in &routes {
        if !since.iter().any(|(d, _)| *d == r.destination()) {
            since.push((r.destination(), now));
        }
    }
    let path = crate::sys::held_folder()?;
    let own = std::process::id();
    let name = own.to_string();
    if routes.is_empty() && extra.is_empty() {
        return match Folder::open(&path, false) {
            Ok(folder) => folder.remove(&name),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        };
    }
    let Start::Runs(start) = start_of(own) else {
        return Err(io::Error::other(
            "the system does not say when this process started",
        ));
    };
    let mut text = format!("process {own} {start} {FORMAT}\n");
    for (i, r, rank) in &routes {
        let at = since
            .iter()
            .find(|(d, _)| *d == r.destination())
            .map_or(now, |(_, t)| *t);
        let g = r
            .gateway()
            .map_or_else(|| "-".to_string(), |g| g.to_string());
        let _ = writeln!(text, "route {} {i} {g} {rank} {at}", r.destination());
    }
    for l in extra {
        text.push_str(l);
        text.push('\n');
    }
    drop(since);
    // What a reader would cut is not published: the file as it was stays.
    if text.len() > MAX_BYTES || text.lines().count() > MAX_LINES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("more routes than a file of {MAX_LINES} lines and {MAX_BYTES} bytes holds"),
        ));
    }
    let folder = Folder::open(&path, true)?;
    // Written whole beside the file and renamed over it, so that a reader
    // never sees half of it.
    let next = format!(".{own}.next");
    let mut f = folder.create(&next)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    drop(f);
    folder.rename(&next, &name)
}

/// `O_NONBLOCK` and `O_NOFOLLOW` on macOS; the standard library opens
/// every file with `O_CLOEXEC`.
#[cfg(unix)]
const O_NONBLOCK: i32 = 0x4;
#[cfg(unix)]
const O_NOFOLLOW: i32 = 0x100;
/// `O_DIRECTORY`, `O_CLOEXEC`, `O_CREAT`, `O_EXCL`, and the modes.
#[cfg(unix)]
const O_DIRECTORY: i32 = 0x0010_0000;
#[cfg(unix)]
const O_CLOEXEC: i32 = 0x0100_0000;
#[cfg(unix)]
const O_CREAT: i32 = 0x200;
#[cfg(unix)]
const O_EXCL: i32 = 0x800;
#[cfg(unix)]
const O_RDONLY: i32 = 0;
#[cfg(unix)]
const O_WRONLY: i32 = 1;
#[cfg(unix)]
const O_RDWR: i32 = 2;
/// `AT_FDCWD`: a path taken whole, or from the working folder.
#[cfg(unix)]
const AT_FDCWD: i32 = -2;
/// `ELOOP` and `ENOTDIR`: a link, or no folder, where a folder was opened.
#[cfg(unix)]
const ELOOP: i32 = 62;
#[cfg(unix)]
const ENOTDIR: i32 = 20;
/// `FILE_FLAG_OPEN_REPARSE_POINT`: opens a link itself, not what it names.
#[cfg(windows)]
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;

#[cfg(unix)]
unsafe extern "C" {
    fn openat(dir: i32, path: *const std::ffi::c_char, flags: i32, ...) -> i32;
    fn renameat(
        from_dir: i32,
        from: *const std::ffi::c_char,
        to_dir: i32,
        to: *const std::ffi::c_char,
    ) -> i32;
    fn unlinkat(dir: i32, path: *const std::ffi::c_char, flags: i32) -> i32;
    fn mkdirat(dir: i32, path: *const std::ffi::c_char, mode: u16) -> i32;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
    #[cfg_attr(target_arch = "x86_64", link_name = "fdopendir$INODE64")]
    fn fdopendir(fd: i32) -> *mut std::ffi::c_void;
    #[cfg_attr(target_arch = "x86_64", link_name = "readdir$INODE64")]
    fn readdir(dir: *mut std::ffi::c_void) -> *const u8;
    #[cfg_attr(target_arch = "x86_64", link_name = "rewinddir$INODE64")]
    fn rewinddir(dir: *mut std::ffi::c_void);
    fn closedir(dir: *mut std::ffi::c_void) -> i32;
}

/// The folder of the files the processes publish, held open: on macOS
/// every file in it is reached through its descriptor, never the folder's
/// path again.
#[cfg(unix)]
#[derive(Debug)]
struct Folder(fs::File);

#[cfg(unix)]
impl Folder {
    /// Opens `folder`, made first where `make` says, through the folder it
    /// is in, which [`crate::sys::ledger::made`] makes, and fails unless both are folders of this account's own that
    /// no other may open: with [`io::ErrorKind::NotFound`] where there is
    /// none, and with [`io::ErrorKind::PermissionDenied`] for a link, or a
    /// folder another account made there first, whose files would be read
    /// as the crate's own.
    fn open(folder: &Path, make: bool) -> io::Result<Folder> {
        use std::os::fd::AsRawFd;
        let (Some(parent), Some(name)) = (folder.parent(), folder.file_name()) else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let top = Folder::checked(AT_FDCWD, parent.as_os_str(), parent)?;
        if make {
            make_at(top.0.as_raw_fd(), name)?;
        }
        Folder::checked(top.0.as_raw_fd(), name, folder)
    }

    /// Opens the folder `name` within the folder `dir`, and checks it
    /// through its descriptor; `shown` is its path, for the error.
    fn checked(dir: i32, name: &std::ffi::OsStr, shown: &Path) -> io::Result<Folder> {
        use std::os::unix::fs::MetadataExt;
        let name = c_string(name)?;
        // SAFETY: `openat` takes a folder's descriptor, open for the call,
        // or `AT_FDCWD`, reads the path at the pointer, ended with zero and
        // live for the call, and returns a new descriptor or -1.
        let fd = unsafe {
            openat(
                dir,
                name.as_ptr(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
            )
        };
        let refused = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is not a folder of this account's own that no other may open",
                    shown.display()
                ),
            )
        };
        let file = owned(fd).map_err(|e| match e.raw_os_error() {
            Some(ELOOP | ENOTDIR) => refused(),
            _ => e,
        })?;
        let held = file.metadata()?;
        if held.is_dir()
            && held.uid() == crate::sys::fdpass::euid()
            && held.mode().trailing_zeros() >= 6
        {
            Ok(Folder(file))
        } else {
            Err(refused())
        }
    }

    /// Opens the file `name` of the folder with `flags`, made with the
    /// mode `0o600` where `flags` say to make it, never through a link.
    fn file(&self, name: &str, flags: i32) -> io::Result<fs::File> {
        use std::os::fd::AsRawFd;
        let name = c_name(name)?;
        // SAFETY: `openat` takes the folder's descriptor, open while
        // `self` lives, reads the name at the pointer, ended with zero and
        // live for the call, and takes the mode as an integer; it returns a
        // new descriptor or -1.
        let fd = unsafe {
            openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                flags | O_NOFOLLOW | O_CLOEXEC,
                0o600,
            )
        };
        owned(fd)
    }

    /// Opens the file `name` to read, without waiting, where it is a
    /// regular file.
    fn read(&self, name: &str) -> io::Result<fs::File> {
        regular(self.file(name, O_RDONLY | O_NONBLOCK)?)
    }

    /// Makes the file `name` anew to write, for its owner alone: what is
    /// there goes first.
    fn create(&self, name: &str) -> io::Result<fs::File> {
        self.remove(name)?;
        self.file(name, O_WRONLY | O_CREAT | O_EXCL)
    }

    /// Opens the file `name` to lock, made where it is missing.
    fn lock_file(&self, name: &str) -> io::Result<fs::File> {
        regular(self.file(name, O_RDWR | O_CREAT | O_NONBLOCK)?)
    }

    /// Removes the file `name`; one that is not there is no failure.
    fn remove(&self, name: &str) -> io::Result<()> {
        use std::os::fd::AsRawFd;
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

    /// Renames the file `from` to `to`, in place of any file of that name.
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let (from, to) = (c_name(from)?, c_name(to)?);
        let fd = self.0.as_raw_fd();
        // SAFETY: `renameat` takes the folder's descriptor twice, open
        // while `self` lives, and reads both names at their pointers, each
        // ended with zero and live for the call.
        if unsafe { renameat(fd, from.as_ptr(), fd, to.as_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Returns the names of the folder, at most [`MAX_NAMES`], that are
    /// text.
    fn names(&self) -> io::Result<Vec<String>> {
        use std::os::fd::AsRawFd;
        /// Where `struct dirent` keeps its own length and the length of
        /// the name, and where the name starts, with 64-bit inode numbers.
        const RECLEN: usize = 16;
        const NAMLEN: usize = 18;
        const NAME: usize = 21;
        /// The most bytes of a name `struct dirent` holds.
        const MAX_NAME: usize = 1024;
        /// `F_DUPFD_CLOEXEC`: a duplicate kept from the programs the
        /// process starts from its making.
        const F_DUPFD_CLOEXEC: i32 = 67;
        // SAFETY: `fcntl` duplicates the folder's descriptor, open while
        // `self` lives, from the lowest number up, and returns the new
        // descriptor or -1; it touches no memory of ours.
        let fd = owned(unsafe { fcntl(self.0.as_raw_fd(), F_DUPFD_CLOEXEC, 0) })?;
        let fd = std::os::fd::IntoRawFd::into_raw_fd(std::os::fd::OwnedFd::from(fd));
        // SAFETY: `fdopendir` takes a descriptor of a folder that nothing
        // else holds, and owns it from here, or returns null.
        let dir = unsafe { fdopendir(fd) };
        if dir.is_null() {
            let e = io::Error::last_os_error();
            // The descriptor is still this function's, as `fdopendir`
            // failed: it is closed here.
            let _ = owned(fd);
            return Err(e);
        }
        // The duplicate shares the folder's offset, which an earlier
        // listing left at its end: the listing starts at the first entry.
        // SAFETY: `rewinddir` takes the stream opened above.
        unsafe { rewinddir(dir) };
        let mut names = Vec::new();
        for _ in 0..MAX_NAMES {
            // SAFETY: `readdir` takes the stream opened above, and returns
            // its next entry, valid until the next call on the stream, or
            // null at its end.
            let entry = unsafe { readdir(dir) };
            if entry.is_null() {
                break;
            }
            let field = |at: usize| {
                let at = entry.wrapping_add(at).cast::<[u8; 2]>();
                // SAFETY: an entry `readdir` returns holds its length at
                // `RECLEN` and its name's at `NAMLEN`, two bytes each,
                // within its fixed part.
                usize::from(u16::from_ne_bytes(unsafe { at.read() }))
            };
            // The name lies within the entry, and within the bytes
            // `struct dirent` keeps for it.
            let len = field(NAMLEN)
                .min(field(RECLEN).saturating_sub(NAME))
                .min(MAX_NAME - 1);
            let start = entry.wrapping_add(NAME);
            // SAFETY: the entry holds its name of at least `len` bytes at
            // `NAME`, valid until the next call on the stream.
            let name = unsafe { std::slice::from_raw_parts(start, len) };
            if let Ok(name) = std::str::from_utf8(name) {
                names.push(name.to_string());
            }
        }
        // SAFETY: closes the stream opened above, once, and its descriptor.
        unsafe { closedir(dir) };
        Ok(names)
    }
}

/// Makes the folder `name`, open to this account alone, in the folder
/// `dir`; one there already is no failure, and is checked as it is opened.
/// A link of that name is not followed.
#[cfg(unix)]
fn make_at(dir: i32, name: &std::ffi::OsStr) -> io::Result<()> {
    /// `EEXIST`: something of that name is there.
    const EEXIST: i32 = 17;
    let name = c_string(name)?;
    // SAFETY: `mkdirat` takes a folder's descriptor, open for the call,
    // reads the name at the pointer, ended with zero and live for the
    // call, and takes the mode as an integer.
    if unsafe { mkdirat(dir, name.as_ptr(), 0o700) } == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(EEXIST) {
        Ok(())
    } else {
        Err(e)
    }
}

/// Returns the owner of `fd`, a descriptor the kernel has just returned,
/// or the error -1 stands for.
#[cfg(unix)]
fn owned(fd: i32) -> io::Result<fs::File> {
    use std::os::fd::FromRawFd;
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a descriptor the kernel has just opened for us, that
    // nothing else holds.
    Ok(fs::File::from(unsafe {
        std::os::fd::OwnedFd::from_raw_fd(fd)
    }))
}

/// Returns `s` ended with zero.
#[cfg(unix)]
fn c_string(s: &std::ffi::OsStr) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(s.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// Returns `name`, a file's name within a folder, ended with zero: one
/// with a separator, or `.` and `..`, names no file of the folder.
#[cfg(unix)]
fn c_name(name: &str) -> io::Result<std::ffi::CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    c_string(name.as_ref())
}

/// The folder of the files the processes publish: on Windows, under
/// Program Files, which only the administrators may change, reached by its
/// path.
#[cfg(windows)]
#[derive(Debug)]
struct Folder(PathBuf);

#[cfg(windows)]
impl Folder {
    /// Opens `folder`, made first where `make` says, where it is a folder
    /// and no link: [`io::ErrorKind::NotFound`] where there is none.
    fn open(folder: &Path, make: bool) -> io::Result<Folder> {
        if make {
            fs::create_dir_all(folder)?;
        }
        if fs::symlink_metadata(folder)?.file_type().is_dir() {
            Ok(Folder(folder.to_path_buf()))
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a folder", folder.display()),
            ))
        }
    }

    fn read(&self, name: &str) -> io::Result<fs::File> {
        open(&self.0.join(name))
    }

    fn create(&self, name: &str) -> io::Result<fs::File> {
        create_new(&self.0.join(name))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        match fs::remove_file(self.0.join(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        fs::rename(self.0.join(from), self.0.join(to))
    }

    fn names(&self) -> io::Result<Vec<String>> {
        Ok(fs::read_dir(&self.0)?
            .flatten()
            .take(MAX_NAMES)
            .filter_map(|e| e.file_name().into_string().ok())
            .collect())
    }
}

/// Returns `file` where it is a regular file, which reading never waits
/// on and which is what the path named, no link's target.
fn regular(file: fs::File) -> io::Result<fs::File> {
    let kind = file.metadata()?.file_type();
    if kind.is_file() && !kind.is_symlink() {
        Ok(file)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ))
    }
}

/// Opens the file at `path` to read, without following a link there or
/// waiting on what is no file, and only where it is a regular file.
#[cfg(windows)]
pub(crate) fn open(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, OPEN_REPARSE_POINT);
    regular(options.open(path)?)
}

/// Makes the file at `path` anew to write: what is there goes first, and
/// the file is made only where nothing is, so never through a link put
/// there.
#[cfg(windows)]
pub(crate) fn create_new(path: &Path) -> io::Result<fs::File> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// What the other programs publish of one destination.
#[derive(Debug, Default)]
pub(crate) struct Peer {
    /// Their routes to the destination.
    pub(crate) routes: Vec<Held>,
    /// Their lines of the kind asked for that name the destination.
    pub(crate) extra: Vec<String>,
    /// Their lines of the kind asked for, of every destination.
    pub(crate) everywhere: Vec<String>,
    /// Their lines of other kinds that name the destination.
    pub(crate) beside: Vec<String>,
    /// The lines of the kind asked for, of every destination, of programs
    /// that ended, whose files are removed: what they held is the reader's
    /// to settle. None are given, and no file is removed, where `unread`
    /// is set.
    pub(crate) orphans: Vec<String>,
    /// Whether the folder, or the file of a program that may run, could not
    /// be read, as one of another form or longer than any written, or the
    /// folder holds more names or such files than are read: the others'
    /// routes are then not all known.
    pub(crate) unread: bool,
}

/// Returns what the other programs publish of `dst`, with each line of
/// theirs that starts with `kind`. A program's file counts while a process
/// of its id and start time runs, or where the system does not say; the
/// file of one known to have ended is removed, and its lines of `kind`, of
/// every destination, are given as orphans, which the caller settles: the
/// file is the one record of them. Where the others' routes are not all
/// known, no file is taken up, so that a caller that settles nothing loses
/// nothing.
pub(crate) fn others(dst: Prefix, kind: &str) -> Peer {
    match crate::sys::held_folder() {
        Ok(folder) => read(&folder, dst, Some(kind), true),
        // What the others hold there is not known.
        Err(_) => Peer {
            unread: true,
            ..Peer::default()
        },
    }
}

/// Returns the lines of `kind` that the other programs that run publish,
/// of every destination. The file of a program that ended stays, for the
/// reader that takes up what it left.
#[cfg(windows)]
pub(crate) fn published(kind: &str) -> Vec<String> {
    let any = Prefix::host(std::net::Ipv4Addr::UNSPECIFIED.into());
    match crate::sys::held_folder() {
        Ok(folder) => read(&folder, any, Some(kind), false).everywhere,
        Err(_) => Vec::new(),
    }
}

/// Returns the routes the other programs that run hold to `dst`. The file
/// of a program that ended stays, for a reader that settles what it left.
#[cfg(windows)]
pub(crate) fn held(dst: Prefix) -> Vec<Held> {
    match crate::sys::held_folder() {
        Ok(folder) => read(&folder, dst, None, false).routes,
        Err(_) => Vec::new(),
    }
}

/// Returns what the other programs that run publish of `dst`, their routes
/// and their other lines that name it, or fails where they are not all
/// known. The file of a program that ended stays, for a reader that
/// settles what it left.
#[cfg(any(target_os = "macos", windows))]
pub(crate) fn held_whole(dst: Prefix) -> io::Result<Peer> {
    let peer = read(&crate::sys::held_folder()?, dst, None, false);
    if peer.unread {
        return Err(io::Error::other(
            "the routes other programs publish could not all be read",
        ));
    }
    Ok(peer)
}

/// Returns whether the file of process `pid`, whose first line read as
/// `header`, stands for a program that runs, where the system says of the
/// process `start`: one whose start the system does not say counts, so
/// that a failed lookup never takes a live program's routes for left.
fn stands(header: Option<(u32, u64)>, pid: u32, start: Start) -> bool {
    match (header, start) {
        (Some((p, _)), _) if p != pid => false,
        (Some((_, written)), Start::Runs(s)) => written == s,
        (Some(_), Start::Unknown) => true,
        (Some(_), Start::Gone) | (None, _) => false,
    }
}

/// Reads the files of `folder` as [`others`] does where `kind` is given,
/// and as [`held`] does where it is not; the file of a program that ended
/// is taken up, its lines of `kind` read and the file removed, only where
/// `take` says so.
fn read(folder: &Path, dst: Prefix, kind: Option<&str>, take: bool) -> Peer {
    let mut peer = Peer::default();
    let folder = match Folder::open(folder, false) {
        Ok(folder) => folder,
        // No folder: no program publishes.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return peer,
        Err(_) => {
            peer.unread = true;
            return peer;
        }
    };
    let Ok(names) = folder.names() else {
        peer.unread = true;
        return peer;
    };
    // A listing cut at its bound may leave out a running program's file.
    if names.len() >= MAX_NAMES {
        peer.unread = true;
    }
    let own = std::process::id();
    // The files of programs that ended, with their lines of `kind`: taken
    // up only once every file is read, as a file is the one record of what
    // its program left, and a reader that fails settles nothing.
    let mut taken: Vec<(String, Vec<String>)> = Vec::new();
    // Files of programs that may run, and of programs known to have
    // ended, which are read only to be taken up, each counted apart: those
    // left in any number never hide a running one.
    let (mut read, mut ended) = (0, 0);
    for name in names {
        // A file a writer left half made: removed once its process ended.
        if let Some(pid) = name
            .strip_prefix('.')
            .and_then(|n| n.strip_suffix(".next"))
            .and_then(|n| n.parse::<u32>().ok())
        {
            if pid != own && start_of(pid) == Start::Gone {
                let _ = folder.remove(&name);
            }
            continue;
        }
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == 0 || pid == own || name != pid.to_string() {
            continue;
        }
        let start = start_of(pid);
        if start == Start::Gone {
            if !(kind.is_some() && take) || ended == MAX_PEERS {
                continue;
            }
            ended += 1;
        } else {
            if read == MAX_PEERS {
                peer.unread = true;
                continue;
            }
            read += 1;
        }
        let mut bytes = Vec::new();
        let limit = u64::try_from(MAX_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        match folder
            .read(&name)
            .and_then(|f| f.take(limit).read_to_end(&mut bytes))
        {
            Ok(_) => {}
            // Removed since the listing, by its program or a reader.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                peer.unread |= start != Start::Gone;
                continue;
            }
        }
        let text = String::from_utf8_lossy(&bytes);
        let long = bytes.len() > MAX_BYTES || text.lines().count() > MAX_LINES;
        let mut lines = text.lines();
        let first = lines.next();
        // A file longer than any a process writes, or of another form, as
        // of another release, is no record this process can read: it
        // stays, and while the process it names runs, that program's
        // routes are not known. One that names no process, or one that
        // ended or whose id the system gave again, is no one's.
        let record = first.and_then(header).filter(|_| !long);
        let live = stands(first.and_then(names_process), pid, start);
        if record.is_none() {
            peer.unread |= live;
            continue;
        }
        let of_kind = |l: &&str| {
            kind.and_then(|k| l.strip_prefix(k))
                .is_some_and(|rest| rest.starts_with(' '))
        };
        if !live {
            if kind.is_some() && take {
                taken.push((name, lines.filter(of_kind).map(str::to_string).collect()));
            }
            continue;
        }
        sort_lines(&mut peer, lines, dst, pid, &of_kind);
    }
    if !peer.unread {
        for (name, lines) in taken {
            peer.orphans.extend(lines);
            let _ = folder.remove(&name);
        }
    }
    peer
}

/// Sorts the lines after the first of the file of the running program
/// `pid` into `peer`, as [`read`] gives them for `dst`, those `of_kind`
/// names among its lines of the kind asked for.
fn sort_lines<'a>(
    peer: &mut Peer,
    lines: impl Iterator<Item = &'a str>,
    dst: Prefix,
    pid: u32,
    of_kind: &dyn Fn(&&str) -> bool,
) {
    for line in lines {
        let names_dst = || {
            line.split(' ')
                .nth(1)
                .and_then(|d| d.parse::<Prefix>().ok())
                == Some(dst)
        };
        if let Some(h) = parse(line, dst, pid) {
            peer.routes.push(h);
        } else if of_kind(&line) {
            peer.everywhere.push(line.to_string());
            if names_dst() {
                peer.extra.push(line.to_string());
            }
        } else if !line.starts_with("route ") && names_dst() {
            peer.beside.push(line.to_string());
        }
    }
}

/// Reads the first line of a program's file: `process <pid> <start>
/// <format>`, of this release's form.
fn header(line: &str) -> Option<(u32, u64)> {
    let ["process", pid, start, format] = line.split(' ').collect::<Vec<_>>()[..] else {
        return None;
    };
    if format != FORMAT {
        return None;
    }
    Some((pid.parse().ok()?, start.parse().ok()?))
}

/// Reads the process and start that the first line of a program's file
/// names, of any form that starts as this release's does: `process <pid>
/// <start>`, and anything after.
fn names_process(line: &str) -> Option<(u32, u64)> {
    let mut words = line.split(' ');
    if words.next()? != "process" {
        return None;
    }
    Some((words.next()?.parse().ok()?, words.next()?.parse().ok()?))
}

/// The form of the files, which the first line of each names: a file of
/// another form, as of another release of the crate, is not read.
const FORMAT: &str = "1";

/// Reads a route line of a program's file: `route <destination> <index>
/// <gateway> <rank> <since>`, with `-` for no gateway; a route to another
/// destination than `dst` is left out.
fn parse(line: &str, dst: Prefix, pid: u32) -> Option<Held> {
    let ["route", d, index, gateway, rank, since] = line.split(' ').collect::<Vec<_>>()[..] else {
        return None;
    };
    if d.parse::<Prefix>().ok()? != dst {
        return None;
    }
    Some(Held {
        index: index.parse().ok()?,
        gateway: match gateway {
            "-" => None,
            g => Some(g.parse().ok()?),
        },
        rank: rank.parse::<u8>().ok().filter(|r| *r <= 3)?,
        since: (since.parse().ok()?, pid),
    })
}

/// What the system says of a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    /// It runs, and started then, in the system's own unit: a process id
    /// the system has given again has another start.
    Runs(u64),
    /// No process of the id runs.
    Gone,
    /// The system did not say.
    Unknown,
}

/// Returns whether process `pid` may run: no process of the id is known to
/// run where the system says none does.
#[cfg(target_os = "macos")]
pub(crate) fn may_run(pid: u32) -> bool {
    start_of(pid) != Start::Gone
}

/// Returns what the system says of process `pid`: when it started, in
/// microseconds of the system's clock, where it runs.
#[cfg(target_os = "macos")]
fn start_of(pid: u32) -> Start {
    unsafe extern "C" {
        fn proc_pidinfo(pid: i32, flavor: i32, arg: u64, buffer: *mut u8, size: i32) -> i32;
    }
    /// `PROC_PIDTBSDINFO`, and the size of its `struct proc_bsdinfo`.
    const BSDINFO: (i32, usize) = (3, 136);
    /// `ESRCH`: no such process.
    const ESRCH: i32 = 3;
    let Some(pid) = i32::try_from(pid).ok().filter(|p| *p > 0) else {
        return Start::Gone;
    };
    let mut info = [0u8; BSDINFO.1];
    // SAFETY: `proc_pidinfo` writes at most the size given, the buffer's,
    // into `info`, live and writable for the call, and returns how much.
    let n = unsafe { proc_pidinfo(pid, BSDINFO.0, 0, info.as_mut_ptr(), 136) };
    if n <= 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(ESRCH) => Start::Gone,
            _ => Start::Unknown,
        };
    }
    if usize::try_from(n).ok() != Some(BSDINFO.1) {
        return Start::Unknown;
    }
    // `pbi_start_tvsec` and `pbi_start_tvusec`, at 120 and 128.
    let word = |at: usize| {
        info.get(at..at + 8)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_ne_bytes)
    };
    match (word(120), word(128)) {
        (Some(seconds), Some(micros)) => {
            Start::Runs(seconds.saturating_mul(1_000_000).saturating_add(micros))
        }
        _ => Start::Unknown,
    }
}

/// Returns what the system says of process `pid`: when it started, as a
/// `FILETIME`, where it runs.
#[cfg(windows)]
fn start_of(pid: u32) -> Start {
    type Handle = *mut std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn GetExitCodeProcess(process: Handle, code: *mut u32) -> i32;
        fn GetProcessTimes(
            process: Handle,
            creation: *mut u64,
            exit: *mut u64,
            kernel: *mut u64,
            user: *mut u64,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }
    /// `PROCESS_QUERY_LIMITED_INFORMATION`.
    const QUERY: u32 = 0x1000;
    /// `STILL_ACTIVE`.
    const STILL_ACTIVE: u32 = 259;
    /// `ERROR_INVALID_PARAMETER`, which `OpenProcess` gives for an id no
    /// process has.
    const INVALID_PARAMETER: i32 = 87;
    if pid == 0 {
        return Start::Gone;
    }
    // SAFETY: opens the process to read its state, or returns null.
    let process = unsafe { OpenProcess(QUERY, 0, pid) };
    if process.is_null() {
        return match io::Error::last_os_error().raw_os_error() {
            Some(INVALID_PARAMETER) => Start::Gone,
            _ => Start::Unknown,
        };
    }
    let mut code = 0u32;
    // SAFETY: reads the state of the process opened above into `code`.
    let state = unsafe { GetExitCodeProcess(process, &raw mut code) } != 0;
    let mut times = [0u64; 4];
    let [creation, exit, kernel, user] = &mut times;
    // SAFETY: writes four `FILETIME`s, each eight bytes, into `times`.
    let read = unsafe { GetProcessTimes(process, creation, exit, kernel, user) } != 0;
    // SAFETY: the handle was opened above, and is closed once.
    unsafe { CloseHandle(process) };
    match (state, read) {
        (true, _) if code != STILL_ACTIVE => Start::Gone,
        (true, true) => Start::Runs(times[0]),
        _ => Start::Unknown,
    }
}

/// Holds every process's settling of routes on the machine to one at a
/// time, while it lives, so that no program acts on a table another is
/// changing.
#[cfg(target_os = "macos")]
pub(crate) struct Settling(#[expect(dead_code, reason = "held for its lock")] fs::File);

/// How long a process waits for the machine's settling to be its turn.
#[cfg(target_os = "macos")]
pub(crate) const SETTLING_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Waits at most a few seconds for the machine's settling to be this
/// process's, and returns it.
///
/// # Errors
///
/// Fails where the lock cannot be opened or taken, and with
/// [`io::ErrorKind::TimedOut`] where another process holds it past the
/// wait: the kernel lets the lock of a process that ended go, so one held
/// that long is a live process's, whose table this one must not change.
#[cfg(target_os = "macos")]
pub(crate) fn settling(wait: std::time::Duration) -> io::Result<Settling> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    /// `LOCK_EX | LOCK_NB`.
    const LOCK: i32 = 2 | 4;
    crate::sys::ledger::made()?;
    let folder = Folder::open(&crate::sys::held_folder()?, true)?;
    let file = folder.lock_file(".settling")?;
    let end = std::time::Instant::now() + wait;
    loop {
        // SAFETY: locks the file this function opened, without waiting.
        if unsafe { flock(file.as_raw_fd(), LOCK) } == 0 {
            return Ok(Settling(file));
        }
        // Only another's hold, or a signal, is waited out.
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::WouldBlock && e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
        if std::time::Instant::now() >= end {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "another process has held the settling of the machine's routes too long",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_is_known_by_its_id_and_start() {
        let own = std::process::id();
        let Start::Runs(start) = start_of(own) else {
            panic!("this process's start is not read");
        };
        assert_eq!(start_of(own), Start::Runs(start));
        assert_eq!(start_of(0), Start::Gone);
        assert_eq!(
            header(&format!("process {own} {start} 1")),
            Some((own, start))
        );
        for bad in [
            "",
            "process",
            "process 1",
            "process x 1",
            "process 1 2",
            "process 1 2 2",
            "process 1 2 1 0",
            "route 1 2",
        ] {
            assert!(header(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_program_is_taken_for_ended_only_where_the_system_says_so() {
        let header = Some((7, 42));
        assert!(stands(header, 7, Start::Runs(42)));
        // Another process given the id, or none.
        assert!(!stands(header, 7, Start::Runs(43)));
        assert!(!stands(header, 7, Start::Gone));
        // A lookup that failed leaves the program's claims standing.
        assert!(stands(header, 7, Start::Unknown));
        // A file that names another process, or none, stands for none.
        assert!(!stands(Some((8, 42)), 7, Start::Runs(42)));
        assert!(!stands(None, 7, Start::Unknown));
    }

    #[test]
    fn route_lines_are_read_and_wrong_ones_left_out() {
        let dst: Prefix = "10.9.0.0/16".parse().unwrap();
        let h = parse("route 10.9.0.0/16 7 10.0.0.1 1 42", dst, 9).unwrap();
        assert_eq!(h.index, 7);
        assert_eq!(h.gateway, Some("10.0.0.1".parse().unwrap()));
        assert_eq!((h.rank, h.since), (1, (42, 9)));
        assert!(
            parse("route 10.9.0.0/16 7 - 0 1", dst, 9)
                .unwrap()
                .gateway
                .is_none()
        );
        for bad in [
            "",
            "route",
            "route 10.8.0.0/16 7 - 0 1",
            "route 10.9.0.0/16 x - 0 1",
            "route 10.9.0.0/16 7 - 4 1",
            "route 10.9.0.0/16 7 - 0 1 extra",
            "route 10.9.0.0/16 7 nowhere 0 1",
        ] {
            assert!(parse(bad, dst, 9).is_none(), "{bad:?}");
        }
        let mut rng = crate::fuzz::Rng::new(11);
        let sample = b"route 10.9.0.0/16 7 10.0.0.1 1 42";
        for n in 0..sample.len() {
            let _ = parse(&String::from_utf8_lossy(&sample[..n]), dst, 9);
        }
        for _ in 0..crate::fuzz::rounds() {
            let cut = crate::fuzz::mutate(&mut rng, sample);
            let _ = parse(&String::from_utf8_lossy(&cut), dst, 9);
        }
    }

    /// A folder of this test's own, as the crate makes its folders, with
    /// a folder inside it for the files.
    #[cfg(unix)]
    fn folder(name: &str) -> std::path::PathBuf {
        use std::os::unix::fs::DirBuilderExt;
        let top = std::env::temp_dir().join(format!("nethertun-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        fs::DirBuilder::new().mode(0o700).create(&top).unwrap();
        let held = top.join("held");
        fs::DirBuilder::new().mode(0o700).create(&held).unwrap();
        held
    }

    /// The id of a process that does not run.
    #[cfg(unix)]
    fn gone() -> u32 {
        (0x3fff_0000..0x3fff_0100)
            .find(|p| start_of(*p) == Start::Gone)
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn what_a_dead_program_left_stays_until_a_reader_takes_it() {
        let folder = folder("dead");
        let dst: Prefix = "10.9.0.0/16".parse().unwrap();
        let pid = gone();
        let left = "displaced 0.0.0.0/0 5 192.168.1.1 1 0";
        fs::write(
            folder.join(pid.to_string()),
            format!("process {pid} 1 1\nroute 10.9.0.0/16 7 - 1 42\n{left}\n"),
        )
        .unwrap();
        // A reader of the routes alone leaves the file, and counts no
        // route of a program that ended.
        let routes = read(&folder, dst, None, false);
        assert!(routes.routes.is_empty() && routes.orphans.is_empty());
        assert!(folder.join(pid.to_string()).exists());
        // So does a reader of the lines of a kind that takes nothing up.
        let looked = read(&folder, dst, Some("displaced"), false);
        assert!(looked.orphans.is_empty() && looked.everywhere.is_empty());
        assert!(folder.join(pid.to_string()).exists());
        // The reader that settles takes every line of its kind, whatever
        // its destination, and the file goes.
        let taken = read(&folder, dst, Some("displaced"), true);
        assert_eq!(taken.orphans, [left]);
        assert!(taken.routes.is_empty() && taken.extra.is_empty());
        assert!(!folder.join(pid.to_string()).exists());
        assert_eq!(read(&folder, dst, Some("displaced"), true).orphans.len(), 0);
        fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_longer_than_any_written_is_read_as_none_and_stays() {
        let folder = folder("long");
        let dst: Prefix = "10.9.0.0/16".parse().unwrap();
        let pid = gone();
        let path = folder.join(pid.to_string());
        let line = "displaced 0.0.0.0/0 5 192.168.1.1 1 0\n";
        // The longest a process writes is read whole.
        let whole = format!("process {pid} 1 1\n{}", line.repeat(MAX_LINES - 1));
        fs::write(&path, &whole).unwrap();
        assert_eq!(
            read(&folder, dst, Some("displaced"), true).orphans.len(),
            MAX_LINES - 1
        );
        assert!(!path.exists());
        // One line more, and it is no record of a process: nothing of it is
        // taken, and it stays.
        fs::write(&path, format!("{whole}{line}")).unwrap();
        assert_eq!(read(&folder, dst, Some("displaced"), true).orphans.len(), 0);
        assert!(path.exists());
        fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn files_of_ended_programs_never_hide_a_running_one() {
        let folder = folder("ended");
        let dst: Prefix = "10.9.0.0/16".parse().unwrap();
        // More files of ended programs than the files read, ahead of the
        // running program's in any listing order.
        let mut ended = (0x3ffe_0000..0x3ffe_1000).filter(|p| start_of(*p) == Start::Gone);
        for _ in 0..=MAX_PEERS {
            let pid = ended.next().unwrap();
            fs::write(folder.join(pid.to_string()), format!("process {pid} 1 1\n")).unwrap();
        }
        let parent = std::os::unix::process::parent_id();
        let Start::Runs(start) = start_of(parent) else {
            panic!("the parent's start is not read");
        };
        fs::write(
            folder.join(parent.to_string()),
            format!("process {parent} {start} 1\nroute 10.9.0.0/16 7 - 1 42\n"),
        )
        .unwrap();
        let peer = read(&folder, dst, None, false);
        assert_eq!(peer.routes.len(), 1);
        assert!(!peer.unread);
        // A running program's file that cannot be read leaves the routes
        // not all known.
        fs::remove_file(folder.join(parent.to_string())).unwrap();
        fs::create_dir(folder.join(parent.to_string())).unwrap();
        assert!(read(&folder, dst, None, false).unread);
        fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn what_an_ended_program_left_waits_while_another_cannot_be_read() {
        let folder = folder("waits");
        let dst: Prefix = "10.9.0.0/16".parse().unwrap();
        let pid = gone();
        let left = "displaced 0.0.0.0/0 5 192.168.1.1 1 0";
        let ended = folder.join(pid.to_string());
        fs::write(&ended, format!("process {pid} 1 1\n{left}\n")).unwrap();
        // A running program's file that cannot be read: the ended one's
        // stays, and nothing of it is given to a reader that settles
        // nothing.
        let parent = std::os::unix::process::parent_id();
        let blocker = folder.join(parent.to_string());
        fs::create_dir(&blocker).unwrap();
        let peer = read(&folder, dst, Some("displaced"), true);
        assert!(peer.unread && peer.orphans.is_empty());
        assert!(ended.exists());
        // Once every file reads, it is taken up.
        fs::remove_dir(&blocker).unwrap();
        let peer = read(&folder, dst, Some("displaced"), true);
        assert!(!peer.unread);
        assert_eq!(peer.orphans, [left]);
        assert!(!ended.exists());
        fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_read_hides_routes_only_while_its_program_runs() {
        let folder = folder("forms");
        let dst: Prefix = "10.9.0.0/16".parse().unwrap();
        let parent = std::os::unix::process::parent_id();
        let Start::Runs(start) = start_of(parent) else {
            panic!("the parent's start is not read");
        };
        let path = folder.join(parent.to_string());
        let line = "displaced 0.0.0.0/0 5 192.168.1.1 1 0\n";
        // Of another form, or longer than any written, under a program
        // that runs: its routes are not known, and the file stays.
        for text in [
            format!("process {parent} {start} 2\nroute 10.9.0.0/16 7 - 1 42\n"),
            format!("process {parent} {start} 1\n{}", line.repeat(MAX_LINES)),
        ] {
            fs::write(&path, &text).unwrap();
            let peer = read(&folder, dst, Some("displaced"), true);
            assert!(peer.unread && peer.routes.is_empty() && peer.orphans.is_empty());
            assert!(path.exists());
        }
        // The same under an id the system gave again, or naming no
        // process: no one's, and it hides nothing.
        for text in [
            format!("process {parent} {} 2\n", start + 1),
            "garbage\n".to_string(),
            format!(
                "process {parent} {} 1\n{}",
                start + 1,
                line.repeat(MAX_LINES)
            ),
        ] {
            fs::write(&path, &text).unwrap();
            assert!(
                !read(&folder, dst, Some("displaced"), true).unread,
                "{text:.40}"
            );
            assert!(path.exists());
        }
        assert_eq!(names_process("process 7 42 9 more"), Some((7, 42)));
        for bad in ["", "process", "process 7", "process x 42", "route 7 42"] {
            assert!(names_process(bad).is_none(), "{bad:?}");
        }
        fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_is_listed_whole_each_time() {
        let folder = folder("twice");
        fs::write(folder.join("7"), "").unwrap();
        let held = Folder::open(&folder, false).unwrap();
        let first = held.names().unwrap();
        assert!(first.contains(&"7".to_string()), "{first:?}");
        assert_eq!(held.names().unwrap(), first);
        fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn only_regular_files_of_a_folder_of_ones_own_are_read() {
        use std::os::unix::fs::PermissionsExt;
        let folder = folder("files");
        let dst: Prefix = "10.9.0.0/16".parse().unwrap();
        let kept = folder.parent().unwrap().join("elsewhere");
        fs::write(&kept, "process 1 1 1\ndisplaced 0.0.0.0/0 5 - 1 0\n").unwrap();
        // A link to a file elsewhere, and a folder, under the names of
        // programs: neither is read, and the link's target stays.
        let (linked, made) = (gone(), gone() + 1);
        std::os::unix::fs::symlink(&kept, folder.join(linked.to_string())).unwrap();
        fs::create_dir(folder.join(made.to_string())).unwrap();
        let read_all = read(&folder, dst, Some("displaced"), true);
        assert!(read_all.orphans.is_empty() && read_all.routes.is_empty());
        assert!(kept.exists());
        let held = Folder::open(&folder, false).unwrap();
        assert!(held.read(&linked.to_string()).is_err());
        assert!(held.read(&made.to_string()).is_err());
        // A new file is never written through a link put in its place.
        std::os::unix::fs::symlink(&kept, folder.join(".1.next")).unwrap();
        let mut f = held.create(".1.next").unwrap();
        f.write_all(b"new").unwrap();
        drop(f);
        assert!(
            fs::symlink_metadata(folder.join(".1.next"))
                .unwrap()
                .file_type()
                .is_file()
        );
        assert!(fs::read_to_string(&kept).unwrap().starts_with("process"));
        // A folder others may open, a link in a folder's place, and a
        // folder inside one others may open, are refused.
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
        let e = Folder::open(&folder, false).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        assert_eq!(read(&folder, dst, None, false).routes.len(), 0);
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        let top = folder.parent().unwrap();
        fs::set_permissions(top, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(Folder::open(&folder, false).is_err());
        fs::set_permissions(top, fs::Permissions::from_mode(0o700)).unwrap();
        let link = top.join("link");
        std::os::unix::fs::symlink(&folder, &link).unwrap();
        let e = Folder::open(&link, false).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        // The folder held open is the one read, whatever is put in its
        // place by its path after.
        let moved = top.join("moved");
        fs::rename(&folder, &moved).unwrap();
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("7"), "planted").unwrap();
        assert_eq!(held.read("7").unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(!held.names().unwrap().contains(&"7".to_string()));
        fs::remove_dir_all(&folder).unwrap();
        fs::rename(&moved, &folder).unwrap();
        // One not made yet is none to read.
        let e = Folder::open(&top.join("missing"), false).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e}");
        fs::remove_dir_all(top).unwrap();
    }
}
