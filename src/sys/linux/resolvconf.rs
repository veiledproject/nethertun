//! Resolvers on Linux where systemd-resolved does not run: the system asks
//! the servers `/etc/resolv.conf` names, for every name. The crate writes
//! there the servers of the interface whose resolvers were set last, and
//! keeps the file's lines other than servers, such as `search` and
//! `options`. It keeps what the file held before in `/var/lib/nethertun`,
//! which outlives a restart of the machine as `/etc/resolv.conf` does, and
//! the interfaces that have resolvers in a list beside the ledgers, which
//! goes with them at a restart. When the last of those loses its
//! resolvers, it writes the file back as it was. A run that was killed
//! leaves its interface in that list: the next run with its tag removes
//! it. No change writes servers of an interface the system no longer
//! has. A live owner's claim to a missing interface stays while another
//! program's file is in place, until the owner takes it back. Both
//! folders are used only where they are this account's own and closed to
//! every other, and the changes of every process take turns.
//!
//! The crate puts back only over what it wrote: before each write it
//! records, beside the kept copy, the file it writes and the one it
//! replaces, and the file is its own only where it is the one written, or
//! one a write cut short left, which starts as the new file and ends as the
//! old. A file another program wrote since, such as a DHCP client, or one
//! an administrator edited, is the system's, and stays: while any
//! interface the list names holds resolvers, a set fails and changes
//! nothing, and a removal changes the list alone, so that nothing is
//! written over that file until the last interface loses its resolvers.
//! Where that record
//! is missing, a file with the crate's heading is what an earlier run
//! left, never an original.
//!
//! A `/etc/resolv.conf` that is a link, as one into the folder of a
//! resolver manager of the system's own, is that manager's. The setter
//! neither reads nor writes through it. Setting resolvers there fails
//! with [`io::ErrorKind::Unsupported`]. The file is opened without
//! following a link and without waiting for what is in its place.
//!
//! The file is written in place, never replaced, so that a container's
//! mount of it stays: over the old file from its start,
//! then cut to its length, so that a process killed part way leaves a file
//! that starts with the crate's heading. Every file is made in memory and
//! held to the bound its reader keeps before anything is written, and a
//! change that fails part way puts back the files as they were. What the
//! files hold is read as untrusted input: bounded, and a line that cannot
//! be read is left out. Resolvers for some domains alone need
//! systemd-resolved.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use crate::Resolvers;

const RESOLV_CONF: &str = "/etc/resolv.conf";
/// The folder of the kept copy, which only its owner may open.
const KEPT: &str = "/var/lib/nethertun";
/// The most bytes of a file read here.
const MAX: u64 = 64 << 10;
/// The most interfaces with resolvers kept.
const MAX_LINKS: usize = 256;
/// The longest name of an interface read.
const MAX_NAME: usize = 64;
/// How the file the crate writes starts.
const HEADING: &str = "# Written by nethertun";

/// How long a change waits for its turn among the processes.
const TURN: Duration = Duration::from_secs(5);

/// Serialises this process's writers. When another program takes the
/// file, keep it out of use through a promotion. Only the winning set
/// is in the file on disk, but another set can still be waiting here.
static LOCK: Mutex<bool> = Mutex::new(false);

fn kept() -> PathBuf {
    Path::new(KEPT).join("resolv.conf")
}

fn links() -> io::Result<PathBuf> {
    Ok(crate::sys::ledger::records()?.join("resolv.links"))
}

/// The record of the last write: the file it replaced, a zero byte, then
/// the file it wrote.
fn record() -> PathBuf {
    Path::new(KEPT).join("resolv.written")
}

/// What the kept copy holds where there was no `/etc/resolv.conf`, which
/// no such file holds.
const ABSENT: &str = "\0 nethertun: there was no file\n";

/// Reads `file`, named `path`, of at most `max` bytes. A longer one fails,
/// as it could be put back only cut, and so does one that is not UTF-8,
/// each with [`io::ErrorKind::Unsupported`]: the crate cannot write it back
/// as it was, so it changes nothing there, and never wrote it itself.
fn bounded(file: fs::File, path: &Path, max: u64) -> io::Result<String> {
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{} is longer than {max} bytes", path.display()),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "{} is not UTF-8, which the crate cannot change and put back as it was",
                path.display()
            ),
        )
    })
}

/// Returns whether the crate can set resolvers in `/etc/resolv.conf`: not
/// where the path is a link, which [`read_system`] refuses, nor from
/// another network namespace than the machine's, as [`set`] says.
pub(crate) fn usable() -> bool {
    super::netns::apart().is_ok_and(|apart| !apart)
        && !fs::symlink_metadata(RESOLV_CONF).is_ok_and(|m| m.file_type().is_symlink())
}

/// Opens `/etc/resolv.conf` with `options`, never through a link and
/// never waiting for what is in its place, and fails unless it is a file.
fn open_system(options: &mut OpenOptions) -> io::Result<fs::File> {
    open_at(Path::new(RESOLV_CONF), options)
}

/// Opens `path` as [`open_system`] opens `/etc/resolv.conf`.
fn open_at(path: &Path, options: &mut OpenOptions) -> io::Result<fs::File> {
    use crate::sys::ledger::{NOFOLLOW, NONBLOCK};
    let f = options.custom_flags(NOFOLLOW | NONBLOCK).open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{} is not a file", path.display()),
        ));
    }
    Ok(f)
}

/// Reads `/etc/resolv.conf`; `None` where there is no file.
///
/// # Errors
///
/// Fails with [`io::ErrorKind::Unsupported`] where the path is a link,
/// such as one into the folder of a resolver manager of the system's
/// own, which writes the file it names, or where it is no file: the
/// crate neither reads nor writes through it, since where the link leads
/// is another's to change, and putting back no file would remove the
/// link and leave the crate's file.
fn read_system() -> io::Result<Option<String>> {
    read_at(Path::new(RESOLV_CONF))
}

/// Reads `path` as [`read_system`] reads `/etc/resolv.conf`.
fn read_at(path: &Path) -> io::Result<Option<String>> {
    let linked = || {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "{} is a link, which a resolver manager of the system's own writes",
                path.display()
            ),
        )
    };
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => return Err(linked()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(_) => {}
    }
    match open_at(path, OpenOptions::new().read(true)) {
        Ok(f) => bounded(f, path, MAX).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        // `ELOOP`: a link put in the file's place since.
        Err(e) if e.raw_os_error() == Some(40) => Err(linked()),
        Err(e) => Err(e),
    }
}

/// Reads `path`, a file of the crate's own in a private folder, of at
/// most `max` bytes; `None` where there is none, or the folder is not this
/// account's.
fn read_own_within(path: &Path, max: u64) -> io::Result<Option<String>> {
    match crate::sys::ledger::open(path)? {
        Some(f) => bounded(f, path, max).map(Some),
        None => Ok(None),
    }
}

/// Reads `path`, a file of the crate's own of at most [`MAX`] bytes.
fn read_own(path: &Path) -> io::Result<Option<String>> {
    read_own_within(path, MAX)
}

/// What the record of the last write holds: the file it replaced, `None`
/// where there was none, and the file it wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Written {
    before: Option<String>,
    after: String,
}

impl Written {
    /// Returns the record as its file holds it: `+` and the length of the
    /// file it replaced, a colon and that file, or `-:` where there was
    /// none, then the file it wrote. The length, not a mark between them,
    /// tells where one ends, since a file may hold any character.
    fn text(&self) -> String {
        let mut out = match &self.before {
            Some(b) => format!("+{}:{b}", b.len()),
            None => "-:".to_string(),
        };
        out.push_str(&self.after);
        out
    }

    /// Reads the record from its file's text, as untrusted input: `None`
    /// where it cannot be read.
    fn parse(text: &str) -> Option<Written> {
        let (head, rest) = text.split_once(':')?;
        let (before, after) = match head.split_at_checked(1)? {
            ("-", "") => (None, rest),
            ("+", len)
                if !len.is_empty() && len.len() <= 6 && len.bytes().all(|b| b.is_ascii_digit()) =>
            {
                let len: usize = len.parse().ok()?;
                (Some(rest.get(..len)?.to_string()), rest.get(len..)?)
            }
            _ => return None,
        };
        Some(Written {
            before,
            after: after.to_string(),
        })
    }

    /// Returns whether `file` is what the write recorded left: the file it
    /// wrote, or one it left cut short, which starts as that file and ends
    /// as the one before it, as a write over the old file from its start
    /// leaves it.
    fn left(&self, file: &str) -> bool {
        if file == self.after {
            return true;
        }
        let same = file
            .bytes()
            .zip(self.after.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        let before = self.before.as_deref().unwrap_or_default().as_bytes();
        file.as_bytes().get(same..) == Some(before.get(same..).unwrap_or_default())
    }
}

/// Reads the record of the last write; `None` where there is none, or it
/// cannot be read.
fn read_journal() -> io::Result<Option<Written>> {
    Ok(read_own_within(&record(), 2 * MAX + 16)?.and_then(|t| Written::parse(&t)))
}

/// Writes `text` to `/etc/resolv.conf` in place, so that a mount of it
/// stays: over the old file from its start, then cut to its
/// length, so that a process killed part way leaves a file that starts as
/// `text` does.
fn write_system(text: &str) -> io::Result<()> {
    let mut f = open_system(
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o644),
    )?;
    f.write_all(text.as_bytes())?;
    f.set_len(text.len() as u64)?;
    f.sync_all()
}

/// Writes `text` over `now`, what `/etc/resolv.conf` holds, recording the
/// write first, so that a run killed while it writes leaves a file the
/// next run tells as the crate's.
///
/// # Errors
///
/// Fails with [`io::ErrorKind::AlreadyExists`], and leaves the file as it
/// is, where it no longer holds `now` just before the write: another program
/// wrote it since, and it is that program's. No lock that such a program
/// keeps to guards the file, so one that writes between this last read
/// and the write is still written over.
fn overwrite(now: Option<&str>, text: &str) -> io::Result<()> {
    let this = Written {
        before: now.map(str::to_string),
        after: text.to_string(),
    };
    crate::sys::ledger::replace(&record(), this.text().as_bytes())?;
    unchanged(now)?;
    write_system(text)
}

/// Fails with [`io::ErrorKind::AlreadyExists`] where `/etc/resolv.conf`
/// no longer holds `now`, as read before a change: another program wrote
/// it since.
fn unchanged(now: Option<&str>) -> io::Result<()> {
    if read_system()?.as_deref() != now {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("another program wrote {RESOLV_CONF} while the crate was changing it"),
        ));
    }
    Ok(())
}

/// Puts `/etc/resolv.conf` back as `before`, the file as it was: removes
/// it where there was none. A link put in its place since is another's,
/// and stays.
fn put_system(before: Option<&str>) -> io::Result<()> {
    match before {
        Some(text) => write_system(text),
        None => match fs::symlink_metadata(RESOLV_CONF) {
            Ok(m) if m.file_type().is_symlink() => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
            Ok(_) => match fs::remove_file(RESOLV_CONF) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        },
    }
}

/// Puts the crate's file at `path` back as `before`: removes it where
/// there was none.
fn put_own(path: &Path, before: Option<&str>) -> io::Result<()> {
    match before {
        Some(text) => crate::sys::ledger::replace(path, text.as_bytes()),
        None => crate::sys::ledger::remove_file(path),
    }
}

/// Fails where `text`, the file `what`, is longer than its reader takes.
fn fits(text: &str, max: u64, what: &str) -> io::Result<()> {
    if text.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{what} would be longer than {max} bytes"),
        ));
    }
    Ok(())
}

/// Returns the servers of a `resolv.conf`, in order.
fn servers_of(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|s| s.split_whitespace().next()?.split('%').next()?.parse().ok())
        .take(crate::MAX_SERVERS)
        .collect()
}

/// An interface with resolvers: its index, its name, the process that set
/// them, as [`super::owner`] names it, its servers, and the tag they were
/// set with.
type Link = (u32, String, String, Vec<IpAddr>, u8);

/// Returns the text of the list of `all`, as [`listed`] reads it.
fn list_of(all: &[Link]) -> String {
    let mut list = String::new();
    for (i, n, o, s, t) in all {
        list.push_str(&i.to_string());
        list.push(' ');
        list.push_str(n);
        list.push(' ');
        list.push_str(o);
        list.push(' ');
        list.push_str(&t.to_string());
        for server in s {
            list.push(' ');
            list.push_str(&server.to_string());
        }
        list.push('\n');
    }
    list
}

/// Returns the interfaces with resolvers, the last set last.
fn listed(text: &str) -> Vec<Link> {
    text.lines()
        .take(MAX_LINKS)
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let index = words.next()?.parse().ok()?;
            let name = words.next().filter(|n| n.len() <= MAX_NAME)?.to_string();
            let owner = words
                .next()
                .filter(|o| o.starts_with('p') && o.len() <= super::MAX_OWNER)?
                .to_string();
            let tag = words.next()?.parse().ok()?;
            let servers: Vec<IpAddr> = words
                .take(crate::MAX_SERVERS)
                .filter_map(|w| w.parse().ok())
                .collect();
            (!servers.is_empty()).then_some((index, name, owner, servers, tag))
        })
        .collect()
}

/// Separates the links of running programs into those the system has
/// and those it lost. A missing link's owner may still have a waiting
/// set. Keep its claim while another program's file is in place, but
/// never write its servers again. `runs` tells whether the program of a
/// link runs, or `None` where it cannot be seen: its claim goes once no
/// interface has the index.
fn present(
    all: Vec<Link>,
    names: &BTreeMap<u32, String>,
    runs: &dyn Fn(&Link) -> io::Result<Option<bool>>,
) -> io::Result<(Vec<Link>, Vec<Link>)> {
    let mut here = Vec::new();
    let mut missing = Vec::new();
    for link in all {
        let name = names.get(&link.0);
        match runs(&link)? {
            Some(false) => {}
            _ if name == Some(&link.1) => here.push(link),
            None if name.is_none() => {}
            _ => missing.push(link),
        }
    }
    Ok((here, missing))
}

/// Returns the interfaces the system has, by index.
fn interfaces() -> io::Result<BTreeMap<u32, String>> {
    super::netlink::Netlink::open()?.names()
}

/// Returns whether the crate wrote `text`, the file, by `journal`, the
/// record of its last write: the file it wrote, or one its write left cut
/// short. Without the record, a file with the crate's heading is what an
/// earlier run left.
fn ours(text: &str, journal: Option<&Written>) -> bool {
    match journal {
        Some(w) => w.left(text),
        None => text.starts_with(HEADING),
    }
}

/// Returns `text` without the crate's heading and without servers.
fn stripped(text: &str) -> String {
    let mut out = String::new();
    for l in text.lines() {
        if !l.trim().starts_with("nameserver") && !l.starts_with(HEADING) {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

/// Returns `original`, the file as it was, with `servers` in place of its
/// own.
fn written(original: &str, servers: &[IpAddr]) -> String {
    let mut out = format!("{HEADING}, which puts back what was here when its interface goes.\n");
    for s in servers {
        out.push_str("nameserver ");
        out.push_str(&s.to_string());
        out.push('\n');
    }
    out.push_str(&stripped(original));
    out
}

/// Returns what to put back when the last interface loses its resolvers,
/// from `kept`, the kept copy, `current`, the file, and `journal`, the
/// record of the crate's last write, and whether it is to be kept in place
/// of `kept`.
fn original(
    kept: Option<String>,
    current: Option<&str>,
    journal: Option<&Written>,
) -> (String, bool) {
    match (kept, current) {
        // The crate's file, over the original it kept.
        (Some(kept), Some(file)) if ours(file, journal) => (kept, false),
        // The crate's file with no kept copy is what an earlier run left:
        // its servers were that run's, and the rest was there before.
        (None, Some(file)) if ours(file, journal) => (stripped(file), true),
        // Another's file, the first met or one written over the crate's
        // since: the system's own.
        (_, Some(file)) => (file.to_string(), true),
        (_, None) => (ABSENT.to_string(), true),
    }
}

/// Puts `/etc/resolv.conf` back as it was, where `current`, the file,
/// still is what the crate wrote, and drops the list, the record of the
/// last write and the kept copy, in that order: while the kept copy is
/// there, a run killed part way puts it back again, which changes
/// nothing, and once the record has gone, the file written back is not
/// taken for the crate's, so a run killed after it never strips its
/// servers.
fn restore(current: Option<&str>) -> io::Result<()> {
    let journal = read_journal()?;
    if let Some(file) = current.filter(|f| ours(f, journal.as_ref())) {
        match read_own(&kept())? {
            Some(before) if before == ABSENT => {
                unchanged(Some(file))?;
                put_system(None)?;
            }
            Some(before) => overwrite(Some(file), &before)?,
            None => overwrite(Some(file), &stripped(file))?,
        }
    }
    for path in [links()?, record(), kept()] {
        killed_here()?;
        crate::sys::ledger::remove_file(&path)?;
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// How many steps of a restoration on this thread go before it stops
    /// as a killed run would, once.
    static KILLED_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Stops a restoration where a test has it killed; never outside the
/// crate's own tests.
#[cfg(test)]
fn killed_here() -> io::Result<()> {
    match KILLED_AFTER.get() {
        Some(0) => {
            KILLED_AFTER.set(None);
            Err(io::Error::other("killed, as the test asked"))
        }
        Some(n) => {
            KILLED_AFTER.set(Some(n - 1));
            Ok(())
        }
        None => Ok(()),
    }
}

#[cfg(not(test))]
#[expect(clippy::unnecessary_wraps, reason = "fails in the crate's own tests")]
fn killed_here() -> io::Result<()> {
    Ok(())
}

/// Sets the resolvers of interface `index`, named `name`, or with `None`
/// takes them back, and reads the file back. Taking back with no name
/// takes those of the index whatever its interface was named.
///
/// # Errors
///
/// Fails with [`io::ErrorKind::Unsupported`] in another network namespace
/// than the machine's. The file and the kept copy there are the machine's,
/// or shared with it or with other namespaces in a way the crate cannot
/// tell, so the servers would be given to programs that do not reach the
/// interface. Nothing is held there to take back.
pub(crate) fn set(
    index: u32,
    name: Option<&str>,
    resolvers: Option<&Resolvers>,
    tag: u8,
) -> io::Result<()> {
    // What the list holds for this process was set in the machine's own
    // namespace, the one the process changes, and is taken back.
    let held = resolvers.is_none() && holds(index, name)?;
    if !held && super::netns::apart().map_err(untouched)? {
        return if resolvers.is_none() {
            Ok(())
        } else {
            Err(untouched(io::Error::new(
                io::ErrorKind::Unsupported,
                "resolvers are set for the machine, and this program runs in another network namespace than the machine's",
            )))
        };
    }
    if resolvers.is_some_and(|r| !r.domains().is_empty()) {
        return Err(untouched(io::Error::new(
            io::ErrorKind::Unsupported,
            "resolvers for some domains alone need systemd-resolved, which does not run",
        )));
    }
    change(index, name, resolvers.map(|r| (r, tag)), interfaces, None)
}

/// Takes back the resolvers this process set for its interface `index`,
/// named `name`, which goes, where it holds any, from a thread in any
/// network namespace: `names` reads the interfaces of the interface's own,
/// and the files are the same in each.
pub(crate) fn release(
    index: u32,
    name: &str,
    names: impl FnOnce() -> io::Result<BTreeMap<u32, String>>,
) -> io::Result<()> {
    if !holds(index, Some(name))? {
        return Ok(());
    }
    change(index, Some(name), None, names, None)
}

/// Makes the change of [`change_while_locked`] in this process's turn: the
/// list, the kept copy and the file change together, one process at a time.
/// `names` reads the interfaces, within the turn: one that another process
/// made while this one waited would otherwise look gone, with its resolvers.
fn change(
    index: u32,
    name: Option<&str>,
    resolvers: Option<(&Resolvers, u8)>,
    names: impl FnOnce() -> io::Result<BTreeMap<u32, String>>,
    cleaned: Option<u8>,
) -> io::Result<()> {
    let mut blocked = LOCK
        .lock()
        .map_err(|_| io::Error::other("the resolvers were poisoned"))?;
    let _turn = crate::sys::ledger::turn(".resolvers", TURN)?;
    change_while_locked(
        index,
        name,
        resolvers,
        &names()?,
        &super::owner()?,
        cleaned,
        &mut blocked,
    )
}

/// Returns `e`, the error of a change that wrote nothing, as one the
/// caller is not to undo: a write of the resolvers before it would go over
/// what another program wrote since.
fn untouched(e: io::Error) -> io::Error {
    io::Error::new(e.kind(), crate::error::TakenBack(e))
}

/// Returns the error of a set refused because another program wrote
/// `/etc/resolv.conf` over the servers the crate wrote there.
fn written_over() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "another program wrote {RESOLV_CONF} over the servers set there; take back the resolvers of every interface before setting others"
        ),
    )
}

/// A live writer has finished its write. A lease renewed with the same
/// contents as before the write is still the system's; a file of the
/// crate's own that a refused write left in place is still the crate's.
fn still_ours(current: Option<&str>, journal: Option<&Written>) -> bool {
    current.is_some_and(|file| {
        journal.map_or_else(
            || file.starts_with(HEADING),
            |w| file == w.after || file.starts_with(HEADING) && w.before.as_deref() == Some(file),
        )
    })
}

/// A description that releases the last set can still fail its check.
/// Once the journal is gone an undo would take a new lease for the
/// original file and write over it. Leave that release to `resolver::remove`.
pub(super) fn check_release(index: u32) -> io::Result<()> {
    let blocked = LOCK
        .lock()
        .map_err(|_| io::Error::other("the resolvers were poisoned"))?;
    if *blocked {
        return Err(written_over());
    }
    let _turn = crate::sys::ledger::turn(".resolvers", TURN)?;
    let me = super::owner()?;
    if listed(&read_own(&links()?)?.unwrap_or_default())
        .iter()
        .any(|(i, _, o, ..)| *i == index && *o == me)
        && !still_ours(read_system()?.as_deref(), read_journal()?.as_ref())
    {
        return Err(written_over());
    }
    Ok(())
}

/// Makes the change of [`set`], each set with its tag, with `names` the
/// system's interfaces and `me` this process's token. `cleaned` is a tag
/// whose lock this process has just taken: whatever another set with it is
/// of a process that ended.
///
/// The resolvers of one interface are one process's at a time: where a
/// process that runs holds them, another's set fails, and its taking back
/// leaves them, so that no process undoes what another set over its own.
///
/// Once another program, such as a DHCP client, writes the file over the
/// servers the crate wrote for the interfaces in the list, the file is
/// that program's until the last of them loses its resolvers: a set
/// changes nothing and fails with [`io::ErrorKind::AlreadyExists`], and a
/// removal changes the list alone and leaves the file as it is. So no
/// change, and no undoing of one here or in a caller, ever writes servers
/// over it.
fn change_while_locked(
    index: u32,
    name: Option<&str>,
    resolvers: Option<(&Resolvers, u8)>,
    names: &BTreeMap<u32, String>,
    me: &str,
    cleaned: Option<u8>,
    blocked: &mut bool,
) -> io::Result<()> {
    if *blocked {
        if resolvers.is_some() {
            return Err(untouched(written_over()));
        }
        *blocked = !crate::state::lock().resolvers.is_empty();
    }
    let listed = listed(&read_own(&links()?)?.unwrap_or_default());
    let entries = listed.len();
    let (mut all, missing) = present(listed, names, &|(_, _, o, _, t)| {
        if o == me {
            Ok(Some(true))
        } else if cleaned == Some(*t) {
            Ok(Some(false))
        } else {
            super::owner_runs(o)
        }
    })?;
    let live = !all.is_empty() || !missing.is_empty();
    let own = all.iter().chain(&missing).any(|(_, _, o, ..)| o == me);
    let is = |i: u32, n: &str| i == index && name.is_none_or(|name| name == n);
    let had = all.iter().any(|(i, n, o, ..)| is(*i, n) && o == me);
    if resolvers.is_some()
        && let Some((_, _, other, ..)) = all.iter().find(|(i, n, o, ..)| is(*i, n) && o != me)
    {
        return Err(untouched(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "another running process ({other}) holds the resolvers of interface {index}: one process at a time sets an interface's resolvers"
            ),
        )));
    }
    // What a killed run left in the list, or a kept copy that a restart of
    // the machine left without its list.
    let stale = all.len() != entries || (all.is_empty() && read_own(&kept())?.is_some());
    if resolvers.is_none() && !had && !stale {
        return Ok(());
    }
    let (current, unreadable) = match read_system() {
        // A file the crate cannot write, or a link to none, holds nothing
        // of the crate's to put back: a removal goes on without it, and
        // leaves it.
        Err(e) if e.kind() == io::ErrorKind::Unsupported && resolvers.is_none() => (None, true),
        Err(e) => return Err(untouched(e)),
        Ok(current) => (current, false),
    };
    let journal = read_journal()?;
    // Only recovery without a live claim can take a partial write for
    // the crate's, in restore() and original().
    let theirs = live && !unreadable && !still_ours(current.as_deref(), journal.as_ref());
    if theirs || unreadable {
        all.extend(missing.into_iter().filter(|(_, _, o, ..)| o != me));
    }
    if (theirs || unreadable) && own && resolvers.is_none() {
        *blocked = !crate::state::lock().resolvers.is_empty();
    }
    if resolvers.is_some() && theirs {
        return Err(untouched(written_over()));
    }
    all.retain(|(i, n, o, ..)| !(is(*i, n) && o == me));
    if let Some((r, tag)) = resolvers {
        let name = name
            .filter(|n| !n.is_empty() && n.len() <= MAX_NAME && !n.contains(char::is_whitespace))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "an interface's name"))?;
        if all.len() >= MAX_LINKS {
            return Err(io::Error::other("too many interfaces with resolvers"));
        }
        // One interface has an index at a time: another entry with it is
        // of an interface that has gone.
        all.retain(|(i, ..)| *i != index);
        all.push((
            index,
            name.to_string(),
            me.to_string(),
            r.servers().to_vec(),
            tag,
        ));
    }
    let Some((_, _, _, servers, _)) = all.last() else {
        // The last interface lost its resolvers.
        return restore(if theirs { None } else { current.as_deref() });
    };
    let list = list_of(&all);
    if unreadable || theirs {
        // The file is another's, and stays as it is, and so do the kept
        // copy of the original and the record of the last write: the list
        // alone loses the entry.
        fits(&list, MAX, "the list of interfaces with resolvers")?;
        return crate::sys::ledger::replace(&links()?, list.as_bytes());
    }
    write_list(&list, servers, current.as_deref(), journal.as_ref())
}

/// Writes both the list and the winning servers, restoring the previous
/// contents on failure where they still belong to this change.
fn write_list(
    list: &str,
    servers: &[IpAddr],
    current: Option<&str>,
    journal: Option<&Written>,
) -> io::Result<()> {
    let kept_before = read_own(&kept())?;
    let (original, keep) = original(kept_before.clone(), current, journal);
    // Every program reads the system's resolvers.
    let text = written(if original == ABSENT { "" } else { &original }, servers);
    // Each file is held to what its reader takes before any is written, so
    // that each can be read back, and put back.
    fits(list, MAX, "the list of interfaces with resolvers")?;
    fits(&text, MAX, RESOLV_CONF)?;
    let links_before = read_own(&links()?)?;
    let journal_before = journal.map(Written::text);
    let commit = || -> io::Result<()> {
        if keep {
            crate::sys::ledger::replace(&kept(), original.as_bytes())?;
        }
        crate::sys::ledger::replace(&links()?, list.as_bytes())?;
        overwrite(current, &text)?;
        between_write_and_check();
        let held = servers_of(&read_system()?.unwrap_or_default());
        if held != servers {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "/etc/resolv.conf holds other servers than those set",
            ));
        }
        Ok(())
    };
    if let Err(e) = commit() {
        // Each file goes back as it was, the system's only where it holds
        // what this change wrote: another program's file written since,
        // such as a DHCP client's, stays. The record goes back last, so
        // that a run killed here still tells a file left cut short as the
        // crate's.
        // Where the file could not be put back, the crate's own files stay
        // as the change wrote them, so that it still tells the file as its
        // own, by the record of its last write, and the caller's undoing,
        // a removal, puts it back.
        if let Err(u) = put_back_system(current, &text) {
            return Err(io::Error::new(
                e.kind(),
                format!("{e}; putting {RESOLV_CONF} back failed: {u}"),
            ));
        }
        let links = links().and_then(|l| put_own(&l, links_before.as_deref()));
        let kept = if keep {
            put_own(&kept(), kept_before.as_deref())
        } else {
            Ok(())
        };
        // Taken back whole, the change is not to be made again in reverse
        // by the caller: that would write the old servers over a file
        // another program wrote since.
        let record = put_own(&record(), journal_before.as_deref());
        return Err(match links.and(kept).and(record) {
            Ok(()) => io::Error::new(e.kind(), crate::error::TakenBack(e)),
            Err(_) => e,
        });
    }
    Ok(())
}

/// Puts `/etc/resolv.conf` back after a change that failed, which found
/// `current` there and wrote `text`, where it holds what the change wrote.
fn put_back_system(current: Option<&str>, text: &str) -> io::Result<()> {
    let now = read_system()?;
    match rollback(current, text, now.as_deref()) {
        Back::File(before) => overwrite(now.as_deref(), before),
        Back::Absent => put_system(None),
        Back::Nothing => Ok(()),
    }
}

/// What a change that failed puts back of `/etc/resolv.conf`.
#[derive(Debug, PartialEq, Eq)]
enum Back<'a> {
    /// Nothing: the file is as it was, or another program's since.
    Nothing,
    /// The file as it was.
    File(&'a str),
    /// No file, as there was none.
    Absent,
}

/// Returns what to write back as `/etc/resolv.conf` after a change that
/// failed, which found `current` there and wrote `text`, where the file
/// is `now`: the file as it was only where `now` is what the write left.
fn rollback<'a>(current: Option<&'a str>, text: &str, now: Option<&str>) -> Back<'a> {
    let this = Written {
        before: current.map(str::to_string),
        after: text.to_string(),
    };
    if now == current || !now.is_some_and(|f| this.left(f)) {
        return Back::Nothing;
    }
    current.map_or(Back::Absent, Back::File)
}

#[cfg(test)]
thread_local! {
    /// What a test has another program do to the file between a change's
    /// write and its check, on this thread, once.
    static BETWEEN: std::cell::Cell<Option<fn()>> = const { std::cell::Cell::new(None) };
}

/// Runs what a test has another program do between a write and its
/// check; never outside the crate's own tests.
#[cfg(test)]
fn between_write_and_check() {
    if let Some(f) = BETWEEN.take() {
        f();
    }
}

#[cfg(not(test))]
fn between_write_and_check() {}

/// Puts the file back where a kept copy is there and no interface the
/// system has holds resolvers here: a killed run left its interface in the
/// list, or the list went with a restart of the machine while resolvers
/// were set, and the kept copy and the crate's file stayed. Where another
/// interface still holds resolvers, the file gets its servers. The caller
/// has just taken the lock of `tag`, so that what another process set with
/// it is a killed run's too.
///
/// In another network namespace than the machine's it does nothing: the
/// kept copy there is the machine's, whose interfaces cannot be seen from it.
pub(crate) fn recover(tag: u8) -> io::Result<()> {
    if super::netns::apart()? {
        return Ok(());
    }
    // Taking back those of no interface drops what is stale, and nothing
    // else.
    change(0, None, None, interfaces, Some(tag))
}

/// Returns whether interface `index`, named `name` where that is known,
/// has resolvers here that this process set.
fn holds(index: u32, name: Option<&str>) -> io::Result<bool> {
    let Some(list) = read_own(&links()?)? else {
        return Ok(false);
    };
    let me = super::owner()?;
    Ok(listed(&list)
        .iter()
        .any(|(i, n, o, ..)| *i == index && name.is_none_or(|name| n == name) && *o == me))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_is_not_utf8_is_left_as_unsupported() {
        let path = std::env::temp_dir().join(format!("nethertun-utf8-{}", std::process::id()));
        fs::write(&path, b"nameserver 10.0.0.1\n# caf\xe9\n").unwrap();
        let e = bounded(fs::File::open(&path).unwrap(), &path, MAX).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            crate::Error::system("setting resolvers", e).kind(),
            crate::ErrorKind::Unsupported
        );
        fs::write(&path, "nameserver 10.0.0.1\n").unwrap();
        assert!(bounded(fs::File::open(&path).unwrap(), &path, MAX).is_ok());
        // Nor is one longer than the crate writes, which is another's.
        let e = bounded(fs::File::open(&path).unwrap(), &path, 19).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        assert!(bounded(fs::File::open(&path).unwrap(), &path, 20).is_ok());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_link_or_a_fifo_in_the_files_place_is_never_followed_or_waited_on() {
        let dir = std::env::temp_dir().join(format!("nethertun-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        fs::write(&target, "nameserver 10.0.0.1\n").unwrap();
        let link = dir.join("resolv.conf");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            read_at(&link).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert!(open_at(&link, OpenOptions::new().write(true)).is_err());
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "nameserver 10.0.0.1\n"
        );
        // A FIFO is opened without waiting for a writer, and refused.
        let fifo = dir.join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if made.is_ok_and(|s| s.success()) {
            assert_eq!(
                read_at(&fifo).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }
        assert_eq!(
            read_at(&target).unwrap().as_deref(),
            Some("nameserver 10.0.0.1\n")
        );
        assert_eq!(read_at(&dir.join("none")).unwrap(), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_file_keeps_its_other_lines() {
        let original =
            "# made by the system\nnameserver 10.0.0.1\nsearch corp.example\noptions edns0\n";
        let servers: Vec<IpAddr> = vec!["10.7.0.53".parse().unwrap(), "fd00::53".parse().unwrap()];
        let text = written(original, &servers);
        assert!(ours(&text, None) && !ours(original, None));
        assert_eq!(servers_of(&text), servers);
        assert!(text.contains("search corp.example\n") && text.contains("options edns0\n"));
        assert!(!text.contains("10.0.0.1"));
        // Written again over itself, it holds one heading.
        assert_eq!(written(&text, &servers).matches("nethertun").count(), 1);
        assert_eq!(
            stripped(&text),
            "# made by the system\nsearch corp.example\noptions edns0\n"
        );
    }

    #[test]
    fn the_original_is_never_the_crates_own_file() {
        let system = "nameserver 10.0.0.1\nsearch corp.example\n";
        let own = written(system, &["10.7.0.53".parse().unwrap()]);
        // The first write keeps the system's file.
        assert_eq!(
            original(None, Some(system), None),
            (system.to_string(), true)
        );
        assert_eq!(original(None, None, None), (ABSENT.to_string(), true));
        // Over the crate's own file, the kept copy stays the original, a
        // restart of the machine between included.
        assert_eq!(
            original(Some(system.to_string()), Some(&own), None),
            (system.to_string(), false)
        );
        // What an earlier run left without a kept copy is no original:
        // its servers go.
        assert_eq!(
            original(None, Some(&own), None),
            ("search corp.example\n".to_string(), true)
        );
        // A file another program wrote since is the system's own.
        let dhcp = "nameserver 192.0.2.53\n";
        assert_eq!(
            original(Some(system.to_string()), Some(dhcp), None),
            (dhcp.to_string(), true)
        );
        assert_eq!(
            original(Some(system.to_string()), None, None),
            (ABSENT.to_string(), true)
        );
    }

    #[test]
    fn the_list_is_read_as_untrusted() {
        let l = listed(
            "7 nt0 p1.2 0 10.0.0.1 fd00::1\nnot a line\n8 nt1 p1.2 0\n9 nt2 p1.2 201 x 10.0.0.9\n10\n11 nt3 10.0.0.1\n11 nt3 p1.2 10.0.0.1\n12 nt4 p3.4 0 10.0.0.12\n",
        );
        assert_eq!(l.len(), 3);
        assert_eq!(
            (l[0].0, l[0].1.as_str(), l[0].2.as_str()),
            (7, "nt0", "p1.2")
        );
        assert_eq!(l[1].3, vec!["10.0.0.9".parse::<IpAddr>().unwrap()]);
        // An entry stays only while the system has its interface, by its
        // index and its name, and its process runs: what a killed run left
        // goes.
        let names = BTreeMap::from([
            (7, "nt0".to_string()),
            (9, "other".to_string()),
            (12, "nt4".to_string()),
        ]);
        assert_eq!((l[0].4, l[1].4), (0, 201));
        assert_eq!(listed(&list_of(&l)), l);
        // One whose process cannot be seen stays while an interface has
        // its index.
        let (live, missing) = present(l.clone(), &names, &|_| Ok(None)).unwrap();
        assert_eq!((live.len(), missing.len()), (2, 1));
        let (live, missing) = present(l.clone(), &BTreeMap::new(), &|_| Ok(None)).unwrap();
        assert_eq!((live.len(), missing.len()), (0, 0));
        let (live, missing) = present(l, &names, &|l| Ok(Some(l.2 == "p1.2"))).unwrap();
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].0, 9);
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].0, 7);
        let long = "1 nt0 p1.2 0 10.0.0.1\n".repeat(10_000);
        assert_eq!(listed(&long).len(), MAX_LINKS);
        assert_eq!(
            listed(&format!("1 {} p1.2 0 10.0.0.1\n", "n".repeat(MAX_NAME + 1))).len(),
            0
        );
        let line = "3 nt0 p1.2 0 10.0.0.1 fd00::2\n";
        for n in 0..line.len() {
            let _ = listed(&line[..n]);
            let _ = stripped(&line[..n]);
            let _ = servers_of(&line[..n]);
        }
        let mut rng = crate::fuzz::Rng::new(0x72);
        for _ in 0..crate::fuzz::rounds() {
            let cut = crate::fuzz::mutate(&mut rng, line.as_bytes());
            let text = String::from_utf8_lossy(&cut);
            let _ = listed(&text);
            let _ = original(Some(text.to_string()), Some(&text), None);
            let _ = Written::parse(&text);
        }
    }

    #[test]
    fn a_write_cut_short_is_told_from_an_edit() {
        let before = "# made by the system\nnameserver 10.0.0.1\nsearch corp.example\n";
        let after = written(before, &["10.7.0.53".parse().unwrap()]);
        for record in [
            Written {
                before: Some(before.to_string()),
                after: after.clone(),
            },
            Written {
                before: None,
                after: after.clone(),
            },
            // A rewrite over the crate's own file with fewer servers.
            Written {
                before: Some(written(
                    before,
                    &["10.7.0.53".parse().unwrap(), "10.7.0.54".parse().unwrap()],
                )),
                after: after.clone(),
            },
        ] {
            let old = record.before.clone().unwrap_or_default();
            // Every file a write over the old one from its start leaves,
            // cut at any byte, before or after the cut to its length.
            for k in 0..=after.len() {
                let mut file = after[..k].to_string();
                file.push_str(old.get(k..).unwrap_or_default());
                assert!(record.left(&file), "{k}: {file:?}");
                assert!(ours(&file, Some(&record)));
            }
            assert!(record.left(&after));
            // An administrator's edit of the crate's file is not its own,
            // nor a file another program wrote.
            assert!(!record.left(&format!("{after}search other.example\n")));
            assert!(!record.left("nameserver 192.0.2.53\n"));
            assert_eq!(Written::parse(&record.text()), Some(record.clone()));
        }
        // Without the record, the heading tells what an earlier run left.
        assert!(ours(&after, None));
        assert!(!ours(before, None));
    }

    #[test]
    fn the_record_is_read_as_untrusted() {
        assert_eq!(Written::parse(""), None);
        assert_eq!(Written::parse("x:y"), None);
        assert_eq!(
            Written::parse("-:y"),
            Some(Written {
                before: None,
                after: "y".to_string()
            })
        );
        let text = Written {
            before: Some("nameserver 10.0.0.1\n".to_string()),
            after: "# Written by nethertun\n".to_string(),
        }
        .text();
        for n in 0..text.len() {
            let _ = Written::parse(&text[..n]);
        }
        let mut rng = crate::fuzz::Rng::new(0x73);
        for _ in 0..crate::fuzz::rounds() {
            let cut = crate::fuzz::mutate(&mut rng, text.as_bytes());
            if let Some(w) = Written::parse(&String::from_utf8_lossy(&cut)) {
                let _ = w.left(&text);
            }
        }
    }

    #[test]
    fn a_failed_change_puts_back_only_what_it_wrote() {
        let before = "nameserver 192.0.2.53\nsearch a\n";
        let text = written(before, &["10.7.0.53".parse().unwrap()]);
        // Nothing written yet, or the file another program's since, as a
        // DHCP client's: nothing goes back.
        assert_eq!(rollback(Some(before), &text, Some(before)), Back::Nothing);
        let dhcp = "nameserver 198.51.100.53\n";
        assert_eq!(rollback(Some(before), &text, Some(dhcp)), Back::Nothing);
        assert_eq!(rollback(None, &text, Some(dhcp)), Back::Nothing);
        assert_eq!(rollback(Some(before), &text, None), Back::Nothing);
        // What the write left, whole or cut short, goes back.
        assert_eq!(
            rollback(Some(before), &text, Some(&text)),
            Back::File(before)
        );
        let cut = format!("{}{}", &text[..10], &before[10..]);
        assert_eq!(
            rollback(Some(before), &text, Some(&cut)),
            Back::File(before)
        );
        assert_eq!(rollback(None, &text, Some(&text)), Back::Absent);
        assert_eq!(rollback(None, &text, None), Back::Nothing);
    }

    #[test]
    fn a_file_with_any_character_is_recorded_whole() {
        let record = Written {
            before: Some("nameserver 10.0.0.1\n# \0 x\n".to_string()),
            after: "# Written by nethertun\n".to_string(),
        };
        assert_eq!(Written::parse(&record.text()), Some(record.clone()));
        assert!(record.left(&record.after));
        // A length past the text, or one that cuts a character, is read as
        // nothing.
        assert_eq!(Written::parse("+99:abc"), None);
        assert_eq!(Written::parse("+1:\u{e9}x"), None);
        assert_eq!(Written::parse("+:x"), None);
    }

    #[test]
    #[ignore = "takes the machine's turn: run by `cargo xtask linux`"]
    fn the_interfaces_are_read_within_the_turn() {
        let mut read = false;
        let names = || {
            read = true;
            let e = crate::sys::ledger::turn(".resolvers", Duration::ZERO).err();
            assert_eq!(e.map(|e| e.kind()), Some(io::ErrorKind::TimedOut));
            interfaces()
        };
        super::change(0, None, None, names, None).unwrap();
        assert!(read);
    }

    fn change(
        index: u32,
        name: Option<&str>,
        resolvers: Option<&Resolvers>,
        names: &BTreeMap<u32, String>,
        me: &str,
    ) -> io::Result<()> {
        let resolvers = resolvers.map(|r| (r, crate::iface::UNTAGGED));
        change_while_locked(index, name, resolvers, names, me, None, &mut false)
    }

    /// Runs `f` with `/etc/resolv.conf` holding `file`, and puts back the
    /// file and the crate's records as they were.
    fn with_file(file: &str, f: impl FnOnce()) {
        let before = fs::read(RESOLV_CONF).ok();
        fs::write(RESOLV_CONF, file).unwrap();
        for path in [kept(), record(), links().unwrap()] {
            crate::sys::ledger::remove_file(&path).unwrap();
        }
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        for path in [kept(), record(), links().unwrap()] {
            let _ = crate::sys::ledger::remove_file(&path);
        }
        match before {
            Some(b) => fs::write(RESOLV_CONF, b).unwrap(),
            None => {
                let _ = fs::remove_file(RESOLV_CONF);
            }
        }
        if let Err(p) = r {
            std::panic::resume_unwind(p);
        }
    }

    /// Returns whether `e` says the change wrote nothing to undo.
    fn taken(e: &io::Error) -> bool {
        matches!(e.get_ref(), Some(i) if i.is::<crate::error::TakenBack>())
    }

    /// Returns whether the test may change the machine's resolvers here.
    fn may_change() -> bool {
        let ok =
            std::env::var_os("NETHERTUN_CONTAINER").is_some() && !super::super::resolved::runs();
        if !ok {
            eprintln!("skipped: changes /etc/resolv.conf");
        }
        ok
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn a_restoration_killed_at_any_step_leaves_the_original() {
        if !may_change() {
            return;
        }
        let _guard = LOCK.lock().unwrap();
        let original = "nameserver 192.0.2.53\nsearch a\n";
        let names = BTreeMap::from([(99_999, "nt-fake".to_string())]);
        let me = super::super::owner().unwrap();
        let r = Resolvers::new(["10.9.9.53".parse().unwrap()]);
        with_file(original, || {
            for k in 0..3 {
                change(99_999, Some("nt-fake"), Some(&r), &names, &me).unwrap();
                assert!(read_system().unwrap().unwrap().contains("10.9.9.53"));
                // Killed after `k` of the files go.
                KILLED_AFTER.set(Some(k));
                assert!(change(99_999, Some("nt-fake"), None, &names, &me).is_err());
                // The next run takes back the resolvers its ledger names,
                // and the original stays whole.
                change(99_999, Some("nt-fake"), None, &names, &me).unwrap();
                assert_eq!(read_system().unwrap().as_deref(), Some(original), "{k}");
                assert!(read_own(&kept()).unwrap().is_none(), "{k}");
            }
        });
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn a_renewed_lease_stays_when_the_next_resolvers_would_take_over() {
        use crate::{Config, Tun, resolver};
        if !may_change() {
            return;
        }
        let _serial = crate::state::serial();
        let original = "nameserver 192.0.2.53\n";
        for lease in [original, "nameserver 198.51.100.53\n"] {
            with_file(original, || {
                let a = Tun::create(&Config::new("nt-lease0")).unwrap();
                let b = Tun::create(&Config::new("nt-lease1")).unwrap();
                let first = Resolvers::new(["10.9.9.53".parse().unwrap()]).preferred();
                let next = Resolvers::new(["10.9.9.54".parse().unwrap()]);
                resolver::set(a.index(), &first, None).unwrap();
                resolver::set(b.index(), &next, None).unwrap();
                fs::write(RESOLV_CONF, lease).unwrap();
                let e = resolver::set(a.index(), &first, None).unwrap_err();
                assert_eq!(e.kind(), crate::ErrorKind::Refused, "{e}");
                assert_eq!(read_system().unwrap().as_deref(), Some(lease));
                drop(a);
                assert_eq!(read_system().unwrap().as_deref(), Some(lease));
                assert!(resolver::set(b.index(), &next, None).is_err());
                resolver::remove(b.index(), None).unwrap();
                resolver::set(b.index(), &next, None).unwrap();
                drop(b);
                assert_eq!(read_system().unwrap().as_deref(), Some(lease));
            });
        }
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn a_renewed_lease_stays_when_a_description_lacks_a_route() {
        use crate::{Config, Route, Tun, resolver, route};
        if !may_change() {
            return;
        }
        let _serial = crate::state::serial();
        let lease = "nameserver 192.0.2.53\n";
        with_file(lease, || {
            let path = Route::new("10.98.3.0/24".parse().unwrap());
            let config = Config::new("nt-lease4")
                .with_address("10.98.4.5/24".parse().unwrap())
                .with_route(path)
                .with_resolvers(Resolvers::new(["10.98.4.53".parse().unwrap()]));
            let tun = Tun::create(&config).unwrap();
            route::remove(tun.index(), &path, None).unwrap();
            fs::write(RESOLV_CONF, lease).unwrap();
            let e = tun.apply(&config.without_resolvers()).unwrap_err();
            assert_eq!(read_system().unwrap().as_deref(), Some(lease));
            assert_eq!(e.kind(), crate::ErrorKind::Refused, "{e}");
            resolver::remove(tun.index(), None).unwrap();
            assert_eq!(read_system().unwrap().as_deref(), Some(lease));
        });
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn a_renewed_lease_stays_when_the_winning_link_disappears() {
        use crate::{Config, Tun, resolver};
        if !may_change() {
            return;
        }
        let _serial = crate::state::serial();
        let lease = "nameserver 192.0.2.53\n";
        with_file(lease, || {
            let b = Tun::create(&Config::new("nt-lease1")).unwrap();
            let ip = |args: &[&str]| {
                assert!(
                    std::process::Command::new("ip")
                        .args(args)
                        .status()
                        .unwrap()
                        .success()
                );
            };
            ip(&["link", "add", "nt-lease0", "type", "dummy"]);
            let a = interfaces()
                .unwrap()
                .into_iter()
                .find(|(_, n)| n == "nt-lease0")
                .unwrap()
                .0;
            let first = Resolvers::new(["10.9.9.53".parse().unwrap()]).preferred();
            let next = Resolvers::new(["10.9.9.54".parse().unwrap()]);
            resolver::set(a, &first, None).unwrap();
            resolver::set(b.index(), &next, None).unwrap();
            fs::write(RESOLV_CONF, lease).unwrap();
            ip(&["link", "del", "nt-lease0"]);
            // Before the owner notices, a different process recovers
            // stale records when it first uses its own tag.
            let peer = super::super::owner_of("1").unwrap().unwrap();
            change(0, None, None, &interfaces().unwrap(), &peer).unwrap();
            crate::route::present(b.index()).unwrap();
            assert_eq!(read_system().unwrap().as_deref(), Some(lease));
            resolver::remove(b.index(), None).unwrap();
            resolver::remove(a, None).unwrap();
            resolver::set(b.index(), &next, None).unwrap();
            drop(b);
            assert_eq!(read_system().unwrap().as_deref(), Some(lease));
        });
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn a_file_written_during_a_change_stays() {
        if !may_change() {
            return;
        }
        let _guard = LOCK.lock().unwrap();
        let names = BTreeMap::from([(99_999, "nt-fake".to_string())]);
        let me = super::super::owner().unwrap();
        let r = Resolvers::new(["10.9.9.53".parse().unwrap()]);
        with_file("nameserver 192.0.2.53\n", || {
            // A DHCP client writes its file between the crate's write and
            // its check: the check fails, and the client's file stays.
            BETWEEN.set(Some(|| {
                fs::write(RESOLV_CONF, "nameserver 198.51.100.53\n").unwrap();
            }));
            assert!(change(99_999, Some("nt-fake"), Some(&r), &names, &me).is_err());
            assert_eq!(
                read_system().unwrap().as_deref(),
                Some("nameserver 198.51.100.53\n")
            );
        });
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn a_file_another_program_wrote_over_the_crates_is_never_written_again() {
        if !may_change() {
            return;
        }
        let _guard = LOCK.lock().unwrap();
        let names = BTreeMap::from([(99_999, "nt-fake".to_string())]);
        let me = super::super::owner().unwrap();
        let x = Resolvers::new(["10.9.9.53".parse().unwrap()]);
        let y = Resolvers::new(["10.9.9.54".parse().unwrap()]);
        let dhcp = "nameserver 198.51.100.53\n";
        with_file("nameserver 192.0.2.53\n", || {
            change(99_999, Some("nt-fake"), Some(&x), &names, &me).unwrap();
            // A DHCP client writes its file over the crate's.
            fs::write(RESOLV_CONF, dhcp).unwrap();
            // Neither another set nor the old one again, as an undoing
            // gives it, writes over the client's file, and neither is to
            // be undone by the caller.
            for r in [&y, &x] {
                let e = change(99_999, Some("nt-fake"), Some(r), &names, &me).unwrap_err();
                assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
                assert!(taken(&e));
                assert_eq!(read_system().unwrap().as_deref(), Some(dhcp));
            }
            // Taken back, the file stays the client's, and a set after
            // takes it as the system's own.
            change(99_999, Some("nt-fake"), None, &names, &me).unwrap();
            assert_eq!(read_system().unwrap().as_deref(), Some(dhcp));
            change(99_999, Some("nt-fake"), Some(&y), &names, &me).unwrap();
            change(99_999, Some("nt-fake"), None, &names, &me).unwrap();
            assert_eq!(read_system().unwrap().as_deref(), Some(dhcp));
        });
        // Resolvers for some domains are refused before anything is read
        // or written, and are not to be undone either.
        let e = set(
            99_999,
            Some("nt-fake"),
            Some(&Resolvers::new(["10.9.9.55".parse().unwrap()]).with_domain("corp.example")),
            crate::iface::UNTAGGED,
        )
        .unwrap_err();
        assert!(taken(&e));
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn another_running_process_keeps_an_interfaces_resolvers() {
        if !may_change() {
            return;
        }
        let _guard = LOCK.lock().unwrap();
        let names = BTreeMap::from([(99_998, "nt-other".to_string())]);
        let me = super::super::owner().unwrap();
        // The container's first process runs for as long as the tests.
        let other = super::super::owner_of("1").unwrap().unwrap();
        let theirs = Resolvers::new(["10.9.8.53".parse().unwrap()]);
        let mine = Resolvers::new(["10.9.7.53".parse().unwrap()]);
        with_file("nameserver 192.0.2.53\n", || {
            change(99_998, Some("nt-other"), Some(&theirs), &names, &other).unwrap();
            // This process may neither set them over the other's, nor take
            // the other's back.
            let e = change(99_998, Some("nt-other"), Some(&mine), &names, &me).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
            change(99_998, Some("nt-other"), None, &names, &me).unwrap();
            assert!(read_system().unwrap().unwrap().contains("10.9.8.53"));
            // Once the other has gone, its entry is stale, and goes.
            change(99_998, Some("nt-other"), None, &names, &other).unwrap();
            assert_eq!(
                read_system().unwrap().as_deref(),
                Some("nameserver 192.0.2.53\n")
            );
        });
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn a_removal_over_a_file_it_cannot_write_changes_the_list_alone() {
        if !may_change() {
            return;
        }
        let _guard = LOCK.lock().unwrap();
        let names = BTreeMap::from([(99_996, "nt-a".to_string()), (99_997, "nt-b".to_string())]);
        let me = super::super::owner().unwrap();
        let a = Resolvers::new(["10.9.6.53".parse().unwrap()]);
        let b = Resolvers::new(["10.9.5.53".parse().unwrap()]);
        with_file("nameserver 192.0.2.53\n", || {
            change(99_996, Some("nt-a"), Some(&a), &names, &me).unwrap();
            change(99_997, Some("nt-b"), Some(&b), &names, &me).unwrap();
            let kept_before = read_own(&kept()).unwrap();
            // Another program writes a file the crate cannot write back.
            let theirs = b"nameserver 192.0.2.99\n# caf\xe9\n";
            fs::write(RESOLV_CONF, theirs).unwrap();
            // One entry goes: the file, the kept original and the record
            // stay; the list loses the entry.
            change(99_997, Some("nt-b"), None, &names, &me).unwrap();
            assert_eq!(fs::read(RESOLV_CONF).unwrap(), theirs);
            assert_eq!(read_own(&kept()).unwrap(), kept_before);
            let left = listed(&read_own(&links().unwrap()).unwrap().unwrap_or_default());
            assert_eq!(left.len(), 1);
            assert_eq!(left[0].0, 99_996);
            // The last goes: the file stays the other's.
            change(99_996, Some("nt-a"), None, &names, &me).unwrap();
            assert_eq!(fs::read(RESOLV_CONF).unwrap(), theirs);
            assert_eq!(read_own(&kept()).unwrap(), None);
        });
        // One longer than the crate reads is no more in the way, of a
        // removal or of the next run.
        with_file("nameserver 192.0.2.53\n", || {
            change(99_996, Some("nt-a"), Some(&a), &names, &me).unwrap();
            let long = "# x\n".repeat(20_000);
            fs::write(RESOLV_CONF, &long).unwrap();
            change(99_996, Some("nt-a"), None, &names, &me).unwrap();
            change(0, None, None, &names, &me).unwrap();
            assert_eq!(fs::read_to_string(RESOLV_CONF).unwrap(), long);
            assert_eq!(read_own(&links().unwrap()).unwrap(), None);
        });
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn a_file_written_over_stays_while_another_interface_holds_resolvers() {
        if !may_change() {
            return;
        }
        let _guard = LOCK.lock().unwrap();
        let names = BTreeMap::from([(99_994, "nt-x".to_string()), (99_995, "nt-y".to_string())]);
        let me = super::super::owner().unwrap();
        let x = Resolvers::new(["10.9.4.53".parse().unwrap()]);
        let y = Resolvers::new(["10.9.3.53".parse().unwrap()]);
        let z = Resolvers::new(["10.9.2.53".parse().unwrap()]);
        let dhcp = "nameserver 198.51.100.53\n";
        with_file("nameserver 192.0.2.53\n", || {
            change(99_994, Some("nt-x"), Some(&x), &names, &me).unwrap();
            change(99_995, Some("nt-y"), Some(&y), &names, &me).unwrap();
            fs::write(RESOLV_CONF, dhcp).unwrap();
            // Y's go: the list loses it, and X's servers are not written
            // over the client's file.
            change(99_995, Some("nt-y"), None, &names, &me).unwrap();
            assert_eq!(read_system().unwrap().as_deref(), Some(dhcp));
            let left = listed(&read_own(&links().unwrap()).unwrap().unwrap_or_default());
            assert_eq!(left.len(), 1);
            assert_eq!(left[0].0, 99_994);
            // A set for an interface that held none is refused too, and so
            // is what an undoing of it gives.
            let e = change(99_995, Some("nt-y"), Some(&z), &names, &me).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
            assert!(taken(&e));
            assert_eq!(read_system().unwrap().as_deref(), Some(dhcp));
            // Dropping what is stale, as each run does, writes nothing.
            change(0, None, None, &names, &me).unwrap();
            assert_eq!(read_system().unwrap().as_deref(), Some(dhcp));
            // The last goes: the file stays the client's, and the crate's
            // files go.
            change(99_994, Some("nt-x"), None, &names, &me).unwrap();
            assert_eq!(read_system().unwrap().as_deref(), Some(dhcp));
            assert!(read_own(&kept()).unwrap().is_none());
            assert!(read_own(&links().unwrap()).unwrap().is_none());
        });
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn a_file_written_while_the_crate_writes_it_is_not_written_over() {
        if !may_change() {
            return;
        }
        let _guard = LOCK.lock().unwrap();
        let original = "nameserver 192.0.2.53\n";
        let dhcp = "nameserver 198.51.100.53\n";
        let text = written(original, &["10.9.1.53".parse().unwrap()]);
        with_file(original, || {
            // Read before another program wrote: refused, and the record
            // of the write names what was read, which tells the other's
            // file as not the crate's.
            fs::write(RESOLV_CONF, dhcp).unwrap();
            let e = overwrite(Some(original), &text).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
            assert_eq!(read_system().unwrap().as_deref(), Some(dhcp));
            assert!(!ours(dhcp, read_journal().unwrap().as_ref()));
            overwrite(Some(dhcp), &text).unwrap();
            assert_eq!(read_system().unwrap().as_deref(), Some(text.as_str()));
        });
    }

    #[test]
    #[ignore = "changes the machine: run it in a container"]
    fn a_file_that_cannot_be_put_back_leaves_the_crates_records() {
        if !may_change() {
            return;
        }
        let _guard = LOCK.lock().unwrap();
        let names = BTreeMap::from([(99_993, "nt-back".to_string())]);
        let me = super::super::owner().unwrap();
        let r = Resolvers::new(["10.9.0.53".parse().unwrap()]);
        let theirs = b"nameserver 198.51.100.53\n# caf\xe9\n";
        with_file("nameserver 192.0.2.53\n", || {
            // Between the write and its check, another program writes a
            // file the crate cannot read: the check fails, the file cannot
            // be put back, and the records stay as the change wrote them,
            // with the error not one of a change taken back.
            BETWEEN.set(Some(|| {
                fs::write(RESOLV_CONF, b"nameserver 198.51.100.53\n# caf\xe9\n").unwrap();
            }));
            let e = change(99_993, Some("nt-back"), Some(&r), &names, &me).unwrap_err();
            assert!(!taken(&e), "{e}");
            assert!(read_own(&record()).unwrap().is_some());
            assert!(read_own(&kept()).unwrap().is_some());
            assert_eq!(
                listed(&read_own(&links().unwrap()).unwrap().unwrap_or_default()).len(),
                1
            );
            // The caller's undoing takes the entry back, and leaves the
            // other's file.
            change(99_993, Some("nt-back"), None, &names, &me).unwrap();
            assert!(read_own(&links().unwrap()).unwrap().is_none());
            assert!(read_own(&kept()).unwrap().is_none());
            assert_eq!(fs::read(RESOLV_CONF).unwrap(), theirs);
        });
    }

    #[test]
    fn no_file_is_written_longer_than_its_reader_takes() {
        // A file of the most bytes read, with a server, would grow past
        // the bound with the crate's heading: the change fails before it
        // writes anything.
        let mut original = format!("#{}\n", "x".repeat(65_510));
        original.push_str("nameserver 192.0.2.53\n");
        assert!(original.len() as u64 <= MAX);
        let text = written(&original, &["10.0.0.53".parse().unwrap()]);
        assert_eq!(
            fits(&text, MAX, "the file").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(
            fits(
                &written("", &["10.0.0.53".parse().unwrap()]),
                MAX,
                "the file"
            )
            .is_ok()
        );
    }
}
