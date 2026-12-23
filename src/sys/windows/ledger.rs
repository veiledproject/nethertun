//! The routes a tagged run added through interfaces that outlive it, kept
//! in a file of its tag, so that the next run with the tag removes them.
//! Windows keeps no mark of the crate's with a route, so the crate keeps it
//! here, as it does on macOS.
//!
//! The file is `nethertun\ledger\tag-<n>` in Program Files, in the
//! crate's folder, which only administrators and the system may open:
//! reading a file is enough to lock it on Windows. Each line names a route and the LUID of its
//! interface, which stays the same while the adapter does, where an index
//! may be given to another. What the file holds is read as untrusted
//! input: bounded, and a line that cannot be read is left out. The file
//! is opened without following a link, and read only where it is a
//! regular file.
//!
//! Program Files outlives a restart of the machine, and what the ledger
//! lists does not: the routes, the raised metrics, the addresses and the
//! forwarding go with the restart. The file's first line names the
//! machine's start, and a ledger of an earlier start is read as empty, so
//! that nothing of it is taken back from a system that no longer holds it.
//! A start is named by when a registry key the system keeps in memory
//! alone was made, which no setting of the clock moves and which is made
//! anew after each start.

use std::fs;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::config::Prefix;

/// The most bytes of a ledger accepted. A longer one fails the check.
const MAX: u64 = 1 << 20;

/// The error of a ledger longer than [`MAX`].
fn too_long() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("a ledger of more than {MAX} bytes"),
    )
}

/// Serialises the writers of this process.
static LOCK: Mutex<()> = Mutex::new(());

fn path(tag: u8) -> io::Result<PathBuf> {
    Ok(super::embed::own_folder()?
        .join("ledger")
        .join(format!("tag-{tag}")))
}

/// Opens the lock file of `tag` beside the ledgers, which one process at a
/// time holds.
pub(crate) fn lock_file(tag: u8) -> io::Result<Option<fs::File>> {
    let path = path(tag)?.with_file_name(format!("tag-{tag}.lock"));
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
    }
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map(Some)
}

/// A route as a line of the ledger: `route <destination> <LUID> <gateway>`,
/// with `-` for no gateway.
pub(crate) fn line(destination: Prefix, luid: u64, gateway: Option<IpAddr>) -> String {
    let gateway = gateway.map_or_else(|| "-".to_string(), |g| g.to_string());
    format!("route {destination} {luid:x} {gateway}")
}

/// Reads a line of the ledger back.
pub(crate) fn parse(line: &str) -> Option<(Prefix, u64, Option<IpAddr>)> {
    match line.split(' ').collect::<Vec<_>>()[..] {
        ["route", destination, luid, gateway] => Some((
            destination.parse().ok()?,
            u64::from_str_radix(luid, 16).ok()?,
            match gateway {
                "-" => None,
                g => Some(g.parse().ok()?),
            },
        )),
        _ => None,
    }
}

/// A route of the system's whose metric the crate raised, as a line of the
/// ledger: `raised <destination> <LUID> <gateway> <metric> <to>`, with the
/// metric it had and the one the crate gave it last, which is put back
/// only where the route still has it.
pub(crate) fn raised_line(
    destination: Prefix,
    luid: u64,
    gateway: Option<IpAddr>,
    metric: u32,
    to: u32,
) -> String {
    let gateway = gateway.map_or_else(|| "-".to_string(), |g| g.to_string());
    format!("raised {destination} {luid:x} {gateway} {metric} {to}")
}

/// A raised route's line of the ledger, read back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RaisedLine {
    pub(crate) destination: Prefix,
    pub(crate) luid: u64,
    pub(crate) gateway: Option<IpAddr>,
    /// The metric the route had.
    pub(crate) metric: u32,
    /// The metric the crate gave it last.
    pub(crate) to: u32,
}

/// Reads a raised route's line of the ledger back.
pub(crate) fn parse_raised(line: &str) -> Option<RaisedLine> {
    match line.split(' ').collect::<Vec<_>>()[..] {
        ["raised", destination, luid, gateway, metric, to] => Some(RaisedLine {
            destination: destination.parse().ok()?,
            luid: u64::from_str_radix(luid, 16).ok()?,
            gateway: match gateway {
                "-" => None,
                g => Some(g.parse().ok()?),
            },
            metric: metric.parse().ok()?,
            to: to.parse().ok()?,
        }),
        _ => None,
    }
}

/// An address given to an interface as a line of the ledger:
/// `address <LUID> <prefix>`.
pub(crate) fn address_line(luid: u64, address: Prefix) -> String {
    format!("address {luid:x} {address}")
}

/// Reads an address's line of the ledger back.
pub(crate) fn parse_address(line: &str) -> Option<(u64, Prefix)> {
    let mut words = line.split(' ');
    match (words.next(), words.next(), words.next(), words.next()) {
        (Some("address"), Some(luid), Some(address), None) => {
            Some((u64::from_str_radix(luid, 16).ok()?, address.parse().ok()?))
        }
        _ => None,
    }
}

/// The key that names the machine's start, in memory alone, under the
/// machine's software keys, which only administrators may write.
const BOOT_KEY: &str = r"SOFTWARE\nethertun-boot";

/// Returns what names the machine's start: when the key of [`BOOT_KEY`]
/// was made, by the first process since the start that asked.
///
/// # Errors
///
/// Fails where the key cannot be made or read: a ledger is then neither
/// read nor written, since what it holds could not be told from a ledger
/// of an earlier start.
pub(crate) fn boot() -> io::Result<u64> {
    super::tap::Key::volatile(super::tap::HKEY_LOCAL_MACHINE as *mut _, BOOT_KEY)
        .and_then(|k| k.written())
        .ok_or_else(|| io::Error::other("the machine's start cannot be read from the registry"))
}

/// Returns whether `a` and `b`, each as [`boot`] gives it, name the same
/// start of the machine.
pub(crate) fn same_boot(a: u64, b: u64) -> bool {
    a == b && a != 0
}

/// Returns the lines of a ledger's `text` that were written since the
/// machine started at `boot`: those after a first line `boot <start>`
/// that names the same start. A ledger of an earlier start, or without
/// the line, has none.
fn kept(text: &str, boot: u64) -> Vec<String> {
    current(text, boot).map(str::to_string).collect()
}

fn current(text: &str, boot: u64) -> impl Iterator<Item = &str> {
    // The crate ends every line it writes: one without its end was cut.
    let mut lines = text.rfind('\n').map_or("", |end| &text[..end]).lines();
    let written = lines
        .next()
        .and_then(|l| l.strip_prefix("boot "))
        .and_then(|b| b.parse::<u64>().ok());
    if written.is_some_and(|b| same_boot(b, boot)) {
        lines
    } else {
        "".lines()
    }
}

/// Only a record of this boot for the same adapter can take an address
/// back. Read the boot once for the whole description.
pub(crate) fn address_owner(
    index: u32,
    addresses: &std::collections::BTreeSet<Prefix>,
    tag: u8,
) -> io::Result<Option<(Prefix, u8)>> {
    let luid = super::iphlp::luid_of_index(index)?;
    let dir = super::embed::own_folder()?.join("ledger");
    match fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => return Err(io::ErrorKind::PermissionDenied.into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    locked(|boot| {
        crate::sys::other_ledger(
            tag,
            MAX,
            |name| crate::sys::peers::open(&dir.join(name)),
            |bytes| {
                Ok(current(&String::from_utf8_lossy(bytes), boot)
                    .filter_map(parse_address)
                    .find_map(|(id, a)| (id == luid && addresses.contains(&a)).then_some(a)))
            },
        )
    })
}

fn lines(tag: u8, boot: u64) -> io::Result<Vec<String>> {
    let path = path(tag)?;
    let mut bytes = Vec::new();
    match crate::sys::peers::open(&path) {
        Ok(f) => {
            f.take(MAX + 1).read_to_end(&mut bytes)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    }
    // A ledger longer than any the crate writes is no ledger of its own:
    // cut, its last line could read as another, and written back cut. It
    // is moved aside, where an administrator finds it, and this call says
    // so; the tag starts with no ledger after it.
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX {
        let aside = path.with_extension("long");
        fs::rename(&path, &aside)?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "a ledger of more than {MAX} bytes, which the crate never writes, was moved to {}",
                aside.display()
            ),
        ));
    }
    // A damaged byte spoils its line alone, which no caller then reads.
    Ok(kept(&String::from_utf8_lossy(&bytes), boot))
}

fn write(tag: u8, lines: &[String], boot: u64) -> io::Result<()> {
    let path = path(tag)?;
    if lines.is_empty() {
        return match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
    }
    // Written whole beside the ledger and renamed over it, so that a
    // process killed while writing leaves the ledger as it was.
    let mut text = format!("boot {boot}\n");
    for l in lines {
        text.push_str(l);
        text.push('\n');
    }
    // What the reader would refuse is not written: the ledger stays as it
    // was, and the change that asked for the line fails.
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX {
        return Err(too_long());
    }
    let next = path.with_extension("next");
    let mut f = crate::sys::peers::create_new(&next)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&next, &path)
}

/// Runs `f` while no other thread of this process reads or writes a
/// ledger, with the machine's start read once for the whole of it: a
/// ledger read and written again names the start it was read under.
fn locked<T>(f: impl FnOnce(u64) -> io::Result<T>) -> io::Result<T> {
    let _guard = LOCK
        .lock()
        .map_err(|_| io::Error::other("the ledger was poisoned"))?;
    under(boot(), f)
}

/// Runs `f` with the machine's start `boot`, or fails with its error
/// without running it.
fn under<T>(boot: io::Result<u64>, f: impl FnOnce(u64) -> io::Result<T>) -> io::Result<T> {
    f(boot?)
}

/// Adds `line` to the ledger of `tag`.
pub(crate) fn add(tag: u8, line: &str) -> io::Result<()> {
    locked(|boot| {
        let mut all = lines(tag, boot)?;
        if !all.iter().any(|l| l == line) {
            all.push(line.to_string());
        }
        write(tag, &all, boot)
    })
}

/// What an interface forwarded before a run changed it, for each version
/// the run changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Forwarding {
    pub(crate) luid: u64,
    pub(crate) ipv4: Option<bool>,
    pub(crate) ipv6: Option<bool>,
}

impl Forwarding {
    /// Reads a line [`Forwarding::line`] wrote, and nothing else.
    pub(crate) fn parse(line: &str) -> Option<Forwarding> {
        let bit = |text: &str| match text {
            "0" => Some(Some(false)),
            "1" => Some(Some(true)),
            "-" => Some(None),
            _ => None,
        };
        let ["forwarding", luid, v4, v6] = line.split(' ').collect::<Vec<_>>()[..] else {
            return None;
        };
        Some(Forwarding {
            luid: u64::from_str_radix(luid, 16).ok()?,
            ipv4: bit(v4)?,
            ipv6: bit(v6)?,
        })
    }

    fn line(&self) -> String {
        let bit = |b: Option<bool>| b.map_or("-", |b| if b { "1" } else { "0" });
        format!(
            "forwarding {:x} {} {}",
            self.luid,
            bit(self.ipv4),
            bit(self.ipv6)
        )
    }

    /// Returns what is recorded of the interface `luid` before a change from
    /// `had` to `to`, over `recorded`, what earlier changes left.
    pub(crate) fn changing(
        recorded: Option<&Forwarding>,
        luid: u64,
        had: (bool, bool),
        to: (bool, bool),
    ) -> Forwarding {
        let first = |r: Option<bool>, had: bool, to: bool| r.or((had != to).then_some(had));
        Forwarding {
            luid,
            ipv4: first(recorded.and_then(|r| r.ipv4), had.0, to.0),
            ipv6: first(recorded.and_then(|r| r.ipv6), had.1, to.1),
        }
    }

    /// Returns what stays recorded once the interface forwards as `now`
    /// says: the versions that differ from before. A later change of one
    /// that does not is another program's.
    pub(crate) fn still_changed(self, now: (bool, bool)) -> Option<Forwarding> {
        let left = Forwarding {
            ipv4: self.ipv4.filter(|b| *b != now.0),
            ipv6: self.ipv6.filter(|b| *b != now.1),
            ..self
        };
        (left.ipv4.is_some() || left.ipv6.is_some()).then_some(left)
    }
}

/// Returns what the ledger of `tag` holds of the forwarding of the
/// interface `luid`.
pub(crate) fn forwarding(tag: u8, luid: u64) -> io::Result<Option<Forwarding>> {
    Ok(read(tag)?
        .iter()
        .filter_map(|l| Forwarding::parse(l))
        .find(|f| f.luid == luid))
}

/// Has the ledger of `tag` hold `held` of the forwarding of the interface
/// `luid`, in place of what it held.
pub(crate) fn set_forwarding(tag: u8, luid: u64, held: Option<&Forwarding>) -> io::Result<()> {
    let prefix = format!("forwarding {luid:x} ");
    locked(|boot| {
        let mut all = lines(tag, boot)?;
        all.retain(|l| !l.starts_with(&prefix));
        all.extend(held.map(Forwarding::line));
        write(tag, &all, boot)
    })
}

/// Removes `line` from the ledger of `tag`.
pub(crate) fn remove(tag: u8, line: &str) -> io::Result<()> {
    locked(|boot| {
        let mut all = lines(tag, boot)?;
        all.retain(|l| l != line);
        write(tag, &all, boot)
    })
}

/// Returns the lines of the ledger of `tag`, which stay in it: the caller
/// removes each once it has taken back what the line names, so that a
/// line whose undoing fails, or a run killed part way, leaves the rest
/// for the next run.
pub(crate) fn read(tag: u8) -> io::Result<Vec<String>> {
    locked(|boot| lines(tag, boot))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarding_is_recorded_for_the_versions_changed() {
        let f = |ipv4, ipv6| Forwarding {
            luid: 0xab,
            ipv4,
            ipv6,
        };
        // IPv6 was off and stays so: nothing of it is put back later.
        let first = Forwarding::changing(None, 0xab, (false, false), (true, false));
        assert_eq!(first, f(Some(false), None));
        assert_eq!(first.line(), "forwarding ab 0 -");
        assert_eq!(first.still_changed((true, false)), Some(first));
        // The first value stays the one to put back, and one put back is
        // recorded no longer.
        let next = Forwarding::changing(Some(&first), 0xab, (true, false), (false, true));
        assert_eq!(next, f(Some(false), Some(false)));
        assert_eq!(
            next.still_changed((false, true)),
            Some(f(None, Some(false)))
        );
        assert_eq!(first.still_changed((false, false)), None);
        for whole in [first, next, f(Some(true), Some(true))] {
            assert_eq!(Forwarding::parse(&whole.line()), Some(whole));
        }
        // A damaged line says nothing, so nothing is turned off by it.
        for bad in [
            "forwarding ab x 1",
            "forwarding ab 1 ",
            "forwarding ab 1",
            "forwarding ab 1 1 1",
            "forwarding x 1 1",
            "forwarding ab 01 1",
        ] {
            assert_eq!(Forwarding::parse(bad), None, "{bad}");
        }
        assert_eq!(
            kept("boot 9\nforwarding ab 1 1\nforwarding ab 1", 9).len(),
            1
        );
    }

    #[test]
    fn a_ledger_of_an_earlier_start_is_empty() {
        let text = "boot 1000\nroute 10.0.0.0/8 1 -\nraised 0.0.0.0/0 1 - 25 31\n";
        assert_eq!(kept(text, 1000).len(), 2);
        // The machine started again since, or the file says not when, or
        // the start cannot be read.
        assert_eq!(kept(text, 1001).len(), 0);
        assert_eq!(kept(text, 999).len(), 0);
        assert_eq!(kept(text, 0).len(), 0);
        assert_eq!(kept("boot 0\nroute 10.0.0.0/8 1 -\n", 0).len(), 0);
        assert_eq!(kept("route 10.0.0.0/8 1 -\n", 1000).len(), 0);
        assert_eq!(kept("boot soon\nroute 10.0.0.0/8 1 -\n", 1000).len(), 0);
        assert_eq!(kept("", 1000).len(), 0);
    }

    #[test]
    fn a_start_that_cannot_be_read_leaves_the_ledger_alone() {
        // Neither read as empty nor written anew under another start.
        let mut ran = false;
        let e = under(Err(io::Error::other("no start")), |_| {
            ran = true;
            Ok(())
        });
        assert!(e.is_err() && !ran);
        assert_eq!(under(Ok(7), Ok).unwrap(), 7);
    }

    #[test]
    #[ignore = "makes a registry key in memory: run it in a virtual machine"]
    fn the_machines_start_reads_the_same_twice() {
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            eprintln!("skipped: changes the machine");
            return;
        }
        let start = boot().unwrap();
        assert_ne!(start, 0);
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(boot().unwrap(), start);
    }

    #[test]
    fn a_line_reads_back() {
        let d: Prefix = "10.89.0.7/32".parse().unwrap();
        let g: IpAddr = "100.80.9.1".parse().unwrap();
        for gateway in [Some(g), None] {
            let l = line(d, 0x0006_0000_0100_0000, gateway);
            assert_eq!(parse(&l), Some((d, 0x0006_0000_0100_0000, gateway)));
        }
        let a: Prefix = "100.80.9.6/24".parse().unwrap();
        assert_eq!(parse_address(&address_line(7, a)), Some((7, a)));
        let r = parse_raised(&raised_line(d, 0x1a, Some(g), 5, 31)).unwrap();
        assert_eq!(
            (r.destination, r.luid, r.gateway, r.metric, r.to),
            (d, 0x1a, Some(g), 5, 31)
        );
        // A line that says not which metric the crate gave last names
        // nothing to put back.
        assert_eq!(parse_raised("raised 10.0.0.0/8 1a - 5"), None);
        assert_eq!(parse_raised("raised 10.0.0.0/8 1a - 5 x"), None);
        assert_eq!(parse_address("address zz 1.2.3.4/8"), None);
        for bad in [
            "",
            "route",
            "route 10.0.0.0/8 zz -",
            "route x 1 -",
            "route 10.0.0.0/8 1 nope",
            "rout 10.0.0.0/8 1 -",
            "route 10.0.0.0/8 1 - extra",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn cut_and_corrupted_lines_never_panic() {
        let samples = [
            "boot 1000\nroute 10.0.0.0/8 1 -\nraised 0.0.0.0/0 1 - 25 31\naddress 7 100.80.9.6/24\n",
            "route 10.89.0.7/32 1688849877090304 100.80.9.1",
            "raised 0.0.0.0/0 1 fd00::1 25 31",
            "address 7 fd00::6/64",
        ];
        let read = |text: &str| {
            let _ = kept(text, 1000);
            for l in text.lines() {
                let _ = parse(l);
                let _ = parse_raised(l);
                let _ = parse_address(l);
            }
        };
        let mut rng = crate::fuzz::Rng::new(0x6c67);
        for sample in samples {
            for n in 0..sample.len() {
                read(&String::from_utf8_lossy(&sample.as_bytes()[..n]));
            }
            for _ in 0..crate::fuzz::rounds() {
                read(&String::from_utf8_lossy(&crate::fuzz::mutate(
                    &mut rng,
                    sample.as_bytes(),
                )));
            }
        }
    }
}
