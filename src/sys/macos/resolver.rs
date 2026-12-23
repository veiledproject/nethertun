//! Resolvers on macOS: an entry of the crate's own in the system's
//! configuration store, `State:/Network/Service/nethertun-<tag>-<name>/DNS`,
//! made with the documented program `scutil`. Its servers answer the names
//! under its match domains, and with the empty domain every name, which
//! the system then asks no other server for. The entry belongs to no
//! service the system has, so nothing of another's settings changes; the
//! store forgets it when the machine starts, the interface removes it when
//! it drops, and a run with the tag removes what a killed run left.
//!
//! What `scutil` writes back is read as untrusted input: bounded, and held
//! to what was asked.

use std::io;
use std::net::IpAddr;
use std::process::Command;

use crate::Resolvers;

const SCUTIL: &str = "/usr/sbin/scutil";

/// The most lines of what `scutil` writes that are read.
const MAX_LINES: usize = 4096;

/// Returns the key of the entry an interface named `name` makes with `tag`.
/// One process at a time holds a tag; without one, the key names the
/// process too, so that two programs without a tag that set resolvers of
/// one interface each keep an entry of their own.
pub(crate) fn key(tag: u8, name: &str) -> String {
    if tag == crate::iface::UNTAGGED {
        let pid = std::process::id();
        format!("State:/Network/Service/nethertun-{tag}-{pid}-{name}/DNS")
    } else {
        format!("State:/Network/Service/nethertun-{tag}-{name}/DNS")
    }
}

/// Removes the entries without a tag of the interface named `name` that
/// processes which ended left, as a killed program leaves its own: the
/// interface's next program takes their place, as it would take an entry
/// of the same key.
pub(crate) fn remove_left(name: &str) -> io::Result<()> {
    // The name comes from the system and goes into a script: only one an
    // entry's key could hold reaches it, as `set` checks for the key.
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "an interface's name the resolvers' entry cannot hold",
        ));
    }
    let pattern = format!(
        "State:/Network/Service/nethertun-{}-[0-9]+-{}(\\.[0-9]+)?/DNS",
        crate::iface::UNTAGGED,
        name.replace('.', "\\.")
    );
    let left = left_by_ended(
        &list(&pattern)?,
        name,
        std::process::id(),
        crate::sys::peers::may_run,
    );
    for key in left {
        remove(&key, 0)?;
    }
    Ok(())
}

/// Returns the first parts of the entries without a tag of the interface
/// named `name` among `keys` whose process is not `own` and does not run,
/// as `runs` says.
fn left_by_ended(keys: &[String], name: &str, own: u32, runs: impl Fn(u32) -> bool) -> Vec<String> {
    let prefix = format!(
        "State:/Network/Service/nethertun-{}-",
        crate::iface::UNTAGGED
    );
    let mut left: Vec<String> = keys
        .iter()
        .filter_map(|k| {
            let (pid, rest) = k.strip_prefix(&prefix)?.split_once('-')?;
            let pid: u32 = pid.parse().ok()?;
            let part = rest.strip_suffix("/DNS")?;
            // The entry's own key, or a part of it beside it.
            let named = part == name
                || part
                    .strip_prefix(name)
                    .and_then(|n| n.strip_prefix('.'))
                    .is_some_and(|n| n.parse::<usize>().is_ok());
            (named && pid != own && !runs(pid)).then(|| key_of(pid, name))
        })
        .collect();
    left.sort();
    left.dedup();
    left
}

/// Returns the key of the entry without a tag that process `pid` makes for
/// the interface named `name`.
fn key_of(pid: u32, name: &str) -> String {
    format!(
        "State:/Network/Service/nethertun-{}-{pid}-{name}/DNS",
        crate::iface::UNTAGGED
    )
}

/// The longest line of a script that `scutil` reads whole: it reads each
/// line into 2,048 bytes, its end included, and drops the rest of a longer
/// one.
const MAX_LINE: usize = 2000;

/// The most parts of one entry: an entry's domains that one line of a
/// script cannot hold are set in parts of their own, each a key beside the
/// entry's with the same servers, and each holds one domain at least.
const MAX_PARTS: usize = crate::config::MAX_DOMAINS;

/// Returns the key of part `n` of the entry `key`: the entry's own for the
/// first, and beside it, `.<n>` added to the name, for the others.
fn part(key: &str, n: usize) -> String {
    match (n, key.strip_suffix("/DNS")) {
        (0, _) | (_, None) => key.to_string(),
        (n, Some(base)) => format!("{base}.{n}/DNS"),
    }
}

fn scutil(script: &str) -> io::Result<String> {
    let out = crate::sys::command::output_with(&mut Command::new(SCUTIL), script.as_bytes())?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "scutil failed: {}",
            super::cut(&String::from_utf8_lossy(&out.stderr))
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The command that sets the match domains of a part, before its domains.
const DOMAINS: &str = "d.add SupplementalMatchDomains * ";

/// Returns `resolvers`' domains in the parts that each line of a script
/// holds, the empty domain for every name alone.
fn parts(resolvers: &Resolvers) -> Vec<Vec<String>> {
    if resolvers.domains().is_empty() {
        return vec![vec!["\"\"".to_string()]];
    }
    let mut parts: Vec<Vec<String>> = Vec::new();
    let mut len = 0;
    for d in resolvers.domains() {
        match parts.last_mut() {
            Some(p) if len + 1 + d.len() <= MAX_LINE => {
                p.push(d.clone());
                len += 1 + d.len();
            }
            _ => {
                parts.push(vec![d.clone()]);
                len = DOMAINS.len() + d.len();
            }
        }
    }
    parts
}

/// Returns the script that sets the entry `key` to `resolvers` with the
/// match domains `domains`, and shows it. Only addresses as Rust writes
/// them, checked domains and the crate's key, of letters, digits and
/// `-:/._`, reach it. Domains alone are no search domains: the system
/// would otherwise try a single label under each.
fn script(key: &str, resolvers: &Resolvers, domains: &[String]) -> String {
    let servers: Vec<String> = resolvers
        .servers()
        .iter()
        .map(ToString::to_string)
        .collect();
    let no_search = if resolvers.domains().is_empty() {
        ""
    } else {
        "d.add SupplementalMatchDomainsNoSearch # 1\n"
    };
    format!(
        "d.init\nd.add ServerAddresses * {}\n{DOMAINS}{}\n{no_search}set {key}\nshow {key}\nquit\n",
        servers.join(" "),
        domains.join(" ")
    )
}

/// What `scutil` shows of an entry: its servers, its match domains, and
/// whether they are no search domains.
#[derive(Debug, Default, PartialEq, Eq)]
struct Shown {
    servers: Vec<IpAddr>,
    domains: Vec<String>,
    no_search: bool,
}

/// Reads what `scutil` shows of an entry.
fn shown(said: &str) -> io::Result<Shown> {
    let mut held = Shown::default();
    let mut within = "";
    for line in said.lines().take(MAX_LINES).map(str::trim) {
        if let Some(name) = line.strip_suffix(" : <array> {") {
            within = if name == "ServerAddresses" {
                "servers"
            } else if name == "SupplementalMatchDomains" {
                "domains"
            } else {
                ""
            };
            continue;
        }
        if line == "}" {
            within = "";
            continue;
        }
        if within.is_empty() && line == "SupplementalMatchDomainsNoSearch : 1" {
            held.no_search = true;
            continue;
        }
        // An item of an array: its index, ` : `, and its value, which is
        // empty for the empty domain.
        let Some((index, value)) = line.split_once(" :") else {
            continue;
        };
        if index.parse::<u32>().is_err() {
            continue;
        }
        let value = value.trim();
        match within {
            "servers" => held.servers.push(
                value
                    .parse()
                    .map_err(|_| io::Error::other("scutil showed a server that cannot be read"))?,
            ),
            "domains" if value.len() <= 253 => held.domains.push(value.to_string()),
            _ => {}
        }
    }
    Ok(held)
}

/// Sets the entry `key` to `resolvers`, or with `None` removes it, and
/// reads it back.
pub(crate) fn set(key: &str, resolvers: Option<&Resolvers>) -> io::Result<()> {
    // The key holds the system's name of the interface: what reaches the
    // script is checked here, whatever made it.
    // A dot is where an entry's parts beside it are told apart: the key's
    // own name holds none, so that no entry's key is another's part.
    let own = key
        .strip_prefix("State:/Network/Service/")
        .and_then(|k| k.strip_suffix("/DNS"));
    if !own.is_some_and(|k| !k.is_empty() && !k.contains(['.', '/']))
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-:/._".contains(&b))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "an interface's name the resolvers' entry cannot hold",
        ));
    }
    let Some(r) = resolvers else {
        return remove(key, 0);
    };
    let parts = parts(r);
    for (n, domains) in parts.iter().enumerate() {
        let said = scutil(&script(&part(key, n), r, domains))?;
        #[cfg(test)]
        if FAIL_CHECK.take() {
            // As when the entry took and `scutil` then could not show it.
            return Err(io::Error::other("the check failed, as the test asked"));
        }
        let mut held = shown(&said)?;
        let mut want: Vec<String> = if r.domains().is_empty() {
            vec![String::new()]
        } else {
            domains.clone()
        };
        want.sort();
        held.domains.sort();
        let asked = Shown {
            servers: r.servers().to_vec(),
            domains: want,
            no_search: !r.domains().is_empty(),
        };
        if held != asked {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the configuration store holds other resolvers than those set",
            ));
        }
    }
    // The parts an earlier set of more domains left.
    remove(key, parts.len())
}

/// Returns whether the configuration store holds no part of the entry `key`.
pub(crate) fn gone(key: &str) -> io::Result<bool> {
    let base = key.strip_suffix("/DNS").unwrap_or(key);
    let held = list(&format!("{base}.*"))?;
    Ok(!(0..MAX_PARTS).any(|n| held.contains(&part(key, n))))
}

/// Removes the parts of the entry `key` from part `from` on, and checks
/// that they are gone: `scutil` tells of a removal that failed in what it
/// writes, not by how it ends, so the check is a listing of its own.
fn remove(key: &str, from: usize) -> io::Result<()> {
    let keys: Vec<String> = (from..MAX_PARTS).map(|n| part(key, n)).collect();
    let mut script: String = keys.iter().flat_map(|k| ["remove ", k, "\n"]).collect();
    script.push_str("quit\n");
    scutil(&script)?;
    let base = key.strip_suffix("/DNS").unwrap_or(key);
    let left = list(&format!("{base}.*"))?;
    if left.iter().any(|k| keys.contains(k)) {
        return Err(io::Error::other(format!(
            "the configuration store still holds {key}"
        )));
    }
    Ok(())
}

/// Returns the keys the configuration store holds that `pattern` matches,
/// listed by `scutil` alone.
fn list(pattern: &str) -> io::Result<Vec<String>> {
    listing(&scutil(&format!("list {pattern}\nquit\n"))?)
}

/// Reads what a `list` of `scutil` wrote: the keys it names, each of
/// letters, digits and `-:/._` alone, or none where it says it found none.
/// `scutil` tells of a listing that failed in what it writes, not by how
/// it ends, so anything else, nothing included, fails, as does a listing
/// longer than is read, which may name more.
fn listing(said: &str) -> io::Result<Vec<String>> {
    let lines: Vec<&str> = said
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(MAX_LINES + 1)
        .collect();
    let failed = |why: &str| io::Error::other(format!("scutil could not list the keys: {why}"));
    if lines.len() > MAX_LINES {
        return Err(failed("it listed more than the crate reads"));
    }
    if lines == ["no keys."] {
        return Ok(Vec::new());
    }
    if lines.is_empty() {
        return Err(failed("it wrote nothing"));
    }
    let mut keys = Vec::new();
    for line in lines {
        let Some(key) = line
            .strip_prefix("subKey [")
            .and_then(|l| l.split_once("] = "))
            .filter(|(n, _)| n.parse::<u32>().is_ok())
            .map(|(_, k)| k.trim())
        else {
            return Err(failed(&line.chars().take(128).collect::<String>()));
        };
        if key.len() <= 128
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-:/._".contains(&b))
        {
            keys.push(key.to_string());
        }
    }
    Ok(keys)
}

#[cfg(test)]
thread_local! {
    /// Whether the next entry set on this thread fails its check after it
    /// took, once.
    pub(crate) static FAIL_CHECK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Returns the keys of the crate's entries in the configuration store.
#[cfg(test)]
pub(crate) fn keys() -> io::Result<String> {
    scutil("list State:/Network/Service/nethertun-.*\nquit\n")
}

/// Returns the name servers the system asks, from the resolvers `scutil
/// --dns` lists for unscoped queries: each with its servers, its interface
/// where it names one, and its domain, where none means every name.
pub(crate) fn system() -> io::Result<Vec<crate::resolver::SystemResolvers>> {
    listed(&scutil_dns()?)
}

fn scutil_dns() -> io::Result<String> {
    let out = crate::sys::command::output(Command::new(SCUTIL).arg("--dns"))?;
    if !out.status.success() {
        return Err(io::Error::other("scutil --dns failed"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Reads the resolvers `scutil --dns` lists, up to its scoped ones.
///
/// # Errors
///
/// Fails where a server or a domain cannot be read, or the list is longer
/// than the crate reads.
fn listed(said: &str) -> io::Result<Vec<crate::resolver::SystemResolvers>> {
    use crate::resolver::{SystemResolvers, domain_text, unread};
    let mut out = Vec::new();
    let mut at: Option<SystemResolvers> = None;
    let done = |r: Option<SystemResolvers>, out: &mut Vec<SystemResolvers>| {
        if let Some(mut r) = r.filter(|r| !r.servers.is_empty()) {
            r.own = crate::order::gave(None, &r.servers, &r.domains);
            out.push(r);
        }
    };
    for (n, line) in said.lines().enumerate() {
        let line = line.trim();
        if line.starts_with("DNS configuration (for scoped") {
            break;
        }
        if n == MAX_LINES {
            return Err(io::Error::other(
                "scutil listed more resolvers than the crate reads",
            ));
        }
        if line.starts_with("resolver #") {
            done(at.take(), &mut out);
            at = Some(SystemResolvers {
                interface: String::new(),
                index: 0,
                servers: Vec::new(),
                domains: Vec::new(),
                own: false,
            });
            continue;
        }
        let Some(r) = at.as_mut() else {
            continue;
        };
        // A line without its value is read as one with an empty value.
        let (key, value) = line.split_once(" :").unwrap_or((line, ""));
        let (key, value) = (key.trim(), value.trim());
        if key.starts_with("nameserver[") {
            let address = value.split('%').next().unwrap_or_default().parse();
            r.servers
                .push(address.map_err(|_| unread("scutil's server", value))?);
        } else if key == "domain" {
            r.domains
                .push(domain_text(value).ok_or_else(|| unread("scutil's domain", value))?);
        } else if key == "if_index" {
            // `<index> (<name>)`.
            let (index, name) = value.split_once(' ').unwrap_or((value, ""));
            r.index = index.parse().unwrap_or(0);
            r.interface = name
                .trim_start_matches('(')
                .trim_end_matches(')')
                .chars()
                .take(64)
                .collect();
        }
    }
    done(at, &mut out);
    Ok(out)
}

/// Removes the entries a run with `tag` left, and checks that they are
/// gone.
pub(crate) fn remove_tagged(tag: u8) -> io::Result<()> {
    let prefix = format!("State:/Network/Service/nethertun-{tag}-");
    let pattern = format!("State:/Network/Service/nethertun-{tag}-[^/]+/DNS");
    let tagged = || -> io::Result<Vec<String>> {
        Ok(list(&pattern)?
            .into_iter()
            .filter(|k| k.starts_with(&prefix) && k.ends_with("/DNS"))
            .collect())
    };
    let keys = tagged()?;
    if keys.is_empty() {
        return Ok(());
    }
    let mut script: String = keys
        .iter()
        .flat_map(|k| ["remove ", k.as_str(), "\n"])
        .collect();
    script.push_str("quit\n");
    scutil(&script)?;
    let left = tagged()?;
    if let Some(k) = left.iter().find(|k| keys.contains(k)) {
        return Err(io::Error::other(format!(
            "the configuration store still holds {k}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_no_entry_could_hold_never_reaches_a_script() {
        for name in ["", "en0\nquit", "en0 x", "utun.3", "utun/3", "en0*"] {
            let e = remove_left(name).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{name:?}");
        }
    }

    #[test]
    fn the_systems_resolvers_are_read() {
        let said = "DNS configuration\n\nresolver #1\n  search domain[0] : lan\n  nameserver[0] : 192.168.64.1\n  if_index : 6 (en0)\n  flags    : Request A records\n\nresolver #2\n  domain   : local\n  options  : mdns\n\nresolver #3\n  domain   : Corp.Example.\n  nameserver[0] : fd00::53%utun4\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 10.0.0.1\n";
        let r = listed(said).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].index, r[0].interface.as_str()), (6, "en0"));
        assert_eq!(r[0].servers, ["192.168.64.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(r[0].domains, Vec::<String>::new());
        assert_eq!(r[1].domains, ["corp.example"]);
        // A server left out in silence would pass for none.
        for bad in [
            "nameserver[0] : not an address",
            "nameserver[0] : ",
            "nameserver[0]",
        ] {
            assert!(listed(&format!("resolver #1\n  {bad}\n")).is_err(), "{bad}");
        }
        assert!(listed(&"resolver #1\n".repeat(MAX_LINES + 1)).is_err());
        assert_eq!(listed(&"resolver #1\n".repeat(MAX_LINES)).unwrap(), vec![]);
        for n in 0..said.len() {
            let _ = listed(&said[..n]);
        }
    }

    #[test]
    fn an_entry_is_written_and_read_back() {
        let r = Resolvers::new(["100.80.20.53".parse().unwrap(), "fd00::53".parse().unwrap()]);
        let key = key(7, "utun4");
        let s = script(&key, &r, &parts(&r)[0]);
        assert!(s.contains("d.add ServerAddresses * 100.80.20.53 fd00::53\n"));
        assert!(s.contains("d.add SupplementalMatchDomains * \"\"\n"));
        assert!(!s.contains("NoSearch"));
        assert!(s.contains("set State:/Network/Service/nethertun-7-utun4/DNS\n"));
        let said = "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 100.80.20.53\n    1 : fd00::53\n  }\n  SupplementalMatchDomains : <array> {\n    0 : \n  }\n}\n";
        let held = shown(said).unwrap();
        assert_eq!(held.servers, r.servers());
        assert_eq!(held.domains, [""]);
        assert!(!held.no_search);
        assert!(shown("  ServerAddresses : <array> {\n    0 : not an address\n  }\n").is_err());
        assert_eq!(shown("  No such key\n").unwrap(), Shown::default());
        let many =
            "  SupplementalMatchDomains : <array> {\n".to_string() + &"    0 : a\n".repeat(10_000);
        assert!(shown(&many).unwrap().domains.len() < MAX_LINES);
        // Domains alone are no search domains, and read back as such.
        let domains = r.clone().with_domain("corp.example");
        let s = script(&key, &domains, &parts(&domains)[0]);
        assert!(s.contains("d.add SupplementalMatchDomains * corp.example\nd.add SupplementalMatchDomainsNoSearch # 1\n"));
        let said = "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 100.80.20.53\n  }\n  SupplementalMatchDomains : <array> {\n    0 : corp.example\n  }\n  SupplementalMatchDomainsNoSearch : 1\n}\n";
        assert!(shown(said).unwrap().no_search);
    }

    #[test]
    fn domains_past_one_line_go_in_parts_of_their_own() {
        let mut r = Resolvers::new(["100.80.20.53".parse().unwrap()]);
        // As many domains as a description holds, each as long as a
        // domain may be.
        let label = "a".repeat(63);
        for n in 0..crate::config::MAX_DOMAINS {
            r = r.with_domain(&format!("{label}.{label}.{label}.d{n:02}"));
        }
        let split = parts(&r);
        assert!(split.len() > 1 && split.len() <= MAX_PARTS);
        assert_eq!(split.concat(), r.domains());
        let key = key(7, "utun4");
        for (n, domains) in split.iter().enumerate() {
            for line in script(&part(&key, n), &r, domains).lines() {
                assert!(line.len() <= MAX_LINE, "{}", line.len());
            }
        }
        // A few short domains take one line.
        let short = Resolvers::new(["100.80.20.53".parse().unwrap()])
            .with_domain("corp.example")
            .with_domain("lab.example");
        assert_eq!(parts(&short), [["corp.example", "lab.example"]]);
        assert_eq!(part(&key, 0), key);
        assert_eq!(
            part(&key, 3),
            "State:/Network/Service/nethertun-7-utun4.3/DNS"
        );
    }

    #[test]
    fn a_listing_gives_the_keys_alone() {
        let said = "  subKey [0] = State:/Network/Service/nethertun-7-utun4/DNS\n  subKey [1] = State:/Network/Service/nethertun-7-utun4.1/DNS\n  subKey [2] = State:/Network/Service/bad key/DNS\n";
        assert_eq!(
            listing(said).unwrap(),
            [
                "State:/Network/Service/nethertun-7-utun4/DNS",
                "State:/Network/Service/nethertun-7-utun4.1/DNS"
            ]
        );
        assert_eq!(listing("  no keys.\n").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_key_that_could_name_another_entrys_part_is_refused() {
        let r = Resolvers::new(["192.0.2.53".parse().unwrap()]);
        for bad in [
            "State:/Network/Service/nethertun-7-en0.1/DNS",
            "State:/Network/Service/nethertun-7-a/b/DNS",
            "State:/Network/Service//DNS",
            "State:/Network/Global/DNS",
            "nethertun-7-en0/DNS",
        ] {
            let e = set(bad, Some(&r)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{bad}");
        }
    }

    #[test]
    fn an_entry_without_a_tag_names_its_process() {
        let own = std::process::id();
        assert_eq!(
            key(crate::iface::UNTAGGED, "en0"),
            format!("State:/Network/Service/nethertun-4-{own}-en0/DNS")
        );
        assert_eq!(key(7, "en0"), "State:/Network/Service/nethertun-7-en0/DNS");
        let keys: Vec<String> = [
            "State:/Network/Service/nethertun-4-100-en0/DNS",
            "State:/Network/Service/nethertun-4-100-en0.1/DNS",
            "State:/Network/Service/nethertun-4-200-en0/DNS",
            "State:/Network/Service/nethertun-4-300-en0/DNS",
            "State:/Network/Service/nethertun-4-100-en01/DNS",
            "State:/Network/Service/nethertun-4-100-en0.x/DNS",
            "State:/Network/Service/nethertun-4-x-en0/DNS",
            "State:/Network/Service/nethertun-7-en0/DNS",
        ]
        .map(String::from)
        .to_vec();
        // 200 runs, 300 is this process: 100's entry alone is left.
        let left = left_by_ended(&keys, "en0", 300, |pid| pid == 200);
        assert_eq!(left, ["State:/Network/Service/nethertun-4-100-en0/DNS"]);
    }

    #[test]
    fn a_listing_that_failed_or_was_cut_is_no_listing() {
        // What `scutil` writes where the store refuses, ending well all
        // the same, and nothing at all.
        for said in [
            "  Permission denied\n",
            "  Failed!\n",
            "",
            "\n\n",
            "  Permission denied\n  no keys.\n",
            "  no keys.\n  subKey [0] = State:/Network/Service/nethertun-7-utun4/DNS\n",
            "  subKey [x] = State:/Network/Service/nethertun-7-utun4/DNS\n",
        ] {
            assert!(listing(said).is_err(), "{said:?}");
        }
        // Longer than the crate reads: what comes after may name more.
        let long =
            "  subKey [0] = State:/Network/Service/nethertun-7-utun4/DNS\n".repeat(MAX_LINES + 1);
        assert!(listing(&long).is_err());
        let whole =
            "  subKey [0] = State:/Network/Service/nethertun-7-utun4/DNS\n".repeat(MAX_LINES);
        assert_eq!(listing(&whole).unwrap().len(), MAX_LINES);
    }

    #[test]
    fn cut_and_corrupted_output_never_panics() {
        let samples = [
            "DNS configuration\n\nresolver #1\n  search domain[0] : lan\n  nameserver[0] : 192.168.64.1\n  if_index : 6 (en0)\n\nresolver #2\n  domain   : Corp.Example.\n  nameserver[0] : fd00::53%utun4\n",
            "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 100.80.20.53\n    1 : fd00::53\n  }\n  SupplementalMatchDomains : <array> {\n    0 : corp.example\n  }\n}\n",
            "  subKey [0] = State:/Network/Service/nethertun-7-utun4/DNS\n  subKey [1] = State:/Network/Service/nethertun-7-utun4.1/DNS\n",
        ];
        let read = |said: &str| {
            let _ = listed(said);
            let _ = shown(said);
            let _ = listing(said);
        };
        let mut rng = crate::fuzz::Rng::new(0x7363);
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
