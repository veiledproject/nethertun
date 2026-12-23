//! Resolvers on Linux: systemd-resolved's settings for one link, made with
//! its documented program `resolvectl`, the link named by its index. The
//! settings go with the link, so nothing outlives an interface the crate
//! made. A link that stays, such as the uplink, gets back what it held
//! before the crate's resolvers when they are taken back, and a link the
//! crate set nothing on is never changed. Where systemd-resolved does not
//! run, the crate writes `/etc/resolv.conf` instead, for every name.
//!
//! What `resolvectl` writes back is read as untrusted input: bounded, and
//! held to what was asked.

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::Resolvers;
use crate::resolver::{SystemResolvers, domain_text, unread};

const RESOLVECTL: &str = "/usr/bin/resolvectl";

/// The folder systemd-resolved makes when it starts: without it, the
/// system's lookups do not go through it, whether or not `resolvectl` is
/// installed.
const RUNS: &str = "/run/systemd/resolve";

/// The most bytes of a line of `resolvectl` read, and the most items.
const MAX_LINE: usize = 16 << 10;
const MAX_ITEMS: usize = 256;

/// The link systemd keeps in its folder of units while systemd-resolved is
/// active. The folder [`RUNS`] outlives a stop.
const UNITS: &str = "/run/systemd/units";
const ACTIVE: &str = "/run/systemd/units/invocation:systemd-resolved.service";

/// Returns whether systemd says that systemd-resolved is stopped. Where it
/// keeps no units, or they cannot be read, it says nothing.
fn stopped() -> bool {
    std::path::Path::new(UNITS).is_dir()
        && matches!(std::fs::symlink_metadata(ACTIVE), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

/// Returns whether systemd-resolved runs, to ask, in this process's
/// network namespace. It is told of a link by the index alone, which it
/// takes for one of its own namespace: asked from another, as under
/// `ip netns exec`, it would change a link of the machine's. So the
/// system's manager, which starts it, must be seen in this namespace: a
/// container may be given the folder of the machine's.
pub(crate) fn runs() -> bool {
    std::path::Path::new(RESOLVECTL).is_file()
        && std::path::Path::new(RUNS).is_dir()
        && !stopped()
        && super::netns::apart().is_ok_and(|apart| !apart)
        && super::netns::has_manager().unwrap_or(false)
}

/// Returns whether systemd-resolved is gone, with every setting of its
/// links: its program or its folder is not there. Anything less, such as a
/// file that cannot be read, is no reason to take nothing back.
pub(super) fn gone() -> bool {
    [RESOLVECTL, RUNS]
        .iter()
        .any(|p| matches!(std::fs::metadata(p), Err(e) if e.kind() == io::ErrorKind::NotFound))
}

/// Runs `resolvectl` with `args`, and returns what it wrote.
fn resolvectl(args: &[String]) -> io::Result<String> {
    let out = crate::sys::command::output(Command::new(RESOLVECTL).args(args))?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "resolvectl {} failed: {}",
            args.first().map_or("", String::as_str),
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(512)
                .collect::<String>()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Returns the routing domains of `resolvers`: `~.` for every name, or
/// `~` and each domain.
fn routing(resolvers: &Resolvers) -> Vec<String> {
    if resolvers.domains().is_empty() {
        vec!["~.".to_string()]
    } else {
        resolvers
            .domains()
            .iter()
            .map(|d| format!("~{d}"))
            .collect()
    }
}

/// How a link looks up names on its local network: over LLMNR and over
/// Multicast DNS, each as `resolvectl` writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalNames([&'static str; 2]);

/// The settings of [`LocalNames`], as `resolvectl` names them.
const LOCAL_NAMES: [&str; 2] = ["llmnr", "mdns"];

/// How long systemd-resolved has to hear of a new link and hold what it is
/// told of it: until then it knows no such link, or drops the setting.
const HEARD: Duration = Duration::from_secs(5);

impl LocalNames {
    /// Returns the settings of a link that neither asks nor answers.
    pub(super) fn off() -> LocalNames {
        LocalNames(["no"; 2])
    }

    /// Returns `now` with each setting that is off as it is in this one.
    fn over(&self, now: &LocalNames) -> LocalNames {
        let mut to = *now;
        for (to, before) in to.0.iter_mut().zip(self.0) {
            if *to == "no" {
                *to = before;
            }
        }
        to
    }
}

/// Reads a mode of [`LocalNames`]: `resolve` asks and does not answer.
fn mode(said: &str) -> Option<&'static str> {
    ["yes", "no", "resolve"].into_iter().find(|m| *m == said)
}

/// Runs `f` until it returns something, for as long as [`HEARD`]: `None`
/// is a link systemd-resolved has not heard of yet.
fn once_heard<T>(mut f: impl FnMut() -> io::Result<Option<T>>) -> io::Result<T> {
    let end = Instant::now() + HEARD;
    loop {
        if let Some(out) = f()? {
            return Ok(out);
        }
        if Instant::now() >= end {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "systemd-resolved did not take the setting of the interface",
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Returns `result`, with a link that systemd-resolved does not know as
/// `None`.
fn known<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(e) if e.to_string().contains("not known") => Ok(None),
        other => other.map(Some),
    }
}

/// Reads how the link `index` looks local names up.
fn local_names_now(index: u32) -> io::Result<LocalNames> {
    let mut held = LocalNames::off();
    for (what, to) in LOCAL_NAMES.iter().zip(&mut held.0) {
        let said = resolvectl(&[(*what).to_string(), index.to_string()])?;
        *to = listed(index, &said)?
            .first()
            .and_then(|m| mode(m))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("resolvectl said no mode of a link's {what}"),
                )
            })?;
    }
    Ok(held)
}

/// Returns how the link `index` looks local names up, once
/// systemd-resolved has heard of the link.
pub(super) fn local_names(index: u32) -> io::Result<LocalNames> {
    once_heard(|| known(local_names_now(index)))
}

/// Has the link `index` look local names up as `to` says, and reads it
/// back, once systemd-resolved has heard of the link.
pub(super) fn set_local_names(index: u32, to: &LocalNames) -> io::Result<()> {
    once_heard(|| {
        for (what, mode) in LOCAL_NAMES.iter().zip(to.0) {
            let args = [(*what).to_string(), index.to_string(), mode.to_string()];
            if known(resolvectl(&args))?.is_none() {
                return Ok(None);
            }
        }
        Ok(known(local_names_now(index))?
            .filter(|now| now == to)
            .map(drop))
    })
}

/// Gives the link `index` back `before`, how it looked local names up
/// before the crate turned that off: each way that is still off, since
/// another program set the others since.
pub(super) fn restore_local_names(index: u32, before: &LocalNames) -> io::Result<()> {
    let now = local_names(index)?;
    set_local_names(index, &before.over(&now))
}

/// The longest server or domain kept of what a link held.
const MAX_ITEM: usize = 255;

/// The most links whose earlier settings are kept.
const MAX_HELD: usize = crate::MAX_ENTRIES;

/// What a link held before the crate first set its resolvers, as
/// `resolvectl` lists it: the servers and domains another program gave
/// it, such as the system's network manager, which taking the crate's
/// resolvers back puts back.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Before {
    servers: Vec<String>,
    domains: Vec<String>,
    /// Whether the link answered names no domain routes elsewhere, where
    /// `resolvectl` said.
    default_route: Option<bool>,
}

/// Returns whether `item` is a server or domain that can be kept and given
/// back to `resolvectl` as one argument: bounded, without spaces, and not
/// read as an option.
fn item_ok(item: &str) -> bool {
    !item.is_empty()
        && item.len() <= MAX_ITEM
        && !item.starts_with('-')
        && !item.contains(|c: char| c.is_whitespace() || c.is_control())
}

impl Before {
    /// Returns whether a link that holds this, and that the crate gave `set`,
    /// lost it, with nothing of another program's in its place: it has no
    /// server, and no domain but the crate's.
    fn is_emptied(&self, set: Option<&Before>) -> bool {
        self.servers.is_empty()
            && (self.domains.is_empty() || set.is_some_and(|s| s.domains == self.domains))
    }

    /// Returns what a link holds once the crate gave it `r`.
    fn of(r: &Resolvers) -> Before {
        Before {
            servers: r.servers().iter().map(ToString::to_string).collect(),
            domains: routing(r),
            default_route: Some(r.domains().is_empty()),
        }
    }

    /// Returns the words of a ledger's line that keep this: whether the
    /// link was a default route, the number of servers, the servers, then
    /// the domains.
    fn words(&self) -> String {
        let route = match self.default_route {
            Some(true) => "yes",
            Some(false) => "no",
            None => "-",
        };
        let mut out = format!("{route} {}", self.servers.len());
        for item in self.servers.iter().chain(&self.domains) {
            out.push(' ');
            out.push_str(item);
        }
        out
    }

    /// Reads the words [`Before::words`] wrote, as untrusted input: `None`
    /// where they cannot be read.
    pub(crate) fn parse(words: &[&str]) -> Option<Before> {
        let (route, rest) = words.split_first()?;
        let default_route = match *route {
            "yes" => Some(true),
            "no" => Some(false),
            "-" => None,
            _ => return None,
        };
        let (count, items) = rest.split_first()?;
        let count: usize = count.parse().ok()?;
        if count > items.len() || items.len() > 2 * MAX_ITEMS || !items.iter().all(|i| item_ok(i)) {
            return None;
        }
        let (servers, domains) = items.split_at(count);
        Some(Before {
            servers: servers.iter().map(ToString::to_string).collect(),
            domains: domains.iter().map(ToString::to_string).collect(),
            default_route,
        })
    }

    /// Reads what the link `index` holds now.
    fn read(index: u32) -> io::Result<Before> {
        let link = index.to_string();
        let kept = |items: Vec<String>| {
            if items.iter().all(|i| item_ok(i)) {
                Ok(items)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "resolvectl listed what cannot be kept and put back",
                ))
            }
        };
        let servers = kept(listed(
            index,
            &resolvectl(&["dns".to_string(), link.clone()])?,
        )?)?;
        let domains = kept(listed(
            index,
            &resolvectl(&["domain".to_string(), link.clone()])?,
        )?)?;
        // The crate sets this too, so what it held must be known to be put
        // back: a systemd-resolved that does not say fails the change
        // before anything is set.
        let default_route = Some(default_route_of(index)?);
        Ok(Before {
            servers,
            domains,
            default_route,
        })
    }

    /// Returns what the link is to hold when the crate takes its resolvers
    /// back, from this, what it held before, `sets`, each of what it held
    /// once the crate set it, and `now`, what it holds: each of its
    /// settings as it was before where it still holds what the crate set,
    /// and as it is otherwise, since another program set it since, or a
    /// putting back cut short put it back already. Where what the crate set
    /// is not known, every setting stays as it is.
    fn kept_over(&self, sets: &[&Before], now: &Before) -> Before {
        let sorted = |items: &[String]| {
            let mut items = items.to_vec();
            items.sort();
            items
        };
        Before {
            servers: if sets.iter().any(|set| now.servers == set.servers) {
                self.servers.clone()
            } else {
                now.servers.clone()
            },
            domains: if sets
                .iter()
                .any(|set| sorted(&now.domains) == sorted(&set.domains))
            {
                self.domains.clone()
            } else {
                now.domains.clone()
            },
            default_route: if sets
                .iter()
                .any(|set| now.default_route == set.default_route)
            {
                self.default_route
            } else {
                now.default_route
            },
        }
    }
}

/// Reads whether the link `index` answers names no domain routes
/// elsewhere, as `resolvectl` says it.
fn default_route_of(index: u32) -> io::Result<bool> {
    let said = resolvectl(&["default-route".to_string(), index.to_string()])?;
    match listed(index, &said)?.first().map(String::as_str) {
        Some("yes") => Ok(true),
        Some("no") => Ok(false),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "resolvectl said neither yes nor no of a link's default route",
        )),
    }
}

/// A link whose resolvers the crate set: its name, the tag it set them
/// with, what it held before and what it held once the crate set it,
/// or after a change that failed and could not be
/// undone, where that is known.
#[derive(Debug)]
struct Held {
    name: String,
    tag: u8,
    before: Before,
    set: Option<Before>,
}

/// The links whose resolvers this process set, by index. Only what is here
/// is ever taken back: a link the crate set nothing on keeps what it has.
static HELD: Mutex<BTreeMap<u32, Held>> = Mutex::new(BTreeMap::new());

/// The file beside the ledgers that names, for each link whose resolvers a
/// process set, the process, the tag it set them with and what the link
/// held before. One process at a time sets a link's resolvers, since each
/// puts back what it found, and a second would put back the first's over
/// the system's. What a link held before is kept here once, for every
/// process: the next process that sets the link's resolvers after one
/// that ended takes it on, and puts it back in its turn, and the next run
/// with the tag of one that was killed puts it back where none took it on.
fn claims() -> io::Result<std::path::PathBuf> {
    Ok(crate::sys::ledger::records()?.join("resolved.links"))
}

/// The most bytes of [`claims`] read and written.
const MAX_CLAIMS: u64 = 1 << 20;

/// How long a change waits for its turn among the processes.
const TURN: Duration = Duration::from_secs(5);

/// A link's resolvers a process set: the link's index and name, the
/// process, as [`super::owner`] names it, its tag, and what the link held
/// before.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Claim {
    index: u32,
    name: String,
    owner: String,
    tag: u8,
    before: Before,
    /// What the link held once a process set it: each setting the link still
    /// holds as it was then gets its value of `before` back, and one it
    /// holds otherwise is another's since, and stays.
    set: Option<Before>,
    /// What the process is giving the link in place of `set`, recorded
    /// before it does: of a run killed meanwhile, the link may hold each
    /// setting either way.
    giving: Option<Before>,
}

/// Returns whether `name` is an interface's name a claim keeps: what the
/// kernel gives, at most 15 bytes, without spaces.
fn name_ok(name: &str) -> bool {
    (1..=15).contains(&name.len()) && !name.contains(|c: char| c.is_whitespace() || c.is_control())
}

impl Claim {
    /// Returns what the link may hold of the crate's.
    fn sets(&self) -> Vec<&Before> {
        self.set.iter().chain(&self.giving).collect()
    }

    /// Returns the claim's line in [`claims`].
    fn line(&self) -> String {
        let mut line = format!(
            "{} {} {} {} {}",
            self.index,
            self.name,
            self.owner,
            self.tag,
            self.before.words()
        );
        // `--` is no item and no word of what a link held, so it tells
        // where the one ends and the other starts.
        for set in self.sets() {
            line.push_str(" -- ");
            line.push_str(&set.words());
        }
        line
    }

    /// Reads a line [`Claim::line`] wrote, as untrusted input: `None` where
    /// it cannot be read.
    fn parse(line: &str) -> Option<Claim> {
        let words: Vec<&str> = line
            .split(' ')
            .take(4 + 3 * (2 + 2 * MAX_ITEMS) + 3)
            .collect();
        let [index, name, owner, tag, rest @ ..] = &words[..] else {
            return None;
        };
        let owner_ok = owner.len() <= super::MAX_OWNER && owner.starts_with('p');
        if !name_ok(name) || !owner_ok {
            return None;
        }
        let mut parts = rest.split(|w| *w == "--").map(Before::parse);
        let before = parts.next()??;
        let set = parts.next().map(|p| p.ok_or(())).transpose().ok()?;
        let giving = parts.next().map(|p| p.ok_or(())).transpose().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Claim {
            index: index.parse().ok()?,
            name: (*name).to_string(),
            owner: (*owner).to_string(),
            tag: tag.parse().ok()?,
            before,
            set,
            giving,
        })
    }
}

/// Reads the claims as untrusted input, those that cannot be read left
/// out.
fn read_claims(text: &str) -> Vec<Claim> {
    text.lines()
        .take(MAX_HELD)
        .filter_map(Claim::parse)
        .collect()
}

/// Changes the claims under the processes' turn: `change` takes every
/// claim, this process's token, and what tells whether the process of a
/// token may run, and what it leaves is written back where it succeeds. A
/// claim of a process that has ended, of a link the system no longer has
/// by its index and name, went with the link, and is left out. So is one of
/// a process that cannot be seen, once no link has its index. A thread in
/// another network namespace sees other links, and leaves none out.
fn with_claims<T>(
    change: impl FnOnce(&mut Vec<Claim>, &str, &dyn Fn(&str) -> io::Result<bool>) -> io::Result<T>,
) -> io::Result<T> {
    use std::io::Read;
    let _turn = crate::sys::ledger::turn(".resolvers", TURN)?;
    let me = super::owner()?;
    let mut bytes = Vec::new();
    if let Some(f) = crate::sys::ledger::open(&claims()?)? {
        f.take(MAX_CLAIMS).read_to_end(&mut bytes)?;
    }
    // A last line without its end, as the bound cuts one, could read as
    // another claim, and is left out.
    let whole = bytes
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(&bytes[..0], |end| &bytes[..=end]);
    let text = String::from_utf8_lossy(whole);
    let names = match super::netns::here() {
        Ok(()) => Some(super::netlink::Netlink::open()?.names()?),
        Err(_) => None,
    };
    let mut all = Vec::new();
    for c in read_claims(&text) {
        let name = names.as_ref().map(|n| n.get(&c.index));
        if name.is_none_or(|n| n == Some(&c.name))
            || c.owner == me
            || super::owner_runs(&c.owner)?.unwrap_or(name.flatten().is_some())
        {
            all.push(c);
        }
    }
    let out = change(&mut all, &me, &|o: &str| {
        Ok(super::owner_runs(o)? != Some(false))
    })?;
    if all.is_empty() {
        crate::sys::ledger::remove_file(&claims()?)?;
        return Ok(out);
    }
    let mut text = String::new();
    for c in &all {
        text.push_str(&c.line());
        text.push('\n');
    }
    if text.len() as u64 > MAX_CLAIMS || all.len() > MAX_HELD {
        return Err(io::Error::other("too many interfaces with resolvers"));
    }
    crate::sys::ledger::replace(&claims()?, text.as_bytes())?;
    Ok(out)
}

/// Claims the link `index`, named `name`, for this process with `tag`, to
/// give it `giving`, and
/// returns what it held before: what a process that has ended kept for it
/// where one did, taken on here, and otherwise what it holds now.
///
/// # Errors
///
/// Fails with [`io::ErrorKind::AlreadyExists`] where another process that
/// runs holds it, and fails where whether it runs cannot be read.
fn claim(index: u32, name: &str, tag: u8, giving: &Before) -> io::Result<Before> {
    if !name_ok(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the interface's name {name:?} is not one a claim of its resolvers keeps"),
        ));
    }
    with_claims(|all, me, runs| {
        // A claim of the index for another name is of an interface that
        // has gone, with its settings.
        all.retain(|c| c.index != index || c.name == name);
        if let Some(c) = all.iter_mut().find(|c| c.index == index) {
            if c.owner != me && runs(&c.owner)? {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "another running process ({}) holds the resolvers of interface {index}: one process at a time sets an interface's resolvers",
                        c.owner
                    ),
                ));
            }
            // What a process that ended found is taken on for each setting
            // the link still holds as it set it; another program set the
            // others since, and what they hold now is what goes back.
            if c.owner != me {
                let now = Before::read(index)?;
                c.before = c.before.kept_over(&c.sets(), &now);
            }
            c.owner = me.to_string();
            c.tag = tag;
            c.giving = Some(giving.clone());
            return Ok(c.before.clone());
        }
        if all.len() >= MAX_HELD {
            return Err(io::Error::other("too many interfaces with resolvers"));
        }
        let before = Before::read(index)?;
        all.push(Claim {
            index,
            name: name.to_string(),
            owner: me.to_string(),
            tag,
            before: before.clone(),
            set: Some(giving.clone()),
            giving: None,
        });
        Ok(before)
    })
}

/// Records what this process is about to give the link `index`, which it
/// holds, in place of what it gave it before, with `before`, what the link
/// is to get back.
fn intend(index: u32, before: &Before, giving: &Before) -> io::Result<()> {
    with_claims(|all, me, _| {
        for c in all.iter_mut().filter(|c| c.index == index && c.owner == me) {
            c.before = before.clone();
            c.giving = Some(giving.clone());
        }
        Ok(())
    })
}

/// Records `tag` as the one this process holds the link `index` with, and
/// `set`, what the link holds now that the process set it.
fn settled(index: u32, tag: u8, before: &Before, set: &Before) -> io::Result<()> {
    with_claims(|all, me, _| {
        for c in all.iter_mut().filter(|c| c.index == index && c.owner == me) {
            c.tag = tag;
            c.before = before.clone();
            c.set = Some(set.clone());
            c.giving = None;
        }
        Ok(())
    })
}

/// Lets go of the link `index`, an interface of this process's that has
/// gone with its settings, where its resolvers were not taken back before.
pub(super) fn forget(index: u32) {
    let Ok(mut held) = HELD.lock() else { return };
    if held.contains_key(&index) && release(index).is_ok() {
        held.remove(&index);
    }
}

/// Lets go of this process's claim of the link `index`.
fn release(index: u32) -> io::Result<()> {
    with_claims(|all, me, _| {
        all.retain(|c| !(c.index == index && c.owner == me));
        Ok(())
    })
}

/// Puts back what each link held before a run with `tag` that has ended
/// set its resolvers, where no process took the link on since, and lets go
/// of its claim. A claim whose putting back fails stays, for the next run.
///
/// The caller holds the tag's lock, kept beside the claims, so a claim with
/// the tag that is not this process's is of one that ended, in whichever
/// process namespace it ran. One whose link has gone, by its index and
/// name, went with it: another link may have the index since.
pub(crate) fn recover(tag: u8) -> io::Result<()> {
    if crate::sys::ledger::open(&claims()?)?.is_none() {
        return Ok(());
    }
    // What was put back leaves the claims even where another failed, so
    // that no later run puts it back again over what was set since.
    let failed = with_claims(|all, me, _| {
        let names = super::netlink::Netlink::open()?.names()?;
        let mut failed = None;
        let mut kept = Vec::with_capacity(all.len());
        for c in all.drain(..) {
            if c.tag != tag || c.owner == me {
                kept.push(c);
                continue;
            }
            // A systemd-resolved that stopped took the link's settings
            // with it; a setting the link holds otherwise than the run set
            // it is another's since, and stays.
            if gone() || names.get(&c.index) != Some(&c.name) {
                continue;
            }
            let back = put_back_over(c.index, &c.before, &c.sets());
            if let Err(e) = back {
                failed.get_or_insert(e);
                kept.push(c);
            }
        }
        *all = kept;
        Ok(failed)
    })?;
    failed.map_or(Ok(()), Err)
}

/// Puts back what the link `index` held before the crate set its
/// resolvers: its servers and domains, each list cleared where it held
/// none, and whether it answered every name, where `resolvectl` said. Its
/// other settings, such as LLMNR or DNSSEC, are left as they are: the
/// crate set none of them, and `resolvectl revert` would clear them too.
fn put_back(index: u32, before: &Before) -> io::Result<()> {
    let link = index.to_string();
    // An empty argument clears a list.
    let list = |what: &str, items: &[String]| {
        let mut args = vec![what.to_string(), link.clone()];
        if items.is_empty() {
            args.push(String::new());
        } else {
            args.extend(items.iter().cloned());
        }
        resolvectl(&args).map(drop)
    };
    list("domain", &before.domains)?;
    if let Some(route) = before.default_route {
        resolvectl(&["default-route".to_string(), link.clone(), route.to_string()])?;
    }
    list("dns", &before.servers)
}

/// Puts back what the link `index` held before the crate set its
/// resolvers, `before`, over `sets`, what it held once the crate set them:
/// only the settings it still holds as the crate set them, as
/// [`Before::kept_over`] says, each written only where it changes. A
/// setting another program changed since stays, and so does one a putting
/// back cut short put back already, so that the next finishes it.
fn put_back_over(index: u32, before: &Before, sets: &[&Before]) -> io::Result<()> {
    let now = Before::read(index)?;
    let to = before.kept_over(sets, &now);
    let link = index.to_string();
    let list = |what: &str, items: &[String]| {
        let mut args = vec![what.to_string(), link.clone()];
        if items.is_empty() {
            args.push(String::new());
        } else {
            args.extend(items.iter().cloned());
        }
        resolvectl(&args).map(drop)
    };
    if to.domains != now.domains {
        list("domain", &to.domains)?;
    }
    if let Some(route) = to.default_route
        && to.default_route != now.default_route
    {
        resolvectl(&["default-route".to_string(), link.clone(), route.to_string()])?;
    }
    if to.servers != now.servers {
        list("dns", &to.servers)?;
    }
    Ok(())
}

/// Giving a link its old set again after a later step failed would
/// overwrite a newer lease. Leave the links alone in that case.
pub(crate) fn check_resolver_move(index: u32, given: &crate::order::Given) -> io::Result<()> {
    let held = HELD
        .lock()
        .map_err(|_| io::Error::other("the resolvers were poisoned"))?;
    for i in std::iter::once(index).chain(given.others.iter().map(|o| o.0)) {
        let Some(h) = held.get(&i) else { continue };
        match super::name_of(i) {
            Err(e) if e.raw_os_error() == Some(super::ENODEV_CODE) => continue,
            Err(e) => return Err(e),
            Ok(name) if name != h.name => continue,
            Ok(_) => {}
        }
        let now = Before::read(i)?;
        if !now.is_emptied(h.set.as_ref()) && h.set.as_ref() != Some(&now) {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                format!(
                    "the resolvers on interface {i} changed; take the resolvers back separately, waiting sets first"
                ),
            ));
        }
    }
    Ok(())
}

/// Returns whether the link `index`, whose resolvers the crate set, holds
/// nothing any more, as after `resolvectl revert`. A systemd-resolved that is
/// stopped is not started to ask it.
pub(crate) fn emptied(index: u32) -> io::Result<bool> {
    let held = HELD
        .lock()
        .map_err(|_| io::Error::other("the resolvers were poisoned"))?;
    let Some(h) = held.get(&index).filter(|_| runs()) else {
        return Ok(false);
    };
    Ok(Before::read(index)?.is_emptied(h.set.as_ref()))
}

/// Sets the resolvers of the link `index`, named `name`, or with `None`
/// takes back what the crate set there, and reads them back. `name` is
/// `None` where the interface has gone.
///
/// What the link held before the first set is kept with this process's
/// claim of the link, for `tag`, and put back when the crate's resolvers
/// are taken back. A link the crate set nothing on is left as it is.
/// Where a set fails part way, the link gets back what it held.
pub(crate) fn set(
    index: u32,
    name: Option<&str>,
    resolvers: Option<&Resolvers>,
    tag: u8,
) -> io::Result<()> {
    let mut held = HELD
        .lock()
        .map_err(|_| io::Error::other("the resolvers were poisoned"))?;
    // An index the system gave another interface since holds nothing of
    // the crate's: the interface that did went with its settings.
    if held
        .get(&index)
        .is_some_and(|h| name.is_none_or(|n| n != h.name))
    {
        release(index)?;
        held.remove(&index);
    }
    let Some(r) = resolvers else {
        let Some(h) = held.get(&index) else {
            return Ok(());
        };
        // What another program, such as a network manager, set on the link
        // since stays. Where the taking back fails, the claim stays.
        if !gone() {
            put_back_over(index, &h.before, &h.set.iter().collect::<Vec<_>>())?;
        }
        release(index)?;
        held.remove(&index);
        return Ok(());
    };
    if !runs() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "resolvers need systemd-resolved, which does not run",
        ));
    }
    let name = name.ok_or_else(|| io::Error::from_raw_os_error(super::ENODEV_CODE))?;
    if let Some(h) = held.get_mut(&index) {
        // The same link may have a new lease. Keep each field the
        // manager changed as the one to restore, on disk as well.
        let unchanged = |e: io::Error| io::Error::new(e.kind(), crate::error::TakenBack(e));
        let now = Before::read(index).map_err(unchanged)?;
        let before = h.before.kept_over(&h.set.iter().collect::<Vec<_>>(), &now);
        intend(index, &before, &Before::of(r)).map_err(unchanged)?;
        h.before = before;
        let set = match apply(index, r) {
            Ok(set) => set,
            Err(e) => {
                // Restore the link as we found it. Reapplying our last
                // set here or in the caller would overwrite a new lease.
                if put_back(index, &now).is_ok() {
                    if let Some(set) = &h.set {
                        let _ = settled(index, h.tag, &h.before, set);
                    }
                    return Err(unchanged(e));
                }
                h.set = Before::read(index).ok();
                if let Some(set) = &h.set {
                    let _ = settled(index, h.tag, &h.before, set);
                }
                return Err(e);
            }
        };
        h.set = Some(set.clone());
        settled(index, tag, &h.before, &set)?;
        h.tag = tag;
        return Ok(());
    }
    if held.len() >= MAX_HELD {
        return Err(io::Error::other("too many interfaces with resolvers"));
    }
    // Claimed, with what the link held, before the change, so that a run
    // killed part way leaves what the next run puts back.
    let before = claim(index, name, tag, &Before::of(r))?;
    let applied = apply(index, r);
    // A change that failed part way is undone, and the claim goes with it;
    // where either fails, the process keeps the link, for a later removal
    // to try again, with what the link holds then as the crate's.
    if applied.is_ok()
        || put_back(index, &before)
            .and_then(|()| release(index))
            .is_err()
    {
        let set = applied.as_ref().ok().cloned().or_else(|| {
            let now = Before::read(index).ok()?;
            let _ = settled(index, tag, &before, &now);
            Some(now)
        });
        held.insert(
            index,
            Held {
                name: name.to_string(),
                tag,
                before: before.clone(),
                set,
            },
        );
    }
    let set = applied?;
    // What the link holds now is what a later process looks for before it
    // takes on what the link held before.
    settled(index, tag, &before, &set)
}

/// Gives the link `index` the resolvers `r`, reads them back, and returns
/// what the link holds then: what a taking back looks for before it puts
/// back what the link held before. Where that cannot be read, the change
/// fails, as one that could not be put back.
fn apply(index: u32, r: &Resolvers) -> io::Result<Before> {
    let link = index.to_string();
    // The routing domains first: a link with servers and no domain answers
    // every name, even for the moment between the two calls.
    let domains = routing(r);
    let mut args = vec!["domain".to_string(), link.clone()];
    args.extend(domains.iter().cloned());
    resolvectl(&args)?;
    let every = r.domains().is_empty();
    resolvectl(&["default-route".to_string(), link.clone(), every.to_string()])?;
    let mut args = vec!["dns".to_string(), link];
    args.extend(r.servers().iter().map(ToString::to_string));
    resolvectl(&args)?;
    let now = Before::read(index)?;
    if now.default_route != Some(every) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "systemd-resolved holds another default route than the one set",
        ));
    }
    let held: Vec<IpAddr> = now.servers.iter().filter_map(|s| server(s)).collect();
    if held.len() != r.servers().len() || !r.servers().iter().all(|s| held.contains(s)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "systemd-resolved holds other servers than those set",
        ));
    }
    let mut got = now.domains.clone();
    got.sort();
    let mut want = domains;
    want.sort();
    if got != want {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "systemd-resolved holds other domains than those set",
        ));
    }
    Ok(now)
}

/// Reads a line of `resolvectl dns` or `domain` for every link: `Global:`
/// and its items, or `Link <index> (<name>):` and its items.
fn any_line(line: &str) -> Option<(u32, String, Vec<String>)> {
    if line.len() > MAX_LINE {
        return None;
    }
    let (head, items) = line.split_once(':')?;
    let items: Vec<String> = items
        .split_whitespace()
        .take(MAX_ITEMS + 1)
        .map(str::to_string)
        .collect();
    if items.len() > MAX_ITEMS {
        return None;
    }
    if head.trim() == "Global" {
        return Some((0, String::new(), items));
    }
    let rest = head.strip_prefix("Link ")?;
    let (index, name) = rest.split_once(' ')?;
    let name = name.strip_prefix('(')?.strip_suffix(')')?;
    Some((index.parse().ok()?, name.to_string(), items))
}

/// Reads what `resolvectl dns` or `domain` says of every link.
///
/// # Errors
///
/// Fails where a line cannot be read or is past the bounds.
fn every_line(said: &str) -> io::Result<Vec<(u32, String, Vec<String>)>> {
    let mut out = Vec::new();
    for line in said.lines().filter(|l| !l.trim().is_empty()) {
        if out.len() == MAX_LINKS {
            return Err(io::Error::other(
                "resolvectl listed more links than its bound",
            ));
        }
        out.push(any_line(line).ok_or_else(|| unread("resolvectl's line", line))?);
    }
    Ok(out)
}

/// The most bytes of `/etc/resolv.conf` read, and the most links.
const MAX_RESOLV_CONF: u64 = 64 << 10;
const MAX_LINKS: usize = 4096;

/// Returns whether `inet_aton` takes `text` for an IPv4 address: one to four
/// numbers, each decimal, octal after `0` or hexadecimal after `0x`, whose
/// last fills the bytes the others leave.
fn is_inet_aton(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').take(5).collect();
    let number = |part: &str| {
        let (digits, radix) = match part.strip_prefix("0x").or(part.strip_prefix("0X")) {
            Some(hex) => (hex, 16),
            None if part.len() > 1 && part.starts_with('0') => (&part[1..], 8),
            None => (part, 10),
        };
        // `from_str_radix` takes a sign.
        digits
            .starts_with(|c: char| c.is_ascii_hexdigit())
            .then(|| u32::from_str_radix(digits, radix).ok())
            .flatten()
    };
    let Some((last, first)) = parts.split_last().filter(|(_, first)| first.len() < 4) else {
        return false;
    };
    let bits = 32 - 8 * u32::try_from(first.len()).unwrap_or(0);
    first.iter().all(|p| number(p).is_some_and(|n| n <= 255))
        && number(last).is_some_and(|n| u64::from(n) < 1 << bits)
}

/// Reads the servers a `resolv.conf` names, in order.
///
/// # Errors
///
/// Fails where a server the system's lookups take cannot be read: they take
/// an IPv4 address in the other forms of `inet_aton` too, such as `10.1`,
/// and pass over what is no address at all.
fn conf_servers(text: &str) -> io::Result<Vec<IpAddr>> {
    let mut servers = Vec::new();
    for named in text
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("nameserver"))
        .filter(|rest| rest.starts_with([' ', '\t']))
        .filter_map(|rest| rest.split_whitespace().next())
    {
        let address = named.split('%').next().unwrap_or_default();
        match address.parse() {
            Ok(a) if servers.len() < MAX_ITEMS => servers.push(a),
            Ok(_) => {
                return Err(io::Error::other(
                    "/etc/resolv.conf names more servers than the crate reads",
                ));
            }
            Err(_) if is_inet_aton(address) => {
                return Err(unread("the server of /etc/resolv.conf", named));
            }
            Err(_) => {}
        }
    }
    Ok(servers)
}

/// Reads the servers `/etc/resolv.conf` names; none where there is no such
/// file.
fn conf() -> io::Result<Vec<IpAddr>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut bytes = Vec::new();
    // Opened without waiting for what is in the file's place, as a
    // FIFO, and read only where it is a file.
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::sys::ledger::NONBLOCK)
        .open("/etc/resolv.conf");
    match opened {
        Ok(f) if f.metadata()?.is_file() => {
            f.take(MAX_RESOLV_CONF + 1).read_to_end(&mut bytes)?;
        }
        Ok(_) => return Ok(Vec::new()),
        // A machine without the file has no servers to name.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    }
    if bytes.len() as u64 > MAX_RESOLV_CONF {
        return Err(io::Error::other(
            "/etc/resolv.conf is longer than the crate reads",
        ));
    }
    // A byte that is not UTF-8, as in a comment, spoils its line alone.
    conf_servers(&String::from_utf8_lossy(&bytes))
}

/// The addresses systemd-resolved answers at itself, which its own
/// `resolv.conf` names.
const STUBS: [IpAddr; 2] = [
    IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 53)),
    IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 54)),
];

/// Returns the name servers the system asks: systemd-resolved's, by link,
/// and those `/etc/resolv.conf` names beside them. A program that reads the
/// file itself asks those, and systemd-resolved takes them up a moment after
/// the file changes.
pub(crate) fn system() -> io::Result<Vec<SystemResolvers>> {
    let runs = runs();
    let mut out = if runs {
        links_servers(
            &resolvectl(&["dns".to_string()])?,
            &resolvectl(&["domain".to_string()])?,
            &resolvectl(&["default-route".to_string()])?,
        )?
    } else {
        Vec::new()
    };
    let mut servers = conf()?;
    if runs {
        // One a link asks for its own domains alone is named here for the
        // others.
        servers.retain(|s| {
            !STUBS.contains(s)
                && !out
                    .iter()
                    .any(|r| r.domains.is_empty() && r.servers.contains(s))
        });
    }
    if !servers.is_empty() {
        // The crate writes the file only where systemd-resolved does not run.
        let own = !runs && crate::order::gave(None, &servers, &[]);
        out.push(SystemResolvers {
            interface: String::new(),
            index: 0,
            servers,
            domains: Vec::new(),
            own,
        });
    }
    Ok(out)
}

/// Returns the servers of each link, from what `resolvectl dns`, `domain`
/// and `default-route` said: once for every name, where the link answers
/// for those no domain takes elsewhere, and once for its own domains.
fn links_servers(dns: &str, domain: &str, default_route: &str) -> io::Result<Vec<SystemResolvers>> {
    let domains = every_line(domain)?;
    let default_routes = every_line(default_route)?;
    let mut out = Vec::new();
    for (index, interface, items) in every_line(dns)? {
        let servers = items
            .iter()
            .map(|s| server(s).ok_or_else(|| unread("resolvectl's server", s)))
            .collect::<io::Result<Vec<IpAddr>>>()?;
        if servers.is_empty() {
            continue;
        }
        // `~.` routes every name; other domains, with or without `~`,
        // are names the link answers for.
        let listed = domains
            .iter()
            .find(|(i, _, _)| *i == index)
            .map_or(&[][..], |(_, _, d)| d);
        let named: Vec<String> = listed
            .iter()
            .filter(|d| *d != "~.")
            .map(|d| {
                domain_text(d.trim_start_matches('~'))
                    .ok_or_else(|| unread("resolvectl's domain", d))
            })
            .collect::<io::Result<_>>()?;
        let said = default_routes
            .iter()
            .find(|(i, _, _)| *i == index)
            .and_then(|(_, _, items)| items.first());
        let default = match said.map(String::as_str) {
            // The servers of no link are asked for every name.
            _ if index == 0 => true,
            Some("yes") => true,
            Some("no") => false,
            Some(other) => return Err(unread("resolvectl's default route", other)),
            // What it is where nobody set it: a link that came since.
            None => listed.is_empty() || !listed.iter().all(|d| d.starts_with('~')),
        };
        let every = default || listed.iter().any(|d| d == "~.");
        let resolvers = |domains: Vec<String>| SystemResolvers {
            interface: interface.clone(),
            index,
            servers: servers.clone(),
            own: crate::order::gave(Some(index), &servers, &domains),
            domains,
        };
        if every {
            out.push(resolvers(Vec::new()));
        }
        if !named.is_empty() {
            out.push(resolvers(named));
        }
    }
    Ok(out)
}

/// Returns the items `resolvectl dns` or `domain` lists for the link
/// `index`, on its line `Link <index> (<name>): <items>`.
fn listed(index: u32, said: &str) -> io::Result<Vec<String>> {
    let head = format!("Link {index} (");
    let line = said
        .lines()
        .find(|l| l.starts_with(&head))
        .ok_or_else(|| io::Error::other("resolvectl did not name the link asked about"))?;
    if line.len() > MAX_LINE {
        return Err(io::Error::other("resolvectl wrote a line past its bound"));
    }
    let (_, items) = line
        .split_once("):")
        .ok_or_else(|| io::Error::other("resolvectl wrote a line that cannot be read"))?;
    let items: Vec<String> = items.split_whitespace().map(str::to_string).collect();
    if items.len() > MAX_ITEMS {
        return Err(io::Error::other(
            "resolvectl listed more items than its bound",
        ));
    }
    Ok(items)
}

/// Reads a server as `resolvectl` lists it: an address, an IPv6 one with
/// its zone after `%` and in brackets where a port follows, then a port
/// after `:` and a name after `#`.
fn server(text: &str) -> Option<IpAddr> {
    let text = text.split('#').next()?;
    let address = if let Some(rest) = text.strip_prefix('[') {
        rest.split_once(']')?.0
    } else if text.matches(':').count() == 1 {
        text.split(':').next()?
    } else {
        text
    };
    address.split('%').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_claims_are_read_as_untrusted() {
        let claim = Claim {
            index: 5,
            name: "-eth0".to_string(),
            owner: "p12.34".to_string(),
            tag: 201,
            before: Before {
                servers: vec!["192.0.2.53".to_string()],
                domains: vec!["~.".to_string()],
                default_route: Some(true),
            },
            set: None,
            giving: None,
        };
        let line = claim.line();
        assert_eq!(line, "5 -eth0 p12.34 201 yes 1 192.0.2.53 ~.");
        // With what the process set, after `--`.
        let set = Claim {
            set: Some(Before {
                servers: vec!["10.7.0.53".to_string()],
                domains: Vec::new(),
                default_route: Some(false),
            }),
            ..claim.clone()
        };
        let both = set.line();
        assert_eq!(
            both,
            "5 -eth0 p12.34 201 yes 1 192.0.2.53 ~. -- no 1 10.7.0.53"
        );
        assert_eq!(Claim::parse(&both).as_ref(), Some(&set));
        // With what it was giving the link in its place.
        let giving = Claim {
            giving: Some(Before::of(
                &Resolvers::new(["10.7.0.54".parse().unwrap()]).with_domain("corp.example"),
            )),
            ..set
        };
        let both = giving.line();
        assert!(both.ends_with(" -- no 1 10.7.0.54 ~corp.example"), "{both}");
        assert_eq!(Claim::parse(&both), Some(giving));
        for bad in [
            "5 eth0 p1.2 4 - 0 --",
            "5 eth0 p1.2 4 - 0 -- x",
            "5 eth0 p1.2 4 - 0 -- - 0 --",
            "5 eth0 p1.2 4 - 0 -- - 0 -- - 0 -- - 0",
            "5 eth0 p1.2 4 -- - 0",
        ] {
            assert_eq!(Claim::parse(bad), None, "{bad}");
        }
        for n in 0..both.len() {
            let _ = Claim::parse(&both[..n]);
        }
        let text = format!(
            "{line}\nx eth0 p1.2 4 - 0\n6 eth1 q1.2 4 - 0\n7 eth2 p1.2 4\n8 eth2 p1.2 999 - 0\n9 0123456789abcdef p1.2 4 - 0\n10 eth3 p5.6 4 no 0\n"
        );
        let read = read_claims(&text);
        assert_eq!(read.len(), 2, "{read:?}");
        assert_eq!(read[0], claim);
        assert_eq!((read[1].index, read[1].tag), (10, 4));
        // What a claim is written with, it is read back with.
        for name in ["-x", "a.b", "0123456789abcde"] {
            assert!(name_ok(name));
            let c = Claim {
                name: name.to_string(),
                ..claim.clone()
            };
            assert_eq!(Claim::parse(&c.line()), Some(c));
        }
        for name in ["", "a b", "0123456789abcdef"] {
            assert!(!name_ok(name), "{name:?}");
        }
        for n in 0..text.len() {
            let _ = read_claims(&text[..n]);
        }
        assert_eq!(
            read_claims(&"1 a p1.2 4 - 0\n".repeat(10_000)).len(),
            MAX_HELD
        );
        let mut rng = crate::fuzz::Rng::new(0x75);
        for _ in 0..crate::fuzz::rounds() {
            let cut = crate::fuzz::mutate(&mut rng, text.as_bytes());
            let _ = read_claims(&String::from_utf8_lossy(&cut));
        }
    }

    #[test]
    fn every_links_line_is_read() {
        assert_eq!(
            any_line("Link 7 (nt0): 10.7.0.53 ~."),
            Some((
                7,
                "nt0".to_string(),
                vec!["10.7.0.53".to_string(), "~.".to_string()]
            ))
        );
        assert_eq!(
            any_line("Global: 1.1.1.1"),
            Some((0, String::new(), vec!["1.1.1.1".to_string()]))
        );
        for bad in ["", "Link x (a): b", "Link 7 a: b", "Link 7 (a b", "nothing"] {
            assert_eq!(any_line(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_server_that_cannot_be_read_is_told() {
        let dns = "Global:\nLink 7 (nt0): 10.7.0.53 fd00::53%7\nLink 8 (nt1):\n";
        let domain = "Global: lan\nLink 7 (nt0): ~corp.example _tcp.local\n";
        let domains = |domain: &str, route: &str| -> Vec<Vec<String>> {
            let all = links_servers(dns, domain, route).unwrap();
            for r in &all {
                assert_eq!((r.index, r.servers.len()), (7, 2));
            }
            all.into_iter().map(|r| r.domains).collect()
        };
        let (yes, no) = ("Link 7 (nt0): yes\n", "Link 7 (nt0): no\n");
        let own = vec!["corp.example".to_string(), "_tcp.local".to_string()];
        assert_eq!(domains(domain, no), std::slice::from_ref(&own));
        assert_eq!(domains("Link 7 (nt0): ~. lan\n", no).len(), 2);
        // A search domain leaves a default link its other names.
        assert_eq!(domains(domain, yes), [vec![], own]);
        assert_eq!(
            domains("Link 7 (nt0): lan\n", yes),
            [vec![], vec!["lan".to_string()]]
        );
        // A link that is no default and has no domain is asked nothing.
        assert_eq!(domains("Link 7 (nt0):\n", no), Vec::<Vec<String>>::new());
        // Where nothing is said, as systemd-resolved has it by itself.
        assert_eq!(domains("Link 7 (nt0): lan\n", "").len(), 2);
        assert_eq!(domains("Link 7 (nt0): ~lan\n", "").len(), 1);
        assert!(links_servers(dns, domain, "Link 7 (nt0): maybe\n").is_err());
        for bad in [
            "Link 7 (nt0): 10.7.0.53 what".to_string(),
            "Link 7 (nt0) 10.7.0.53".to_string(),
            format!("Link 7 (nt0): {}", "10.7.0.53 ".repeat(MAX_ITEMS + 1)),
            "Link 7 (nt0): 10.7.0.53\n".repeat(MAX_LINKS + 1),
        ] {
            assert!(links_servers(&bad, domain, no).is_err());
        }
        for n in 0..dns.len() {
            let _ = links_servers(&dns[..n], domain, yes);
            let _ = links_servers(dns, &domain[..n.min(domain.len())], yes);
            let _ = links_servers(dns, domain, &yes[..n.min(yes.len())]);
        }
    }

    #[test]
    fn each_way_of_local_names_goes_back_alone() {
        let before = LocalNames(["yes", "resolve"]);
        assert_eq!(before.over(&LocalNames::off()), before);
        // Another program turned one on since: it stays as that has it.
        assert_eq!(
            before.over(&LocalNames(["resolve", "no"])),
            LocalNames(["resolve", "resolve"])
        );
    }

    #[test]
    fn the_servers_of_a_file_are_those_the_system_takes() {
        let read = |t: &str| {
            conf_servers(t).map(|s| s.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        let some = |all: &[&str]| -> Vec<String> { all.iter().map(ToString::to_string).collect() };
        assert_eq!(
            read("# x\nnameserver 10.7.0.53 y\n nameserver\tfe80::1%eth0\noptions x\n").unwrap(),
            some(&["10.7.0.53", "fe80::1"])
        );
        // What the system passes over is no server of its.
        assert_eq!(
            read("nameserver\nnameserver what\nnameservers 10.0.0.1\nnameserver 999.999.999.999\nnameserver 1.2.3.4.5\nnameserver 4294967296\nnameserver 09.1\nnameserver 0x\n").unwrap(),
            some(&[])
        );
        // What it takes and the crate cannot read is told.
        for bad in [
            "10.1",
            "010.0.0.1",
            "0x0a000001",
            "0XA.1",
            "167772161",
            "10.0.256",
        ] {
            assert!(
                conf_servers(&format!("nameserver {bad}\n")).is_err(),
                "{bad}"
            );
        }
        assert!(conf_servers(&"nameserver 10.0.0.1\n".repeat(MAX_ITEMS + 1)).is_err());
    }

    #[test]
    fn what_resolvectl_lists_is_read() {
        let said = "Link 7 (nt0): 10.7.0.53 fd00::53%7 [fd00::54]:53#dns.example 10.7.0.55:853\n";
        let items = listed(7, said).unwrap();
        let servers: Vec<_> = items.iter().filter_map(|s| server(s)).collect();
        assert_eq!(
            servers,
            [
                "10.7.0.53".parse::<IpAddr>().unwrap(),
                "fd00::53".parse().unwrap(),
                "fd00::54".parse().unwrap(),
                "10.7.0.55".parse().unwrap(),
            ]
        );
        assert_eq!(
            listed(7, "Link 7 (nt0): ~. ~corp.example").unwrap(),
            ["~.", "~corp.example"]
        );
        assert_eq!(listed(7, "Link 7 (nt0):").unwrap(), Vec::<String>::new());
        for bad in [
            "",
            "Global: 1.1.1.1",
            "Link 7 no colon",
            "Link 8 (nt0): 10.7.0.53",
            "Link 77 (nt0): 10.7.0.53",
            &format!("Link 7 (x): {}", "a ".repeat(300)),
        ] {
            assert!(listed(7, bad).is_err(), "{bad:?}");
        }
        assert!(listed(7, &format!("Link 7 (x): {}", "a".repeat(MAX_LINE))).is_err());
        for bad in ["", "[", "[fd00::1", "x:y", "#", "%"] {
            assert!(server(bad).is_none(), "{bad:?}");
        }
        let every = Resolvers::new(["10.7.0.53".parse().unwrap()]);
        assert_eq!(routing(&every), ["~."]);
        assert_eq!(
            routing(&every.with_domain("corp.example")),
            ["~corp.example"]
        );
    }

    #[test]
    fn a_taking_back_leaves_what_another_set_since() {
        let b = |servers: &[&str], domains: &[&str], route: bool| Before {
            servers: servers.iter().map(ToString::to_string).collect(),
            domains: domains.iter().map(ToString::to_string).collect(),
            default_route: Some(route),
        };
        let before = b(&["192.0.2.1"], &["lan.example"], true);
        let set = b(&["10.7.0.53"], &["~corp.example"], false);
        // The link holds what the crate set: all of it goes back.
        assert_eq!(before.kept_over(&[&set], &set), before);
        // A network manager gave it other servers and domains since: they
        // stay, and only the setting it left goes back.
        let lease = b(&["192.0.2.9"], &["new.example"], false);
        assert_eq!(
            before.kept_over(&[&set], &lease),
            b(&["192.0.2.9"], &["new.example"], true)
        );
        // A putting back cut short after the domains and the default route
        // is finished by the next: the servers go back, and nothing else
        // is written again.
        let partly = b(&["10.7.0.53"], &["lan.example"], true);
        assert_eq!(before.kept_over(&[&set], &partly), before);
        // Domains in another order are the same domains.
        let set2 = b(&["10.7.0.53"], &["~a.example", "~b.example"], false);
        let now2 = b(&["10.7.0.53"], &["~b.example", "~a.example"], false);
        assert_eq!(before.kept_over(&[&set2], &now2), before);
        // A run killed as it gave the link another set left a part of each.
        let half = b(&["10.7.0.53"], &["~a.example", "~b.example"], false);
        assert_eq!(before.kept_over(&[&set, &set2], &half), before);
        // What the crate set is not known: everything stays.
        assert_eq!(before.kept_over(&[], &partly), partly);
    }

    #[test]
    fn what_a_link_held_is_kept_and_read_back() {
        let before = Before {
            servers: vec![
                "192.0.2.53".to_string(),
                "[fd00::54]:53#dns.example".to_string(),
            ],
            domains: vec!["~.".to_string(), "corp.example".to_string()],
            default_route: Some(true),
        };
        let text = before.words();
        assert_eq!(
            text,
            "yes 2 192.0.2.53 [fd00::54]:53#dns.example ~. corp.example"
        );
        let words: Vec<&str> = text.split(' ').collect();
        assert_eq!(Before::parse(&words), Some(before.clone()));
        // A link that held nothing.
        let nothing = Before::default();
        assert_eq!(nothing.words(), "- 0");
        assert_eq!(Before::parse(&["-", "0"]), Some(nothing));
        // What cannot be read names nothing: a count past the items, a
        // word `resolvectl` would read as an option, an empty word.
        for bad in [
            &[][..],
            &["yes"],
            &["maybe", "0"],
            &["yes", "x"],
            &["yes", "2", "192.0.2.53"],
            &["no", "1", "--help"],
            &["no", "0", ""],
            &["no", "0", "a\tb"],
        ] {
            assert_eq!(Before::parse(bad), None, "{bad:?}");
        }
        assert!(!item_ok(&"a".repeat(MAX_ITEM + 1)));
        let long = vec!["a"; 2 * MAX_ITEMS + 1];
        let mut words = vec!["-", "0"];
        words.extend(&long);
        assert_eq!(Before::parse(&words), None);
        // Cut and corrupted, a line never panics.
        for n in 0..text.len() {
            let cut: Vec<&str> = text[..n].split(' ').collect();
            let _ = Before::parse(&cut);
        }
        let mut rng = crate::fuzz::Rng::new(0x7265);
        for _ in 0..crate::fuzz::rounds() {
            let bytes = crate::fuzz::mutate(&mut rng, text.as_bytes());
            let mangled = String::from_utf8_lossy(&bytes);
            let words: Vec<&str> = mangled.split(' ').collect();
            let _ = Before::parse(&words);
        }
    }

    #[test]
    fn a_link_the_crate_set_nothing_on_is_left_alone() {
        // Taking back from a link that holds nothing of the crate's runs
        // no program and changes nothing, whether or not systemd-resolved
        // runs: the index is no interface's.
        set(u32::MAX, Some("none"), None, crate::iface::UNTAGGED).unwrap();
        set(u32::MAX, None, None, 201).unwrap();
        assert!(HELD.lock().unwrap().is_empty());
    }
}
