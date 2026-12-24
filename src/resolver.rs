//! Name servers of any interface, and those the system uses.
//!
//! [`set`] sends names where the program chooses, such as through an interface
//! it did not make, and [`list`] says where the system sends them. An interface
//! the crate made sets its own with [`crate::Config::with_resolvers`].
//!
//! - **The program chooses.** The crate sets the servers and domains the program
//!   describes, and reads them back.
//! - **Give a tag.** Settings on an interface the program did not make outlive
//!   it, and a run with the tag removes what a killed run left.
//! - **On Windows above all.** A killed run's resolvers, those of an interface
//!   the crate made included, stay even when the machine starts again, and
//!   without a tag nothing removes them.
//! - **On Android**, reading them fails with
//!   [`crate::ErrorKind::PermissionDenied`] until the app has given its tunnel to
//!   [`crate::setup`], since the crate reads through the app's `Context`.

use std::net::IpAddr;

use crate::config::{Resolvers, Tag};
#[cfg(test)]
use crate::error::TakenBack;
use crate::error::{Error, Result, taken_back, untaken};
use crate::iface::UNTAGGED;
use crate::sys;

/// Name servers the system asks, as [`list`] reads them.
///
/// # Examples
///
/// ```no_run
/// use nethertun::resolver;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// for s in resolver::list()? {
///     let names = if s.domains.is_empty() { "every name".to_string() } else { s.domains.join(", ") };
///     println!("{:?} through {} for {names}", s.servers, s.interface);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SystemResolvers {
    /// The interface the system asks them through. Empty only where no route
    /// reaches the first server.
    ///
    /// - **Where the system ties them to one**, that one: a link's in
    ///   systemd-resolved, an adapter's on Windows, a network's on Android.
    /// - **Where it ties them to none**, the interface its routes reach the first
    ///   server through: on iOS, in `/etc/resolv.conf`, for systemd-resolved's
    ///   own, and for the rules of macOS and Windows.
    pub interface: String,
    /// The interface's index, or 0 where no route reaches the first server.
    pub index: u32,
    /// The servers, in the order the system asks them.
    pub servers: Vec<IpAddr>,
    /// The domains they answer for; none means every name.
    pub domains: Vec<String>,
    /// Whether this process set them, through [`set`] or the description of
    /// an interface: a program that looks for the system's own servers passes
    /// over its own. Another process's are the system's to this one, even with
    /// the same tag. macOS, iOS and Linux's `/etc/resolv.conf` do not say
    /// whose a server is: there, those with the same servers and domains as
    /// the program's count as its own.
    pub own: bool,
}

/// A packet tunnel provider accepts a change only through its settings.
#[cfg(target_os = "macos")]
fn desktop(interface: u32) -> Result<()> {
    if crate::state::lock().packet_tunnel(interface) {
        return Err(refused(&crate::order::Refusal::Provider, &|| {
            format!("changing the resolvers of interface {interface}")
        }));
    }
    Ok(())
}

/// Sets the name servers the system asks through interface `interface`,
/// tagged `tag`, in place of those the crate set there before.
///
/// - **On macOS**, change a packet tunnel's resolvers in its description. This
///   call refuses the tunnel, and a second set for the same names.
/// - **On Windows**, an answer the system had kept from the servers before may
///   still come for a moment.
///
/// # Errors
///
/// Fails where the system refuses them or does not hold them afterwards,
/// leaving the resolvers as they were, and with:
///
/// - [`crate::ErrorKind::InvalidInput`] where the resolvers are not valid;
/// - [`crate::ErrorKind::Gone`] where there is no such interface;
/// - [`crate::ErrorKind::Refused`] where another interface of the program's
///   holds a set of the same preference for the same names, or one that shares
///   some of the domains, where another program changed the resolvers there, and
///   on macOS where another set holds the same names beside a packet tunnel's;
/// - [`crate::ErrorKind::Unsupported`] where
///   [`crate::Capability::ChangeResolvers`], or for domains
///   [`crate::Capability::ChangeDomainResolvers`], is not supported.
///
/// # Examples
///
/// Resolvers for one domain on the uplink:
///
/// ```no_run
/// use nethertun::{Resolvers, Tag, resolver, route};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let uplink = route::defaults()?.into_iter().next().ok_or("no default route")?;
/// let names = Resolvers::new(["192.0.2.53".parse()?]).with_domain("server.example");
/// resolver::set(uplink.index, &names, Some(Tag::new(201)?))?;
/// # Ok(())
/// # }
/// ```
pub fn set(interface: u32, resolvers: &Resolvers, tag: Option<Tag>) -> Result<()> {
    resolvers.check()?;
    let (capability, what) = if resolvers.domains().is_empty() {
        (
            crate::Capability::ChangeResolvers,
            "changing the resolvers of any interface",
        )
    } else {
        (
            crate::Capability::ChangeDomainResolvers,
            "changing the resolvers of any interface for some domains alone",
        )
    };
    crate::needs(capability, what)?;
    #[cfg(target_os = "macos")]
    desktop(interface)?;
    let _pass = crate::iface::clean(tag)?;
    crate::route::present(interface)?;
    let what = || format!("setting the resolvers of interface {interface}");
    rival(interface, resolvers, &what)?;
    let tag = tag.map_or(UNTAGGED, Tag::get);
    let _serial = serial();
    commit(interface, Some(resolvers), tag, &mut sys::set_resolvers_of).map_err(|e| e.error(&what))
}

/// Why [`commit`] failed.
#[derive(Debug)]
pub(crate) enum Committed {
    /// The order took no set: another interface has a rival set, which
    /// took it before the check [`rival`] made beforehand, or the program
    /// keeps as many sets as it may.
    Refused(crate::order::Refusal),
    /// The system refused a part, and where it refused to take the change
    /// back too, how.
    System(std::io::Error, Option<std::io::Error>),
}

impl Committed {
    /// Returns the crate's error of a commit that failed doing `what`.
    pub(crate) fn error(self, what: &dyn Fn() -> String) -> Error {
        match self {
            Committed::Refused(r) => refused(&r, what),
            Committed::System(e, None) => Error::system(what(), e),
            Committed::System(e, Some(undo)) => Error::system(what(), e)
                .and_not_undone(&Error::system("putting the resolvers back", undo)),
        }
    }
}

/// One turn in the order, with the old set for undoing the change.
pub(crate) struct Change {
    pub(crate) before: (Option<Resolvers>, u8),
    pub(crate) given: crate::order::Given,
}

/// Claims the change while holding [`serial`]. A change to a description
/// (with its previous tag) or to several links can fail after setting
/// the resolvers. Check that the old set can go back before starting.
pub(crate) fn claim(
    interface: u32,
    resolvers: Option<&Resolvers>,
    tag: u8,
    description_tag: Option<u8>,
) -> std::result::Result<Change, Committed> {
    let before = crate::order::of(interface)
        .map_or((None, description_tag.unwrap_or(tag)), |(r, t)| {
            (Some(r), t)
        });
    // Before anything changes: the parts of a change, and what a failed one
    // puts back, are then given whatever the policy.
    #[cfg(windows)]
    if resolvers.is_some() {
        sys::check_resolver_policy().map_err(|e| Committed::System(e, None))?;
    }
    let given = crate::order::claim(interface, resolvers, tag).map_err(Committed::Refused)?;
    #[cfg(target_os = "linux")]
    if (description_tag.is_some() || !given.others.is_empty())
        && let Err(e) = sys::check_resolver_move(interface, &given)
    {
        crate::order::set(interface, before.0.as_ref(), before.1);
        return Err(Committed::System(e, None));
    }
    Ok(Change { before, given })
}

/// The system's side of the resolvers: sets those of an interface, with a
/// tag, or with `None` takes them back.
type System<'a> = dyn FnMut(u32, Option<&Resolvers>, u8) -> std::io::Result<()> + 'a;

/// Takes `resolvers`, or with `None` none, as the set of interface
/// `interface` with `tag`, and gives `system` what changes: the interface's
/// own, and those of the others the change puts first or takes from first.
/// Where the system refuses a part, the crate's order and every part go
/// back as they were, as far as the system allows, so that a call that
/// failed can be made again.
///
/// A set that another interface's rival set takes the place of changes
/// nothing, and fails with [`Committed::Refused`].
fn commit(
    interface: u32,
    resolvers: Option<&Resolvers>,
    tag: u8,
    system: &mut System<'_>,
) -> std::result::Result<(), Committed> {
    let Change { before, given } = claim(interface, resolvers, tag, None)?;
    let (result, own_ran) = match system(interface, given.own.as_ref(), tag) {
        Err(e) => (Err(e), false),
        Ok(()) => (give_to(&given.others, system), true),
    };
    if let Err(e) = result {
        let (r, t) = before;
        let back = crate::order::set(interface, r.as_ref(), t);
        // The interface's own part failed and the system's side took it
        // back itself: nothing else ran, and nothing is put back, which
        // would write the old resolvers over what another program wrote
        // since.
        if !own_ran && taken_back(&e) {
            return Err(Committed::System(untaken(e), None));
        }
        // Otherwise each part is put back, whichever fails: the parts that
        // ran, such as the interface's own before another's failed, and
        // those that did not, which a write back leaves as they are. A part
        // the system's side refuses to put back, as it holds another
        // program's since, keeps that program's.
        // Each part is judged alone: one taken back never hides another
        // that failed.
        let own = kept_back(system(interface, back.own.as_ref(), t));
        let others = kept_back(give_to(&back.others, system));
        let undo = own.and(others).err();
        return Err(Committed::System(untaken(e), undo));
    }
    Ok(())
}

/// Returns `result`, a part of a change put back, with a failure where the
/// system's side took the part back itself, as it holds another program's
/// since, taken as none: what it holds stays that program's.
pub(crate) fn kept_back(result: std::io::Result<()>) -> std::io::Result<()> {
    match result {
        Err(e) if taken_back(&e) => Ok(()),
        other => other,
    }
}

/// Returns the lock that has one change of the resolvers at a time take
/// the program's order and give the system what it says, so that two
/// changes for the same names never cross.
pub(crate) fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Takes out the set of resolvers of interface `index`, an interface that
/// has gone, and gives the system the next set for its names in its place,
/// as the interface's own drop does for one the crate made.
///
/// What the system keeps of the interface beyond it, such as a rule of
/// Windows' policy table or a line of `/etc/resolv.conf`, is taken back
/// where the system's side can; the rest went with the interface. Where
/// the system refuses the next set, the crate's order and every part go
/// back as a failed [`remove`] leaves them, and the set stays kept: a later
/// [`remove`] of it takes it out again, with the next set for its names.
pub(crate) fn retire(index: u32) {
    let _serial = serial();
    if let Some((_, tag)) = crate::order::of(index) {
        let mut system = |i: u32, r: Option<&Resolvers>, t: u8| {
            if i != index {
                return sys::set_resolvers_of(i, r, t);
            }
            // The interface has gone, and is given nothing again.
            if r.is_none() {
                let _ = sys::set_resolvers_of(i, None, t);
            }
            Ok(())
        };
        let _ = commit(index, None, tag, &mut system);
    }
}

/// Gives the system the sets of other interfaces that a change put first
/// for their names, or took from first: each `(interface, tag, set)`. Each
/// is given whichever fails, and the first failure is returned.
pub(crate) fn give(others: &[(u32, u8, Option<Resolvers>)]) -> std::io::Result<()> {
    give_to(others, &mut sys::set_resolvers_of)
}

/// Gives `system` the sets of `others`, as [`give`] does.
fn give_to(
    others: &[(u32, u8, Option<Resolvers>)],
    system: &mut System<'_>,
) -> std::io::Result<()> {
    let mut failed: Option<std::io::Error> = None;
    for (index, tag, r) in others {
        if let Err(e) = system(*index, r.as_ref(), *tag) {
            // A part the system's side refused is the one said before one
            // it took back itself, which left what it held as it was.
            if failed
                .as_ref()
                .is_none_or(|f| taken_back(f) && !taken_back(&e))
            {
                failed = Some(e);
            }
        }
    }
    failed.map_or(Ok(()), Err)
}

/// Fails with [`crate::ErrorKind::Refused`] where the program gives another
/// set of `resolvers`' preference for the same names through another
/// interface: it gives one of each, so that which the system asks is the
/// same on every system; and where it gives a set for other names that
/// shares a domain with them, which would have the system ask two sets for
/// that domain.
pub(crate) fn rival(
    interface: u32,
    resolvers: &Resolvers,
    what: &dyn Fn() -> String,
) -> Result<()> {
    #[cfg(target_os = "android")]
    one_tunnel(interface)?;
    match crate::order::rival(interface, resolvers) {
        Some(refusal) => Err(refused(&refusal, what)),
        None => Ok(()),
    }
}

/// Android cannot promote a waiting set of resolvers from one VPN to
/// another. Check before establishing or changing the VPN, and again
/// while holding the turn for its resolvers.
#[cfg(target_os = "android")]
pub(crate) fn one_tunnel(index: u32) -> Result<()> {
    if crate::state::lock()
        .resolvers
        .iter()
        .any(|s| s.index != index)
    {
        return Err(Error::new(
            crate::ErrorKind::Refused,
            "another tunnel holds resolvers",
        ));
    }
    Ok(())
}

/// Returns the error of a set of resolvers the order refused.
pub(crate) fn refused(refusal: &crate::order::Refusal, what: &dyn Fn() -> String) -> Error {
    let why = match refusal {
        crate::order::Refusal::Rival(other) => format!(
            "the program gives resolvers of that preference for the same names through interface {other}; it gives one set of each"
        ),
        crate::order::Refusal::Overlap(other) => format!(
            "the program gives resolvers for other names that share a domain with these through interface {other}; a domain is in one set of names alone"
        ),
        #[cfg(target_os = "macos")]
        crate::order::Refusal::Provider => "a packet tunnel's resolvers belong to its description and cannot share their names with another set".to_string(),
        crate::order::Refusal::Full => format!(
            "the program gives {} sets of resolvers already",
            crate::MAX_ENTRIES
        ),
    };
    Error::new(crate::ErrorKind::Refused, format!("{}: {why}", what()))
}

/// Removes the name servers [`set`] set through interface `interface`, with the
/// same tag.
///
/// None set is no failure, and neither is a set made with another tag,
/// which stays. On macOS this call refuses a packet tunnel. Remove its
/// resolvers from its description.
///
/// # Errors
///
/// Fails where the system refuses, leaving the resolvers as they were so
/// that the call can be made again, and with
/// [`crate::ErrorKind::Unsupported`] where
/// [`crate::Capability::ChangeResolvers`] is not supported.
///
/// # Examples
///
/// ```no_run
/// use nethertun::{Resolvers, Tag, resolver, route};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let tag = Some(Tag::new(201)?);
/// let uplink = route::defaults()?.into_iter().next().ok_or("no default route")?;
/// resolver::set(uplink.index, &Resolvers::new(["192.0.2.53".parse()?]), tag)?;
/// resolver::remove(uplink.index, tag)?;
/// # Ok(())
/// # }
/// ```
pub fn remove(interface: u32, tag: Option<Tag>) -> Result<()> {
    crate::needs(
        crate::Capability::ChangeResolvers,
        "changing the resolvers of any interface",
    )?;
    #[cfg(target_os = "macos")]
    desktop(interface)?;
    // A second process with the tag would take back what the one that
    // holds it set.
    let _pass = crate::iface::clean(tag)?;
    let tag = tag.map_or(UNTAGGED, Tag::get);
    let what = || format!("removing the resolvers of interface {interface}");
    let _serial = serial();
    // A set made with another tag is that one's to take back.
    if crate::order::of(interface).is_some_and(|(_, t)| t != tag) {
        return Ok(());
    }
    commit(interface, None, tag, &mut sys::set_resolvers_of).map_err(|e| e.error(&what))
}

/// Returns the name servers the system asks, each set with the interface
/// it asks them through, the same on every system.
///
/// | System | Where they are read |
/// |--------|---------------------|
/// | Linux | systemd-resolved's links, and `/etc/resolv.conf` |
/// | macOS | The resolver configuration, without that scoped to an interface |
/// | Windows | Each adapter's servers, and the rules of the Name Resolution Policy Table: Group Policy's where it has the table |
/// | Android | Each network's servers |
/// | iOS, tvOS, visionOS | The system's servers |
///
/// - **On Linux with systemd-resolved**, the file's servers are those no link
///   is asked for every name, and never systemd-resolved's own addresses. Each
///   has the interface the system's routes lead to it through, or 0.
/// - **A link can be there twice**: once with the servers it is asked for every
///   name, and once for the domains it has beside.
///
/// # Errors
///
/// Fails where the system does not say, or names a server that cannot be read,
/// so that no server of these is missing from the list in silence. So does a
/// source past its [bounds](mod@crate::reference#resolvers-of-other-interfaces),
/// and a Windows table that other programs keep changing meanwhile.
///
/// # Examples
///
/// The servers the system asks for every name, without the program's own:
///
/// ```no_run
/// use nethertun::resolver;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let every: Vec<_> = resolver::list()?
///     .into_iter()
///     .filter(|s| s.domains.is_empty() && !s.own)
///     .flat_map(|s| s.servers)
///     .collect();
/// println!("{every:?}");
/// # Ok(())
/// # }
/// ```
pub fn list() -> Result<Vec<SystemResolvers>> {
    let what = "reading the system's resolvers";
    let mut all = sys::system_resolvers().map_err(|e| Error::system(what, e))?;
    if all.iter().any(|r| r.index == 0) {
        let routes = crate::route::list()?;
        let interfaces = sys::system_interfaces().map_err(|e| Error::system(what, e))?;
        for r in all.iter_mut().filter(|r| r.index == 0) {
            if let Some(first) = r.servers.first()
                && let Some((index, name)) = through(*first, &routes, &interfaces)
            {
                r.index = index;
                r.interface = name;
            }
        }
    }
    Ok(all)
}

/// The error of a part of what the system says of its resolvers that cannot
/// be read: `what` names the part and `text` is what it holds. A server left
/// out in silence would pass for none.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    expect(dead_code, reason = "no system of these gives servers as text")
)]
pub(crate) fn unread(what: &str, text: &str) -> std::io::Error {
    let shown: String = text.chars().take(64).collect();
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("{what} {shown:?} cannot be read"),
    )
}

/// Returns a domain the system names as [`list`] gives it, or `None` where
/// it is no short word.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    expect(dead_code, reason = "no system of these names domains")
)]
pub(crate) fn domain_text(domain: &str) -> Option<String> {
    let d = domain.trim().trim_matches('.');
    ((1..=255).contains(&d.len()) && !d.contains(|c: char| c.is_whitespace() || c.is_control()))
        .then(|| d.to_ascii_lowercase())
}

/// Returns the interface the system's routes reach `server` through: that
/// of the most specific route to it of the main table, unscoped, the first
/// in the order the system takes routes of one length. Where the system
/// keeps that order for every process's routes, it is the metric, then
/// the preference the system tells, then the order the system lists them
/// in; elsewhere, the crate's order of preferences, then the metric. The
/// loopback for a loopback address, whose routes are the system's own.
fn through(
    server: IpAddr,
    routes: &[crate::route::SystemRoute],
    interfaces: &[crate::system::SystemInterface],
) -> Option<(u32, String)> {
    if server.is_loopback() {
        return interfaces
            .iter()
            .find(|i| i.kind == crate::system::InterfaceKind::Loopback)
            .map(|i| (i.index, i.name.clone()));
    }
    routes
        .iter()
        .filter(|r| {
            !r.route.is_scoped()
                && r.route.table().is_none_or(|t| t == 254)
                && r.route.destination().contains(server)
        })
        .min_by_key(|r| {
            let metric = r.metric.unwrap_or(0);
            // This process knows the preferences of its own routes alone; a
            // system that orders every process's routes says more, and what
            // it tells alone breaks a tie, so that a route of this process
            // is not put before another's the system takes first.
            let order = if sys::ORDERS_DEFAULTS {
                let told = crate::prefer::rank(r.route.preference(), r.route.is_told_plain());
                (metric, u32::from(told))
            } else {
                (u32::from(crate::prefer::rank_of(r.index, &r.route)), metric)
            };
            (std::cmp::Reverse(r.route.destination().prefix_len()), order)
        })
        .map(|r| (r.index, r.interface.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Route;
    use crate::route::SystemRoute;
    use crate::system::{InterfaceKind, SystemInterface};

    fn route(dst: &str, index: u32, metric: u32) -> SystemRoute {
        SystemRoute {
            interface: format!("if{index}"),
            index,
            route: Route::new(dst.parse().unwrap()),
            metric: Some(metric),
        }
    }

    #[test]
    fn servers_are_tied_to_the_interface_their_route_takes() {
        let lo = SystemInterface {
            name: "lo".to_string(),
            index: 1,
            mtu: 65_536,
            up: true,
            kind: InterfaceKind::Loopback,
            mac: None,
        };
        let routes = [
            route("0.0.0.0/0", 2, 100),
            route("0.0.0.0/0", 5, 50),
            route("10.7.0.0/16", 3, 0),
            route("10.7.1.0/24", 4, 0),
        ];
        let at = |a: &str| through(a.parse().unwrap(), &routes, std::slice::from_ref(&lo));
        assert_eq!(at("10.7.1.53"), Some((4, "if4".to_string())));
        assert_eq!(at("10.7.9.53"), Some((3, "if3".to_string())));
        assert_eq!(at("192.0.2.53"), Some((5, "if5".to_string())));
        assert_eq!(at("127.0.0.53"), Some((1, "lo".to_string())));
        assert_eq!(through("fd00::53".parse().unwrap(), &routes, &[]), None);
    }

    #[test]
    fn a_server_takes_the_route_the_system_compares_first() {
        let _state = crate::state::serial();
        // This process's plain default at 1 through interface 70_401, and
        // another program's preferred one at 0 through 70_402, of which
        // this process knows nothing.
        let routes = [route("0.0.0.0/0", 70_401, 1), route("0.0.0.0/0", 70_402, 0)];
        crate::prefer::record(70_401, &routes[0].route, 0);
        let at = through("192.0.2.53".parse().unwrap(), &routes, &[]).map(|(i, _)| i);
        crate::prefer::forget(70_401, &routes[0].route);
        let want = if sys::ORDERS_DEFAULTS { 70_402 } else { 70_401 };
        assert_eq!(at, Some(want));
    }

    #[test]
    fn a_tie_goes_to_the_route_the_system_lists_first() {
        let _state = crate::state::serial();
        // Two programs' defaults without a preference, at one metric:
        // another's first, as the system lists them, then this process's.
        let mut routes = [route("0.0.0.0/0", 70_403, 0), route("0.0.0.0/0", 70_404, 0)];
        for r in &mut routes {
            r.route = r.route.told_plain();
        }
        crate::prefer::record(70_404, &routes[1].route, 0);
        let at = through("192.0.2.53".parse().unwrap(), &routes, &[]).map(|(i, _)| i);
        crate::prefer::forget(70_404, &routes[1].route);
        let want = if sys::ORDERS_DEFAULTS { 70_403 } else { 70_404 };
        assert_eq!(at, Some(want));
    }

    #[test]
    fn a_promotion_the_system_refuses_leaves_all_as_it_was() {
        use std::cell::{Cell, RefCell};
        let _state = crate::state::serial();
        let r = |n: u8| Resolvers::new([IpAddr::from([10, 0, 0, n])]);
        // What the system holds, by interface, and the interface it refuses.
        let held: RefCell<Vec<(u32, Option<Resolvers>)>> = RefCell::new(Vec::new());
        let refuse: Cell<Option<u32>> = Cell::new(None);
        let mut system = |index: u32, r: Option<&Resolvers>, _tag: u8| {
            if refuse.get() == Some(index) {
                return Err(std::io::Error::other("refused, as the test asked"));
            }
            let mut held = held.borrow_mut();
            held.retain(|(i, _)| *i != index);
            held.push((index, r.cloned()));
            Ok(())
        };
        let holds = |index: u32, r: Option<Resolvers>| held.borrow().contains(&(index, r));
        commit(71, Some(&r(1).preferred()), 5, &mut system).unwrap();
        commit(72, Some(&r(2)), 6, &mut system).unwrap();
        // The second waits behind the first, preferred.
        assert!(holds(71, Some(r(1).preferred())));
        assert!(holds(72, None));
        // Taking the first away puts the second in its place; where the
        // system refuses the second, the first comes back.
        refuse.set(Some(72));
        // The system refuses the second while the first is put back too,
        // and the error says so.
        let e = commit(71, None, 5, &mut system)
            .unwrap_err()
            .error(&|| "x".to_string());
        assert!(e.to_string().contains("putting the resolvers back"), "{e}");
        assert_eq!(crate::order::of(71).map(|o| o.0), Some(r(1).preferred()));
        assert!(holds(71, Some(r(1).preferred())));
        // Made again once the system takes it, the change is complete.
        refuse.set(None);
        commit(71, None, 5, &mut system).unwrap();
        assert!(holds(71, None));
        assert!(holds(72, Some(r(2))));
        commit(72, None, 6, &mut system).unwrap();
        assert!(crate::order::of(72).is_none());
    }

    #[test]
    fn a_change_the_system_took_back_itself_is_not_given_again() {
        use std::cell::RefCell;
        let _state = crate::state::serial();
        let r = |n: u8| Resolvers::new([IpAddr::from([10, 0, 1, n])]);
        let calls: RefCell<Vec<(u32, Option<Resolvers>)>> = RefCell::new(Vec::new());
        let mut system = |index: u32, set: Option<&Resolvers>, _tag: u8| {
            calls.borrow_mut().push((index, set.cloned()));
            if set == Some(&r(2)) {
                let e = std::io::Error::other("another program wrote the file");
                return Err(std::io::Error::new(e.kind(), TakenBack(e)));
            }
            Ok(())
        };
        commit(73, Some(&r(1)), 5, &mut system).unwrap();
        calls.borrow_mut().clear();
        match commit(73, Some(&r(2)), 5, &mut system) {
            Err(Committed::System(e, None)) => {
                assert!(!taken_back(&e));
                assert_eq!(e.to_string(), "another program wrote the file");
            }
            other => panic!("{other:?}"),
        }
        // The order goes back, and the system is not given the first set
        // again over what it holds now.
        assert_eq!(crate::order::of(73).map(|o| o.0), Some(r(1)));
        assert_eq!(*calls.borrow(), [(73, Some(r(2)))]);
        commit(73, None, 5, &mut system).unwrap();
        // Where the part taken back is another interface's, the
        // interface's own part ran before it, and is put back: a preferred
        // set takes the place of 74's, whose removal the system takes back,
        // and 75 loses its set again while 74 is given its own, which a
        // system's side that holds another program's since refuses.
        let mut system = |index: u32, set: Option<&Resolvers>, _tag: u8| {
            calls.borrow_mut().push((index, set.cloned()));
            if index == 74 && set.is_none() {
                let e = std::io::Error::other("another program wrote the file");
                return Err(std::io::Error::new(e.kind(), TakenBack(e)));
            }
            Ok(())
        };
        commit(74, Some(&r(3)), 6, &mut system).unwrap();
        calls.borrow_mut().clear();
        match commit(75, Some(&r(3).preferred()), 7, &mut system) {
            Err(Committed::System(e, None)) => assert!(!taken_back(&e)),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            *calls.borrow(),
            [
                (75, Some(r(3).preferred())),
                (74, None),
                (75, None),
                (74, Some(r(3)))
            ]
        );
        assert!(crate::order::of(75).is_none());
        crate::order::set(74, None, 6);
    }

    #[test]
    fn a_part_taken_back_hides_no_other_that_failed() {
        use std::cell::Cell;
        let _state = crate::state::serial();
        let r = |n: u8| Resolvers::new([IpAddr::from([10, 0, 3, n])]);
        let failing = Cell::new(false);
        let mut system = |index: u32, set: Option<&Resolvers>, _tag: u8| {
            if !failing.get() {
                return Ok(());
            }
            // The second's promotion and every put-back of it fail; the
            // first's put-back finds another program's set and is taken
            // back.
            if index == 79 {
                return Err(std::io::Error::other("refused, as the test asked"));
            }
            if set.is_some() {
                let e = std::io::Error::other("another program wrote the file");
                return Err(std::io::Error::new(e.kind(), TakenBack(e)));
            }
            Ok(())
        };
        commit(78, Some(&r(1).preferred()), 5, &mut system).unwrap();
        commit(79, Some(&r(2)), 6, &mut system).unwrap();
        failing.set(true);
        match commit(78, None, 5, &mut system) {
            Err(Committed::System(_, Some(undo))) => {
                assert_eq!(undo.to_string(), "refused, as the test asked");
            }
            other => panic!("{other:?}"),
        }
        failing.set(false);
        commit(78, None, 5, &mut system).unwrap();
        commit(79, None, 6, &mut system).unwrap();
    }

    #[test]
    fn a_promotion_taken_back_puts_back_the_removal_before_it() {
        use std::cell::RefCell;
        let _state = crate::state::serial();
        let r = |n: u8| Resolvers::new([IpAddr::from([10, 0, 2, n])]);
        // One file, as `/etc/resolv.conf` without systemd-resolved: the
        // servers of the last interface given a set, or the system's.
        let file: RefCell<Vec<(u32, Resolvers)>> = RefCell::new(Vec::new());
        let fail_once = std::cell::Cell::new(None::<u32>);
        let mut system = |index: u32, set: Option<&Resolvers>, _tag: u8| {
            if fail_once.get() == Some(index) && set.is_some() {
                fail_once.set(None);
                // The write failed, and the backend put the file back as
                // this step found it.
                let e = std::io::Error::other("a write failed");
                return Err(std::io::Error::new(e.kind(), TakenBack(e)));
            }
            let mut f = file.borrow_mut();
            f.retain(|(i, _)| *i != index);
            if let Some(s) = set {
                f.push((index, s.clone()));
            }
            Ok(())
        };
        commit(76, Some(&r(1).preferred()), 5, &mut system).unwrap();
        commit(77, Some(&r(2)), 6, &mut system).unwrap();
        assert_eq!(*file.borrow(), [(76, r(1).preferred())]);
        // Removing 76 succeeds; promoting 77 fails and is taken back: the
        // removal is put back too, so the system and the order agree.
        fail_once.set(Some(77));
        let e = commit(76, None, 5, &mut system)
            .unwrap_err()
            .error(&|| "x".to_string());
        assert!(!e.to_string().contains("undoing"), "{e}");
        assert_eq!(crate::order::of(76).map(|o| o.0), Some(r(1).preferred()));
        assert_eq!(*file.borrow(), [(76, r(1).preferred())]);
        commit(76, None, 5, &mut system).unwrap();
        assert_eq!(*file.borrow(), [(77, r(2))]);
        commit(77, None, 6, &mut system).unwrap();
        assert!(file.borrow().is_empty());
    }
}
