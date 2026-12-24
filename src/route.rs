//! Routes through any interface, the system's routes, and watching for changes.
//!
//! A program uses these to route traffic through an interface it did not make,
//! such as the uplink: the interface the machine's traffic leaves by where no
//! more specific route takes it. Interfaces, addresses and forwarding are in
//! [`crate::system`].
//!
//! - **The program chooses.** The crate adds the routes the program describes,
//!   marked with the program's tag, and checks that the system holds them.
//! - **On Android**, reading and watching the routes fail with
//!   [`ErrorKind::PermissionDenied`] until the app has given its tunnel to
//!   [`crate::setup`], since the crate reads through the app's `Context`.

use std::net::IpAddr;
use std::time::Duration;

use crate::config::{Route, Tag};
use crate::error::{Error, ErrorKind, Result};
use crate::iface::UNTAGGED;
use crate::sys;

/// Fails with [`ErrorKind::Unsupported`] for a route in a table of its own
/// where the system has no tables, before the crate records anything of
/// it: a route recorded and then refused would be one the crate settles.
pub(crate) fn tables(route: &Route) -> Result<()> {
    if route.table().is_some() && !crate::supported(crate::Capability::UseRoutingRules) {
        return Err(Error::new(
            ErrorKind::Unsupported,
            format!(
                "the route {route}: a table of its own is not supported on {}",
                std::env::consts::OS
            ),
        ));
    }
    Ok(())
}

/// A route the system holds, through one interface.
///
/// # Examples
///
/// ```no_run
/// use nethertun::route;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// for r in route::list()? {
///     let metric = r.metric.map_or("-".to_string(), |m| m.to_string());
///     println!("{:?} on {} (metric {metric})", r.route.destination(), r.interface);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SystemRoute {
    /// The name of the interface it leaves by.
    pub interface: String,
    /// The index of that interface.
    pub index: u32,
    /// The route, with every part the system keeps of it: its gateway, its
    /// table on Linux, its MTU, and the preference the crate set for it.
    pub route: Route,
    /// The metric the system compares the route by, where it keeps one: on
    /// Linux the route's, and on Windows the route's and its interface's
    /// together. macOS keeps none, and Android shows none.
    pub metric: Option<u32>,
}

/// Returns every route the system holds, of both versions and, on Linux, of
/// every table but that of the system's own addresses: one for each interface a
/// route leaves by.
///
/// Routes the system makes for its neighbours on a link are left out. On
/// Android, which shows an app the routes of each network and nothing of the
/// kernel's tables, they are the networks' routes.
///
/// # Errors
///
/// Fails where the routes cannot be read.
///
/// # Examples
///
/// The routes through one interface:
///
/// ```no_run
/// use nethertun::{Config, Tun, route};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let tun = Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?))?;
/// let through: Vec<_> = route::list()?
///     .into_iter()
///     .filter(|r| r.index == tun.index())
///     .map(|r| r.route)
///     .collect();
/// println!("{} holds {through:?}", tun.name());
/// # Ok(())
/// # }
/// ```
pub fn list() -> Result<Vec<SystemRoute>> {
    let routes = sys::system_routes().map_err(|e| Error::system("reading the routes", e))?;
    limited(routes).map_err(|e| Error::system("reading the routes", e))
}

/// Returns `routes` as they limit packets: each with an MTU only where it
/// is smaller than its interface's, and with the MTUs the crate holds to
/// itself, where the system keeps none.
fn limited(routes: Vec<SystemRoute>) -> std::io::Result<Vec<SystemRoute>> {
    let mtus: Vec<(u32, u32)> = sys::system_interfaces()?
        .iter()
        .map(|i| (i.index, i.mtu))
        .collect();
    Ok(routes
        .into_iter()
        .map(|mut r| {
            r.metric = r.route.held_metric();
            r.route = crate::prefer::held(r.index, crate::clamp::held(r.index, r.route));
            if let Some((_, mtu)) = mtus.iter().find(|(i, _)| *i == r.index) {
                r.route = r.route.limited(*mtu);
            }
            r
        })
        .collect())
}

/// Fails with [`ErrorKind::Gone`] where the system has no interface
/// `index`, the same on every system, before it is asked anything else.
pub(crate) fn present(index: u32) -> Result<()> {
    let all = sys::system_interfaces().map_err(|e| Error::system("reading the interfaces", e))?;
    // What the crate keeps under the index of an interface that went is
    // not taken for the next interface the system gives the index.
    let named: Vec<(u32, &str)> = all.iter().map(|i| (i.index, i.name.as_str())).collect();
    for gone in crate::state::looked(&named, index) {
        crate::resolver::retire(gone);
    }
    if all.iter().any(|i| i.index == index) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::Gone,
            format!("there is no interface {index}"),
        ))
    }
}

/// Fails with [`ErrorKind::Refused`] where the program holds another route
/// to `route`'s destination of its preference and scope: of the program's
/// routes to one destination, one of each preference, so that which the
/// system takes is the same on every system.
pub(crate) fn rival(interface: u32, route: &Route, what: &dyn Fn() -> String) -> Result<()> {
    match crate::prefer::rival(interface, route) {
        Some(other) => Err(refused(route, &crate::prefer::Refusal::Rival(other), what)),
        None => Ok(()),
    }
}

/// Returns the error of `route`, which the crate refused to keep as
/// `refusal` says, while doing `what`.
pub(crate) fn refused(
    route: &Route,
    refusal: &crate::prefer::Refusal,
    what: &dyn Fn() -> String,
) -> Error {
    match refusal {
        crate::prefer::Refusal::Rival(other) => Error::new(
            ErrorKind::Refused,
            format!(
                "{}: the program holds a route of that preference to {} through interface {other}; of its routes to one destination, it holds one of each preference",
                what(),
                route.destination()
            ),
        ),
        crate::prefer::Refusal::Full => Error::new(
            ErrorKind::Refused,
            format!("{}: the program holds as many routes as it may", what()),
        ),
    }
}

/// Puts back what the crate kept of a route through `interface` before a
/// change of it that failed, `before`, or forgets `route` where it kept
/// nothing.
fn put_back(
    interface: u32,
    route: &Route,
    before: Option<&(Route, u8)>,
    what: &dyn Fn() -> String,
) {
    if let Some((r, t)) = before {
        crate::prefer::record(interface, r, *t);
        let _ = crate::clamp::add(interface, r, what);
    } else {
        crate::prefer::forget(interface, route);
        crate::clamp::remove(interface, route);
    }
}

/// Returns the MTU of interface `index`.
fn mtu_of(index: u32) -> std::io::Result<u32> {
    sys::system_interfaces()?
        .iter()
        .find(|i| i.index == index)
        .map(|i| i.mtu)
        .ok_or_else(|| std::io::Error::other(format!("there is no interface {index}")))
}

/// A default route the system holds.
///
/// # Examples
///
/// ```no_run
/// use nethertun::route;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// if let Some(d) = route::defaults()?.into_iter().find(|d| !d.ipv6) {
///     match d.gateway {
///         Some(g) => println!("IPv4 leaves by {} through {g}", d.interface),
///         None => println!("IPv4 leaves by {}", d.interface),
///     }
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DefaultRoute {
    /// The name of the interface it leaves by.
    pub interface: String,
    /// The index of that interface.
    pub index: u32,
    /// The gateway it goes through, where it has one: a point-to-point
    /// link has none.
    pub gateway: Option<IpAddr>,
    /// The metric the system compares it by: of two default routes of one
    /// version, the system takes the one with the lower.
    ///
    /// Go by the route's place in this list rather than by this number to tell
    /// which comes first:
    ///
    /// - **A preferred route the crate added** reads 0. On Windows the metric is
    ///   the route's and its interface's together, so it reads its interface's
    ///   metric, or more where another program's preferred route came to the
    ///   destination first.
    /// - **macOS** keeps no metric, and it reads 0.
    pub metric: u32,
    /// Whether it is of IPv6.
    pub ipv6: bool,
}

impl DefaultRoute {
    /// Returns the route to `destination` the way this default route goes:
    /// through its gateway where it has one, as a program routes its own
    /// server through the uplink.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use nethertun::route;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let uplink = route::defaults()?.into_iter().find(|d| !d.ipv6).ok_or("no default route")?;
    /// route::add(uplink.index, &uplink.route_to("192.0.2.10/32".parse()?), None)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn route_to(&self, destination: crate::Prefix) -> Route {
        let route = Route::new(destination);
        match self.gateway {
            Some(g) => route.with_gateway(g),
            None => route,
        }
    }
}

/// Returns the system's default routes of both versions, in the order the
/// system takes them: by version, then the program's preferred ones, the
/// program's without a preference, the system's own by metric, and the
/// program's in reserve.
///
/// Scoped default routes are not among them, such as the one macOS keeps for the
/// uplink while a preferred route takes its place: [`list`] shows those.
///
/// # Errors
///
/// Fails where the system's routes cannot be read.
///
/// # Examples
///
/// ```no_run
/// use nethertun::route;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// for d in route::defaults()? {
///     let version = if d.ipv6 { "IPv6" } else { "IPv4" };
///     println!("{version}: {} (metric {})", d.interface, d.metric);
/// }
/// # Ok(())
/// # }
/// ```
pub fn defaults() -> Result<Vec<DefaultRoute>> {
    let mut routes =
        sys::default_routes().map_err(|e| Error::system("reading the default routes", e))?;
    order(&mut routes);
    Ok(routes)
}

/// Sorts default routes into the order the system takes them, by version:
/// the crate's preferred ones, then the crate's without a preference, then
/// the system's own and the crate's in reserve, each by its metric, as the
/// crate holds that order on every system. Where the system gives them in
/// that order already, every process's included, they keep it.
pub(crate) fn order(routes: &mut [DefaultRoute]) {
    if sys::ORDERS_DEFAULTS {
        routes.sort_by_key(|d| d.ipv6);
        return;
    }
    routes.sort_by_key(|d| {
        let mut route = Route::new(
            if d.ipv6 {
                crate::Prefix::new(std::net::Ipv6Addr::UNSPECIFIED.into(), 0)
            } else {
                crate::Prefix::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0)
            }
            .unwrap_or_else(|_| crate::Prefix::host(std::net::Ipv4Addr::UNSPECIFIED.into())),
        );
        if let Some(g) = d.gateway {
            route = route.with_gateway(g);
        }
        (d.ipv6, crate::prefer::rank_of(d.index, &route), d.metric)
    });
}

/// Adds `route` through the interface whose index is `interface`, such as one
/// of [`defaults`] or [`crate::Tun::index`], marked with `tag` where one is
/// given, then checks that the system holds it.
///
/// A route the system holds already is no failure. On Linux, remove a
/// route before adding it again with a different tag, MTU or on-link
/// setting. Otherwise the kernel may keep both copies. The crate refuses
/// such an addition, and one that would take an advertised route.
///
/// # Errors
///
/// Fails where the system refuses the route, and with:
///
/// - [`crate::ErrorKind::InvalidInput`] for a route that is not valid;
/// - [`crate::ErrorKind::Gone`] where there is no such interface;
/// - [`crate::ErrorKind::Refused`] where the crate, this process or another
///   holds a route it would clash with, or where on Linux the calling thread
///   is in another network namespace;
/// - [`crate::ErrorKind::Mismatch`] where the system does not hold it
///   afterwards;
/// - [`crate::ErrorKind::TimedOut`] where another process's change of routes
///   holds past 5 s on Linux, macOS and Windows;
/// - [`crate::ErrorKind::Unsupported`] where
///   [`crate::Capability::ChangeRoutes`] is not supported, and for a route:
///   - in a table of its own, where [`crate::Capability::UseRoutingRules`] is
///     not;
///   - with an MTU, through an interface the program did not make, where
///     [`crate::Capability::ChangeRouteMtus`] is not;
///   - in a table of its own or scoped, through an emulated TAP interface, whose
///     emulator finds next hops in one table.
///
/// # Examples
///
/// A host route to a server through the machine's uplink:
///
/// ```no_run
/// use nethertun::route;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let uplink = route::defaults()?
///     .into_iter()
///     .find(|d| !d.ipv6)
///     .ok_or("no IPv4 default route")?;
/// let server = uplink.route_to("192.0.2.10/32".parse()?);
/// route::add(uplink.index, &server, None)?;
/// # Ok(())
/// # }
/// ```
pub fn add(interface: u32, route: &Route, tag: Option<Tag>) -> Result<()> {
    add_route(interface, route, tag, false)
}

/// Takes a route from an advertisement or refreshes one already taken.
pub(crate) fn learn(interface: u32, route: &Route, tag: Option<Tag>) -> Result<()> {
    add_route(interface, route, tag, true)
}

fn add_route(interface: u32, route: &Route, tag: Option<Tag>, advertised: bool) -> Result<()> {
    route.check()?;
    crate::needs(
        crate::Capability::ChangeRoutes,
        "changing the routes of any interface",
    )?;
    tables(route)?;
    crate::iface::emulated_route(interface, route, &|| {
        format!("adding the route {route} through interface {interface}")
    })?;
    let what = || format!("adding the route {route} through interface {interface}");
    crate::clamp::check(interface, route, &what)?;
    let _pass = crate::iface::clean(tag)?;
    present(interface)?;
    let tag = tag.map_or(UNTAGGED, Tag::get);
    let _turn = turn();
    let learned = crate::advert::owns(interface, route);
    if advertised && !learned {
        // A replacement retired the lifetime while the refresh waited.
        return Ok(());
    }
    if !advertised && learned {
        return Err(Error::new(
            ErrorKind::Refused,
            format!(
                "{}: the interface took it from a router advertisement",
                what()
            ),
        ));
    }
    if cfg!(target_os = "linux")
        && crate::prefer::entry(interface, route).is_some_and(|(r, t)| r != *route || t != tag)
    {
        return Err(Error::new(
            ErrorKind::Refused,
            format!("{}: remove the previous route first", what()),
        ));
    }
    // The check for a rival, the room and the keeping are one step, so that
    // of two threads that add rival routes at once, one is refused.
    let before =
        crate::prefer::claim(interface, route, tag).map_err(|r| refused(route, &r, &what))?;
    let emulated = match crate::clamp::add(interface, route, &what) {
        Ok(e) => e,
        Err(e) => {
            put_back(interface, route, before.as_ref(), &what);
            return Err(e);
        }
    };
    // A route the system refuses or does not hold goes, as a change that
    // fails is undone, and then what the crate keeps for it. Where it
    // cannot go, the crate keeps holding it, for a later `remove`, and the
    // error says so. A route an earlier call added stays where this one
    // fails, as the crate kept it: the program may add a route again, and
    // only what a call made is undone. The crate's records of the route go
    // first, as for any removal: a system that reads them while it removes
    // the route would take the route being undone for one the program
    // still holds.
    let undo = |failed: Error| {
        if before.is_some() {
            put_back(interface, route, before.as_ref(), &what);
            return failed;
        }
        // The records go first, so that the system's removal finds no
        // claim of this call's on the route; they come back where it
        // fails.
        put_back(interface, route, None, &what);
        match sys::remove_route(interface, &emulated, tag) {
            Ok(()) => failed,
            Err(e) => {
                put_back(interface, route, Some(&(*route, tag)), &what);
                failed.and_not_undone(&Error::system("removing the route again", e))
            }
        }
    };
    if let Err(e) = sys::add_route(interface, &emulated, tag) {
        if crate::error::taken_back(&e) {
            put_back(interface, route, before.as_ref(), &what);
            return Err(Error::system(what(), crate::error::untaken(e)));
        }
        return Err(undo(Error::system(what(), e)));
    }
    let read = mtu_of(interface).and_then(|mtu| Ok((mtu, sys::routes_of(interface, tag)?)));
    let (mtu, held) = match read {
        Ok(r) => r,
        Err(e) => return Err(undo(Error::system(what(), e))),
    };
    let want = route.limited(mtu);
    let held: Vec<Route> = held
        .into_iter()
        .map(|h| crate::prefer::held(interface, crate::clamp::held(interface, h)).limited(mtu))
        .collect();
    if !held.iter().any(|h| want.matches_row(h)) {
        let shown: Vec<String> = held.iter().take(16).map(ToString::to_string).collect();
        return Err(undo(Error::new(
            ErrorKind::Mismatch,
            format!(
                "{}: the system does not hold it; it holds [{}] through the interface",
                what(),
                shown.join(", ")
            ),
        )));
    }
    crate::iface::refresh_emulators();
    Ok(())
}

/// Returns the lock that has one call of [`add`], [`replace`] and [`remove`]
/// at a time keep its record, change the system and confirm or put back
/// the record: a call that finds another's record of the same route, not
/// yet confirmed, would take it for the route the system holds.
fn turn() -> std::sync::MutexGuard<'static, ()> {
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    TURN.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Fails with [`ErrorKind::Refused`] where the crate keeps as many routes
/// as it may and `route` through `interface` is not among them: a route it
/// could not keep would lose its preference and its MTU.
fn room(interface: u32, route: &Route, what: &dyn Fn() -> String) -> Result<()> {
    if crate::prefer::room(interface, route) {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::Refused,
        format!("{}: the program holds as many routes as it may", what()),
    ))
}

/// Puts `route` through interface `interface` in place of every other route to
/// its destination of its table and scope, through any interface, and tags it
/// as [`add`] does: such as a default route through another gateway in place of
/// the system's.
///
/// **To take precedence and keep the system's routes**, add a
/// [`Route::preferred`] one instead.
///
/// The destination is never without a route on the way, with two exceptions, for
/// a moment each:
///
/// - **On macOS**, where a route through a gateway takes the place of a direct
///   one, or the other way round, which macOS cannot turn into each other.
/// - **On Windows**, where a direct route comes beside one of the program's
///   through a gateway of the same interface, which Windows takes only while the
///   other is away.
///
/// # Errors
///
/// Fails where the system refuses the route, which leaves the routes as they
/// were, and as [`add`] does for a route that is not valid, an interface that
/// is not there and a wait for another process. It also fails with:
///
/// - [`crate::ErrorKind::Mismatch`] where the system does not hold the route
///   afterwards, or holds another to the destination;
/// - [`crate::ErrorKind::Unsupported`] where
///   [`crate::Capability::ChangeRoutes`] is not supported, and for a route in a
///   table of its own, scoped or with an MTU where [`add`] fails so.
///
/// Once the system took the route, what it took the place of stays gone, even
/// where the call then fails.
///
/// # Examples
///
/// The default route through another gateway on the uplink, in place of
/// the system's:
///
/// ```no_run
/// use nethertun::{Route, Tag, route};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let uplink = route::defaults()?
///     .into_iter()
///     .find(|d| !d.ipv6)
///     .ok_or("no IPv4 default route")?;
/// let route = Route::new("0.0.0.0/0".parse()?).with_gateway("192.168.1.2".parse()?);
/// route::replace(uplink.index, &route, Some(Tag::new(201)?))?;
/// # Ok(())
/// # }
/// ```
pub fn replace(interface: u32, route: &Route, tag: Option<Tag>) -> Result<()> {
    route.check()?;
    crate::needs(
        crate::Capability::ChangeRoutes,
        "changing the routes of any interface",
    )?;
    tables(route)?;
    crate::iface::emulated_route(interface, route, &|| {
        format!("putting the route {route} through interface {interface} in place")
    })?;
    let what = || format!("putting the route {route} through interface {interface} in place");
    crate::clamp::check(interface, route, &what)?;
    let _pass = crate::iface::clean(tag)?;
    present(interface)?;
    let tag = tag.map_or(UNTAGGED, Tag::get);
    let _turn = turn();
    room(interface, route, &what)?;
    let before = crate::prefer::entry(interface, route);
    let emulated = crate::clamp::add(interface, route, &what)?;
    crate::prefer::record(interface, route, tag);
    if let Err(e) = sys::replace_route(interface, &emulated, tag) {
        put_back(interface, route, before.as_ref(), &what);
        // The watch of the system's routes may have settled the
        // destination while the record named the route, and set it to wait
        // behind the one that stayed.
        #[cfg(target_os = "macos")]
        if before.is_none()
            // The row is that of a route it holds with another preference.
            && !crate::prefer::of_interface(interface).iter().any(|(r, _)| {
                r.destination() == route.destination()
                    && r.gateway() == route.gateway()
                    && r.is_scoped() == route.is_scoped()
            })
        {
            let _ = sys::remove_route(interface, &emulated, tag);
        }
        return Err(Error::system(what(), e));
    }
    // What the crate held for each route the replacement took the place
    // of goes with it: its preference, and the MTU held to on its
    // interface, which would otherwise limit packets that no longer take
    // that route.
    for (index, gone) in crate::prefer::forget_others(interface, route) {
        crate::advert::replaced(index, &gone);
        crate::clamp::remove(index, &gone);
        // A route of that interface's description holds no MTU there while
        // the system holds it no more.
        crate::clamp::displace(index, &gone);
    }
    crate::advert::replaced(interface, route);
    crate::clamp::reinstate(interface, route);
    crate::iface::refresh_emulators();
    // Read from the system's whole table: macOS keeps no mark with a route
    // it changed.
    let table = sys::system_routes()
        .and_then(limited)
        .map_err(|e| Error::system(what(), e))?;
    let mtu = mtu_of(interface).map_err(|e| Error::system(what(), e))?;
    let want = route.limited(mtu);
    if !table
        .iter()
        .any(|r| r.index == interface && want.matches_row(&r.route))
    {
        return Err(Error::new(
            ErrorKind::Mismatch,
            format!("{}: the system does not hold it", what()),
        ));
    }
    let dst = route.destination();
    // A scoped route takes the place of the one scoped to its own
    // interface alone: those of other interfaces serve their own sockets.
    let others = table.into_iter().any(|r| {
        r.index != interface
            && r.route.destination() == dst
            && r.route.table() == route.table()
            && !route.is_scoped()
            && !r.route.is_scoped()
    });
    if others {
        return Err(Error::new(
            ErrorKind::Mismatch,
            format!(
                "{}: the system holds another route to {dst} beside it",
                what()
            ),
        ));
    }
    Ok(())
}

/// Removes a route [`add`] added, with the same interface and tag.
///
/// A route already gone, or through an interface that has gone, is no failure.
///
/// # Errors
///
/// Fails where the system refuses it or does not say whether the interface is
/// there, keeping what the crate holds for the route, and with:
///
/// - [`crate::ErrorKind::TimedOut`] where another process changes routes past
///   5 s, as [`add`] does. On macOS and Windows a route this process holds
///   nothing of waits for no other process.
/// - [`crate::ErrorKind::Unsupported`] where
///   [`crate::Capability::ChangeRoutes`] is not supported.
///
/// # Examples
///
/// ```no_run
/// use nethertun::{Tag, route};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let tag = Some(Tag::new(201)?);
/// let uplink = route::defaults()?.into_iter().find(|d| !d.ipv6).ok_or("no default route")?;
/// let server = uplink.route_to("192.0.2.10/32".parse()?);
/// route::add(uplink.index, &server, tag)?;
/// route::remove(uplink.index, &server, tag)?;
/// # Ok(())
/// # }
/// ```
pub fn remove(interface: u32, route: &Route, tag: Option<Tag>) -> Result<()> {
    remove_if_held(interface, route, tag, false)
}

/// Withdraws an advertised route only while it is still the advertisement's.
pub(crate) fn withdraw(interface: u32, route: &Route, tag: Option<Tag>) -> Result<()> {
    remove_if_held(interface, route, tag, true)
}

fn remove_if_held(interface: u32, route: &Route, tag: Option<Tag>, advertised: bool) -> Result<()> {
    route.check()?;
    crate::needs(
        crate::Capability::ChangeRoutes,
        "changing the routes of any interface",
    )?;
    tables(route)?;
    crate::iface::emulated_route(interface, route, &|| {
        format!("removing the route {route} through interface {interface}")
    })?;
    // A second process with the tag would remove the route of the one that
    // holds it.
    let _pass = crate::iface::clean(tag)?;
    let tag = tag.map_or(UNTAGGED, Tag::get);
    let _turn = turn();
    // A replacement may have taken the route while expiry waited its
    // turn. The interface serialises withdrawals with new advertisements.
    if advertised && !crate::advert::taken(interface, route) {
        return Ok(());
    }
    match present(interface) {
        Ok(()) => remove_held(interface, route, tag),
        // An interface that has gone took its routes with it; the crate's
        // records of the route go too, and the system's removal, which
        // finds nothing to remove, still puts back what the route came
        // before.
        Err(e) if e.kind() == ErrorKind::Gone => {
            let emulated = crate::clamp::remove(interface, route);
            crate::prefer::forget(interface, route);
            let _ = sys::remove_route(interface, &emulated, tag);
            Ok(())
        }
        // Where the system does not say, the route may still be there.
        Err(e) => Err(e),
    }
}

/// Removes `route` through interface `interface`, which the system has.
fn remove_held(interface: u32, route: &Route, tag: u8) -> Result<()> {
    let what = || format!("removing the route {route} through interface {interface}");
    let held = crate::prefer::entry(interface, route);
    // A route this process added with another tag is refused alike on
    // every system, before anything changes.
    if let Some((_, t)) = held
        && t != tag
    {
        return Err(Error::new(
            ErrorKind::Refused,
            format!("{}: the program added it with another tag", what()),
        ));
    }
    let emulated = crate::clamp::remove(interface, route);
    crate::prefer::forget(interface, route);
    if let Err(e) = sys::remove_route(interface, &emulated, tag) {
        // The route stays, and so do the crate's records of it as they
        // were, where it kept any: a route this process never added stays
        // none of its.
        if let Some(held) = &held {
            put_back(interface, route, Some(held), &what);
        }
        return Err(Error::system(what(), e));
    }
    // A replacement may have the same path as a described route and
    // differ only in MTU. Removing it also removes the described row.
    if held.is_some() {
        crate::clamp::displace(interface, route);
        crate::advert::replaced(interface, route);
    }
    crate::iface::refresh_emulators();
    Ok(())
}

/// A watch on the system's routes and addresses, which says when they
/// change.
///
/// # Examples
///
/// Reads the default routes again whenever they may have changed:
///
/// ```no_run
/// use std::time::Duration;
///
/// use nethertun::route;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let watch = route::Watch::new()?;
/// for _ in 0..10 {
///     println!("{:?}", route::defaults()?);
///     while !watch.changed(Duration::from_secs(60))? {}
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Watch {
    inner: sys::Watch,
    /// The watch's number among the waits of the crate's own.
    id: u64,
}

impl Watch {
    /// Starts watching.
    ///
    /// The watch is told of each change at once on every system:
    ///
    /// - **On Linux, macOS and Windows** by the kernel, and on iOS by the routing
    ///   socket.
    /// - **On Android**, from Android 8, by a callback of the crate's own, a class
    ///   it writes and loads in memory: the system tells an app of a change
    ///   through `ConnectivityManager.NetworkCallback` alone.
    ///
    /// Where the system tells of none, the watch reads the routes, addresses and
    /// interfaces again while it waits, about every quarter of a second, and sees
    /// what differs from its last look, as [`Watch::changed`] says.
    ///
    /// # Errors
    ///
    /// Fails where the system refuses it.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    ///
    /// use nethertun::route;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let watch = route::Watch::new()?;
    /// // Changes from here on count.
    /// let _ = watch.changed(Duration::ZERO)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new() -> Result<Watch> {
        let inner = sys::Watch::new().map_err(|e| Error::system("watching the routes", e))?;
        Ok(Watch {
            inner,
            id: crate::notify::id(),
        })
    }

    /// Waits at most `timeout` for a change to the routes or addresses, and
    /// returns whether one came.
    ///
    /// Changes that came since the last call count, and several count as one.
    /// A change is told at once where the system tells of it.
    ///
    /// On a phone that gives the crate no source of changes, the watch compares
    /// what the system holds with its last look, about every quarter of a
    /// second, beside the time a read of the system takes. It sees a difference
    /// that lasts until a look, and not a change undone between two.
    ///
    /// # Errors
    ///
    /// Fails where the system does.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    ///
    /// use nethertun::route;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let watch = route::Watch::new()?;
    /// if watch.changed(Duration::from_secs(5))? {
    ///     println!("the routes or addresses changed");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn changed(&self, timeout: Duration) -> Result<bool> {
        self.inner
            .changed(timeout)
            .map_err(|e| Error::system("waiting for a change of the routes", e))
    }

    /// Returns [`Poll::Ready`](std::task::Poll::Ready) where a change came,
    /// as [`Watch::changed`] returns `true`, and otherwise has the task of
    /// `cx` woken once one comes: the watch's side of an async wait, the
    /// same on every system and with any runtime.
    ///
    /// A task that is woken looks again, and may find no change. One task at
    /// a time waits on a watch: a later call takes the place of an earlier
    /// one's waker.
    ///
    /// # Errors
    ///
    /// Fails where the system does.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use nethertun::route;
    ///
    /// async fn follow(watch: &route::Watch) -> nethertun::Result<()> {
    ///     loop {
    ///         std::future::poll_fn(|cx| watch.poll_changed(cx)).await?;
    ///         println!("{:?}", route::defaults()?);
    ///     }
    /// }
    /// # let _ = follow;
    /// ```
    pub fn poll_changed(&self, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<()>> {
        use std::task::Poll;
        if self.changed(Duration::ZERO)? {
            return Poll::Ready(Ok(()));
        }
        self.inner
            .register(self.id, cx.waker())
            .map_err(|e| Error::system("waiting for a change of the routes", e))?;
        // What came between the look and the wait is seen now.
        if self.changed(Duration::ZERO)? {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

/// A task that waits on the watch is woken, and the wait lets go of what
/// the watch holds before it closes.
impl Drop for Watch {
    fn drop(&mut self) {
        crate::notify::forget(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_removal_with_another_tag_is_refused_and_changes_nothing() {
        let _serial = crate::state::serial();
        let route = Route::new("10.72.0.0/16".parse().unwrap()).with_mtu(1280);
        crate::prefer::record(9_300_001, &route, 201);
        let e = remove_held(9_300_001, &route.without_mtu(), 202).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        assert_eq!(crate::prefer::entry(9_300_001, &route), Some((route, 201)));
        crate::prefer::forget(9_300_001, &route);
    }
}
