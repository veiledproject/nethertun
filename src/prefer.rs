//! The routes the crate added, by interface, with their preferences, and
//! the order the system takes routes to one destination in, the same on
//! every system: a preferred route, then one without a preference, then the
//! system's own, then one in reserve. Each system holds a preference its
//! own way: a metric, a table and its rules, a scope, or nothing at all in
//! a tunnel the system hands an app. The crate keeps what it added in this
//! process and gives the preference back with the route it reads.

use crate::config::{Preference, Route};
use crate::state::lock;

/// The most routes kept.
const MAX: usize = 4 * crate::MAX_ENTRIES;

/// A route the crate added: its interface, the route without its
/// preference, the preference, and the tag it was added with.
pub(crate) type Entry = (u32, Route, Option<Preference>, u8);

/// The place of a route in the order the system takes routes to one
/// destination: the lower first.
pub(crate) fn rank(preference: Option<Preference>, own: bool) -> u8 {
    match (preference, own) {
        (Some(Preference::Preferred), _) => 0,
        (None, true) => 1,
        (None, false) => 2,
        (Some(Preference::Reserve), _) => 3,
    }
}

/// Returns whether `a` and `b` name the same route among those to their
/// destination: the same destination, gateway and scope.
fn same(a: &Route, b: &Route) -> bool {
    a.destination() == b.destination()
        && a.gateway() == b.gateway()
        && a.is_scoped() == b.is_scoped()
}

/// Returns whether the kept route `kept`, of the preference `preference`,
/// is `route`: the same route in the same table, with the same preference.
/// A description may hold two routes that differ in either alone.
pub(crate) fn exactly(kept: &Route, preference: Option<Preference>, route: &Route) -> bool {
    same(kept, route) && kept.table() == route.table() && preference == route.preference()
}

/// Keeps `route`, added through interface `index` with `tag`, with its
/// preference.
pub(crate) fn record(index: u32, route: &Route, tag: u8) {
    let mut state = lock();
    let set = &mut state.routes;
    set.retain(|(i, r, p, _)| !(*i == index && exactly(r, *p, route)));
    if set.len() < MAX {
        set.push((index, route.held_preference(None), route.preference(), tag));
    }
}

/// Returns the tag of the crate's routes to `destination`, the first that
/// has one: what the system's routes there that the crate changes are
/// recorded under, for the next run to put back.
#[cfg_attr(
    not(any(target_os = "macos", windows, test)),
    expect(dead_code, reason = "macOS and Windows watch the routes")
)]
pub(crate) fn tag_of(destination: crate::Prefix) -> u8 {
    lock()
        .routes
        .iter()
        .find(|(_, r, _, t)| r.destination() == destination && *t != crate::iface::UNTAGGED)
        .map_or(crate::iface::UNTAGGED, |(_, _, _, t)| *t)
}

/// Returns whether the crate keeps `route`, of its preference, as added
/// through interface `index`.
#[cfg(test)]
pub(crate) fn recorded(index: u32, route: &Route) -> bool {
    lock()
        .routes
        .iter()
        .any(|(i, r, p, _)| *i == index && exactly(r, *p, route))
}

/// Returns the tag the crate keeps `route`, of its preference, with, as
/// added through interface `index`, where it keeps it.
#[cfg(test)]
pub(crate) fn tag_recorded(index: u32, route: &Route) -> Option<u8> {
    entry(index, route).map(|(_, t)| t)
}

/// Returns what the crate keeps of `route`, of its preference, as added
/// through interface `index`, where it keeps it: the route as it was
/// added, its MTU included, and its tag.
pub(crate) fn entry(index: u32, route: &Route) -> Option<(Route, u8)> {
    lock()
        .routes
        .iter()
        .find(|(i, r, p, _)| *i == index && exactly(r, *p, route))
        .map(|(_, r, p, t)| (r.held_preference(*p), *t))
}

/// Why [`claim`] kept no route.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Another route of the program's of the same preference to the
    /// destination is through this interface, as [`rival`] says.
    Rival(u32),
    /// The crate keeps as many routes as it may.
    Full,
}

/// Keeps `route`, added through interface `index` with `tag`, as [`record`]
/// does, unless another route of the program's is its rival or the crate
/// keeps as many as it may and not this one: the check and the keeping
/// are one step, so that of two threads that add rival routes at once,
/// one fails. Returns what the crate kept of the route before, for a
/// failed addition to put back.
pub(crate) fn claim(index: u32, route: &Route, tag: u8) -> Result<Option<(Route, u8)>, Refusal> {
    let mut state = lock();
    let set = &mut state.routes;
    if let Some(other) = rival_in(set, index, route) {
        return Err(Refusal::Rival(other));
    }
    let before = set
        .iter()
        .find(|(i, r, p, _)| *i == index && exactly(r, *p, route))
        .map(|(_, r, p, t)| (r.held_preference(*p), *t));
    if before.is_none() && set.len() >= MAX {
        return Err(Refusal::Full);
    }
    set.retain(|(i, r, p, _)| !(*i == index && exactly(r, *p, route)));
    set.push((index, route.held_preference(None), route.preference(), tag));
    Ok(before)
}

/// Returns whether the crate has room to keep `route` through interface
/// `index`: it keeps it already, or keeps fewer than its most routes.
pub(crate) fn room(index: u32, route: &Route) -> bool {
    let state = lock();
    state.routes.len() < MAX
        || state
            .routes
            .iter()
            .any(|(i, r, p, _)| *i == index && exactly(r, *p, route))
}

/// Forgets `route`, removed from interface `index`.
pub(crate) fn forget(index: u32, route: &Route) {
    lock()
        .routes
        .retain(|(i, r, p, _)| !(*i == index && exactly(r, *p, route)));
}

/// Returns the routes the crate added through interface `index`, each with
/// its preference and the tag it was added with.
pub(crate) fn of_interface(index: u32) -> Vec<(Route, u8)> {
    lock()
        .routes
        .iter()
        .filter(|(i, _, _, _)| *i == index)
        .map(|(_, r, p, tag)| (r.held_preference(*p), *tag))
        .collect()
}

/// Returns the routes the crate added with `tag`, each with its interface
/// and its preference.
pub(crate) fn with_tag(tag: u8) -> Vec<(u32, Route)> {
    lock()
        .routes
        .iter()
        .filter(|e| e.3 == tag)
        .map(|(i, r, p, _)| (*i, r.held_preference(*p)))
        .collect()
}

/// Forgets every route of the crate's to `route`'s destination of its
/// scope and table, and for a scoped route of its interface, but `route`
/// through interface `index`: what a replacing route takes the place of,
/// which leaves the routes of other tables. Returns each route forgotten,
/// with its preference, and its interface, for what else the crate holds
/// for it to go too.
pub(crate) fn forget_others(index: u32, route: &Route) -> Vec<(u32, Route)> {
    let mut gone = Vec::new();
    lock().routes.retain(|(i, r, p, _)| {
        let other = r.destination() == route.destination()
            && r.is_scoped() == route.is_scoped()
            && r.table() == route.table()
            // A scoped route takes the place of its own interface's alone.
            && (!route.is_scoped() || *i == index)
            // The same route of another preference is one it takes the
            // place of too.
            && !(*i == index && exactly(r, *p, route));
        if other {
            gone.push((*i, r.held_preference(*p)));
        }
        !other
    });
    gone
}

/// Returns the interface of another route of the crate's to `route`'s
/// destination, of its scope and preference, than through interface
/// `index` with its gateway: of the program's routes to one destination,
/// one of each preference, so that which the system takes is the same on
/// every system.
pub(crate) fn rival(index: u32, route: &Route) -> Option<u32> {
    rival_in(&lock().routes, index, route)
}

/// Returns the interface of a rival of `route` through interface `index`
/// among `set`, as [`rival`] does.
fn rival_in(set: &[Entry], index: u32, route: &Route) -> Option<u32> {
    set.iter()
        .find(|(i, r, p, _)| {
            r.destination() == route.destination()
                && r.is_scoped() == route.is_scoped()
                && r.table() == route.table()
                && *p == route.preference()
                && !(*i == index && r.gateway() == route.gateway())
        })
        .map(|(i, _, _, _)| *i)
}

/// A route the crate added, with the preference it set.
struct Added(Option<Preference>);

/// Returns the route the crate added through interface `index` that is
/// `route`, in its table, where it added one: a route of another table to
/// the same destination is another claim, whose preference is not this
/// one's.
fn find(index: u32, route: &Route) -> Option<Added> {
    lock()
        .routes
        .iter()
        .find(|(i, r, _, _)| *i == index && same(r, route) && r.table() == route.table())
        .map(|(_, _, p, _)| Added(*p))
}

/// Returns `route`, which the system holds through interface `index`, with
/// the preference the crate set for it, where the system shows none.
pub(crate) fn held(index: u32, route: Route) -> Route {
    let tunnels = crate::state::mtus(index).is_some_and(|m| m.is_tunnels());
    // A route a tunnel took from an advertisement goes into its settings
    // alone, which hold no preference, and on Android no gateway.
    if tunnels
        && find(index, &route).is_none()
        && let Some(taken) = crate::advert::routes_of(index).into_iter().find(|t| {
            t.destination() == route.destination()
                && (route.gateway().is_none() || route.gateway() == t.gateway())
        })
    {
        return taken.held_mtu(route.mtu());
    }
    held_in(index, route, tunnels)
}

/// Returns `route` as [`held`] does, where `tunnels` says that the
/// interface is a tunnel the system handed an app. iOS keeps a
/// scoped default route of its own on each, which is none of the program's
/// unless it described one.
fn held_in(index: u32, route: Route, tunnels: bool) -> Route {
    if route.preference().is_some() || route.is_told_plain() {
        return route;
    }
    match find(index, &route) {
        Some(Added(p)) => route.held_preference(p),
        // A route that waits behind another macOS scopes to its interface;
        // it is the unscoped route described.
        None if route.is_scoped() && !tunnels => match find(index, &route.unscoped()) {
            Some(Added(p)) => route.unscoped().held_preference(p),
            None => route,
        },
        None => route,
    }
}

/// Returns the place in the order of `route` through interface `index`:
/// that of the crate's own where it added it, else the system's.
pub(crate) fn rank_of(index: u32, route: &Route) -> u8 {
    match find(index, route) {
        Some(Added(p)) => rank(p, true),
        None => rank(route.preference(), false),
    }
}

/// Returns whether the crate holds any route.
#[cfg_attr(
    not(any(target_os = "macos", windows, test)),
    expect(dead_code, reason = "macOS and Windows watch while they hold one")
)]
pub(crate) fn holds_any() -> bool {
    !lock().routes.is_empty()
}

/// Returns the destinations of the crate's unscoped routes.
#[cfg_attr(
    not(any(target_os = "macos", windows, test)),
    expect(dead_code, reason = "macOS and Windows settle each destination")
)]
pub(crate) fn destinations() -> Vec<crate::Prefix> {
    let mut all: Vec<crate::Prefix> = lock()
        .routes
        .iter()
        .filter(|(_, r, _, _)| !r.is_scoped())
        .map(|(_, r, _, _)| r.destination())
        .collect();
    all.sort_by_key(ToString::to_string);
    all.dedup();
    all
}

/// Returns the destinations of the crate's scoped routes.
#[cfg_attr(
    not(windows),
    expect(dead_code, reason = "Windows keeps other sockets off them")
)]
pub(crate) fn scoped_destinations() -> Vec<crate::Prefix> {
    let mut all: Vec<crate::Prefix> = lock()
        .routes
        .iter()
        .filter(|(_, r, _, _)| r.is_scoped())
        .map(|(_, r, _, _)| r.destination())
        .collect();
    all.sort_by_key(ToString::to_string);
    all.dedup();
    all
}

/// Returns the crate's unscoped routes to `route`'s destination, with
/// their interfaces and preferences, in the order the system is to take
/// them: what a system that holds one route to a destination puts first.
#[cfg_attr(
    not(any(target_os = "macos", windows, test)),
    expect(dead_code, reason = "macOS and Windows settle the order themselves")
)]
pub(crate) fn to(route: &Route) -> Vec<(u32, Route, Option<Preference>)> {
    let mut all: Vec<_> = lock()
        .routes
        .iter()
        .filter(|(_, r, _, _)| r.destination() == route.destination() && !r.is_scoped())
        .map(|(i, r, p, _)| (*i, *r, *p))
        .collect();
    all.sort_by_key(|(_, _, p)| rank(*p, true));
    all
}

/// Returns the tag of a route of the program's through interface `index` that
/// takes `gateway` as a neighbour on the link, where there is one: a tag other
/// than `tag` first, and that of a route without one last.
#[cfg_attr(
    not(target_os = "macos"),
    expect(dead_code, reason = "macOS alone gives such a gateway a route")
)]
pub(crate) fn needs_host_of(index: u32, gateway: std::net::IpAddr, tag: u8) -> Option<u8> {
    lock()
        .routes
        .iter()
        .filter(|(i, r, _, _)| *i == index && r.is_onlink() && r.gateway() == Some(gateway))
        .map(|(_, _, _, t)| *t)
        .max_by_key(|t| (*t != crate::iface::UNTAGGED, *t != tag))
}

/// Returns every route the crate added, with its interface and
/// preference.
#[cfg_attr(
    not(any(target_os = "macos", windows)),
    expect(dead_code, reason = "macOS and Windows publish their routes")
)]
pub(crate) fn all() -> Vec<(u32, Route, Option<Preference>)> {
    lock()
        .routes
        .iter()
        .map(|(i, r, p, _)| (*i, *r, *p))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scoped_route_the_system_keeps_on_a_tunnel_is_not_the_programs() {
        let _serial = crate::state::serial();
        let index = 70_031;
        let reserve = Route::new("0.0.0.0/0".parse().unwrap()).reserve();
        claim(index, &reserve, 5).unwrap();
        let told = reserve.held_preference(None).with_scope();
        // macOS scopes a route that waits, and it is told as described.
        assert_eq!(held_in(index, told, false), reserve);
        assert_eq!(held_in(index, told, true), told);
        forget(index, &reserve);
    }

    #[test]
    fn of_two_rival_routes_claimed_at_once_one_is_kept() {
        let _serial = crate::state::serial();
        let route = |gateway: &str| {
            Route::new("10.71.0.0/16".parse().unwrap()).with_gateway(gateway.parse().unwrap())
        };
        let won: Vec<bool> = std::thread::scope(|s| {
            let a = s.spawn(|| claim(70_021, &route("10.0.0.1"), 5).is_ok());
            let b = s.spawn(|| claim(70_022, &route("10.0.1.1"), 5).is_ok());
            vec![a.join().unwrap(), b.join().unwrap()]
        });
        assert_eq!(won.iter().filter(|w| **w).count(), 1, "{won:?}");
        let (winner, loser, gateway) = if won[0] {
            (70_021, 70_022, "10.0.1.1")
        } else {
            (70_022, 70_021, "10.0.0.1")
        };
        assert_eq!(
            claim(loser, &route(gateway), 5),
            Err(Refusal::Rival(winner))
        );
        // Claimed again, the route gives what was kept of it before.
        let kept = of_interface(winner)[0].0;
        assert_eq!(claim(winner, &kept, 7), Ok(Some((kept, 5))));
        assert_eq!(tag_recorded(winner, &kept), Some(7));
        forget(winner, &kept);
    }

    #[test]
    fn routes_are_kept_until_they_go_and_ordered() {
        let _serial = crate::state::serial();
        let r =
            Route::new("10.9.9.0/24".parse().unwrap()).with_gateway("10.0.0.1".parse().unwrap());
        record(70_007, &r.reserve(), 201);
        assert_eq!(held(70_007, r).preference(), Some(Preference::Reserve));
        assert_eq!(held(70_008, r).preference(), None);
        assert_eq!(
            held(70_007, r.with_scope()).preference(),
            Some(Preference::Reserve)
        );
        record(70_009, &r, 0);
        assert!(holds_any());
        assert_eq!(destinations(), [r.destination()]);
        assert_eq!(rank_of(70_009, &r), 1);
        assert_eq!(rank_of(70_010, &r), 2);
        assert_eq!(rival(70_010, &r), Some(70_009));
        assert_eq!(rival(70_009, &r), None);
        assert_eq!(rival(70_010, &r.preferred()), None);
        let order: Vec<u32> = to(&r).iter().map(|(i, _, _)| *i).collect();
        assert_eq!(order, [70_009, 70_007]);
        assert_eq!(tag_of(r.destination()), 201);
        // The same route with another preference is a route of its own.
        forget(70_007, &r.reserve());
        record(70_007, &r.preferred(), 0);
        assert_eq!(held(70_007, r).preference(), Some(Preference::Preferred));
        forget(70_007, &r);
        assert_eq!(held(70_007, r).preference(), Some(Preference::Preferred));
        forget(70_007, &r.preferred());
        forget(70_009, &r);
        assert_eq!(held(70_007, r).preference(), None);
        // Indexes no interface has: the threads that keep the program's
        // routes in place act on what is recorded, and a test run as root
        // must not move a route of the machine's.
        for i in 0..(2 * MAX) {
            record(70_100 + u32::try_from(i).unwrap(), &r.preferred(), 0);
        }
        assert!(lock().routes.len() <= MAX);
        let (index, kept, preference, _) = lock().routes[0];
        assert!(room(index, &kept.held_preference(preference)));
        assert!(!room(70_000, &r));
        lock().routes.clear();
    }

    #[test]
    fn a_route_is_recorded_with_its_preference_alone() {
        let _serial = crate::state::serial();
        let r = Route::new("10.8.0.0/16".parse().unwrap());
        assert!(!recorded(70_011, &r));
        record(70_011, &r, 201);
        assert!(recorded(70_011, &r));
        assert!(!recorded(70_011, &r.preferred()));
        assert!(!recorded(70_012, &r));
        forget(70_011, &r);
        assert!(!recorded(70_011, &r));
        lock().routes.clear();
    }

    #[test]
    fn a_replacement_forgets_the_routes_of_its_own_table_alone() {
        let _serial = crate::state::serial();
        let r = Route::new("10.8.0.0/16".parse().unwrap());
        record(1, &r.with_table(100), 201);
        record(3, &r.with_table(101), 201);
        record(2, &r.with_table(101), 201);
        assert_eq!(
            forget_others(2, &r.with_table(101)),
            [(3, r.with_table(101))]
        );
        assert_eq!(of_interface(1), [(r.with_table(100), 201)]);
        assert_eq!(of_interface(3), []);
        assert_eq!(of_interface(2), [(r.with_table(101), 201)]);
        lock().routes.clear();
    }

    #[test]
    fn a_replacement_of_another_preference_forgets_the_one_it_replaced() {
        let _serial = crate::state::serial();
        let r = Route::new("10.7.6.0/24".parse().unwrap());
        record(4, &r.preferred(), 201);
        record(4, &r, 201);
        forget_others(4, &r);
        assert_eq!(of_interface(4), [(r, 201)]);
        assert_eq!(held(4, r).preference(), None);
        lock().routes.clear();
    }

    #[test]
    fn a_preference_is_read_back_from_the_routes_own_table() {
        let _serial = crate::state::serial();
        let r = Route::new("10.7.5.0/24".parse().unwrap());
        record(4, &r.with_table(100).preferred(), 201);
        record(4, &r.with_table(200), 201);
        assert_eq!(held(4, r.with_table(200)).preference(), None);
        assert_eq!(
            held(4, r.with_table(100)).preference(),
            Some(Preference::Preferred)
        );
        assert_eq!(rank_of(4, &r.with_table(200)), 1);
        lock().routes.clear();
    }

    #[test]
    fn a_scoped_replacement_leaves_other_interfaces_scoped_routes() {
        let _serial = crate::state::serial();
        let r = Route::new("10.9.8.0/24".parse().unwrap()).with_scope();
        record(7, &r.with_gateway("10.0.0.1".parse().unwrap()), 0);
        record(8, &r, 0);
        record(8, &r.with_gateway("10.0.0.2".parse().unwrap()), 0);
        forget_others(8, &r);
        let left: Vec<(u32, Option<std::net::IpAddr>)> = lock()
            .routes
            .iter()
            .map(|(i, r, _, _)| (*i, r.gateway()))
            .collect();
        assert_eq!(left, [(7, Some("10.0.0.1".parse().unwrap())), (8, None)]);
        // An unscoped one takes the place of every interface's.
        let u = Route::new("10.9.8.0/24".parse().unwrap());
        record(7, &u, 0);
        record(8, &u, 0);
        forget_others(8, &u);
        assert_eq!(
            lock()
                .routes
                .iter()
                .filter(|(_, r, _, _)| !r.is_scoped())
                .count(),
            1
        );
        lock().routes.clear();
    }
}
