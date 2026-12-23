//! What the crate keeps for this process, in one place behind one lock:
//! each interface it made, with its emulator where it emulates a TAP
//! interface, and the program's routes, resolver sets, addresses and
//! routes taken from advertisements, through any interface, by index.
//!
//! The system reuses an index once its interface goes, and Android gives a
//! tunnel established anew another. [`moved`] and [`gone`] are the one
//! place where an index changes or goes, and each names every table, so a
//! table added later cannot be missed: neither compiles until it handles
//! the new field.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use crate::clamp::Mtus;
use crate::emulate::Emulator;
use crate::iface::Live;
use crate::reserve::Reserve;

/// An interface the crate made, and what it holds for the program beside
/// the system. Its index is that of its [`Live`], which follows the
/// interface through a move.
#[derive(Debug)]
pub(crate) struct Made {
    live: Weak<Live>,
    /// The route MTUs the crate holds to, where the system keeps none.
    mtus: Option<Weak<Mtus>>,
    /// The routes in reserve of a tunnel the system hands an app.
    reserve: Option<Weak<Reserve>>,
    /// The emulator of a TAP interface run over a TUN interface.
    emulator: Option<Weak<Mutex<Emulator>>>,
}

/// What the crate keeps.
#[derive(Debug)]
pub(crate) struct State {
    /// Each interface the crate made.
    made: Vec<Made>,
    /// Each route the crate added, as [`crate::prefer`] keeps it.
    pub(crate) routes: Vec<crate::prefer::Entry>,
    /// Each set of resolvers of the program's, as [`crate::order`] keeps it.
    pub(crate) resolvers: Vec<crate::order::Set>,
    /// Each route taken from an advertisement, as [`crate::advert`] keeps
    /// it.
    pub(crate) taken: Vec<crate::advert::Taken>,
    /// Each address [`crate::system::add_address`] made, as its interface,
    /// the address and the tag it was made with: the ones the program may
    /// take back, with that tag.
    pub(crate) addresses: Vec<(u32, crate::Prefix, u8)>,
    /// The name of each interface the crate did not make that the
    /// program changed, by index, as it was then: an index whose interface
    /// has another name now, or none, is another interface's, and what is
    /// kept under it is forgotten.
    foreign: Vec<(u32, String)>,
}

static STATE: Mutex<State> = Mutex::new(State {
    made: Vec::new(),
    routes: Vec::new(),
    resolvers: Vec::new(),
    taken: Vec::new(),
    addresses: Vec::new(),
    foreign: Vec::new(),
});

/// The most interfaces the crate did not make whose names it keeps.
const MAX_FOREIGN: usize = 4 * crate::MAX_ENTRIES;

/// Returns what the crate keeps, locked.
///
/// Hold the lock for reads and writes of the tables alone: never call the
/// system, a closure of an interface or another function of this module
/// while holding it, and let no [`Arc`] of an interface's go out of scope
/// under it, since its drop may reach the system.
pub(crate) fn lock() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps an interface the crate made.
pub(crate) fn made(
    live: &Arc<Live>,
    mtus: Option<&Arc<Mtus>>,
    reserve: Option<&Arc<Reserve>>,
    emulator: Option<&Arc<Mutex<Emulator>>>,
) {
    let mut state = lock();
    state.made.retain(|m| m.live.strong_count() > 0);
    state.made.push(Made {
        live: Arc::downgrade(live),
        mtus: mtus.map(Arc::downgrade),
        reserve: reserve.map(Arc::downgrade),
        emulator: emulator.map(Arc::downgrade),
    });
}

impl State {
    /// Only a system tunnel keeps its reserve routes in the crate.
    #[cfg(target_os = "macos")]
    pub(crate) fn packet_tunnel(&self, index: u32) -> bool {
        self.find(index).is_some_and(|m| m.reserve.is_some())
    }

    /// Returns the interface the crate made that has index `index` now.
    fn find(&self, index: u32) -> Option<&Made> {
        self.made
            .iter()
            .find(|m| m.live.upgrade().is_some_and(|l| l.index() == index))
    }
}

/// Returns the route MTUs the crate holds to for interface `index`, where
/// it made the interface and holds to them.
pub(crate) fn mtus(index: u32) -> Option<Arc<Mtus>> {
    lock().find(index)?.mtus.as_ref()?.upgrade()
}

/// Returns the networks that take precedence over a less specific
/// route's MTU, for each interface whose MTUs the crate enforces.
/// Take the snapshot here and release the lock before updating them.
pub(crate) fn beside() -> Vec<(Arc<Mtus>, Vec<crate::Prefix>)> {
    let state = lock();
    state
        .made
        .iter()
        .filter_map(|made| {
            let limits = made.mtus.as_ref()?.upgrade()?;
            let index = made.live.upgrade()?.index();
            let addresses = state
                .addresses
                .iter()
                .filter(|a| a.0 == index)
                .map(|a| a.1.network());
            let learned = state
                .taken
                .iter()
                .filter(|r| r.0 == index)
                .map(|r| r.2.destination());
            Some((limits, addresses.chain(learned).collect()))
        })
        .collect()
}

/// Returns the interfaces the program gave resolvers with `tag`, and the
/// addresses it added with it, each with its interface.
pub(crate) fn with_tag(tag: u8) -> (Vec<u32>, Vec<(u32, crate::Prefix)>) {
    let state = lock();
    let resolvers = state.resolvers.iter().filter(|s| s.tag == tag);
    let addresses = state.addresses.iter().filter(|a| a.2 == tag);
    (
        resolvers.map(|s| s.index).collect(),
        addresses.map(|a| (a.0, a.1)).collect(),
    )
}

/// Returns the emulator of every emulated TAP interface, with its index.
pub(crate) fn emulators() -> Vec<(u32, Arc<Mutex<Emulator>>)> {
    lock()
        .made
        .iter()
        .filter_map(|m| Some((m.live.upgrade()?.index(), m.emulator.as_ref()?.upgrade()?)))
        .collect()
}

/// Returns the routes in reserve of every tunnel that holds any.
pub(crate) fn reserves() -> Vec<Arc<Reserve>> {
    lock()
        .made
        .iter()
        .filter_map(|m| m.reserve.as_ref()?.upgrade())
        .collect()
}

/// Files everything of interface `live` under `index`, the index the system
/// gave it anew, and gives it `name`: Android makes a new interface for a
/// tunnel established anew.
pub(crate) fn moved(live: &Live, name: String, index: u32) {
    let mut state = lock();
    let old = live.index();
    if old == index {
        return;
    }
    let State {
        made: _,
        routes,
        resolvers,
        taken,
        addresses,
        foreign: _,
    } = &mut *state;
    // An interface the crate made follows its `Live`, which changes below.
    for e in routes.iter_mut().filter(|e| e.0 == old) {
        e.0 = index;
    }
    for s in resolvers.iter_mut().filter(|s| s.index == old) {
        s.index = index;
    }
    for t in taken.iter_mut().filter(|t| t.0 == old) {
        t.0 = index;
    }
    for a in addresses.iter_mut().filter(|a| a.0 == old) {
        a.0 = index;
    }
    live.set(name, index);
}

/// Files everything of the interface the crate made whose index is `old`
/// under `index`, and gives it `name`, as [`moved`] does: for a tunnel
/// that knows its own index, and moves what is kept of it as it is
/// established anew.
#[cfg_attr(
    not(target_os = "android"),
    expect(dead_code, reason = "Android establishes a tunnel anew")
)]
pub(crate) fn moved_from(old: u32, name: String, index: u32) {
    let live = lock()
        .made
        .iter()
        .filter_map(|m| m.live.upgrade())
        .find(|l| l.index() == old);
    if let Some(live) = live {
        moved(&live, name, index);
    }
}

/// Forgets everything kept for interface `index`, which has gone and taken
/// its routes with it: the system may give its index to another.
pub(crate) fn gone(index: u32) {
    lock().forget(index);
}

impl State {
    /// Forgets everything kept under `index`.
    fn forget(&mut self, index: u32) {
        let State {
            made,
            routes,
            resolvers,
            taken,
            addresses,
            foreign,
        } = self;
        made.retain(|m| m.live.upgrade().is_some_and(|l| l.index() != index));
        routes.retain(|e| e.0 != index);
        resolvers.retain(|s| s.index != index);
        taken.retain(|t| t.0 != index);
        addresses.retain(|a| a.0 != index);
        foreign.retain(|f| f.0 != index);
    }
}

/// Takes `all`, the system's interfaces now by index and name, before the
/// program changes interface `index`: forgets what is kept under each
/// index of an interface the crate did not make that has gone or is
/// another's now, as the system gives a free index to the next interface,
/// and keeps the name of `index`, where the crate did not make it, for
/// the next look.
///
/// Returns each such index that held a set of resolvers, which stays kept
/// for [`crate::resolver::retire`] to take out with the system's change:
/// the next set for its names comes in its place.
pub(crate) fn looked(all: &[(u32, &str)], index: u32) -> Vec<u32> {
    let mut state = lock();
    let made: Vec<u32> = state
        .made
        .iter()
        .filter_map(|m| m.live.upgrade().map(|l| l.index()))
        .collect();
    let stale: Vec<u32> = state
        .foreign
        .iter()
        .filter(|(i, name)| !made.contains(i) && !all.contains(&(*i, name.as_str())))
        .map(|(i, _)| *i)
        .collect();
    let mut resolved = Vec::new();
    for i in stale {
        let kept: Vec<crate::order::Set> = state
            .resolvers
            .iter()
            .filter(|s| s.index == i)
            .cloned()
            .collect();
        state.forget(i);
        if !kept.is_empty() {
            state.resolvers.extend(kept);
            resolved.push(i);
        }
    }
    if !made.contains(&index)
        && !state.foreign.iter().any(|f| f.0 == index)
        && let Some((_, name)) = all.iter().find(|(i, _)| *i == index)
        && state.foreign.len() < MAX_FOREIGN
    {
        state.foreign.push((index, (*name).to_string()));
    }
    resolved
}

/// Has the crate's own tests that read or clear what the crate keeps run
/// one at a time, since every test of the process shares it.
#[cfg(test)]
pub(crate) fn serial() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_foreign_interface_that_went_leaves_its_resolvers_for_their_successor() {
        let _serial = serial();
        let (a, b) = (9_500_001, 9_500_002);
        let r = crate::Resolvers::new([std::net::IpAddr::from([10, 0, 0, 1])]);
        let _ = looked(&[(a, "a"), (b, "b")], a);
        let _ = looked(&[(a, "a"), (b, "b")], b);
        crate::order::set(a, Some(&r.clone().preferred()), 5);
        crate::order::set(b, Some(&r), 6);
        // A goes: its set is kept for its retirement, which gives B's in
        // its place.
        assert_eq!(looked(&[(b, "b")], b), [a]);
        assert!(crate::order::of(a).is_some());
        let given = crate::order::set(a, None, 5);
        assert_eq!(given.others.len(), 1);
        assert_eq!(given.others[0].0, b);
        gone(b);
        lock().foreign.clear();
    }

    #[test]
    fn an_index_another_interface_took_keeps_nothing_of_the_first() {
        let _serial = serial();
        let route = crate::Route::new("10.66.0.0/16".parse().unwrap());
        // The program adds a route through an interface it did not make.
        looked(&[(9_100_001, "usb0"), (9_100_002, "eth0")], 9_100_001);
        crate::prefer::record(9_100_001, &route, 7);
        // It is still there: the route stays the program's.
        looked(&[(9_100_001, "usb0")], 9_100_002);
        assert!(crate::prefer::recorded(9_100_001, &route));
        // It went, and another interface has its index: the route is
        // forgotten, and the new interface's name is kept in its place.
        looked(&[(9_100_001, "utun9")], 9_100_001);
        assert!(!crate::prefer::recorded(9_100_001, &route));
        assert!(lock().foreign.contains(&(9_100_001, "utun9".to_string())));
        crate::prefer::record(9_100_001, &route, 7);
        // Gone altogether, the same.
        looked(&[], 9_100_003);
        assert!(!crate::prefer::recorded(9_100_001, &route));
        lock().foreign.clear();
    }
    use crate::advert::Advertised;

    /// What keeps an interface's records alive in a test.
    type Kept = (
        Arc<Live>,
        Arc<Mtus>,
        Arc<Advertised>,
        Arc<Reserve>,
        Arc<Mutex<Emulator>>,
    );

    /// Makes interface `index`, named `name`, with every record the crate
    /// keeps beside it, and returns what keeps them alive.
    fn interface(name: &str, index: u32) -> Kept {
        let live = Arc::new(Live::new(name.to_string(), index));
        let mtus = Arc::new(Mtus::default());
        let advertised = Advertised::new(
            Arc::clone(&live),
            Box::new(|_, _, _| Ok(())),
            Box::new(|_| false),
        );
        let reserve = Reserve::new(Box::new(|_, _| Ok(())), Box::new(move || index));
        let emulator = Arc::new(Mutex::new(Emulator::new([2, 0, 0, 0, 0, 1], &[], &[])));
        made(&live, Some(&mtus), Some(&reserve), Some(&emulator));
        let route = crate::Route::new(format!("10.{}.0.0/16", index % 200).parse().unwrap());
        crate::prefer::record(index, &route, 9);
        crate::order::set(
            index,
            Some(&crate::Resolvers::new([format!("10.{}.0.1", index % 200)
                .parse()
                .unwrap()])),
            9,
        );
        let mut state = lock();
        state
            .taken
            .push((index, None, route, None, Arc::downgrade(&advertised), 0));
        state.addresses.push((
            index,
            format!("10.{}.0.5/24", index % 200).parse().unwrap(),
            9,
        ));
        drop(state);
        (live, mtus, advertised, reserve, emulator)
    }

    /// Returns how many records of each table name interface `index`, in
    /// the order of [`State`]'s fields after the interfaces it made.
    fn count(index: u32) -> [usize; 4] {
        let state = lock();
        [
            state.routes.iter().filter(|e| e.0 == index).count(),
            state.resolvers.iter().filter(|s| s.index == index).count(),
            state.taken.iter().filter(|t| t.0 == index).count(),
            state.addresses.iter().filter(|a| a.0 == index).count(),
        ]
    }

    /// Returns whether interface `index` is one the crate made, with each
    /// record it keeps of its own: the MTUs, the reserve and the emulator.
    fn found(index: u32) -> [bool; 3] {
        let reserve = lock()
            .find(index)
            .and_then(|m| m.reserve.as_ref()?.upgrade())
            .is_some();
        [
            mtus(index).is_some(),
            reserve,
            emulators().iter().any(|(i, _)| *i == index),
        ]
    }

    #[test]
    fn a_move_and_a_removal_reach_every_table() {
        let _serial = serial();
        let moving = interface("t0", 60_001);
        let other = interface("t9", 60_009);
        assert_eq!(count(60_001), [1; 4]);
        assert_eq!(found(60_001), [true; 3]);
        moved(&moving.0, "t1".to_string(), 60_002);
        assert_eq!(moving.0.index(), 60_002);
        assert_eq!(count(60_001), [0; 4]);
        assert_eq!(found(60_001), [false; 3]);
        assert_eq!(count(60_002), [1; 4]);
        assert_eq!(found(60_002), [true; 3]);
        assert!(crate::advert::takes(60_002, "10.1.0.0/16".parse().unwrap()));
        gone(60_002);
        assert_eq!(count(60_002), [0; 4]);
        assert_eq!(found(60_002), [false; 3]);
        // The other interface keeps all it had.
        assert_eq!(count(60_009), [1; 4]);
        assert_eq!(found(60_009), [true; 3]);
        gone(60_009);
        drop((moving, other));
    }
}
