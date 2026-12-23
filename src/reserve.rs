//! Routes in reserve in a tunnel the system hands an app, which takes
//! every route of its own over the system's: the crate holds such a route
//! out of the tunnel while the system has a route to its destination
//! through another interface, and puts it in when the system has none, so
//! that it waits behind the system's route as on every other system. A
//! thread of its own follows the system's routes while a tunnel holds one.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::config::Route;

/// The most routes in reserve one tunnel holds: as many as a description
/// holds, so that none it describes is left out.
pub(crate) const MAX: usize = crate::config::MAX_ENTRIES;

/// Returns `route`, described in reserve, as the tunnel's settings hold it
/// while it is in: without its preference, and without its MTU, which a
/// tunnel the system hands an app keeps not and the crate holds to itself.
/// Every route in reserve goes in and out of the settings in this one form,
/// so that its removal finds what its addition put there.
fn taken(route: &Route) -> Route {
    route.held_preference(None).without_mtu()
}

/// Adds a route to the tunnel's settings, or with `false` removes it, and
/// has the system take them.
pub(crate) type Apply = Box<dyn Fn(&Route, bool) -> std::io::Result<()> + Send + Sync>;
/// Returns the tunnel's index now: Android gives a tunnel established anew
/// another.
pub(crate) type Current = Box<dyn Fn() -> u32 + Send + Sync>;

/// The routes in reserve of one tunnel.
pub(crate) struct Reserve {
    /// Each route as described, and whether the tunnel holds it now.
    routes: Mutex<Vec<(Route, bool)>>,
    /// Those of them taken from router advertisements, which a change of
    /// the description leaves.
    advertised: Mutex<Vec<Route>>,
    apply: Apply,
    current: Current,
}

impl std::fmt::Debug for Reserve {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reserve")
            .field("routes", &self.routes)
            .finish_non_exhaustive()
    }
}

/// Whether the thread that follows the system's routes runs.
static WATCHING: AtomicBool = AtomicBool::new(false);

impl Reserve {
    pub(crate) fn new(apply: Apply, current: Current) -> Arc<Reserve> {
        Arc::new(Reserve {
            routes: Mutex::new(Vec::new()),
            advertised: Mutex::new(Vec::new()),
            apply,
            current,
        })
    }

    /// Holds `routes`, the tunnel's routes in reserve now, and takes out of
    /// the tunnel those no longer described.
    ///
    /// # Errors
    ///
    /// Fails where the system does not take the tunnel's settings, or
    /// cannot say which routes it holds.
    pub(crate) fn set(&self, routes: &[Route]) -> std::io::Result<()> {
        {
            let mut held = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
            let taken_in = self.taken_in();
            let mut failed = None;
            // A route whose removal failed stays as held, as the tunnel
            // still holds it, for the undo of the change to find.
            held.retain(|(r, there)| {
                if routes.contains(r) || taken_in.contains(r) {
                    return true;
                }
                if *there && let Err(e) = (self.apply)(&taken(r), false) {
                    failed.get_or_insert(e);
                    return true;
                }
                false
            });
            if let Some(e) = failed {
                return Err(e);
            }
            for r in routes {
                if held.iter().any(|(h, _)| h == r) {
                    continue;
                }
                // A route left out would be neither in the tunnel nor
                // waiting: the change fails instead.
                if held.len() >= MAX + taken_in.len() {
                    return Err(std::io::Error::other(format!(
                        "more than {MAX} routes in reserve in one tunnel"
                    )));
                }
                held.push((*r, false));
            }
        }
        self.settle()?;
        if !routes.is_empty() {
            watch();
        }
        Ok(())
    }

    /// Forgets the routes in reserve not among `routes`, those the
    /// description keeps, and returns those of them the tunnel holds now,
    /// as its settings hold them, without their preference and MTU: the
    /// change that drops them takes them out
    /// of the tunnel's settings with the rest of it, in one commit, rather
    /// than by a commit of its own after, which would see them beside the
    /// change's other routes and addresses.
    pub(crate) fn leave(&self, routes: &[Route]) -> Vec<Route> {
        let mut held = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        let taken_in = self.taken_in();
        let mut leaving = Vec::new();
        held.retain(|(r, there)| {
            if routes.contains(r) || taken_in.contains(r) {
                return true;
            }
            if *there {
                leaving.push(taken(r));
            }
            false
        });
        leaving
    }

    /// Returns the routes in reserve taken from router advertisements.
    fn taken_in(&self) -> Vec<Route> {
        self.advertised
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Holds `route`, taken in reserve from a router advertisement, beside
    /// those described, or with `add` false holds it no more and takes it
    /// out of the tunnel. Their number is the taker's to bound.
    ///
    /// # Errors
    ///
    /// Fails as [`Reserve::set`] does, and then holds what it held before.
    pub(crate) fn advertised(&self, route: &Route, add: bool) -> std::io::Result<()> {
        let list = || {
            self.advertised
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        if !add {
            let mut held = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
            if held.iter().any(|(r, there)| r == route && *there) {
                (self.apply)(&taken(route), false)?;
            }
            held.retain(|(r, _)| r != route);
            list().retain(|r| r != route);
            return Ok(());
        }
        {
            let mut held = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
            if !held.iter().any(|(r, _)| r == route) {
                held.push((*route, false));
                list().push(*route);
            }
        }
        if let Err(e) = self.settle() {
            let _ = self.advertised(route, false);
            return Err(e);
        }
        watch();
        Ok(())
    }

    /// Returns whether `route`, described in reserve, waits out of the
    /// tunnel behind a route of the system's.
    pub(crate) fn waits(&self, route: &Route) -> bool {
        self.routes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(r, there)| r == route && !there)
    }

    /// Puts each route in the tunnel where the system has no route to its
    /// destination through another interface, and takes it out where it
    /// has.
    fn settle(&self) -> std::io::Result<()> {
        let mut held = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        if held.is_empty() {
            return Ok(());
        }
        let table = crate::route::list().map_err(std::io::Error::other)?;
        // Android lists the default routes of networks no app's traffic
        // may take, such as one for a carrier's calls, which are not among
        // those it has for the app.
        let defaults = if cfg!(target_os = "android") {
            Some(crate::route::defaults().map_err(std::io::Error::other)?)
        } else {
            None
        };
        let me = (self.current)();
        for (r, there) in held.iter_mut() {
            let to = r.destination();
            let behind = match &defaults {
                Some(d) if to.is_default() => d
                    .iter()
                    .any(|s| s.index != me && s.ipv6 == to.address().is_ipv6()),
                _ => table
                    .iter()
                    .any(|s| s.index != me && s.route.destination() == to),
            };
            if behind == *there {
                (self.apply)(&taken(r), !behind)?;
                *there = !behind;
            }
        }
        Ok(())
    }
}

/// Follows the system's routes while a tunnel holds a route in reserve,
/// and settles each tunnel's when they change.
fn watch() {
    if WATCHING.swap(true, Ordering::AcqRel) {
        return;
    }
    let alive = crate::state::reserves;
    let started = std::thread::Builder::new()
        .name("nethertun-reserve".to_string())
        .spawn(move || {
            let mut failed = false;
            if let Ok(watch) = crate::route::Watch::new() {
                // What changed before the watch opened is seen now.
                for t in alive() {
                    let _ = t.settle();
                }
                loop {
                    let tunnels = alive();
                    if tunnels.iter().all(|t| {
                        t.routes
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .is_empty()
                    }) {
                        break;
                    }
                    drop(tunnels);
                    match watch.changed(Duration::from_secs(1)) {
                        Ok(true) => {
                            for t in alive() {
                                let _ = t.settle();
                            }
                        }
                        Ok(false) => {}
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
            } else {
                failed = true;
            }
            WATCHING.store(false, Ordering::Release);
            // A route held while the thread ended is followed anew; after a
            // failed watch, at the next change of a tunnel's routes, not at
            // once.
            if !failed
                && alive().iter().any(|t| {
                    !t.routes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .is_empty()
                })
            {
                watch();
            }
        });
    if started.is_err() {
        WATCHING.store(false, Ordering::Release);
    }
}

// Android reads the system's routes through an app's context, which the
// unit tests have not.
#[cfg(test)]
#[cfg(not(target_os = "android"))]
mod tests {
    use super::*;

    /// The changes a tunnel was given: each route, and whether it went in.
    type Changes = Arc<Mutex<Vec<(Route, bool)>>>;

    /// A reserve whose tunnel records each change, and fails the next
    /// removal where `fail` is set.
    fn reserve() -> (Arc<Reserve>, Changes, Arc<AtomicBool>) {
        let changes = Arc::new(Mutex::new(Vec::new()));
        let fail = Arc::new(AtomicBool::new(false));
        let (c, f) = (Arc::clone(&changes), Arc::clone(&fail));
        let apply: Apply = Box::new(move |r, add| {
            if !add && f.swap(false, Ordering::AcqRel) {
                return Err(std::io::Error::other("refused"));
            }
            c.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((*r, add));
            Ok(())
        });
        // An index no interface has: every route of the system's is
        // through another.
        (Reserve::new(apply, Box::new(|| 0)), changes, fail)
    }

    /// A destination the machine is taken to have no route to.
    fn route() -> Route {
        Route::new("10.95.0.0/16".parse().unwrap()).reserve()
    }

    fn there(r: &Reserve) -> Vec<(Route, bool)> {
        r.routes.lock().unwrap().clone()
    }

    #[test]
    fn a_route_whose_removal_failed_stays_held() {
        let (r, changes, fail) = reserve();
        r.set(&[route()]).unwrap();
        assert_eq!(there(&r), [(route(), true)]);
        assert_eq!(*changes.lock().unwrap(), [(taken(&route()), true)]);
        fail.store(true, Ordering::Release);
        r.set(&[]).unwrap_err();
        // The tunnel holds it still, and so does the list.
        assert_eq!(there(&r), [(route(), true)]);
        assert!(!r.waits(&route()));
        // The undo finds it in, and changes nothing.
        r.set(&[route()]).unwrap();
        assert_eq!(changes.lock().unwrap().len(), 1);
        r.set(&[]).unwrap();
        assert_eq!(there(&r), []);
    }

    #[test]
    fn a_route_with_an_mtu_goes_out_as_it_went_in() {
        let (r, changes, _) = reserve();
        let route = route().with_mtu(1280);
        r.set(&[route]).unwrap();
        r.set(&[]).unwrap();
        let plain = Route::new("10.95.0.0/16".parse().unwrap());
        assert_eq!(*changes.lock().unwrap(), [(plain, true), (plain, false)]);
        // The change that drops it is given the same form.
        r.set(&[route]).unwrap();
        assert_eq!(r.leave(&[]), [plain]);
    }

    #[test]
    fn every_route_a_description_holds_is_held_and_no_more() {
        let (r, changes, _) = reserve();
        let routes: Vec<Route> = (0..=MAX)
            .map(|i| {
                let [_, _, a, b] = u32::try_from(i).unwrap().to_be_bytes();
                Route::new(format!("10.95.{a}.{b}/32").parse().unwrap()).reserve()
            })
            .collect();
        r.set(&routes[..MAX]).unwrap();
        assert_eq!(there(&r).len(), MAX);
        assert_eq!(changes.lock().unwrap().len(), MAX);
        // One more is refused, not left out.
        r.set(&routes).unwrap_err();
        assert!(!r.waits(&routes[MAX]));
        r.set(&[]).unwrap();
        assert_eq!(there(&r), []);
    }

    #[test]
    fn a_route_leaving_the_description_is_given_to_the_change() {
        let (r, changes, _) = reserve();
        r.set(&[route()]).unwrap();
        // The change takes it out of the tunnel with the rest of it; the
        // reserve changes nothing itself.
        assert_eq!(r.leave(&[]), [taken(&route())]);
        assert_eq!(there(&r), []);
        assert_eq!(changes.lock().unwrap().len(), 1);
        r.set(&[]).unwrap();
        assert_eq!(changes.lock().unwrap().len(), 1);
        // One the description keeps, or one out of the tunnel, is not
        // given.
        r.set(&[route()]).unwrap();
        assert_eq!(r.leave(&[route()]), []);
        r.routes.lock().unwrap()[0].1 = false;
        assert_eq!(r.leave(&[]), []);
    }

    #[test]
    fn an_advertised_route_is_held_beside_the_described() {
        let (r, changes, fail) = reserve();
        let learned = Route::new("2001:db8:95::/48".parse().unwrap()).reserve();
        r.advertised(&learned, true).unwrap();
        r.advertised(&learned, true).unwrap();
        assert_eq!(there(&r), [(learned, true)]);
        // A change of the description leaves it.
        r.set(&[route()]).unwrap();
        r.set(&[]).unwrap();
        assert_eq!(there(&r), [(learned, true)]);
        fail.store(true, Ordering::Release);
        r.advertised(&learned, false).unwrap_err();
        assert_eq!(there(&r), [(learned, true)]);
        r.advertised(&learned, false).unwrap();
        assert_eq!(there(&r), []);
        assert_eq!(
            changes.lock().unwrap().last(),
            Some(&(taken(&learned), false))
        );
    }
}
