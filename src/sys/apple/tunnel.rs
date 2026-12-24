//! The interface of a packet tunnel a Network Extension provider holds:
//! each change of a description goes into the tunnel's settings, and the
//! settings are handed to the provider in one piece when the change is
//! complete, since that is how the system takes them.

use std::io;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::Claim;
use super::ne::{self, Settings};
use super::rtsock;
use crate::config::{Prefix, Route};
use crate::iface::State;
use crate::tunnel::SystemTunnel;

/// How long the system may take to hold the settings it was handed.
const SETTLE: Duration = Duration::from_secs(5);

/// A packet tunnel's interface, and the settings it was last handed.
#[derive(Debug)]
pub(crate) struct Tunnel {
    /// The tunnel the system handed the app, whose reference keeps the
    /// provider alive for as long as anything holds the interface.
    system: SystemTunnel,
    name: String,
    index: u32,
    /// The settings a change in progress has given so far, which the next
    /// [`Tunnel::commit`] hands over.
    settings: Mutex<Settings>,
    /// What the provider was handed. Its lock is held while settings are
    /// handed over, so one change at a time reaches the provider, and
    /// [`Tunnel::close`] waits for a change in progress.
    given: Mutex<Given>,
}

/// What a packet tunnel's provider was handed.
#[derive(Debug, Default)]
struct Given {
    /// The settings the provider last said it took; `None` where it has
    /// taken none, or did not say how a change ended.
    acknowledged: Option<Settings>,
    /// Whether the provider was ever handed settings, which the interface
    /// clears when it goes.
    handed: bool,
    /// Set when the interface goes: nothing reaches the provider after.
    closed: bool,
    /// The provider, claimed until it cleared the settings: another interface
    /// made of it before would lose its own to a later try.
    claim: Option<Claim>,
}

impl Tunnel {
    pub(crate) fn new(system: &SystemTunnel, name: &str, index: u32) -> Tunnel {
        Tunnel {
            system: system.clone(),
            name: name.to_string(),
            index,
            settings: Mutex::new(Settings::default()),
            given: Mutex::new(Given {
                claim: Some(Claim::join(system)),
                ..Given::default()
            }),
        }
    }

    fn settings(&self) -> io::Result<MutexGuard<'_, Settings>> {
        self.settings
            .lock()
            .map_err(|_| io::Error::other("the tunnel's settings were poisoned"))
    }

    fn given(&self) -> MutexGuard<'_, Given> {
        self.given
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Hands the provider `settings`, or with `None` clears its settings,
    /// and waits for it to say it took them.
    fn hand(&self, settings: Option<&Settings>) -> io::Result<()> {
        ne::apply(&self.system, settings, SETTLE)
    }

    pub(crate) fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        self.settings()?.mtu = Some(mtu);
        Ok(())
    }

    pub(crate) fn add_address(&self, address: Prefix, bare: bool) -> io::Result<()> {
        self.settings()?.add_address(address, bare);
        Ok(())
    }

    pub(crate) fn remove_address(&self, address: Prefix) -> io::Result<()> {
        self.settings()?.remove_address(address);
        Ok(())
    }

    pub(crate) fn add_route(&self, route: &Route) -> io::Result<()> {
        self.settings()?.add_route(route);
        Ok(())
    }

    pub(crate) fn set_resolvers(&self, resolvers: Option<&crate::Resolvers>) -> io::Result<()> {
        self.settings()?.resolvers = resolvers.cloned();
        Ok(())
    }

    pub(crate) fn remove_route(&self, route: &Route) -> io::Result<()> {
        self.settings()?.routes.retain(|r| r != route);
        Ok(())
    }

    /// Returns the settings a change in progress has given so far.
    pub(crate) fn pending(&self) -> Option<Settings> {
        self.settings().ok().map(|s| s.clone())
    }

    /// Puts `settings`, from before a change that failed, back in place of
    /// what the change has given, as [`Settings::put_back`] does, which the
    /// next [`Tunnel::commit`] hands over: under the hold every change of
    /// the settings takes, so no route moved meanwhile is lost.
    pub(crate) fn put_back(&self, settings: Settings) {
        if let Ok(mut s) = self.settings() {
            s.put_back(settings);
        }
    }

    /// Ends the tunnel's changes, and clears the settings the interface
    /// gave the provider: the interface is going, and with it its routes
    /// and resolvers, as an interface the crate made takes them when it
    /// goes. A change in progress on another thread, such as a route in
    /// reserve moving, finishes first, and none reaches the provider after.
    ///
    /// # Errors
    ///
    /// Fails where the provider does not say that it cleared them. A later
    /// call asks it again.
    pub(crate) fn close(&self) -> io::Result<()> {
        let mut given = self.given();
        given.closed = true;
        given.acknowledged = None;
        if given.handed {
            self.hand(None)?;
            given.handed = false;
        }
        given.claim = None;
        Ok(())
    }

    /// Moves a route beside a change in progress. Give the provider
    /// only the change to the settings it acknowledged, then make the
    /// same change in the pending description.
    pub(crate) fn route_now(&self, route: &Route, add: bool) -> io::Result<()> {
        let change = |s: &mut Settings| {
            if add {
                s.add_route(route);
            } else {
                s.routes.retain(|r| r != route);
            }
        };
        let mut given = self.given();
        if given.closed {
            return Ok(());
        }
        let mut next = given.acknowledged.clone().ok_or_else(|| {
            io::Error::other("the provider has not acknowledged the tunnel settings")
        })?;
        change(&mut next);
        if given.acknowledged.as_ref() != Some(&next) {
            ne::check(&next)?;
            self.hand(Some(&next))?;
            given.acknowledged = Some(next);
        }
        change(&mut *self.settings()?);
        Ok(())
    }

    /// Hands the settings to the provider, waits for it to say it took
    /// them, then waits until the utun holds their addresses and MTU, and
    /// none of the addresses it was last handed that they leave out.
    pub(crate) fn commit(&self) -> io::Result<()> {
        // The settings are read once this commit's turn comes: two writers
        // that commit one after the other hand the provider what both gave,
        // never an earlier reading after a later one.
        let mut given = self.given();
        let s = self.settings()?.clone();
        ne::check(&s)?;
        if given.closed {
            return Ok(());
        }
        let before = given.acknowledged.clone();
        if before.as_ref() != Some(&s) {
            given.handed = true;
            if let Err(e) = self.hand(Some(&s)) {
                // What the provider holds now is not known.
                given.acknowledged = None;
                return Err(e);
            }
            given.acknowledged = Some(s.clone());
        }
        let left: Vec<Prefix> = before
            .map(|b| b.addresses)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| !s.addresses.contains(a))
            .collect();
        let end = Instant::now() + SETTLE;
        loop {
            let link = rtsock::link_state(&self.name)?;
            let held = s.addresses.iter().all(|a| link.addresses.contains(a))
                && !left.iter().any(|a| link.addresses.contains(a))
                && s.mtu.is_none_or(|m| m == link.mtu);
            if held {
                return Ok(());
            }
            if Instant::now() >= end {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the system did not take the tunnel's settings",
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn state(&self) -> io::Result<State> {
        let link = rtsock::link_state(&self.name)?;
        // The system's routes through the utun carry no mark of the
        // crate's; those of the settings are what the provider holds.
        let held: Vec<Route> = rtsock::dump()
            .unwrap_or_default()
            .into_iter()
            .filter(|e| u32::from(e.index) == self.index)
            .map(|e| Route::held(e.prefix, e.gateway, None, None, false))
            .collect();
        let acknowledged = self.given().acknowledged.clone().unwrap_or_default();
        let routes = acknowledged
            .routes
            .iter()
            .map(|r| {
                held.iter()
                    .find(|h| r.matches(h))
                    .copied()
                    // A route the table does not show, such as one the
                    // sandbox hides, is taken as the provider said it took
                    // it; one it never said it took is not there.
                    .unwrap_or(*r)
            })
            .collect();
        Ok(State {
            mtu: link.mtu,
            up: true,
            mac: None,
            addresses: link.addresses,
            routes,
            mtus_differ: false,
            moved: None,
        })
    }
}

/// Fails for a route in reserve of `config` that a packet tunnel's settings
/// could not hold once the crate puts it in, as it does while the system has
/// no route to its destination: checked before anything changes, since the
/// provider would refuse it only then, when no caller hears of it. The
/// settings checked hold every route of the description at once, as when no
/// route of the system's holds any destination back.
pub(crate) fn check_reserve(config: &crate::Config) -> io::Result<()> {
    // The system's own scoped default route, which the scoped routes stand on, is
    // there for the versions the tunnel has an address of.
    let version = |r: &Route| r.destination().address().is_ipv6();
    if let Some(r) = config.routes.iter().filter(|r| r.is_scoped()).find(|r| {
        !config
            .addresses
            .iter()
            .any(|a| a.address().is_ipv6() == version(r))
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a packet tunnel needs an address of the version of its scoped route {r}"),
        ));
    }
    let reserve = Some(crate::Preference::Reserve);
    let routes = || config.routes.iter().filter(|r| !r.is_scoped());
    if !routes().any(|r| r.preference() == reserve) {
        return Ok(());
    }
    ne::check(&Settings {
        routes: routes()
            .map(|r| {
                let r = r.without_mtu();
                if r.preference() == reserve {
                    r.held_preference(None)
                } else {
                    r
                }
            })
            .collect(),
        ..Settings::of(config)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ne::fake::{ANSWER, Answer, HANDED};

    #[test]
    fn a_route_in_reserve_the_settings_could_not_hold_is_refused_before() {
        let base = crate::Config::new("utun").with_address("10.0.0.5/24".parse().unwrap());
        let reserve = |r: Route| base.clone().with_route(r.reserve());
        let r = Route::new("10.91.0.0/16".parse().unwrap());
        check_reserve(&reserve(r)).unwrap();
        check_reserve(&reserve(r.with_mtu(1280))).unwrap();
        // A table, which a packet tunnel has not.
        let e = check_reserve(&reserve(r.with_table(5))).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported, "{e}");
        // A route of a version the tunnel has no address of.
        let v6 = Route::new("fd00:91::/32".parse().unwrap());
        let e = check_reserve(&reserve(v6)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        // Resolvers for some domains alone beside a default route.
        let domains =
            crate::Resolvers::new(["10.0.0.53".parse().unwrap()]).with_domain("corp.example");
        let default = Route::new("0.0.0.0/0".parse().unwrap());
        let e = check_reserve(&reserve(default).with_resolvers(domains)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported, "{e}");
        // A scoped route stays out of the settings, so beside a route in
        // reserve it is no route of every socket's, but it too needs an
        // address of its version.
        let scoped = |r: Route| reserve(default).with_route(r.with_scope());
        check_reserve(&scoped(r)).unwrap();
        let e = check_reserve(&scoped(v6)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        // Without a route in reserve, nothing is checked here.
        check_reserve(&base.clone().with_route(v6)).unwrap();
    }

    fn handed() -> Vec<bool> {
        HANDED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn answer(a: Answer) {
        *ANSWER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = a;
    }

    /// A provider and the loopback interface, whose addresses the settings
    /// name, so that a commit changes nothing of the machine.
    fn tunnel() -> (Tunnel, usize) {
        let provider = ne::fake::provider();
        // SAFETY: the provider is live; the tunnel retains it.
        let system = unsafe { SystemTunnel::apple(provider) };
        ne::fake::release_object(provider);
        let index = rtsock::index_of("lo0").unwrap();
        let t = Tunnel::new(&system, "lo0", index);
        t.add_address("127.0.0.1/8".parse().unwrap(), false)
            .unwrap();
        t.add_route(&"127.0.0.0/8".parse().unwrap()).unwrap();
        (t, provider as usize)
    }

    #[test]
    fn the_provider_is_held_while_anything_holds_its_tunnel() {
        let _serial = crate::state::serial();
        let provider = ne::fake::provider();
        assert_eq!(ne::fake::retains(provider), 1);
        // SAFETY: the provider is live.
        let system = unsafe { SystemTunnel::apple(provider) };
        let copy = system.clone().with_remote("192.0.2.1".parse().unwrap());
        assert_eq!(ne::fake::retains(provider), 2);
        drop(system);
        let t = Tunnel::new(&copy, "lo0", 1);
        drop(copy);
        // The app's own reference may go: the interface's keeps it.
        assert_eq!(ne::fake::retains(provider), 2);
        drop(t);
        assert_eq!(ne::fake::retains(provider), 1);
        ne::fake::release_object(provider);
    }

    #[test]
    fn withdrawing_a_route_leaves_a_pending_description_pending() {
        let _serial = crate::state::serial();
        answer(Answer::Took);
        let (t, _) = tunnel();
        let other = Route::new("10.80.0.0/16".parse().unwrap());
        t.add_route(&other).unwrap();
        t.commit().unwrap();
        // One route still needs the address the new description drops.
        t.remove_address("127.0.0.1/8".parse().unwrap()).unwrap();
        t.route_now(&other, false).unwrap();
        let pending = t.pending().unwrap();
        assert_eq!(pending.addresses, []);
        assert!(!pending.routes.contains(&other));
        let held = t.given().acknowledged.clone().unwrap();
        assert_eq!(held.addresses.len(), 1);
        assert!(!held.routes.contains(&other));
        t.close().unwrap();
    }

    #[test]
    fn a_commit_waits_for_the_provider_and_a_close_clears_it() {
        let _serial = crate::state::serial();
        HANDED.lock().unwrap().clear();
        answer(Answer::Took);
        let (t, _) = tunnel();
        t.commit().unwrap();
        assert_eq!(handed(), [true]);
        // Settings the provider took already are not handed again.
        t.commit().unwrap();
        assert_eq!(handed(), [true]);
        assert_eq!(t.state().unwrap().routes.len(), 1);

        answer(Answer::Refused);
        t.add_route(&"10.80.0.0/16".parse().unwrap()).unwrap();
        let e = t.commit().unwrap_err();
        assert!(e.to_string().contains("refused"), "{e}");
        // A route the provider refused is not taken as held.
        assert_eq!(t.state().unwrap().routes, []);

        // A close the provider refuses fails, and the next asks it again.
        assert!(t.close().is_err());
        assert_eq!(handed(), [true, true, false]);
        // No other interface takes the provider in between, whose settings
        // that would clear.
        assert_eq!(
            Claim::take(&t.system).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        answer(Answer::Took);
        t.close().unwrap();
        drop(Claim::take(&t.system).unwrap());
        assert_eq!(handed(), [true, true, false, false]);
        // Nothing reaches the provider once the interface goes.
        t.commit().unwrap();
        t.close().unwrap();
        assert_eq!(handed(), [true, true, false, false]);
    }

    #[test]
    fn a_commit_hands_what_every_writer_gave_before_its_turn() {
        let _serial = crate::state::serial();
        answer(Answer::Took);
        let (t, _) = tunnel();
        let later: Route = "127.1.0.0/16".parse().unwrap();
        std::thread::scope(|scope| {
            // Another commit holds the turn while this one starts, and a
            // second writer adds its route meanwhile.
            let turn = t.given();
            let first = scope.spawn(|| t.commit());
            std::thread::sleep(Duration::from_millis(100));
            t.add_route(&later).unwrap();
            drop(turn);
            first.join().unwrap().unwrap();
        });
        let taken = t.given().acknowledged.clone().unwrap();
        assert!(taken.routes.contains(&later), "{:?}", taken.routes);
        t.close().unwrap();
    }

    #[test]
    fn a_tunnel_never_handed_settings_clears_nothing() {
        let _serial = crate::state::serial();
        HANDED.lock().unwrap().clear();
        let (t, _) = tunnel();
        t.close().unwrap();
        assert_eq!(handed(), [false; 0]);
    }
}
