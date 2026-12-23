//! The settings of a tunnel the system hands an app, which the system
//! takes in one piece: on Android a `VpnService.Builder`'s, on Apple's
//! systems a packet tunnel's.

use crate::config::{Prefix, Route};

/// What a handed tunnel's settings hold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) mtu: Option<u32>,
    pub(crate) addresses: Vec<Prefix>,
    /// Those of the addresses whose networks' routes are among `routes`,
    /// where the description gives them a preference.
    pub(crate) bare: Vec<Prefix>,
    pub(crate) routes: Vec<Route>,
    pub(crate) resolvers: Option<crate::Resolvers>,
}

impl Settings {
    /// Returns the settings of a description.
    #[cfg_attr(
        not(any(
            target_os = "android",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "macos"
        )),
        expect(dead_code, reason = "only the systems that hand a tunnel")
    )]
    pub(crate) fn of(config: &crate::Config) -> Settings {
        Settings {
            mtu: config.mtu,
            addresses: config.addresses.clone(),
            bare: config
                .addresses
                .iter()
                .filter(|a| config.routes_network_of(**a))
                .copied()
                .collect(),
            routes: config.routes.clone(),
            resolvers: config.resolvers.clone(),
        }
    }

    /// Adds an address: with `bare`, without the route to its network.
    pub(crate) fn add_address(&mut self, address: Prefix, bare: bool) {
        if !self.addresses.contains(&address) {
            self.addresses.push(address);
        }
        self.bare.retain(|a| *a != address);
        if bare {
            self.bare.push(address);
        }
    }

    pub(crate) fn remove_address(&mut self, address: Prefix) {
        self.addresses.retain(|a| *a != address);
        self.bare.retain(|a| *a != address);
    }

    /// Returns the addresses as an Android tunnel is handed them. Android
    /// adds a route to the network of each address by itself, so one of
    /// `bare` is handed as a host's, alone in its network.
    #[cfg_attr(
        not(any(target_os = "android", test)),
        expect(dead_code, reason = "Android's alone")
    )]
    pub(crate) fn lone_addresses(&self) -> Vec<Prefix> {
        self.addresses
            .iter()
            .map(|a| {
                if self.bare.contains(a) {
                    Prefix::host(a.address())
                } else {
                    *a
                }
            })
            .collect()
    }

    /// Returns the routes the system is handed: one to each destination
    /// described, a preferred one first, since every route of the tunnel
    /// leads into it alike; and the network of each address, which
    /// every other interface routes to itself with the address, and a
    /// handed tunnel only where it is told, but where `bare` says that the
    /// description orders that route.
    #[cfg_attr(
        not(any(
            target_os = "android",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "macos"
        )),
        expect(dead_code, reason = "only the systems that hand a tunnel")
    )]
    pub(crate) fn routed(&self) -> Vec<Route> {
        let mut by_metric = self.routes.clone();
        by_metric.sort_by_key(|r| r.preference().is_none());
        let mut all: Vec<Route> = Vec::new();
        for r in by_metric {
            if !all.iter().any(|a| a.destination() == r.destination()) {
                all.push(r);
            }
        }
        for a in self.addresses.iter().filter(|a| !self.bare.contains(a)) {
            let net = Route::new(a.network());
            if !all.iter().any(|r| r.destination() == net.destination()) {
                all.push(net);
            }
        }
        all
    }

    /// Takes the MTU, addresses and resolvers of `before`, the settings
    /// from before a change that failed, in place of these, an unset MTU
    /// included, and keeps the routes these hold: the undoing of the
    /// change puts its own routes back step by step, and the routes the
    /// crate moved by itself meanwhile, a route in reserve or one from an
    /// advertisement, stay as moved, as the records of what moved them
    /// say. The routes keep the order they had before where they still
    /// are, so that settings put back as they were compare as equal.
    #[cfg_attr(
        not(any(
            target_os = "android",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "macos"
        )),
        expect(dead_code, reason = "only the systems that hand a tunnel")
    )]
    pub(crate) fn put_back(&mut self, before: Settings) {
        let mut routes: Vec<Route> = before
            .routes
            .into_iter()
            .filter(|r| self.routes.contains(r))
            .collect();
        for r in &self.routes {
            if !routes.contains(r) {
                routes.push(*r);
            }
        }
        *self = Settings { routes, ..before };
    }

    pub(crate) fn add_route(&mut self, route: &Route) {
        if !self.routes.contains(route) {
            self.routes.push(*route);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_put_back_keeps_the_routes_moved_meanwhile() {
        let r = |p: &str| Route::new(p.parse().unwrap());
        let before = Settings {
            mtu: None,
            addresses: vec!["10.7.0.1/24".parse().unwrap()],
            bare: Vec::new(),
            routes: vec![r("10.80.0.0/16"), r("10.81.0.0/16"), r("10.82.0.0/16")],
            resolvers: None,
        };
        // A change set an MTU, an address and resolvers, and the undoing
        // put its routes back; meanwhile a route in reserve came in and an
        // advertised route went, which their records say.
        let mut now = Settings {
            mtu: Some(1300),
            addresses: vec!["10.9.0.1/24".parse().unwrap()],
            bare: Vec::new(),
            routes: vec![r("10.82.0.0/16"), r("10.90.0.0/16"), r("10.80.0.0/16")],
            resolvers: Some(crate::Resolvers::new(["10.9.0.53".parse().unwrap()])),
        };
        now.put_back(before.clone());
        assert_eq!(now.mtu, None);
        assert_eq!(now.addresses, before.addresses);
        assert_eq!(now.resolvers, None);
        assert_eq!(
            now.routes,
            [r("10.80.0.0/16"), r("10.82.0.0/16"), r("10.90.0.0/16")]
        );
        // Nothing moved: what was there before comes back equal.
        let mut same = Settings {
            routes: before.routes.iter().rev().copied().collect(),
            ..before.clone()
        };
        same.put_back(before.clone());
        assert_eq!(same, before);
    }

    #[test]
    fn a_bare_addresss_network_is_no_route_of_the_tunnels() {
        let r = |p: &str| Route::new(p.parse().unwrap());
        let mut s = Settings {
            mtu: None,
            addresses: vec![
                "10.7.0.1/24".parse().unwrap(),
                "10.8.0.1/24".parse().unwrap(),
            ],
            bare: vec!["10.8.0.1/24".parse().unwrap()],
            routes: Vec::new(),
            resolvers: None,
        };
        assert_eq!(s.routed(), [r("10.7.0.0/24")]);
        assert_eq!(
            s.lone_addresses(),
            [
                "10.7.0.1/24".parse().unwrap(),
                "10.8.0.1/32".parse().unwrap()
            ]
        );
        s.routes.push(r("10.8.0.0/24"));
        assert_eq!(s.routed(), [r("10.8.0.0/24"), r("10.7.0.0/24")]);
    }
}
