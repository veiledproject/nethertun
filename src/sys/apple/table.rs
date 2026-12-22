//! Reading the system's routes, addresses and interfaces on Apple's
//! systems: the routing table through `sysctl`, and the interfaces through
//! `getifaddrs`, the same on macOS and in an iOS app.
//!
use std::io;

use super::rtsock::{self, MARK_HELPER, RTF_GATEWAY, RTF_IFSCOPE};
use crate::config::Route;
use crate::route::{DefaultRoute, SystemRoute};
use crate::system::{SystemAddress, SystemInterface};

/// Returns the name of interface `index`, or its number where it has none.
pub(crate) fn name_of(index: u32) -> String {
    rtsock::name_of(index).unwrap_or_else(|| index.to_string())
}

/// Returns every route of the routing table but those the system clones
/// for its neighbours on a link.
///
/// A route by a gateway that a host route on the link of its interface
/// reaches, one the crate added for it, is on the link, as the program
/// described it.
pub(crate) fn system_routes() -> io::Result<Vec<SystemRoute>> {
    let table = rtsock::dump()?;
    let helpers: Vec<(u16, crate::config::Prefix)> = table
        .iter()
        .filter(|e| e.flags & MARK_HELPER != 0 && e.flags & RTF_GATEWAY == 0)
        .map(|e| (e.index, e.prefix))
        .collect();
    Ok(table
        .into_iter()
        .filter(|e| !e.made_by_the_system())
        .map(|e| SystemRoute {
            interface: name_of(u32::from(e.index)),
            index: u32::from(e.index),
            metric: None,
            route: {
                let gateway = e.gateway.filter(|_| e.flags & RTF_GATEWAY != 0);
                let onlink = gateway
                    .is_some_and(|g| helpers.contains(&(e.index, crate::config::Prefix::host(g))));
                let held = Route::held(e.prefix, gateway, None, None, onlink).held_mtu(e.mtu);
                if e.flags & RTF_IFSCOPE != 0 {
                    held.with_scope()
                } else {
                    held
                }
            },
        })
        .collect())
}

pub(crate) fn system_interfaces() -> io::Result<Vec<SystemInterface>> {
    rtsock::system_interfaces()
}

/// Returns the addresses of every interface. An interface that went
/// between the listing and its reading is left out; one the system could
/// not say of fails the call, as leaving it out would say it has none.
pub(crate) fn system_addresses() -> io::Result<Vec<SystemAddress>> {
    let mut out = Vec::new();
    for name in rtsock::interfaces()? {
        let Some(index) = rtsock::lookup(&name)? else {
            continue;
        };
        let link = match rtsock::link_state(&name) {
            Ok(link) => link,
            Err(e) if rtsock::is_gone(&e) => continue,
            Err(e) => return Err(e),
        };
        for address in link.addresses {
            out.push(SystemAddress {
                interface: name.clone(),
                index,
                address,
            });
        }
    }
    Ok(out)
}

/// Returns the default routes, those scoped to an interface with them
/// where `scoped`: macOS keeps one of those for each interface with a
/// default route of its own, which sockets bound to it take.
pub(crate) fn defaults(scoped: bool) -> io::Result<Vec<DefaultRoute>> {
    Ok(rtsock::dump()?
        .into_iter()
        .filter(|e| e.prefix.is_default() && (scoped || e.flags & RTF_IFSCOPE == 0))
        .map(|e| DefaultRoute {
            interface: name_of(u32::from(e.index)),
            index: u32::from(e.index),
            gateway: e.gateway.filter(|_| e.flags & RTF_GATEWAY != 0),
            // An unscoped default route comes before the scoped ones.
            metric: u32::from(e.flags & RTF_IFSCOPE != 0),
            ipv6: e.prefix.address().is_ipv6(),
        })
        .collect())
}

pub(crate) fn default_routes() -> io::Result<Vec<DefaultRoute>> {
    defaults(false)
}
