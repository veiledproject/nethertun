//! A system the crate is not yet built for: every call fails with
//! `Unsupported`, and there is never a device or an interface.

#![expect(
    clippy::unused_self,
    reason = "the same methods as the systems that are built"
)]

use std::io;
use std::time::Duration;

use crate::Capability;
use crate::config::{Prefix, Route};
use crate::device::Kind;
use crate::iface::State;
use crate::route::DefaultRoute;
use crate::rule::Rule;

fn unsupported(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{what} is not supported on {}", std::env::consts::OS),
    )
}

pub(crate) fn supported(_: Capability) -> bool {
    false
}

pub(crate) fn create(
    _: &crate::Config,
    kind: Kind,
    _: Option<&crate::SystemTunnel>,
) -> io::Result<(Device, String, u32)> {
    Err(unsupported(match kind {
        Kind::Tun => "a TUN interface",
        Kind::Tap => "a TAP interface",
    }))
}

/// Opens the lock file of `tag`, which one running process at a time
/// holds; `None` where the system keeps none, as here.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the systems that keep one"
)]
pub(crate) fn tag_lock(_tag: u8) -> io::Result<Option<std::fs::File>> {
    Ok(None)
}

pub(crate) fn cleanup(_: u8) -> io::Result<()> {
    Err(unsupported("removing what an earlier run left"))
}

pub(crate) fn system_routes() -> io::Result<Vec<crate::route::SystemRoute>> {
    Err(unsupported("reading the routes"))
}

pub(crate) fn system_addresses() -> io::Result<Vec<crate::system::SystemAddress>> {
    Err(unsupported("reading the addresses"))
}

pub(crate) fn system_interfaces() -> io::Result<Vec<crate::system::SystemInterface>> {
    Err(unsupported("reading the interfaces"))
}

pub(crate) fn set_resolvers_of(_: u32, _: Option<&crate::Resolvers>, _: u8) -> io::Result<()> {
    Err(unsupported("resolvers of another interface"))
}

pub(crate) fn add_address_of(_: u32, _: Prefix, _: u8) -> io::Result<bool> {
    Err(unsupported("an address of another interface"))
}

pub(crate) fn remove_address_of(_: u32, _: Prefix, _: u8) -> io::Result<()> {
    Err(unsupported("an address of another interface"))
}

pub(crate) fn system_resolvers() -> io::Result<Vec<crate::resolver::SystemResolvers>> {
    Err(unsupported("reading the system's resolvers"))
}

pub(crate) fn system_forwarding() -> io::Result<(bool, bool)> {
    Err(unsupported("forwarding"))
}

pub(crate) fn set_system_forwarding(_: bool, _: bool, _: u8) -> io::Result<()> {
    Err(unsupported("forwarding"))
}

pub(crate) fn default_routes() -> io::Result<Vec<DefaultRoute>> {
    Err(unsupported("reading the default routes"))
}

/// Wintun is Windows' alone; elsewhere a library handed over is not
/// needed, and is ignored.
#[expect(clippy::unnecessary_wraps, reason = "the same signature as Windows")]
pub(crate) fn use_wintun(_dll: &[u8]) -> io::Result<()> {
    Ok(())
}

/// Nothing to install where the crate makes no interface.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the systems that need a driver"
)]
pub(crate) fn install_tap_driver(_: &std::path::Path) -> io::Result<()> {
    Ok(())
}

pub(crate) fn rule(_: bool, _: &Rule, _: u8) -> io::Result<()> {
    Err(unsupported("a routing rule"))
}

pub(crate) fn rules() -> io::Result<Vec<Rule>> {
    Err(unsupported("routing rules"))
}

pub(crate) fn add_route(_: u32, _: &Route, _: u8) -> io::Result<()> {
    Err(unsupported("a route"))
}

pub(crate) fn replace_route(_: u32, _: &Route, _: u8) -> io::Result<()> {
    Err(unsupported("a route through another interface"))
}

pub(crate) fn remove_route(_: u32, _: &Route, _: u8) -> io::Result<()> {
    Err(unsupported("a route"))
}

pub(crate) fn routes_of(_: u32, _: u8) -> io::Result<Vec<Route>> {
    Err(unsupported("reading the routes"))
}

/// A device, of which there is none: [`create`] never makes one.
#[derive(Debug)]
pub(crate) struct Device(());

impl Device {
    pub(crate) fn read(&self, _: &mut [u8]) -> io::Result<usize> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn write(&self, _: &[u8]) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn readable(&self, _: Duration) -> io::Result<bool> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn close(&self, _: bool) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn set_nonblocking(&self, _: bool) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    #[cfg(unix)]
    #[expect(clippy::unreachable, reason = "no device of this system is ever made")]
    pub(crate) fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        unreachable!("a device of a system the crate is not built for")
    }
}

/// An interface, of which there is none: [`Interface::open`] never opens
/// one.
#[derive(Debug)]
pub(crate) struct Interface(());

impl Interface {
    pub(crate) fn open(
        _: &str,
        _: u32,
        _: Kind,
        _: Option<&crate::SystemTunnel>,
    ) -> io::Result<Interface> {
        Err(unsupported("an interface"))
    }

    #[expect(clippy::unnecessary_wraps, reason = "the same signature as Linux")]
    pub(crate) fn let_go(&self) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn set_mtu(&self, _: u32) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn set_mac(&self, _: [u8; 6]) -> io::Result<bool> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn set_up(&self, _: bool) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn add_address(&self, _: Prefix, _: bool) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn remove_address(&self, _: Prefix) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn add_route(&self, _: &Route, _: u8) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn remove_route(&self, _: &Route, _: u8) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn commit(&self) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    /// Sets the name servers the system asks while the interface is up, or
    /// with `None` takes back those set; settings that outlive the
    /// interface carry `tag`.
    #[expect(
        clippy::unused_self,
        reason = "the same signature as the systems that hold resolvers"
    )]
    pub(crate) fn set_resolvers(
        &self,
        resolvers: Option<&crate::Resolvers>,
        _tag: u8,
    ) -> io::Result<()> {
        match resolvers {
            None => Ok(()),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("resolvers are not supported on {}", std::env::consts::OS),
            )),
        }
    }

    pub(crate) fn set_router_advertisements(
        &self,
        _: crate::RouterAdvertisements,
    ) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn protect(&self, _: i64) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn set_local_names(&self, _: bool) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn resolvers_gone(&self, _: u8) -> io::Result<bool> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn local_names_off(&self) -> io::Result<bool> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn set_forwarding(&self, _: bool, _: bool) -> io::Result<()> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn forwarding(&self) -> io::Result<(bool, bool)> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn accepts_redirects(&self) -> io::Result<bool> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn state(&self, _: u8) -> io::Result<State> {
        Err(unsupported("an interface"))
    }
}

/// A watch on the routes, of which there is none: [`Watch::new`] never
/// makes one.
#[derive(Debug)]
pub(crate) struct Watch(());

impl Watch {
    pub(crate) fn new() -> io::Result<Watch> {
        Err(unsupported("watching the routes"))
    }

    pub(crate) fn changed(&self, _: Duration) -> io::Result<bool> {
        Err(unsupported("an interface"))
    }

    pub(crate) fn register(&self, _: u64, _: &std::task::Waker) -> io::Result<()> {
        Err(unsupported("an interface"))
    }
}
