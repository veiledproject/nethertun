//! iOS: the tunnel the system hands an app's packet tunnel provider. iOS
//! lets no app make an interface or change a route of its own; the app
//! hands the crate its provider in the description, and the crate builds
//! the tunnel's settings from it and reads and writes the provider's
//! utun. A TAP interface is emulated over it.

use std::io;

mod resolv;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use super::apple::tunnel::Tunnel;
use super::apple::{Claim, Utun, ne, rtsock};
use crate::Capability;
use crate::config::{Prefix, Route};
use crate::device::Kind;
use crate::iface::State;
use crate::rule::Rule;
use crate::tunnel::Handed;

fn unsupported(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{what} is not supported on {}", std::env::consts::OS),
    )
}

pub(crate) fn supported(capability: Capability) -> bool {
    match capability {
        Capability::CreateTun
        | Capability::CreateEmulatedTap
        | Capability::SetAddresses
        | Capability::SetMtu
        | Capability::SetMac
        | Capability::HandOverDevice
        | Capability::CleanUpAfterCrash
        | Capability::UndoRun
        | Capability::SetRoutes
        | Capability::RouteAllTraffic
        | Capability::UpdateWhileRunning
        | Capability::CloseInterface
        | Capability::PreferRoutes
        | Capability::ReserveRoutes
        | Capability::PreferNetworks
        | Capability::ScopeRoutes
        | Capability::SetRouteMtus
        | Capability::IgnoreAdvertisements
        | Capability::UseAdvertisedRoutes
        | Capability::SetResolvers
        | Capability::SetDomainResolvers
        | Capability::PreferResolvers
        | Capability::BindSocket
        | Capability::ProtectSocket
        | Capability::ReadInterfaces
        | Capability::ReadAddresses
        | Capability::ReadRoutes
        | Capability::WatchChanges
        | Capability::ReadResolvers => true,
        // An app may change nothing of the system's, which tells it no
        // forwarding and no resolvers but those for every name.
        Capability::CreateNativeTap
        | Capability::ChooseName
        | Capability::SetInterfaceForwarding
        | Capability::DisableLocalNames
        | Capability::ReadForwarding
        | Capability::ReadDomainResolvers
        | Capability::ChangeRoutes
        | Capability::ChangeRouteMtus
        | Capability::ChangeAddresses
        | Capability::ChangeResolvers
        | Capability::ChangeDomainResolvers
        | Capability::ChangeForwarding
        | Capability::UseRoutingRules => false,
    }
}

/// Takes the utun of the packet tunnel provider the description hands
/// over, and returns its device, its name and its index.
pub(crate) fn create(
    _config: &crate::Config,
    kind: Kind,
    system: Option<&crate::SystemTunnel>,
) -> io::Result<(Device, String, u32)> {
    let Some(system) = system.filter(|s| matches!(s.0, Handed::Apple { .. })) else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "an app makes no interface itself here: give nethertun::setup the tunnel of its packet tunnel provider first",
        ));
    };
    if kind == Kind::Tap {
        return Err(unsupported("a native TAP interface"));
    }
    let claim = Claim::take(system)?;
    let (fd, name) = ne::find_utun()?;
    let index = rtsock::index_of(&name).ok_or_else(|| io::Error::from_raw_os_error(6))?;
    Ok((Device::Utun(Utun::lent(fd, claim)), name, index))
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

/// Nothing of a packet tunnel outlives its provider.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the systems that can fail here"
)]
pub(crate) fn cleanup(_tag: u8) -> io::Result<()> {
    Ok(())
}

pub(crate) use super::apple::check_free;

/// Fails for a route in reserve of `config` that a packet tunnel's settings
/// could not hold, before a change is made.
pub(crate) fn check_tunnel(config: &crate::Config) -> io::Result<()> {
    super::apple::tunnel::check_reserve(config)
}

pub(crate) fn add_route(_: u32, _: &Route, _: u8) -> io::Result<()> {
    Err(unsupported("a route through another interface"))
}

pub(crate) fn replace_route(_: u32, _: &Route, _: u8) -> io::Result<()> {
    Err(unsupported("a route through another interface"))
}

pub(crate) fn remove_route(_: u32, _: &Route, _: u8) -> io::Result<()> {
    Err(unsupported("a route through another interface"))
}

pub(crate) fn routes_of(_: u32, _: u8) -> io::Result<Vec<Route>> {
    Err(unsupported("reading the routes"))
}

/// Retains and releases the provider a `SystemTunnel` holds.
pub(crate) use super::apple::ne::{release_provider, retain_provider};
/// iOS shows an app the routing table and the interfaces as macOS does.
pub(crate) use super::apple::table::{
    default_routes, system_addresses, system_interfaces, system_routes,
};
/// iOS shows an app its changes on the routing socket where its sandbox
/// lets it open one; else the watch reads them again.
pub(crate) use crate::sys::poll::Watch;

/// Returns a routing socket, which hears of every change of routes,
/// addresses and interfaces.
pub(crate) fn change_socket() -> io::Result<std::sync::Arc<std::fs::File>> {
    rtsock::open().map(std::sync::Arc::new)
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

/// Returns the name servers the system asks, tied to no interface.
pub(crate) fn system_resolvers() -> io::Result<Vec<crate::resolver::SystemResolvers>> {
    let servers = resolv::servers()?;
    Ok(if servers.is_empty() {
        Vec::new()
    } else {
        vec![crate::resolver::SystemResolvers {
            interface: String::new(),
            index: 0,
            own: crate::order::gave(None, &servers, &[]),
            servers,
            domains: Vec::new(),
        }]
    })
}

pub(crate) fn system_forwarding() -> io::Result<(bool, bool)> {
    Err(unsupported("forwarding"))
}

pub(crate) fn set_system_forwarding(_: bool, _: bool, _: u8) -> io::Result<()> {
    Err(unsupported("forwarding"))
}

/// Wintun is Windows' alone; elsewhere a library handed over is not
/// needed, and is ignored.
#[expect(clippy::unnecessary_wraps, reason = "the same signature as Windows")]
pub(crate) fn use_wintun(_dll: &[u8]) -> io::Result<()> {
    Ok(())
}

/// iOS has no native TAP interface, and nothing to install for one.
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

/// The provider's utun, or in another process of the app a relay of it.
#[derive(Debug)]
pub(crate) enum Device {
    Utun(Utun),
    /// A relay's socket, whose datagrams are the helper's packets or
    /// frames.
    Relay(std::os::unix::net::UnixDatagram),
}

impl Device {
    pub(crate) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Device::Utun(u) => u.read(buf),
            Device::Relay(r) => r.recv(buf),
        }
    }

    pub(crate) fn write(&self, packet: &[u8]) -> io::Result<()> {
        match self {
            Device::Utun(u) => u.write(packet),
            Device::Relay(r) => super::apple::relay_send(r, packet),
        }
    }

    pub(crate) fn readable(&self, timeout: Duration) -> io::Result<bool> {
        match self {
            Device::Utun(u) => u.readable(timeout),
            Device::Relay(r) => crate::sys::wait::readable(r.as_raw_fd(), timeout),
        }
    }

    /// Lets go of the tunnel, which the device never reads or writes again.
    pub(crate) fn close(&self, borrowed: bool) -> io::Result<()> {
        match self {
            Device::Utun(u) => u.close(borrowed),
            Device::Relay(_) => Ok(()),
        }
    }

    pub(crate) fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        super::apple::set_nonblocking(self.as_fd().as_raw_fd(), nonblocking)
    }

    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Device::Utun(u) => u.as_fd(),
            Device::Relay(r) => std::os::fd::AsFd::as_fd(r),
        }
    }

    /// Fails: iOS relays every handover, as macOS does.
    #[expect(clippy::unused_self, reason = "the same signature as Linux")]
    pub(crate) fn handover(&self) -> io::Result<(std::os::fd::RawFd, u8)> {
        Err(unsupported("handing on the descriptor of a tunnel"))
    }

    /// Takes the relay's socket another process handed on, the one
    /// `flavor` that iOS sends, and no device itself.
    pub(crate) fn from_handover(fd: OwnedFd, flavor: u8, _: Kind) -> io::Result<Device> {
        super::apple::relay_end(fd, flavor).map(Device::Relay)
    }
}

/// The packet tunnel's settings.
#[derive(Debug)]
pub(crate) struct Interface(Tunnel);

impl Interface {
    pub(crate) fn open(
        name: &str,
        index: u32,
        _kind: Kind,
        system: Option<&crate::SystemTunnel>,
    ) -> io::Result<Interface> {
        match system {
            Some(s) if matches!(s.0, Handed::Apple { .. }) => {
                Ok(Interface(Tunnel::new(s, name, index)))
            }
            _ => Err(unsupported(
                "an interface other than a packet tunnel provider's",
            )),
        }
    }

    /// Ends the tunnel's changes and clears the settings it gave its
    /// provider, as the interface goes.
    pub(crate) fn close(&self) -> io::Result<()> {
        self.0.close()
    }

    /// Nothing is left to take back: [`Interface::close`] took it.
    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as macOS"
    )]
    pub(crate) fn let_go(&self) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        self.0.set_mtu(mtu)
    }

    #[expect(
        clippy::unused_self,
        reason = "the same signature as the systems that can set one"
    )]
    pub(crate) fn set_mac(&self, _: [u8; 6]) -> io::Result<bool> {
        Err(unsupported("a MAC of a packet tunnel"))
    }

    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as the systems that can fail here"
    )]
    pub(crate) fn set_up(&self, _: bool) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn add_address(&self, address: Prefix, bare: bool) -> io::Result<()> {
        self.0.add_address(address, bare)
    }

    pub(crate) fn remove_address(&self, address: Prefix) -> io::Result<()> {
        self.0.remove_address(address)
    }

    pub(crate) fn add_route(&self, route: &Route, _: u8) -> io::Result<()> {
        self.0.add_route(route)
    }

    pub(crate) fn remove_route(&self, route: &Route, _: u8) -> io::Result<()> {
        self.0.remove_route(route)
    }

    pub(crate) fn route_now(&self, route: &Route, add: bool) -> io::Result<()> {
        self.0.route_now(route, add)
    }

    pub(crate) fn commit(&self) -> io::Result<()> {
        self.0.commit()
    }

    /// Returns the settings a change in progress has given the packet
    /// tunnel so far.
    pub(crate) fn pending(&self) -> Option<crate::sys::handed::Settings> {
        self.0.pending()
    }

    /// Puts `settings` back as what a change in progress has given the
    /// packet tunnel.
    pub(crate) fn put_back(&self, settings: crate::sys::handed::Settings) {
        self.0.put_back(settings);
    }

    /// Sets the name servers the system asks while the interface is up, or
    /// with `None` takes back those set; settings that outlive the
    /// interface carry `tag`.
    /// A packet tunnel provider's own connections leave outside its tunnel
    /// already.
    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as the other systems"
    )]
    pub(crate) fn protect(&self, _: i64) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn set_resolvers(
        &self,
        resolvers: Option<&crate::Resolvers>,
        _tag: u8,
    ) -> io::Result<()> {
        self.0.set_resolvers(resolvers)
    }

    /// A packet tunnel takes no advertisement, so `Ignore` holds already;
    /// the crate takes the routes of those the program writes into its
    /// settings, where they are asked.
    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as the systems that set it per interface"
    )]
    pub(crate) fn set_router_advertisements(
        &self,
        _mode: crate::RouterAdvertisements,
    ) -> io::Result<()> {
        Ok(())
    }

    #[expect(
        clippy::unused_self,
        reason = "the system has no such setting for one interface"
    )]
    pub(crate) fn set_local_names(&self, _on: bool) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "lookups of local names on one interface cannot be turned off on {}",
                std::env::consts::OS
            ),
        ))
    }

    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as the systems that have the setting"
    )]
    pub(crate) fn local_names_off(&self) -> io::Result<bool> {
        Ok(false)
    }

    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "a tunnel's settings go to the system whole"
    )]
    pub(crate) fn resolvers_gone(&self, _: u8) -> io::Result<bool> {
        Ok(false)
    }

    #[expect(
        clippy::unused_self,
        reason = "the same signature as the other systems"
    )]
    pub(crate) fn set_forwarding(&self, _: bool, _: bool) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "forwarding for one interface is not supported on {}",
                std::env::consts::OS
            ),
        ))
    }

    #[expect(
        clippy::unused_self,
        reason = "the same signature as the other systems"
    )]
    pub(crate) fn forwarding(&self) -> io::Result<(bool, bool)> {
        Err(unsupported("reading forwarding"))
    }

    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as Linux"
    )]
    pub(crate) fn accepts_redirects(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub(crate) fn state(&self, _: u8) -> io::Result<State> {
        self.0.state()
    }
}
