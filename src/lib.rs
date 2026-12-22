//! Virtual network interfaces, TUN and TAP, with the same API on Linux,
//! macOS, Windows, Android and iOS.
//!
//! A program describes the interface it wants in a [`Config`], and
//! [`Tun::create`] or [`Tap::create`] makes it so: it creates the
//! interface, sets its MTU, addresses and routes, and brings it up. The
//! interface then reads and writes one IP packet, or for a TAP interface
//! one Ethernet frame, per call, with no header of the system's own.
//! [`Tun::apply`] changes a running interface to a new description.
//!
//! ```no_run
//! use nethertun::{Config, Tun};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let config = Config::new("tun0")
//!     .with_mtu(1400)
//!     .with_address("10.7.0.1/24".parse()?)
//!     .with_route("10.8.0.0/16".parse()?);
//! let tun = Tun::create(&config)?;
//! let mut packet = vec![0; 65_535];
//! let n = tun.read(&mut packet)?;
//! tun.write(&packet[..n])?;
//! # Ok(())
//! # }
//! ```
//!
//! # The same on every system
//!
//! Every type and function exists on every system, and gives the same
//! effect. What a system lacks, the crate builds where the system offers a
//! way: a route's MTU on the interfaces it made, scoped routes on Linux and
//! Windows, the order of routes to one destination, routes from router
//! advertisements, routes in reserve in a phone's tunnel, TAP interfaces
//! over TUN, and keeping a socket out of an interface on a desktop.
//!
//! What a system cannot do at all fails at run time with
//! [`ErrorKind::Unsupported`], whose message names the system and what it
//! lacks, and [`supported`] says so beforehand; the [README's
//! table](https://github.com/veiledproject/nethertun#features-by-platform)
//! shows each system's, and its notes where a capability is a wish, such as
//! an interface's name, or depends on the arguments or on what the system
//! holds, such as a combination a tunnel cannot hold, or a file the crate
//! cannot write, which then fail with `Unsupported` too. A wrong argument
//! fails with [`ErrorKind::InvalidInput`] before the system is asked
//! anything. Every error is the crate's own [`Error`], whose [`ErrorKind`]
//! means the same on every system and whose source is what the system
//! reported.
//!
//! What a program carries for its system, it gives [`setup`] once at its
//! start, which ignores what does not apply: a `wintun.dll` carried in the
//! binary, and the tunnel a phone hands a VPN app. The crate hides how each
//! system does the rest: the name macOS gives a utun, which [`Tun::name`]
//! reports; the header before each packet of a utun; and the pair of `feth`
//! interfaces behind a TAP interface on macOS.
//!
//! # Rights and lifetime
//!
//! Making an interface and changing the system's routes need the system's
//! administrator rights: the capability `CAP_NET_ADMIN` on Linux, which
//! root holds; root on macOS; an administrator on Windows. On Linux, every
//! change of a route, a rule or resolvers, every removal of an IPv4
//! address, and every call with a [`Tag`], also needs `/run/nethertun`
//! to be a folder of the process's own account that no other account may
//! open, where the processes take turns and keep their records: the crate
//! makes it where it runs as root, and fails with
//! [`ErrorKind::PermissionDenied`] where the folder is another account's.
//! A service of another account with `CAP_NET_ADMIN` gets it from systemd
//! with `RuntimeDirectory=nethertun` and `RuntimeDirectoryMode=0700`.
//! `/run` must exist, `/proc` must be mounted, and resolvers set through
//! `/etc/resolv.conf` need `/var/lib`. A process makes its changes in one
//! network namespace, that of the thread that makes the first: a change
//! from a thread in another fails, most with [`ErrorKind::Refused`], and
//! an interface may drop on any. On
//! Android and iOS the app is a VPN, and the system makes the tunnel the
//! app gives [`setup`]. A [`Handover`] lets a helper with those rights
//! hand the device to an engine without them.
//!
//! When a [`Tun`] or [`Tap`] drops, the crate takes back what it gave the
//! system: the interface goes, with its addresses and the routes through
//! it. On Linux this includes an interface whose descriptor the helper
//! handed to an engine. If the helper is killed before the drop, the
//! engine keeps the interface while it holds the descriptor. The tunnel
//! of a phone's VPN app or a packet tunnel provider stays the app's,
//! with the settings the crate gave it cleared.
//! What a program that was killed left behind, the next run with the same
//! [`Tag`] removes, where the system keeps a record of it; one running
//! process at a time holds a tag there, as [`Tag`] says.
//!
//! # Threads
//!
//! Every handle is `Send` and `Sync`, and is shared between threads by
//! reference. One thread can read a device while another writes to it or
//! changes the interface with [`Tun::apply`]: changes are made one at a
//! time, and two reads at once each take a different packet. A
//! [`route::Watch`] and a [`Handover`] can be waited on from another thread
//! than the one that made them.
//!
//! An async task waits on a device with [`Device::poll_readable`] and on a
//! watch with [`route::Watch::poll_changed`], on every system and with any
//! runtime. The crate starts a few threads of its own, each only while it
//! has work: one that wakes those tasks; those that follow the system's
//! routes, where a route waits behind them or a route taken from an
//! advertisement ends; those of a [`Handover`]'s relay, and of the output
//! of a system program; and on Windows one that gives a TAP adapter
//! its settings again after Windows restarted it, and one that restarts it
//! for a new MAC.
//!
//! # What it touches
//!
//! The crate changes only what the program describes: the interfaces it
//! made or was handed, and the routes and rules the program asked for,
//! each route carrying the program's tag where it gave one. It opens no
//! socket that reaches a network: to set up networking on Linux, only the
//! TUN device and netlink sockets to the kernel; elsewhere also unbound
//! sockets that carry a request to the kernel, such as a setting of an
//! interface, and never a packet. A [`Handover`] adds a
//! socket on the machine alone between the helper and the engine: a Unix
//! socket, and a pair of them for a relay, or a named pipe on Windows. It
//! decides nothing: every address and [`Route`]
//! is set as the program describes it, with the gateway, preference and
//! table the program chose, and what the program leaves unset the system
//! decides as it does for any route.
//!
//! # The items
//!
//! - [`Tun`], [`Tap`] and their [`Device`], which carry packets and frames.
//! - [`Config`], with its [`Route`]s, [`Resolvers`], [`Prefix`]es and
//!   [`Tag`]: the description of an interface.
//! - [`route`], [`rule`] and [`resolver`]: routes, Linux's routing rules
//!   and resolvers through any interface, and those the system holds.
//! - [`system`]: the system's interfaces, addresses and forwarding, and
//!   binding a socket to an interface.
//! - [`Handover`], [`setup`] and [`supported`].
//!
//! # Where to start
//!
//! The [`guide`] walks through each use with code, the most common first:
//! making an interface, a VPN client, a split tunnel, the packet loop,
//! changes, errors, routes, the uplink, TAP interfaces, phones, handing a
//! device on, and routers. The repository's `examples/` carry each one
//! further as a program to run.
//!
//! **Using a coding agent?** Point it to the [Nethertun skill], in
//! `skills/nethertun/SKILL.md` of the crate's package: what to know to
//! write a program that leaves the machine's network as it found it.
//!
//! [Nethertun skill]: https://github.com/veiledproject/nethertun/blob/main/skills/nethertun/SKILL.md

mod advert;
mod clamp;
mod config;
mod device;
mod emulate;
mod error;
#[cfg(test)]
mod fuzz;
#[macro_use]
mod handle;
mod handover;
mod iface;
mod notify;
mod order;
mod prefer;
mod reserve;
pub mod resolver;
pub mod route;
pub mod rule;
mod setup;
mod state;
mod sys;
pub mod system;
mod tap;
mod tun;
mod tunnel;

/// A walk through the crate's uses, the most common first.
///
/// The same text is `GUIDE.md` in the repository.
#[doc = include_str!("../GUIDE.md")]
#[expect(
    clippy::doc_markdown,
    reason = "the guide is read on its own too, where a product name such as OpenVPN stays a plain word"
)]
pub mod guide {}

pub use config::{
    Config, Forwarding, MAX_DOMAINS, MAX_ENTRIES, MAX_MTU, MAX_SERVERS, MIN_MTU, Preference,
    Prefix, Resolvers, Route, RouterAdvertisements, Tag, TapMode,
};
pub use device::{Device, Kind};
pub use error::{Error, ErrorKind, Result};
pub use handover::Handover;
pub use setup::{Setup, setup};
pub use tap::Tap;
pub use tun::Tun;
pub use tunnel::SystemTunnel;

/// The longest name of an interface, in bytes, which Linux sets.
pub const MAX_NAME: usize = 15;

/// The longest name of a handover, in bytes: see [`Handover::listen`].
pub const MAX_HANDOVER_NAME: usize = 64;

/// Something a system may or may not be able to do, for [`supported`].
///
/// Each name says what a program can do. The core comes first: a TUN or TAP
/// interface with its addresses, routes and DNS servers. That and all up to
/// [`Capability::ReadResolvers`] works on every system the crate runs on, but
/// for what a description says of an older one, and is listed so that one
/// list answers every question. The rest is for special
/// cases, and depends on what each system allows.
///
/// The `Read` ones are about what the system holds, the `Change` ones about
/// any interface and the system itself, and the others about the program's own
/// interface.
///
/// Where one is not supported, its calls fail with
/// [`ErrorKind::Unsupported`], unless its description says what happens
/// instead.
///
/// # Examples
///
/// What this system lacks:
///
/// ```
/// use nethertun::{Capability, supported};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let missing: Vec<Capability> = Capability::ALL
///     .iter()
///     .copied()
///     .filter(|c| !supported(*c))
///     .collect();
/// println!("this system lacks {missing:?}");
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Capability {
    // The core, on every system.
    /// Create a TUN interface, which carries IP packets, with [`Tun::create`].
    CreateTun,
    /// Create a TAP interface the crate emulates over a TUN interface, with
    /// [`TapMode::Emulated`].
    ///
    /// The program reads and writes Ethernet frames of IPv4 and IPv6, and the
    /// system is one host behind them, with a MAC address, ARP and neighbour
    /// discovery. The system itself has a TUN interface, which cannot join a
    /// bridge of its own: that takes [`Capability::CreateNativeTap`].
    /// [`TapMode::Auto`], the default, takes the native one where there is one
    /// and this one elsewhere, so [`Tap::create`] works on every system.
    CreateEmulatedTap,
    /// Give the interface its IPv4 and IPv6 addresses, with
    /// [`Config::with_address`].
    SetAddresses,
    /// Set the interface's MTU, with [`Config::with_mtu`].
    SetMtu,
    /// Send the traffic to chosen networks through the interface, as a split
    /// tunnel does, with [`Config::with_route`].
    SetRoutes,
    /// Send all traffic through the interface, as a full tunnel does, with a
    /// default route of each IP version, `0.0.0.0/0` and `::/0`, marked
    /// [`Route::preferred`].
    RouteAllTraffic,
    /// Set the interface's DNS servers, which the system asks for every name
    /// while the interface is up, with [`Config::with_resolvers`].
    ///
    /// On Linux they are the machine's, so a program in another network
    /// namespace than the machine's first process, as under `ip netns exec`,
    /// cannot set them, and nor can one without systemd-resolved where
    /// `/etc/resolv.conf` is a link.
    SetResolvers,
    /// Update the interface's addresses, routes, MTU and DNS servers while it
    /// runs, with [`Tun::apply`] and [`Tap::apply`].
    UpdateWhileRunning,
    /// Keep a socket out of your own interface, with [`Tun::protect`].
    ProtectSocket,
    /// Bind a socket to an interface, with [`system::bind`].
    ///
    /// A socket bound to a tunnel on iOS enters it for any destination,
    /// whatever routes the tunnel has: [`system::bind`] says what each system
    /// does where no route leads through the interface.
    BindSocket,
    /// Watch the system's routes, addresses and interfaces for changes, with
    /// [`route::Watch`].
    WatchChanges,
    /// Have the next run remove what a killed run left, with
    /// [`Config::with_tag`].
    CleanUpAfterCrash,
    // More, on every system.
    /// Prefer a route to the system's own to the same destination, with
    /// [`Route::preferred`].
    PreferRoutes,
    /// Keep a route in reserve, which is taken only while the system has no
    /// other to the destination, with [`Route::reserve`].
    ReserveRoutes,
    /// Scope a route to the sockets bound to the interface, with
    /// [`Route::with_scope`]: every other socket keeps the route it had.
    ///
    /// The scope chooses which sockets use the route. It does not limit where a
    /// bound socket can go: see [`Capability::BindSocket`]. In a tunnel on
    /// Android it takes a kernel of Linux 5.7 or later, and a route of IPv4: one
    /// of IPv6 fails with [`ErrorKind::Unsupported`]. So does every scoped route
    /// through an emulated TAP interface.
    ScopeRoutes,
    /// Prefer the interface's DNS servers to those of the other interfaces,
    /// with [`Resolvers::preferred`].
    PreferResolvers,
    /// Set a route's own MTU, smaller than the interface's, with
    /// [`Route::with_mtu`].
    SetRouteMtus,
    /// Set the MAC address of a TAP interface, with [`Config::with_mac`].
    SetMac,
    /// Hand the interface's device over to another process, with [`Handover`].
    HandOverDevice,
    /// Keep the system from taking anything of the IPv6 router advertisements
    /// that arrive on the interface, with [`RouterAdvertisements::Ignore`].
    IgnoreAdvertisements,
    /// Use the routes that IPv6 router advertisements bring, and nothing else
    /// of them, with [`RouterAdvertisements::RoutesOnly`].
    UseAdvertisedRoutes,
    /// Read the system's interfaces, with [`system::interfaces`].
    ReadInterfaces,
    /// Read the addresses of every interface, with [`system::addresses`].
    ReadAddresses,
    /// Read the system's routes, with [`route::list`] and [`route::defaults`].
    ReadRoutes,
    /// Read the DNS servers the system asks for every name, with
    /// [`resolver::list`].
    ReadResolvers,
    // For special cases, where the system allows it.
    /// Create a native TAP interface, the system's own, with
    /// [`TapMode::Native`]. It carries frames of every EtherType, and the
    /// system has an Ethernet interface, which can join a bridge.
    ///
    /// Windows needs the `tap-windows6` driver package and a program that runs
    /// natively.
    CreateNativeTap,
    /// Choose the interface's name, with [`Config::new`]. A name another
    /// interface has is refused with [`ErrorKind::NameInUse`].
    ///
    /// Elsewhere the system picks the name. Asking for one is no error:
    /// [`Tun::name`] tells the name the interface got.
    ChooseName,
    /// Set DNS servers for the names under some domains alone, called split DNS,
    /// with [`Resolvers::with_domain`].
    ///
    /// A packet tunnel on iOS or macOS cannot hold them beside a default route
    /// through the tunnel, since the system then gives the tunnel's DNS servers
    /// every name: such a description fails with [`ErrorKind::Unsupported`].
    SetDomainResolvers,
    /// Set forwarding for the interface alone, with
    /// [`Config::with_forwarding`].
    ///
    /// Where the system forwards for all interfaces at once, as macOS does, use
    /// [`system::set_forwarding`]: see [`Capability::ChangeForwarding`].
    SetInterfaceForwarding,
    /// Read whether the system forwards packets, with [`system::forwarding`],
    /// and whether it does for your own interface, with [`Tun::forwarding`].
    ReadForwarding,
    /// Read the DNS servers the system asks for some domains alone, with
    /// [`resolver::list`], which tells the domains beside them.
    ///
    /// Elsewhere the list leaves them out.
    ReadDomainResolvers,
    /// Change the routes through any interface, with [`route::add`],
    /// [`route::replace`] and [`route::remove`].
    ///
    /// The routes of your own interface need no capability: they are in its
    /// [`Config`].
    ChangeRoutes,
    /// Change the addresses of any interface, with [`system::add_address`] and
    /// [`system::remove_address`].
    ChangeAddresses,
    /// Change the DNS servers the system asks for every name through any
    /// interface, with [`resolver::set`] and [`resolver::remove`].
    ChangeResolvers,
    /// Change the DNS servers for the names under some domains alone through
    /// any interface, with [`resolver::set`] and [`Resolvers::with_domain`].
    ChangeDomainResolvers,
    /// Change whether the system forwards packets, with
    /// [`system::set_forwarding`].
    ChangeForwarding,
    /// Set the MTU of a route through any interface, with [`Route::with_mtu`]
    /// and [`route::add`], for all traffic that takes it.
    ///
    /// Through your own interface it works everywhere: see
    /// [`Capability::SetRouteMtus`].
    ChangeRouteMtus,
    /// Use Linux's routing rules, with [`rule`], and tables of routes of your
    /// own, with [`Route::with_table`].
    UseRoutingRules,
}

impl std::fmt::Display for Capability {
    /// Writes the capability's name, as in the README's table.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

impl Capability {
    /// Every capability, so that a program can ask of each.
    pub const ALL: &[Capability] = &[
        Capability::CreateTun,
        Capability::CreateEmulatedTap,
        Capability::SetAddresses,
        Capability::SetMtu,
        Capability::SetRoutes,
        Capability::RouteAllTraffic,
        Capability::SetResolvers,
        Capability::UpdateWhileRunning,
        Capability::ProtectSocket,
        Capability::BindSocket,
        Capability::WatchChanges,
        Capability::CleanUpAfterCrash,
        Capability::PreferRoutes,
        Capability::ReserveRoutes,
        Capability::ScopeRoutes,
        Capability::PreferResolvers,
        Capability::SetRouteMtus,
        Capability::SetMac,
        Capability::HandOverDevice,
        Capability::IgnoreAdvertisements,
        Capability::UseAdvertisedRoutes,
        Capability::ReadInterfaces,
        Capability::ReadAddresses,
        Capability::ReadRoutes,
        Capability::ReadResolvers,
        Capability::CreateNativeTap,
        Capability::ChooseName,
        Capability::SetDomainResolvers,
        Capability::SetInterfaceForwarding,
        Capability::ReadForwarding,
        Capability::ReadDomainResolvers,
        Capability::ChangeRoutes,
        Capability::ChangeAddresses,
        Capability::ChangeResolvers,
        Capability::ChangeDomainResolvers,
        Capability::ChangeForwarding,
        Capability::ChangeRouteMtus,
        Capability::UseRoutingRules,
    ];
}

/// Returns when a wait of `timeout` from now ends, a wait as long as
/// [`Duration::MAX`] included, which would overflow an [`Instant`]: past
/// about 136 years a wait is as good as endless.
///
/// [`Duration::MAX`]: std::time::Duration::MAX
/// [`Instant`]: std::time::Instant
pub(crate) fn deadline(timeout: std::time::Duration) -> std::time::Instant {
    let longest = std::time::Duration::from_secs(u64::from(u32::MAX));
    std::time::Instant::now() + timeout.min(longest)
}

/// Returns whether this system can do `capability`.
///
/// Where it cannot, the calls that need it fail with
/// [`ErrorKind::Unsupported`]. Where it can, a call may still fail so for
/// its arguments or what the system holds, as each capability's
/// documentation and the README's notes say. Most answers stay the same
/// for the life of the process; a few depend on what the machine holds and
/// can change during a run: [`Capability::CreateNativeTap`] in a native Windows
/// process, once `tap-windows6`'s package is in the driver store;
/// on Linux, [`Capability::SetResolvers`] and [`Capability::ChangeResolvers`],
/// where systemd-resolved starts or stops or `/etc/resolv.conf` becomes a
/// link, and [`Capability::SetDomainResolvers`],
/// [`Capability::ReadDomainResolvers`] and
/// [`Capability::ChangeDomainResolvers`], where systemd-resolved starts or
/// stops; and on macOS, [`Capability::CreateNativeTap`] and
/// [`Capability::ScopeRoutes`] once the program is set up with a Network
/// Extension's packet tunnel. Ask again before a call that needs one of
/// those.
///
/// # Examples
///
/// ```
/// use nethertun::{Capability, supported};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// if !supported(Capability::UseRoutingRules) {
///     println!("this system has no routing rules");
/// }
/// # Ok(())
/// # }
/// ```
pub fn supported(capability: Capability) -> bool {
    sys::supported(capability)
}

/// Fails with [`ErrorKind::Unsupported`] where this system lacks
/// `capability`, before it is asked to do `what`.
pub(crate) fn needs(capability: Capability, what: &str) -> Result<()> {
    if supported(capability) {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::Unsupported,
        format!("{what} is not supported on {} here", std::env::consts::OS),
    ))
}

/// Installs the driver that native TAP interfaces need, where the system
/// needs one.
///
/// On Windows that is `OpenVPN`'s `tap-windows6`, installed as an
/// administrator from the package whose `.inf` is at `inf`. The system
/// installs what the package's folder holds with an administrator's
/// rights, so the `.inf` and the rest of its package must be in a folder
/// no other account may write, such as the program's own in Program Files,
/// and never in the working directory or a temporary folder.
///
/// Every other system has nothing to install, and this does nothing there:
/// Linux and macOS make native TAP interfaces with no driver, and Android and
/// iOS have none, as [`Capability::CreateNativeTap`] says. So a program's installer
/// calls it the same way on every system. It changes the whole system, so it
/// belongs in a program's installer rather than in each run.
///
/// # Errors
///
/// An emulated process on Windows, such as x64 on Arm, gets
/// [`ErrorKind::Unsupported`]. A native process can fail if Windows
/// refuses the package or needs a restart for it.
///
/// # Examples
///
/// A native installer on Windows installs `tap-windows6` from the package
/// it ships if the driver is missing.
///
/// ```no_run
/// use nethertun::{Capability, supported};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// if !supported(Capability::CreateNativeTap) {
///     nethertun::install_tap_driver(r"C:\Program Files\Example\tap\OemVista.inf")?;
/// }
/// # Ok(())
/// # }
/// ```
pub fn install_tap_driver(inf: impl AsRef<std::path::Path>) -> Result<()> {
    let inf = inf.as_ref();
    sys::install_tap_driver(inf)
        .map_err(|e| Error::system(format!("installing the TAP driver {}", inf.display()), e))
}

/// A socket the crate can bind or protect: any type that holds one, as
/// `std::os::fd::AsFd` does on Unix and `AsSocket` on Windows, such as a
/// standard library socket or one a networking library hands over.
///
/// On Unix any descriptor is taken; one that is not a socket fails when bound
/// or protected. Only the crate implements it.
///
/// # Examples
///
/// A UDP socket and a TCP listener, both kept to the uplink:
///
/// ```no_run
/// use std::net::{TcpListener, UdpSocket};
///
/// use nethertun::{route, system};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let uplink = route::defaults()?.into_iter().find(|d| !d.ipv6).ok_or("no default route")?;
/// let udp = UdpSocket::bind("0.0.0.0:0")?;
/// system::bind(&udp, uplink.index)?;
/// let listener = TcpListener::bind("0.0.0.0:8080")?;
/// system::bind(&listener, uplink.index)?;
/// # Ok(())
/// # }
/// ```
pub trait Socket: sealed::Sealed {
    /// Returns the socket's handle, as a number.
    #[doc(hidden)]
    fn raw_socket(&self) -> i64;
}

/// Keeps [`Socket`] the crate's to implement.
mod sealed {
    pub trait Sealed {}

    #[cfg(unix)]
    impl<T: std::os::fd::AsFd> Sealed for T {}

    #[cfg(windows)]
    impl<T: std::os::windows::io::AsSocket> Sealed for T {}
}

#[cfg(unix)]
impl<T: std::os::fd::AsFd> Socket for T {
    fn raw_socket(&self) -> i64 {
        use std::os::fd::AsRawFd;
        i64::from(self.as_fd().as_raw_fd())
    }
}

#[cfg(windows)]
impl<T: std::os::windows::io::AsSocket> Socket for T {
    fn raw_socket(&self) -> i64 {
        use std::os::windows::io::AsRawSocket;
        i64::try_from(self.as_socket().as_raw_socket()).unwrap_or(-1)
    }
}

/// Checks a name asked for an interface: 1 to [`MAX_NAME`] letters,
/// digits, `-` or `_`, with no leading `-` that could introduce an option.
pub(crate) fn check_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > MAX_NAME
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "an interface name of 1 to 15 letters, digits, '-' or '_', with no leading '-'",
        ));
    }
    Ok(())
}

// Every handle is shared between threads; a type that stops being `Send` or
// `Sync` on one system fails to build here, for every target `ci` checks.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<Tun>();
    shared::<Tap>();
    shared::<Device>();
    shared::<Handover>();
    shared::<route::Watch>();
    shared::<Error>();
    shared::<Config>();
    shared::<Setup<'static>>();
    shared::<SystemTunnel>();
};

#[doc = include_str!("../README.md")]
#[cfg(doctest)]
pub struct ReadmeDoctests;

#[doc = include_str!("../skills/nethertun/SKILL.md")]
#[cfg(doctest)]
pub struct SkillDoctests;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn a_handed_wintun_is_ignored_off_windows() {
        assert!(setup(&Setup::new().with_wintun(b"anything")).is_ok());
    }

    #[cfg(not(windows))]
    #[test]
    fn nothing_is_installed_where_no_driver_is_needed() {
        assert!(install_tap_driver("/nonexistent/OemVista.inf").is_ok());
    }

    #[test]
    fn every_capability_is_listed() {
        // A new capability fails to compile here until it has its place,
        // and then this fails until `ALL` lists it.
        let place = |c: Capability| match c {
            Capability::CreateTun => 0,
            Capability::CreateEmulatedTap => 1,
            Capability::SetAddresses => 2,
            Capability::SetMtu => 3,
            Capability::SetRoutes => 4,
            Capability::RouteAllTraffic => 5,
            Capability::SetResolvers => 6,
            Capability::UpdateWhileRunning => 7,
            Capability::ProtectSocket => 8,
            Capability::BindSocket => 9,
            Capability::WatchChanges => 10,
            Capability::CleanUpAfterCrash => 11,
            Capability::PreferRoutes => 12,
            Capability::ReserveRoutes => 13,
            Capability::ScopeRoutes => 14,
            Capability::PreferResolvers => 15,
            Capability::SetRouteMtus => 16,
            Capability::SetMac => 17,
            Capability::HandOverDevice => 18,
            Capability::IgnoreAdvertisements => 19,
            Capability::UseAdvertisedRoutes => 20,
            Capability::ReadInterfaces => 21,
            Capability::ReadAddresses => 22,
            Capability::ReadRoutes => 23,
            Capability::ReadResolvers => 24,
            Capability::CreateNativeTap => 25,
            Capability::ChooseName => 26,
            Capability::SetDomainResolvers => 27,
            Capability::SetInterfaceForwarding => 28,
            Capability::ReadForwarding => 29,
            Capability::ReadDomainResolvers => 30,
            Capability::ChangeRoutes => 31,
            Capability::ChangeAddresses => 32,
            Capability::ChangeResolvers => 33,
            Capability::ChangeDomainResolvers => 34,
            Capability::ChangeForwarding => 35,
            Capability::ChangeRouteMtus => 36,
            Capability::UseRoutingRules => 37,
        };
        let seen: Vec<usize> = Capability::ALL.iter().map(|c| place(*c)).collect();
        assert_eq!(seen, (0..38).collect::<Vec<_>>());
    }

    #[test]
    fn names_are_checked() {
        assert!(check_name("tun0").is_ok());
        assert!(check_name("a-b_c").is_ok());
        assert!(check_name("").is_err());
        assert!(check_name("sixteen-letters0").is_err());
        assert!(check_name("tun 0").is_err());
        assert!(check_name("tun/0").is_err());
    }
}
