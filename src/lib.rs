//! Virtual network interfaces, TUN and TAP, with the same API on Linux,
//! macOS, Windows, Android and iOS.
//!
//! Describe the interface you want in a [`Config`], and [`Tun::create`] makes
//! it, sets its addresses, routes and DNS servers, and brings it up. Then
//! read and write its IP packets, one per call.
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
//!
//! let mut packet = vec![0; 65_535];
//! let n = tun.read(&mut packet)?;
//! tun.write(&packet[..n])?;
//! # Ok(())
//! # }
//! ```
//!
//! **New here?** Start with the [`guide`]: it walks through each use with
//! code, the most common first.
//!
//! # What you can do
//!
//! | To | Use | In the guide |
//! |----|-----|--------------|
//! | Send some or all traffic through a tunnel | [`Config::with_route`] | [A VPN client](guide#a-vpn-client), [a split tunnel](guide#a-split-tunnel) |
//! | Set the tunnel's DNS servers | [`Resolvers`] | [A VPN client](guide#a-vpn-client) |
//! | Keep a connection outside the tunnel | [`Tun::protect`] | [Reaching the uplink](guide#reaching-the-uplink) |
//! | Read packets, blocking or async | [`Tun::read`], [`Device::poll_readable`] | [Packets](guide#reading-and-writing-packets), [async](guide#reading-in-an-async-program) |
//! | Change an interface while it runs | [`Tun::apply`] | [Changing a running interface](guide#changing-a-running-interface) |
//! | Undo everything before the program ends | [`Tag::undo`] | [Ending the program](guide#ending-the-program) |
//! | Carry Ethernet frames | [`Tap`] | [TAP interfaces](guide#tap-interfaces) |
//! | Run the packet loop without administrator rights | [`Handover`] | [Splitting a program](guide#splitting-a-program-by-its-rights) |
//! | Read, change and watch the system's network | [`route`], [`resolver`], [`system`], [`rule`] | [Reading the system](guide#reading-the-system) |
//!
//! # What each platform needs
//!
//! | Platform | To make an interface, the program |
//! |----------|-----------------------------------|
//! | Linux | runs as root, or [holds `CAP_NET_ADMIN`](mod@reference#rights-on-linux) |
//! | macOS | runs as root, or is a Network Extension that gives [`setup`] its packet tunnel provider |
//! | Windows | runs as an administrator, with [`wintun.dll`](mod@reference#wintundll) for TUN and emulated TAP, or [a driver](mod@reference#native-tap-interfaces) for native TAP |
//! | Android | is a VPN app, and gives [`setup`] its `VpnService` |
//! | iOS, iPadOS, tvOS, visionOS | is a packet tunnel provider, and gives itself to [`setup`] |
//!
//! The rest of the program is the same everywhere. [`setup`] ignores what the
//! system it runs on does not need.
//!
//! # Good to know
//!
//! - **It works the same everywhere.** Every type and function exists on every
//!   platform and has the same effect. What a system lacks, the crate builds
//!   where it can.
//! - **Ask first where platforms differ.** [`supported`] says whether this
//!   system can do something, and the [table of features by
//!   platform](https://github.com/veiledproject/nethertun#features-by-platform)
//!   shows them all. A call the system cannot serve fails with
//!   [`ErrorKind::Unsupported`].
//! - **Two calls succeed all the same.** A system that names interfaces itself
//!   ignores a valid name, and [`resolver::list`] leaves out the servers of some
//!   domains where the system does not show them.
//! - **Errors mean the same everywhere.** Match on [`Error::kind`]. The error's
//!   source is what the system reported.
//! - **Dropping cleans up.** When a [`Tun`] or [`Tap`] drops, its interface goes,
//!   with its addresses, routes and DNS servers. [`Tun::close`] does the same
//!   from any thread, and says what failed. For a program that ends without its
//!   destructors, [`Tag::undo`] does it for all of them at once.
//! - **So does the next run after a crash.** Give the description a [`Tag`], and
//!   the next run removes what a killed one left.
//! - **Share it between threads.** Every handle is `Send` and `Sync`: one thread
//!   can read while another writes or changes the interface.
//! - **It changes only what you describe.** The crate chooses no route or address
//!   of its own, and opens no socket that reaches a network.
//!
//! # Where to go next
//!
//! - The [`guide`]: how to do each thing, with code.
//! - The [`mod@reference`]: each platform in detail, with its conditions and
//!   [limitations](mod@reference#limitations).
//! - The [examples](https://github.com/veiledproject/nethertun/tree/main/examples):
//!   short programs to run.
//!
//! **Using a coding agent?** Point it to the [Nethertun skill], in
//! `skills/nethertun/SKILL.md` of the crate's package: what to know to write a
//! program that leaves the machine's network as it found it.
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
mod undo;

/// A walk through the crate's uses, the most common first.
///
/// The same text is `GUIDE.md` in the repository.
#[doc = include_str!("../GUIDE.md")]
pub mod guide {}

/// Each platform in detail, with the conditions that apply and what fails.
///
/// The same text is `REFERENCE.md` in the repository.
#[doc = include_str!("../REFERENCE.md")]
#[expect(
    clippy::doc_markdown,
    reason = "the reference is read on its own too, where a product name such as OpenVPN stays a plain word"
)]
pub mod reference {}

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
/// Each name says what a program can do:
///
/// - `Read…` is about what the system holds;
/// - `Change…` is about any interface, and the system itself;
/// - the others are about the program's own interface.
///
/// The core comes first: a TUN or TAP interface with its addresses, routes and
/// DNS servers. All up to [`Capability::ReadResolvers`] works on every system the
/// crate runs on, but for what a description says of an older one. The rest is
/// for special cases, and depends on what each system allows.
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
    /// discovery.
    ///
    /// The system itself has a TUN interface, which cannot join a bridge of its
    /// own: that takes [`Capability::CreateNativeTap`]. [`TapMode::Auto`], the
    /// default, takes the native one where there is one and this one elsewhere,
    /// so [`Tap::create`] works on every system.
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
    /// Close an interface that other threads still use, with [`Tun::close`]
    /// or [`Tap::close`]: it goes at once, and its readers hear of it.
    CloseInterface,
    /// Keep a socket out of your own interface, with [`Tun::protect`].
    ProtectSocket,
    /// Bind a socket to an interface, with [`system::bind`].
    ///
    /// A socket bound to an Apple packet tunnel enters it for any destination of
    /// an IP version the tunnel has an address of, whatever routes it has:
    /// [`system::bind`] says what each system does where no route leads through
    /// the interface.
    BindSocket,
    /// Watch the system's routes, addresses and interfaces for changes, with
    /// [`route::Watch`].
    WatchChanges,
    /// Have the next run remove what a killed run left, with
    /// [`Config::with_tag`], or a command of its own, with
    /// [`Tag::clean_up`].
    CleanUpAfterCrash,
    /// Undo everything the program set up with a tag, in one call, with
    /// [`Tag::undo`]: such as before [`std::process::exit`], while other threads
    /// still use the interfaces.
    UndoRun,
    // More, on every system.
    /// Prefer a route to the system's own to the same destination, with
    /// [`Route::preferred`].
    PreferRoutes,
    /// Keep a route in reserve, which is taken only while the system has no
    /// other to the destination, with [`Route::reserve`].
    ReserveRoutes,
    /// Choose whether the interface's own networks come before or after the
    /// machine's, with [`Config::with_network_preference`]: such as for an
    /// address in a network the machine is in already.
    PreferNetworks,
    /// Scope a route to the sockets bound to the interface, with
    /// [`Route::with_scope`]. Every other socket keeps the route it had, with
    /// [exceptions on macOS and Windows](mod@crate::reference#scoped-routes).
    ///
    /// The scope chooses which sockets use the route. It does not limit where a
    /// bound socket can go: see [`Capability::BindSocket`].
    ///
    /// In a tunnel on Android it takes a kernel of Linux 5.7 or later. Even where
    /// this is supported, two kinds fail with [`ErrorKind::Unsupported`]: a scoped
    /// route of IPv6 in such a tunnel, and any through an emulated TAP interface.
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
    /// Keep the system from asking and answering for names on the interface's
    /// local network, over LLMNR and Multicast DNS, with
    /// [`Config::without_local_names`].
    ///
    /// Linux alone, where systemd-resolved runs and the interface is in the
    /// machine's own network namespace.
    DisableLocalNames,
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
        Capability::CloseInterface,
        Capability::ProtectSocket,
        Capability::BindSocket,
        Capability::WatchChanges,
        Capability::CleanUpAfterCrash,
        Capability::UndoRun,
        Capability::PreferRoutes,
        Capability::ReserveRoutes,
        Capability::PreferNetworks,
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
        Capability::DisableLocalNames,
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
/// documentation and the README's notes say.
///
/// # Answers that can change
///
/// Most answers stay the same for the life of the process. Ask again before
/// a call that needs one of these:
///
/// - **On Linux**, [`Capability::SetResolvers`],
///   [`Capability::PreferResolvers`] and [`Capability::ChangeResolvers`], where systemd-resolved starts or stops
///   or `/etc/resolv.conf` becomes a link.
/// - **On Linux**, [`Capability::SetDomainResolvers`],
///   [`Capability::ReadDomainResolvers`],
///   [`Capability::ChangeDomainResolvers`] and
///   [`Capability::DisableLocalNames`], where systemd-resolved starts or stops.
/// - **On macOS**, [`Capability::CreateNativeTap`], once the program is set up
///   with a Network Extension's packet tunnel. Where that program does not run
///   as root, or is in an app's sandbox, it may change nothing but its own
///   tunnel, so also [`Capability::ChangeRoutes`],
///   [`Capability::ChangeAddresses`], [`Capability::ChangeResolvers`],
///   [`Capability::ChangeDomainResolvers`] and
///   [`Capability::ChangeForwarding`].
/// - **On Windows**, [`Capability::CreateNativeTap`] in a native process, once
///   `tap-windows6`'s package is in the driver store.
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
/// On Windows that is `OpenVPN`'s `tap-windows6`, installed as an administrator
/// from the package whose `.inf` is at `inf`. Every other system has nothing to
/// install, and this does nothing there, so a program's installer calls it the
/// same way on every system.
///
/// - **Call it from an installer**, not in each run: it changes the whole
///   system.
/// - **Keep the package safe.** The system installs what its folder holds with
///   an administrator's rights. Put the `.inf` and the rest in a folder no
///   other account may write, such as the program's own in Program Files, and
///   never in the working directory or a temporary folder.
///
/// # Errors
///
/// - [`ErrorKind::Unsupported`] for an emulated process on Windows, such as x64
///   on Arm.
/// - A native process fails where Windows refuses the package or needs a
///   restart for it.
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
/// or protected. In an Apple packet tunnel [`Tun::protect`] has nothing to do, and
/// looks at none. Only the crate implements it.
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
            Capability::CloseInterface => 8,
            Capability::ProtectSocket => 9,
            Capability::BindSocket => 10,
            Capability::WatchChanges => 11,
            Capability::CleanUpAfterCrash => 12,
            Capability::UndoRun => 13,
            Capability::PreferRoutes => 14,
            Capability::ReserveRoutes => 15,
            Capability::PreferNetworks => 16,
            Capability::ScopeRoutes => 17,
            Capability::PreferResolvers => 18,
            Capability::SetRouteMtus => 19,
            Capability::SetMac => 20,
            Capability::HandOverDevice => 21,
            Capability::IgnoreAdvertisements => 22,
            Capability::UseAdvertisedRoutes => 23,
            Capability::ReadInterfaces => 24,
            Capability::ReadAddresses => 25,
            Capability::ReadRoutes => 26,
            Capability::ReadResolvers => 27,
            Capability::CreateNativeTap => 28,
            Capability::ChooseName => 29,
            Capability::SetDomainResolvers => 30,
            Capability::SetInterfaceForwarding => 31,
            Capability::DisableLocalNames => 32,
            Capability::ReadForwarding => 33,
            Capability::ReadDomainResolvers => 34,
            Capability::ChangeRoutes => 35,
            Capability::ChangeAddresses => 36,
            Capability::ChangeResolvers => 37,
            Capability::ChangeDomainResolvers => 38,
            Capability::ChangeForwarding => 39,
            Capability::ChangeRouteMtus => 40,
            Capability::UseRoutingRules => 41,
        };
        let seen: Vec<usize> = Capability::ALL.iter().map(|c| place(*c)).collect();
        assert_eq!(seen, (0..42).collect::<Vec<_>>());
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
