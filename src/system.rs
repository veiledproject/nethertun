//! The system's interfaces, addresses and forwarding, and binding a socket.
//!
//! - **The program chooses.** The crate reads what the system holds, and changes
//!   only what the program asks, marked with the program's tag.
//! - **On Android**, reading the interfaces and addresses and binding a socket
//!   fail with [`ErrorKind::PermissionDenied`] until the app has given its tunnel
//!   to [`crate::setup`], since the crate reads through the app's `Context`.

use crate::config::Tag;
use crate::error::{Error, ErrorKind, Result};
use crate::iface::UNTAGGED;
use crate::sys;

/// An address the system holds on one of its interfaces.
///
/// # Examples
///
/// ```no_run
/// use nethertun::system;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// for a in system::addresses()? {
///     println!("{} holds {:?}", a.interface, a.address);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SystemAddress {
    /// The name of the interface.
    pub interface: String,
    /// The index of that interface.
    pub index: u32,
    /// The address, with the length of its prefix.
    pub address: crate::Prefix,
}

/// Returns every address the system holds, on every interface.
///
/// # Errors
///
/// Fails where the addresses cannot be read.
///
/// # Examples
///
/// The IPv6 addresses of the machine:
///
/// ```no_run
/// use nethertun::system;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let ipv6: Vec<_> = system::addresses()?
///     .into_iter()
///     .filter(|a| a.address.address().is_ipv6())
///     .collect();
/// println!("{ipv6:?}");
/// # Ok(())
/// # }
/// ```
pub fn addresses() -> Result<Vec<SystemAddress>> {
    sys::system_addresses().map_err(|e| Error::system("reading the addresses", e))
}

/// One of the system's interfaces, as [`interfaces`] reads it.
///
/// # Examples
///
/// ```no_run
/// use nethertun::system;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// for i in system::interfaces()?.into_iter().filter(|i| i.up) {
///     println!("{} (index {}, MTU {}, MAC {:02x?})", i.name, i.index, i.mtu, i.mac);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SystemInterface {
    /// Its name.
    pub name: String,
    /// Its index, which routes name it by.
    pub index: u32,
    /// Its MTU.
    pub mtu: u32,
    /// Whether it is switched on.
    pub up: bool,
    /// What kind of link it is.
    pub kind: InterfaceKind,
    /// Its MAC, where its link has one.
    pub mac: Option<[u8; 6]>,
}

/// The kind of an interface's link, the same on every system.
///
/// # Examples
///
/// ```no_run
/// use nethertun::system::{self, InterfaceKind};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// for i in system::interfaces()? {
///     let kind = match i.kind {
///         InterfaceKind::Loopback => "loopback",
///         InterfaceKind::PointToPoint => "point to point",
///         InterfaceKind::Ethernet => "Ethernet",
///         _ => "other",
///     };
///     println!("{}: {kind}", i.name);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InterfaceKind {
    /// The machine's own loopback.
    Loopback,
    /// A link to one other end, with no MAC: a TUN interface, or a
    /// tunnel of the system's.
    PointToPoint,
    /// An Ethernet link, or one that carries Ethernet frames, such as
    /// Wi-Fi or a TAP interface.
    Ethernet,
    /// Any other link.
    Other,
}

/// Returns the system's interfaces.
///
/// # Errors
///
/// Fails where the system does not say.
///
/// # Examples
///
/// The index of an interface, by its name:
///
/// ```no_run
/// use nethertun::system;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let index = system::interfaces()?
///     .into_iter()
///     .find(|i| i.name == "eth0")
///     .map(|i| i.index)
///     .ok_or("no interface eth0")?;
/// println!("eth0 is {index}");
/// # Ok(())
/// # }
/// ```
pub fn interfaces() -> Result<Vec<SystemInterface>> {
    sys::system_interfaces().map_err(|e| Error::system("reading the interfaces", e))
}

/// Binds `socket` to interface `interface`, whatever the routes say: its
/// packets leave by that interface alone, such as a connection that must keep
/// to the uplink while a route through a gateway takes everything else.
///
/// Call it before the socket connects or sends. The crate binds, and the
/// program picks the interface.
///
/// # Where no route leads
///
/// Where no route of the interface leads to a packet's destination, the packet
/// still leaves by no other interface. What happens instead depends on the
/// system:
///
/// - In an Apple packet tunnel, on macOS too, it enters the tunnel, for each IP
///   version the tunnel has an address of.
/// - On Linux, and in the program's tunnel on Android, an IPv4 packet enters
///   the interface, and sending an IPv6 one fails.
/// - On macOS through any other interface, and on Windows, sending it fails.
///
/// An Android device with a kernel before Linux 5.7 lets no app hold a socket
/// that firmly: there such a packet leaves by the network beneath the tunnel.
///
/// # On Linux
///
/// It takes Linux 5.1. Before 5.7 Linux allows it to a process with
/// `CAP_NET_RAW` alone, and from 5.7 to any, for a socket that is bound to no
/// interface yet.
///
/// # On Android
///
/// - A socket keeps to one of the system's networks, so it keeps to the
///   network on the interface.
/// - One bound to the program's own tunnel cannot be bound to another
///   interface afterwards.
/// - A change of that tunnel's settings with [`crate::Tun::apply`] makes
///   another interface, and a socket bound before stays with the one that
///   went. Open a new socket and bind it to what [`crate::Tun::index`] then
///   gives.
///
/// # Errors
///
/// Fails where the system refuses, and with:
///
/// - [`crate::ErrorKind::Gone`] where there is no such interface;
/// - [`crate::ErrorKind::PermissionDenied`] where the process may not.
///
/// # Examples
///
/// A socket that leaves by the uplink while a tunnel takes everything else:
///
/// ```no_run
/// use std::net::UdpSocket;
///
/// use nethertun::{route, system};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let uplink = route::defaults()?
///     .into_iter()
///     .find(|d| !d.ipv6)
///     .ok_or("no IPv4 default route")?;
/// let socket = UdpSocket::bind("0.0.0.0:0")?;
/// system::bind(&socket, uplink.index)?;
/// socket.connect("192.0.2.10:51820")?;
/// # Ok(())
/// # }
/// ```
pub fn bind(socket: &impl crate::Socket, interface: u32) -> Result<()> {
    crate::route::present(interface)?;
    sys::bind::bind(socket.raw_socket(), interface)
        .map_err(|e| Error::system(format!("binding a socket to interface {interface}"), e))
}

/// Returns whether the system forwards IPv4 and IPv6 between all its
/// interfaces: Linux's and macOS's setting for the system, and on Windows,
/// which forwards for each interface alone, whether every interface does.
///
/// # Errors
///
/// Fails where the system does not say, and with
/// [`crate::ErrorKind::Unsupported`] where
/// [`crate::Capability::ReadForwarding`] is
/// not supported.
///
/// # Examples
///
/// ```no_run
/// use nethertun::system;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let forwarding = system::forwarding()?;
/// println!("IPv4 {}, IPv6 {}", forwarding.ipv4, forwarding.ipv6);
/// # Ok(())
/// # }
/// ```
pub fn forwarding() -> Result<crate::Forwarding> {
    crate::needs(crate::Capability::ReadForwarding, "reading forwarding")?;
    let (ipv4, ipv6) =
        sys::system_forwarding().map_err(|e| Error::system("reading forwarding", e))?;
    Ok(crate::Forwarding { ipv4, ipv6 })
}

/// Sets whether the system forwards between all its interfaces: Linux's and
/// macOS's setting, and on Windows each interface's.
///
/// With a tag, the next run with it puts back what the system did before, after
/// a run that was killed. An interface the crate makes sets its own with
/// [`crate::Config::with_forwarding`].
///
/// # Errors
///
/// Fails where the system refuses, and with:
///
/// - [`ErrorKind::Mismatch`] where the system does not hold the setting
///   afterwards, as where it has none for one version, keeping what it took
///   of the other;
/// - [`crate::ErrorKind::Unsupported`] where
///   [`crate::Capability::ChangeForwarding`] is not supported, and on Linux,
///   before anything changes, for a version the system has no setting for
///   where it is asked on.
///
/// On every system, where one version or interface is refused, those the call
/// changed before it are put back.
///
/// # Examples
///
/// IPv4 forwarding for the machine, put back by the next run with the tag
/// after a run that was killed:
///
/// ```no_run
/// use nethertun::{Forwarding, Tag, system};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// system::set_forwarding(Forwarding::new(true, false), Some(Tag::new(201)?))?;
/// # Ok(())
/// # }
/// ```
pub fn set_forwarding(forwarding: crate::Forwarding, tag: Option<Tag>) -> Result<()> {
    crate::needs(crate::Capability::ChangeForwarding, "setting forwarding")?;
    let _pass = crate::iface::clean(tag)?;
    let tag = tag.map_or(UNTAGGED, Tag::get);
    sys::set_system_forwarding(forwarding.ipv4, forwarding.ipv6, tag)
        .map_err(|e| Error::system("setting forwarding", e))?;
    // A setting the system lacks, such as IPv6 forwarding on a Linux built
    // without IPv6, takes nothing, which the system's reading shows.
    let now = sys::system_forwarding().map_err(|e| Error::system("reading forwarding", e))?;
    if now == (forwarding.ipv4, forwarding.ipv6) {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::Mismatch,
        format!(
            "setting forwarding: the system forwards IPv4 {}, IPv6 {} after it",
            u8::from(now.0),
            u8::from(now.1)
        ),
    ))
}

/// A previous tag may still name this address in its record on disk.
/// If the address went outside the crate, its replacement would go on
/// the next run with that tag. A duplicate still present changes nothing.
#[cfg(any(windows, target_os = "macos"))]
pub(crate) fn check_owner(
    interface: u32,
    requested: impl Iterator<Item = crate::Prefix>,
    tag: u8,
    desktop: bool,
) -> Result<()> {
    let mut missing: std::collections::BTreeSet<_> = requested.collect();
    if missing.is_empty() {
        return Ok(());
    }
    for a in addresses()? {
        if a.index == interface {
            missing.remove(&a.address);
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    let previous = crate::state::lock()
        .addresses
        .iter()
        .find(|(i, a, t)| *i == interface && missing.contains(a) && *t != UNTAGGED && *t != tag)
        .map(|(_, a, t)| (*a, *t));
    if let Some((address, old)) = previous {
        return Err(recorded(interface, address, old));
    }
    if desktop {
        check_records(interface, &missing, tag)?;
    }
    Ok(())
}

#[cfg(any(windows, target_os = "macos"))]
fn recorded(interface: u32, address: crate::Prefix, old: u8) -> Error {
    Error::new(
        ErrorKind::Refused,
        format!(
            "changing {address} on interface {interface}: remove the previous record with tag {old} first"
        ),
    )
}

/// Before a removal or an adapter restart, leave another process's
/// tagged addresses alone. A restart restores this process's own.
#[cfg(any(windows, target_os = "macos"))]
pub(crate) fn check_removal(
    interface: u32,
    taking: impl Iterator<Item = crate::Prefix>,
    restart: bool,
) -> Result<()> {
    let mut at_risk: std::collections::BTreeSet<_> = taking.collect();
    if restart {
        at_risk.extend(
            addresses()?
                .into_iter()
                .filter(|a| a.index == interface)
                .map(|a| a.address),
        );
    }
    if !restart && at_risk.is_empty() {
        return Ok(());
    }
    for &(i, a, t) in &crate::state::lock().addresses {
        if i == interface {
            if t != UNTAGGED {
                at_risk.remove(&a);
            } else if restart {
                // A restart replays even an address since removed.
                at_risk.insert(a);
            }
        }
    }
    check_records(interface, &at_risk, UNTAGGED)
}

#[cfg(any(windows, target_os = "macos"))]
fn check_records(
    interface: u32,
    addresses: &std::collections::BTreeSet<crate::Prefix>,
    tag: u8,
) -> Result<()> {
    if !addresses.is_empty()
        && let Some((address, old)) =
            sys::address_owner(interface, addresses, tag).map_err(|e| {
                Error::system(
                    format!("checking address records for interface {interface}"),
                    e,
                )
            })?
    {
        return Err(recorded(interface, address, old));
    }
    Ok(())
}

/// Gives interface `interface` the address `address`, tagged `tag`: any
/// interface, such as the uplink.
///
/// - **With a tag**, the next run with it takes away an address this call made,
///   after a run that was killed.
/// - **An address the interface has already** is no failure, and stays the
///   system's: neither [`remove_address`] nor the next run with the tag takes
///   it away.
///
/// # Errors
///
/// Fails where the system refuses the address or does not hold it afterwards,
/// taking away an address this call made, and with:
///
/// - [`crate::ErrorKind::InvalidInput`], before anything else, for an address no
///   interface may have: an unspecified, multicast or broadcast address, or a
///   prefix of 0 bits;
/// - [`crate::ErrorKind::Gone`] where there is no such interface;
/// - [`ErrorKind::Refused`] on macOS and Windows, where the address was added
///   under another tag and went outside the crate. Its record remains, even if
///   its process has exited: call [`remove_address`] with the old tag first.
/// - [`crate::ErrorKind::Unsupported`] where
///   [`crate::Capability::ChangeAddresses`] is not supported.
///
/// # Examples
///
/// A second address on the uplink, and taken back:
///
/// ```no_run
/// use nethertun::{Tag, route, system};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let tag = Some(Tag::new(201)?);
/// let uplink = route::defaults()?.into_iter().next().ok_or("no default route")?;
/// let address = "fd00:5::1/64".parse()?;
/// system::add_address(uplink.index, address, tag)?;
/// system::remove_address(uplink.index, address, tag)?;
/// # Ok(())
/// # }
/// ```
pub fn add_address(interface: u32, address: crate::Prefix, tag: Option<Tag>) -> Result<()> {
    crate::config::check_address(address)?;
    crate::needs(
        crate::Capability::ChangeAddresses,
        "changing the addresses of any interface",
    )?;
    let _pass = crate::iface::clean(tag)?;
    crate::route::present(interface)?;
    let tag = tag.map_or(UNTAGGED, Tag::get);
    #[cfg(any(windows, target_os = "macos"))]
    check_owner(interface, std::iter::once(address), tag, true)?;
    let what = || format!("adding the address {address} to interface {interface}");
    if !owned(interface, address, None) && crate::state::lock().addresses.len() >= MAX_ADDRESSES {
        return Err(full(&what()));
    }
    let made =
        sys::add_address_of(interface, address, tag).map_err(|e| Error::system(what(), e))?;
    // Other threads may have added addresses since the look above: the
    // bound holds where the address is kept.
    let kept = !made
        || keep(
            &mut crate::state::lock().addresses,
            (interface, address, tag),
        );
    let held = if kept {
        sys::system_addresses()
            .map_err(|e| Error::system(what(), e))
            .and_then(|held| {
                if held
                    .iter()
                    .any(|a| a.index == interface && a.address == address)
                {
                    Ok(())
                } else {
                    Err(Error::new(
                        ErrorKind::Mismatch,
                        format!("{}: the system does not hold it", what()),
                    ))
                }
            })
    } else {
        Err(full(&what()))
    };
    // What this call made is taken away again, so that a failure changes
    // nothing. Where it cannot be, the program keeps it, for a later
    // `remove_address`, and the error says so.
    let held = match held {
        Err(e) if made => match sys::remove_address_of(interface, address, tag) {
            Ok(()) => {
                disown(interface, address, Some(tag));
                Err(e)
            }
            Err(u) => Err(e.and_not_undone(&Error::system("removing the address again", u))),
        },
        other => other,
    };
    crate::iface::refresh_emulators();
    held
}

/// The most addresses the program may have made at once.
const MAX_ADDRESSES: usize = 4 * crate::MAX_ENTRIES;

/// Returns the error of `what` where the program holds [`MAX_ADDRESSES`].
fn full(what: &str) -> Error {
    Error::new(
        ErrorKind::Refused,
        format!("{what}: the program holds {MAX_ADDRESSES} addresses already"),
    )
}

/// Keeps `address`, an interface's index, its address and the tag it was
/// made with, in `all`, in place of any record of the same address, which
/// was removed outside the crate, even one under another tag. Returns
/// `false`, and keeps nothing, where `all` has no room.
fn keep(all: &mut Vec<(u32, crate::Prefix, u8)>, address: (u32, crate::Prefix, u8)) -> bool {
    all.retain(|a| (a.0, a.1) != (address.0, address.1));
    let room = all.len() < MAX_ADDRESSES;
    if room {
        all.push(address);
    }
    room
}

/// Returns whether [`add_address`] made the address `address` of interface
/// `interface` in this process, with `tag` where one is given, and it has
/// not been taken back.
pub(crate) fn owned(interface: u32, address: crate::Prefix, tag: Option<u8>) -> bool {
    crate::state::lock()
        .addresses
        .iter()
        .any(|a| (a.0, a.1) == (interface, address) && tag.is_none_or(|t| t == a.2))
}

/// Forgets the address `address` of interface `interface`, made with `tag`
/// where one is given, or with any.
pub(crate) fn disown(interface: u32, address: crate::Prefix, tag: Option<u8>) {
    crate::state::lock()
        .addresses
        .retain(|a| !((a.0, a.1) == (interface, address) && tag.is_none_or(|t| t == a.2)));
}

/// Takes the address [`add_address`] gave interface `interface` back, with the
/// same tag.
///
/// One already gone is no failure, and neither is one this process did not
/// make with `tag`: an address the interface held before [`add_address`]
/// stays, and so does one made with another tag.
///
/// # Errors
///
/// On macOS and Windows, taking back an untagged address that another
/// process has replaced with a tagged one fails with [`ErrorKind::Refused`].
///
/// Fails with [`crate::ErrorKind::InvalidInput`], before anything else,
/// for an address no interface may have; where the system refuses, or
/// does not say whether the interface is there; and with
/// [`crate::ErrorKind::Unsupported`] where
/// [`crate::Capability::ChangeAddresses`] is
/// not supported.
///
/// # Examples
///
/// ```no_run
/// use nethertun::{Tag, system};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let tag = Some(Tag::new(201)?);
/// let index = system::interfaces()?
///     .into_iter()
///     .find(|i| i.name == "eth0")
///     .ok_or("no interface eth0")?
///     .index;
/// system::add_address(index, "10.5.0.1/24".parse()?, tag)?;
/// system::remove_address(index, "10.5.0.1/24".parse()?, tag)?;
/// # Ok(())
/// # }
/// ```
pub fn remove_address(interface: u32, address: crate::Prefix, tag: Option<Tag>) -> Result<()> {
    crate::config::check_address(address)?;
    crate::needs(
        crate::Capability::ChangeAddresses,
        "changing the addresses of any interface",
    )?;
    // A second process with the tag would take back what the one that
    // holds it added.
    let _pass = crate::iface::clean(tag)?;
    match crate::route::present(interface) {
        // An interface that has gone took its addresses with it.
        Err(e) if e.kind() == ErrorKind::Gone => {
            disown(interface, address, None);
            return Ok(());
        }
        other => other?,
    }
    let tag = tag.map_or(UNTAGGED, Tag::get);
    // An address made with another tag is that one's to take back, as one
    // the interface held before is the system's.
    if !owned(interface, address, Some(tag)) {
        return Ok(());
    }
    #[cfg(any(windows, target_os = "macos"))]
    if tag == UNTAGGED {
        check_removal(interface, std::iter::once(address), false)?;
    }
    sys::remove_address_of(interface, address, tag).map_err(|e| {
        Error::system(
            format!("removing the address {address} from interface {interface}"),
            e,
        )
    })?;
    disown(interface, address, Some(tag));
    crate::iface::refresh_emulators();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_past_the_bound_is_not_kept() {
        let mut all = Vec::new();
        let at = |i: usize| -> crate::Prefix {
            let [_, a, b, c] = u32::try_from(i).unwrap().to_be_bytes();
            crate::Prefix::new([10, a, b, c].into(), 32).unwrap()
        };
        for i in 0..MAX_ADDRESSES {
            assert!(keep(&mut all, (7, at(i), 0)));
        }
        assert!(!keep(&mut all, (7, at(MAX_ADDRESSES), 0)));
        assert_eq!(all.len(), MAX_ADDRESSES);
        // One kept already is kept with its new tag.
        assert!(keep(&mut all, (7, at(0), 201)));
        assert_eq!(all.len(), MAX_ADDRESSES);
        assert_eq!(all.last(), Some(&(7, at(0), 201)));
    }

    #[test]
    fn invalid_arguments_fail_alike_on_every_system_before_anything_else() {
        // An interface that is not there: the arguments are judged first.
        let gone = u32::MAX - 7;
        for bad in [
            "10.1.1.1/0",
            "0.0.0.0/8",
            "224.0.0.1/24",
            "255.255.255.255/32",
            "::/64",
            "ff02::1/64",
        ] {
            let a: crate::Prefix = bad.parse().unwrap();
            for e in [
                add_address(gone, a, None).unwrap_err(),
                remove_address(gone, a, None).unwrap_err(),
            ] {
                assert_eq!(e.kind(), ErrorKind::InvalidInput, "{bad}: {e}");
            }
        }
        for table in [0x5654_0000, 0x5657_ffff] {
            let rule = crate::rule::Rule::new(1000, table);
            for e in [
                crate::rule::add(&rule, None).unwrap_err(),
                crate::rule::remove(&rule, None).unwrap_err(),
            ] {
                assert_eq!(e.kind(), ErrorKind::InvalidInput, "{table:#x}: {e}");
            }
        }
    }
}
