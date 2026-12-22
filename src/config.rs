//! The description of an interface, and its parts.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use crate::error::{Error, ErrorKind, Result};

/// The most addresses, and the most routes, one description holds.
pub const MAX_ENTRIES: usize = 1024;

/// The routing tables the crate numbers for itself on Linux, for the routes
/// it orders by its rules: no route or rule the program describes names
/// one.
pub(crate) const CRATES_TABLES: std::ops::RangeInclusive<u32> = 0x5654_0000..=0x5657_ffff;
/// The most name servers one description holds.
pub const MAX_SERVERS: usize = 16;
/// The most domains one description's resolvers answer for.
pub const MAX_DOMAINS: usize = 64;
/// The longest domain in its written form, without the final dot.
const MAX_DOMAIN: usize = 253;

/// The name servers the system asks while the interface is up: for every
/// name, or with [`Resolvers::with_domain`] for the names under the
/// domains given alone.
///
/// The crate sets them as they are, and chooses no server and no domain.
/// Where the system cannot hold them, making the interface fails with
/// [`ErrorKind::Unsupported`]: see [`crate::Capability::SetResolvers`] and
/// [`crate::Capability::SetDomainResolvers`].
///
/// # Examples
///
/// ```
/// use nethertun::Resolvers;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // Every name, before the system's own resolvers.
/// let every = Resolvers::new(["10.9.0.1".parse()?]).preferred();
/// // The names under one domain alone.
/// let corp = Resolvers::new(["10.20.0.53".parse()?]).with_domain("corp.example");
/// # let _ = (every, corp);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Resolvers {
    servers: Vec<IpAddr>,
    domains: Vec<String>,
    preferred: bool,
    overfull: bool,
}

impl Resolvers {
    /// Returns resolvers that send every name to `servers`, asked in their
    /// order. Each server must name one host. Unspecified addresses,
    /// multicast addresses and the IPv4 limited broadcast are invalid.
    ///
    /// The set keeps up to [`MAX_SERVERS`] different servers. More than
    /// that, or more than [`MAX_ENTRIES`] items including duplicates, ends
    /// the reading of the iterator and makes the set invalid.
    pub fn new(servers: impl IntoIterator<Item = IpAddr>) -> Resolvers {
        let mut r = Resolvers::default();
        for (i, s) in servers.into_iter().enumerate() {
            if i == MAX_ENTRIES {
                r.overfull = true;
                break;
            }
            if !r.servers.contains(&s) {
                if r.servers.len() == MAX_SERVERS {
                    r.overfull = true;
                    break;
                }
                r.servers.push(s);
            }
        }
        r
    }

    /// Limits the resolvers to the names under `domain`, and the domain's own
    /// name, besides any domain given before.
    ///
    /// A domain is written without a dot at either end, such as `corp.example`;
    /// letters are taken in either case. A domain longer than 253 bytes
    /// or one past [`MAX_DOMAINS`] makes the set invalid and is left out.
    #[must_use]
    pub fn with_domain(mut self, domain: &str) -> Resolvers {
        if domain.len() > MAX_DOMAIN {
            self.overfull = true;
        } else if !self.domains.iter().any(|d| d.eq_ignore_ascii_case(domain)) {
            if self.domains.len() == MAX_DOMAINS {
                self.overfull = true;
            } else {
                self.domains.push(domain.to_ascii_lowercase());
            }
        }
        self
    }

    /// Has the system ask these resolvers for their names over every other set
    /// the program gives for the same names, [`Preference::Preferred`].
    ///
    /// For the same names, the system asks one set, the same on every system:
    /// the program's preferred resolvers, then the program's without a
    /// preference, then its own. Sets for other names stand apart, and the most
    /// specific domain decides, as each system does. The program gives one set
    /// of each preference for the same names: a second through another
    /// interface fails with [`ErrorKind::Refused`], and so does a set for
    /// other names that shares a domain with one, which would make two sets
    /// first for that domain. The crate gives the system
    /// the first set alone, and the next when that one goes: systemd-resolved
    /// would ask them all at once, and Windows' policy table one of its own
    /// choosing.
    #[must_use]
    pub fn preferred(mut self) -> Resolvers {
        self.preferred = true;
        self
    }

    /// Returns whether the resolvers are preferred, as
    /// [`Resolvers::preferred`] makes them.
    pub fn is_preferred(&self) -> bool {
        self.preferred
    }

    /// Returns the names the resolvers answer for, as sets for the same
    /// names are compared: their domains, sorted; none for every name.
    pub(crate) fn names(&self) -> Vec<String> {
        let mut d = self.domains.clone();
        d.sort();
        d
    }

    /// Returns the name servers.
    pub fn servers(&self) -> &[IpAddr] {
        &self.servers
    }

    /// Returns the domains the resolvers answer for; none means every name.
    pub fn domains(&self) -> &[String] {
        &self.domains
    }

    /// Checks the servers and the domains.
    pub(crate) fn check(&self) -> Result<()> {
        if self.overfull {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "resolvers take at most {MAX_ENTRIES} entries with {MAX_SERVERS} different servers and {MAX_DOMAINS} domains of at most {MAX_DOMAIN} bytes each"
                ),
            ));
        }
        if self.servers.is_empty() || self.servers.len() > MAX_SERVERS {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("resolvers of 1 to {MAX_SERVERS} name servers"),
            ));
        }
        if self.servers.iter().any(|s| {
            s.is_unspecified()
                || s.is_multicast()
                || *s == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
        }) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "a name server's address of one host",
            ));
        }
        if self.domains.len() > MAX_DOMAINS {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("resolvers for at most {MAX_DOMAINS} domains"),
            ));
        }
        if let Some(d) = self.domains.iter().find(|d| !domain_ok(d)) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "{:?} is not a domain of labels of letters, digits and hyphens",
                    d.chars().take(64).collect::<String>()
                ),
            ));
        }
        Ok(())
    }
}

/// Returns whether `domain` is labels of 1 to 63 lower-case letters,
/// digits and hyphens, neither starting nor ending with a hyphen, joined by
/// dots, in at most 253 bytes. Nothing else may reach a program or a file
/// of the system.
pub(crate) fn domain_ok(domain: &str) -> bool {
    (1..=MAX_DOMAIN).contains(&domain.len())
        && domain.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// An address of either IP version with the length of its prefix, such as
/// `10.7.0.1/24` or `fd00::1/64`.
///
/// As an interface's address it is the address itself, and the prefix is
/// its network; as a route it is the network, and the host bits are
/// cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    address: IpAddr,
    len: u8,
}

impl Prefix {
    /// Returns the prefix of `len` bits at `address`.
    ///
    /// # Errors
    ///
    /// Fails where `len` is longer than the address: 32 bits for IPv4 and
    /// 128 for IPv6.
    pub fn new(address: IpAddr, len: u8) -> Result<Prefix> {
        let max = if address.is_ipv4() { 32 } else { 128 };
        if len > max {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("a prefix of {len} bits is longer than {address}"),
            ));
        }
        Ok(Prefix { address, len })
    }

    /// Returns the prefix of one host: 32 bits for IPv4, 128 for IPv6.
    pub fn host(address: IpAddr) -> Prefix {
        let len = if address.is_ipv4() { 32 } else { 128 };
        Prefix { address, len }
    }

    /// Returns the address.
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// Returns the length of the prefix, in bits.
    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    /// Returns whether the prefix is the default route of its version, of
    /// length 0.
    pub fn is_default(&self) -> bool {
        self.len == 0
    }

    /// Returns whether the prefix is of IPv4.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::Prefix;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// assert!("10.7.0.0/24".parse::<Prefix>()?.is_ipv4());
    /// assert!(!"fd00::/64".parse::<Prefix>()?.is_ipv4());
    /// # Ok(())
    /// # }
    /// ```
    pub fn is_ipv4(&self) -> bool {
        self.address.is_ipv4()
    }

    /// Returns whether the prefix is of IPv6.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::Prefix;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// assert!("fd00::/64".parse::<Prefix>()?.is_ipv6());
    /// # Ok(())
    /// # }
    /// ```
    pub fn is_ipv6(&self) -> bool {
        self.address.is_ipv6()
    }

    /// Returns whether `address` is in the network, such as a gateway that
    /// a route through an interface of this address can reach.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::Prefix;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let net: Prefix = "10.7.0.1/24".parse()?;
    /// assert!(net.contains("10.7.0.200".parse()?));
    /// assert!(!net.contains("10.8.0.1".parse()?));
    /// assert!(!net.contains("fd00::1".parse()?));
    /// # Ok(())
    /// # }
    /// ```
    pub fn contains(&self, address: IpAddr) -> bool {
        match Prefix::new(address, self.len) {
            Ok(p) => p.network() == self.network() && address.is_ipv4() == self.address.is_ipv4(),
            Err(_) => false,
        }
    }

    /// Returns the network: the address with its host bits cleared.
    #[must_use]
    pub fn network(&self) -> Prefix {
        let address = match self.address {
            IpAddr::V4(a) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0);
                IpAddr::from((u32::from(a) & mask).to_be_bytes())
            }
            IpAddr::V6(a) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.len))
                    .unwrap_or(0);
                IpAddr::from((u128::from(a) & mask).to_be_bytes())
            }
        };
        Prefix {
            address,
            len: self.len,
        }
    }

    /// Returns the address's bytes: 4 for IPv4, 16 for IPv6.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android")),
        expect(dead_code, reason = "used by the systems built")
    )]
    pub(crate) fn octets(&self) -> Vec<u8> {
        match self.address {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        }
    }
}

impl From<IpAddr> for Prefix {
    /// Returns the prefix of one host, as [`Prefix::host`] does.
    fn from(address: IpAddr) -> Prefix {
        Prefix::host(address)
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.len)
    }
}

impl FromStr for Prefix {
    type Err = Error;

    /// Reads `address/len`, or an address alone as a host.
    fn from_str(text: &str) -> Result<Prefix> {
        let bad = || {
            Error::new(
                ErrorKind::InvalidInput,
                format!("{text:?} is not an address with the length of its prefix"),
            )
        };
        // An address and its length are at most 49 bytes: 45 of IPv6 with
        // a dotted IPv4 tail, '/' and three digits.
        if text.len() > 49 {
            return Err(bad());
        }
        match text.split_once('/') {
            Some((a, l)) => {
                let address = a.parse().map_err(|_| bad())?;
                let len = l.parse().map_err(|_| bad())?;
                Prefix::new(address, len)
            }
            None => Ok(Prefix::host(text.parse().map_err(|_| bad())?)),
        }
    }
}

/// How a route stands against the other routes to its destination, the same on
/// every system.
///
/// Of the routes to one destination, the system takes a preferred route of the
/// program's first, then one of the program's without a preference, then the
/// system's own, then one of the program's in reserve; a socket bound to an
/// interface takes that interface's route wherever it stands. A more specific
/// route takes its destination's packets whatever the preference, as with every
/// route. Of its routes to one destination, the program holds one of each
/// preference and scope: a second through another interface fails with
/// [`ErrorKind::Refused`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Preference {
    /// The system takes the route over every other route to the same
    /// destination: its own, and those without a preference.
    Preferred,
    /// The system takes the route only where no other route to the same
    /// destination is there, and for the sockets bound to its interface.
    Reserve,
}

/// A route: a destination, and how the system reaches it.
///
/// Every part is the program's to choose; what it leaves unset, the system
/// decides as it does for any route.
///
/// # Examples
///
/// ```
/// use nethertun::Route;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // Everything, taken over the system's own default route.
/// let all = Route::new("0.0.0.0/0".parse()?).preferred();
/// // One network, through a gateway on the link, in packets of at most
/// // 1280 bytes.
/// let office = Route::new("10.30.0.0/16".parse()?)
///     .with_gateway("10.9.0.1".parse()?)
///     .with_mtu(1280);
/// // A route parsed from its destination alone.
/// let plain: Route = "10.40.0.0/16".parse()?;
/// # let _ = (all, office, plain);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Route {
    destination: Prefix,
    gateway: Option<IpAddr>,
    preference: Option<Preference>,
    /// The metric the system holds, as it reads it back; a program sets a
    /// preference, which each system holds its own way. It takes no part
    /// in equality, so a route read back equals the route described.
    metric: Option<u32>,
    table: Option<u32>,
    mtu: Option<u32>,
    onlink: bool,
    scoped: bool,
    /// Whether the system told the route has no preference, as a table of
    /// its own does on Linux, so that none is taken from the crate's
    /// records. It takes no part in equality.
    told_plain: bool,
}

impl Route {
    /// Returns a route to `destination`, on the link with no gateway.
    ///
    /// The destination's host bits are cleared.
    pub fn new(destination: Prefix) -> Route {
        Route {
            destination: destination.network(),
            gateway: None,
            preference: None,
            metric: None,
            table: None,
            mtu: None,
            onlink: false,
            scoped: false,
            told_plain: false,
        }
    }

    /// Sends the route's traffic to `gateway`, a neighbour on the link.
    #[must_use]
    pub fn with_gateway(mut self, gateway: IpAddr) -> Route {
        self.gateway = Some(gateway);
        self
    }

    /// Has the system take the route over every other route to the same
    /// destination, [`Preference::Preferred`]: such as a default route through
    /// a tunnel over the uplink's.
    ///
    /// Linux puts it in a table of the crate's own for its prefix's length,
    /// which rules have the system look in after the main table's more specific
    /// routes and before the rest; Windows gives it the lowest metric, and
    /// where the interface's own metric, which Windows adds, would put it after
    /// another route to its destination, raises that route's metric just enough
    /// while it lives; macOS puts it in place of the route to its destination,
    /// keeps that one scoped to its interface for the sockets bound there, and
    /// puts it back when this one goes. Every route of a tunnel the system
    /// hands an app is taken over the system's already.
    #[must_use]
    pub fn preferred(mut self) -> Route {
        self.preference = Some(Preference::Preferred);
        self
    }

    /// Has the system take the route only where no other route to the same
    /// destination is there, and for the sockets bound to its interface,
    /// [`Preference::Reserve`]: a way kept ready.
    ///
    /// Linux and Windows give it the highest metric; macOS scopes it to its
    /// interface while another route to its destination is there, and takes it
    /// as the route when that one goes, by the program or the system: while the
    /// crate holds routes there, a thread of its own watches the routing socket
    /// for the system's changes. A tunnel the system hands an app takes every
    /// route of its own over the system's, so the crate holds the route out of
    /// it while the system has a route to its destination through another
    /// interface, and puts it in when the system has none. Such a tunnel
    /// holds one route to a destination, so a description of one that names
    /// a route in reserve beside another route to its destination fails
    /// with [`ErrorKind::Unsupported`].
    #[must_use]
    pub fn reserve(mut self) -> Route {
        self.preference = Some(Preference::Reserve);
        self
    }

    /// Sets the route's preference from a value: [`Route::preferred`] for
    /// `Some(Preference::Preferred)`, [`Route::reserve`] for
    /// `Some(Preference::Reserve)`, and none for `None`.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::{Preference, Route};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// // A preference read from the program's own settings.
    /// let chosen = Some(Preference::Reserve);
    /// let route = Route::new("10.30.0.0/16".parse()?).with_preference(chosen);
    /// assert_eq!(route.preference(), chosen);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_preference(mut self, preference: Option<Preference>) -> Route {
        self.preference = preference;
        self
    }

    /// Puts the route in routing table `table` rather than the main one.
    ///
    /// Only Linux has tables; elsewhere a route with one fails with
    /// [`ErrorKind::Unsupported`], and so it does through an emulated TAP
    /// interface, whose emulator finds a packet's next hop by its
    /// destination alone, in one table. Table 0 names no table.
    /// Leave the table unset for normal routing. Explicitly naming
    /// the main (254) or local (255) table is invalid. The tables `0x5654_0000` to
    /// `0x5657_ffff` are the crate's own, for the routes it orders by its
    /// rules: a route in one of them fails with [`ErrorKind::InvalidInput`]
    /// on every system, before the system is asked.
    #[must_use]
    pub fn with_table(mut self, table: u32) -> Route {
        self.table = Some(table);
        self
    }

    /// Sets the route's MTU: the longest packet the system sends by the route,
    /// where it is smaller than the interface's MTU.
    ///
    /// Every system holds to it the same way: a packet that may be fragmented
    /// is sent in fragments no longer than the MTU, and the sender of one that
    /// may not is told the MTU, with ICMP's "fragmentation needed" or ICMPv6's
    /// "packet too big", and sends shorter ones. Linux does all of this
    /// itself. macOS keeps the MTU with the route, and Windows and a tunnel
    /// the system hands an app keep none: there the crate holds to it on the
    /// routes through an interface it made; see [`crate::Capability::ChangeRouteMtus`] for
    /// routes through any interface. The MTU is [`MIN_MTU`] to [`MAX_MTU`]
    /// bytes, and at least 1280 for IPv6.
    #[must_use]
    pub fn with_mtu(mut self, mtu: u32) -> Route {
        self.mtu = Some(mtu);
        self
    }

    /// Takes the gateway as a neighbour on the link even where it is in no
    /// network of the interface's addresses, so that a gateway the program runs
    /// behind the interface can have any address.
    ///
    /// Without it, the system refuses a gateway outside those networks.
    #[must_use]
    pub fn with_onlink(mut self) -> Route {
        self.onlink = true;
        self
    }

    /// Scopes the route to its interface: only connections bound to that
    /// interface, as [`crate::system::bind`] binds them, take it, and others do
    /// not see it. The scope chooses the sockets that use the route, and does
    /// not limit where a bound socket can go, which [`crate::system::bind`]
    /// describes. macOS has such routes (`RTF_IFSCOPE`); through the primary
    /// interface, the one of the system's first default route, sockets bound
    /// to no interface take it too, since macOS looks their routes up on
    /// that interface.
    ///
    /// Linux has none, and the crate puts the route in a table of its own for
    /// the interface, with a rule that sends the sockets bound to it there.
    /// Windows looks up a bound socket's routes on its interface alone, so the
    /// crate gives the route the highest metric, and where no other route to
    /// its destination is there, adds a copy at its destination of the route
    /// other sockets take otherwise, which keeps them on their way; where that
    /// route leaves by the same interface, or none covers the destination, they
    /// take the scoped route too. In a tunnel on iOS the sockets bound to
    /// it take the route iOS keeps for them, with or without this one, and the
    /// crate keeps this one from every other socket. In a tunnel on Android it
    /// is the same for IPv4, from Linux 5.7, and a scoped route of IPv6 fails
    /// with [`ErrorKind::Unsupported`]. So does any in a tunnel of a Network
    /// Extension on macOS, whose routes serve every socket: see
    /// [`crate::Capability::ScopeRoutes`]. A scoped route names no table. Through an emulated TAP interface, a
    /// scoped route fails with [`ErrorKind::Unsupported`]: the emulator
    /// finds a packet's next hop by its destination alone, in one table.
    #[must_use]
    pub fn with_scope(mut self) -> Route {
        self.scoped = true;
        self
    }

    /// Returns the destination.
    pub fn destination(&self) -> Prefix {
        self.destination
    }

    /// Returns the gateway, where one was set.
    pub fn gateway(&self) -> Option<IpAddr> {
        self.gateway
    }

    /// Returns the preference, where one was set.
    pub fn preference(&self) -> Option<Preference> {
        self.preference
    }

    /// Returns the metric the system holds, where it read one back.
    pub(crate) fn held_metric(&self) -> Option<u32> {
        self.metric
    }

    /// Returns the routing table, where one was set.
    pub fn table(&self) -> Option<u32> {
        self.table
    }

    /// Returns the MTU, where one was set.
    pub fn mtu(&self) -> Option<u32> {
        self.mtu
    }

    /// Returns whether the gateway is taken as on the link.
    pub fn is_onlink(&self) -> bool {
        self.onlink
    }

    /// Returns whether the route is scoped to its interface.
    pub fn is_scoped(&self) -> bool {
        self.scoped
    }

    /// Returns whether `held`, a route the system holds, is this one: the
    /// same destination, and the same gateway, preference, table and MTU
    /// where this one sets them and the system keeps them. Both come as
    /// [`Route::limited`] gives them.
    pub(crate) fn matches(&self, held: &Route) -> bool {
        self.destination == held.destination
            && self.gateway.is_none_or(|g| held.gateway == Some(g))
            && self.preference.is_none_or(|p| held.preference == Some(p))
            && self.table.is_none_or(|t| held.table.is_none_or(|h| h == t))
            && self.mtu == held.mtu
            && (!self.onlink || held.onlink)
            && self.scoped == held.scoped
    }

    /// Checks a desktop routing table row. Unlike a provider's settings,
    /// the row tells a direct route from one through a gateway, a plain
    /// route from a reserve, and the main table from a separate one.
    pub(crate) fn matches_row(&self, held: &Route) -> bool {
        self.gateway == held.gateway
            && self.preference == held.preference
            && self.table == held.table.filter(|t| *t != 254)
            && self.matches(held)
    }

    /// Returns the route as it limits packets through an interface whose
    /// MTU is `interface`: without an MTU where its own is no smaller, since
    /// such an MTU limits nothing, and macOS gives every route one.
    pub(crate) fn limited(mut self, interface: u32) -> Route {
        if self.mtu.is_some_and(|m| m >= interface) {
            self.mtu = None;
        }
        self
    }

    /// Returns the route with the MTU the system holds for it.
    pub(crate) fn held_mtu(mut self, mtu: Option<u32>) -> Route {
        self.mtu = mtu;
        self
    }

    /// Returns the route with the preference `preference`, as the crate
    /// read or recorded it.
    pub(crate) fn held_preference(mut self, preference: Option<Preference>) -> Route {
        self.preference = preference;
        self
    }

    /// Returns the route unscoped: a route in reserve macOS scopes while
    /// another to its destination is there.
    pub(crate) fn unscoped(mut self) -> Route {
        self.scoped = false;
        self
    }

    /// Returns the route without its preference and the system's metric:
    /// what names it among the routes to its destination.
    pub(crate) fn plain(mut self) -> Route {
        self.preference = None;
        self.metric = None;
        self.mtu = None;
        self
    }

    /// Returns the route without its MTU: what a system that keeps none
    /// is told.
    pub(crate) fn without_mtu(mut self) -> Route {
        self.mtu = None;
        self
    }

    /// Checks the route's own parts: its MTU's range; that a scoped route
    /// names no table, since its interface's scope is its table; that it
    /// names none of the crate's own tables; and that a gateway is a
    /// unicast address of the destination's version, which every system
    /// takes alike, where Linux alone would take one of the other version.
    pub(crate) fn check(&self) -> Result<()> {
        if matches!(self.table, Some(0 | 254 | 255)) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "a route cannot name the unspecified, main or local table explicitly",
            ));
        }
        if let Some(table) = self.table.filter(|t| CRATES_TABLES.contains(t)) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "the route {self}: the table {table:#x} is one of the crate's own, {:#x} to {:#x}, for the routes it orders by its rules",
                    CRATES_TABLES.start(),
                    CRATES_TABLES.end()
                ),
            ));
        }
        if self.scoped && self.table.is_some() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("the route {self}: a scoped route in a table of its own"),
            ));
        }
        if let Some(g) = self.gateway
            && (g.is_ipv6() != self.destination.address().is_ipv6()
                || g.is_unspecified()
                || g.is_multicast()
                || g == IpAddr::V4(std::net::Ipv4Addr::BROADCAST))
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "the route {self}: a gateway that is a unicast address of the destination's version"
                ),
            ));
        }
        if let Some(mtu) = self.mtu {
            let least = if self.destination.address().is_ipv6() {
                1280
            } else {
                MIN_MTU
            };
            if !(least..=MAX_MTU).contains(&mtu) {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "the route {self}: an MTU of {least} to {MAX_MTU} bytes for its version"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Returns the route the system holds, with every part it read.
    pub(crate) fn held(
        destination: Prefix,
        gateway: Option<IpAddr>,
        metric: Option<u32>,
        table: Option<u32>,
        onlink: bool,
    ) -> Route {
        Route {
            destination,
            gateway,
            preference: None,
            metric,
            table,
            mtu: None,
            onlink,
            scoped: false,
            told_plain: false,
        }
    }

    /// Returns the route read back without a preference, as the system
    /// told it, where it can tell one.
    pub(crate) fn told_plain(mut self) -> Route {
        self.preference = None;
        self.told_plain = true;
        self
    }

    /// Returns whether the system told the route has no preference.
    pub(crate) fn is_told_plain(&self) -> bool {
        self.told_plain
    }
}

impl Route {
    /// Returns every part a program can set, as equality compares them.
    #[expect(clippy::type_complexity, reason = "a private key of the parts")]
    fn key(
        &self,
    ) -> (
        Prefix,
        Option<IpAddr>,
        Option<Preference>,
        Option<u32>,
        Option<u32>,
        bool,
        bool,
    ) {
        (
            self.destination,
            self.gateway,
            self.preference,
            self.table,
            self.mtu,
            self.onlink,
            self.scoped,
        )
    }
}

impl PartialEq for Route {
    fn eq(&self, other: &Route) -> bool {
        self.key() == other.key()
    }
}

impl Eq for Route {}

impl std::hash::Hash for Route {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

impl From<Prefix> for Route {
    fn from(destination: Prefix) -> Route {
        Route::new(destination)
    }
}

impl FromStr for Route {
    type Err = Error;

    /// Reads a route as its `Display` writes it: a destination,
    /// `address/len`, then any of `via <gateway>`, `preferred` or `reserve`,
    /// `table <n>`, `mtu <n>`, `onlink` and `scoped`, separated by spaces.
    fn from_str(text: &str) -> Result<Route> {
        // A route's text is short; anything longer is not one.
        const MAX: usize = 160;
        let bad = |what: &str| {
            Error::new(
                ErrorKind::InvalidInput,
                format!("{what} in the route {text:?}"),
            )
        };
        if text.len() > MAX {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("a route's text of more than {MAX} bytes"),
            ));
        }
        let mut words = text.split_ascii_whitespace();
        let mut route = Route::new(words.next().ok_or_else(|| bad("no destination"))?.parse()?);
        while let Some(word) = words.next() {
            let mut value = |name: &str| {
                words
                    .next()
                    .ok_or_else(|| bad(&format!("{name} without a value")))
            };
            route = match word {
                "via" if route.gateway.is_none() => {
                    let g = value("via")?;
                    route.with_gateway(g.parse().map_err(|_| bad("a gateway that is no address"))?)
                }
                "preferred" | "reserve" if route.preference.is_none() => {
                    if word == "preferred" {
                        route.preferred()
                    } else {
                        route.reserve()
                    }
                }
                "table" if route.table.is_none() => {
                    let t = value("table")?;
                    route.with_table(t.parse().map_err(|_| bad("a table that is no number"))?)
                }
                "mtu" if route.mtu.is_none() => {
                    let m = value("mtu")?;
                    route.with_mtu(m.parse().map_err(|_| bad("an MTU that is no number"))?)
                }
                "onlink" if !route.onlink => route.with_onlink(),
                "scoped" if !route.scoped => route.with_scope(),
                _ => return Err(bad(&format!("the word {word:?}, or one given twice,"))),
            };
        }
        Ok(route)
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.destination)?;
        if let Some(g) = self.gateway {
            write!(f, " via {g}")?;
        }
        match self.preference {
            Some(Preference::Preferred) => write!(f, " preferred")?,
            Some(Preference::Reserve) => write!(f, " reserve")?,
            None => {}
        }
        if let Some(t) = self.table {
            write!(f, " table {t}")?;
        }
        if let Some(m) = self.mtu {
            write!(f, " mtu {m}")?;
        }
        if self.onlink {
            write!(f, " onlink")?;
        }
        if self.scoped {
            write!(f, " scoped")?;
        }
        Ok(())
    }
}

/// Fails where `a` is no address an interface may have: an address of
/// the interface's own is a unicast address on a network, as no system
/// takes another alike.
///
/// # Errors
///
/// Fails with [`ErrorKind::InvalidInput`] for an unspecified, multicast or
/// broadcast address, and for a prefix of 0 bits.
pub(crate) fn check_address(a: Prefix) -> Result<()> {
    let ip = a.address();
    if ip.is_unspecified()
        || ip.is_multicast()
        || ip == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
        || a.prefix_len() == 0
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!(
                "the address {a}: an interface's address is unicast, of a prefix of 1 bit or more"
            ),
        ));
    }
    Ok(())
}

/// A mark on what a program adds to the system, so that a later run of
/// the same program finds and removes what an earlier one left when it
/// was killed.
///
/// The first call of the process that names the tag takes it, once the
/// call's arguments pass their checks and the system supports what it
/// asks, and before it looks for the
/// interface it names: making an interface or applying a description with
/// the tag, and adding or removing a route, an address, a rule or
/// resolvers, or setting forwarding, with it. That call first removes
/// everything an earlier run left under the tag, not only what the call
/// itself names, wherever the system keeps a record of it; a call that
/// fails afterwards, or finds nothing to do, has still taken the tag. On
/// Android and iOS, which keep no record, there is nothing to remove.
///
/// On Linux it is the routes' protocol number, which the kernel keeps
/// with each route, and a run removes every route of its tag. So a tag is
/// none of the numbers the kernel and the routing programs it names use:
/// 0 to 4, 8 to 18 (such as router advertisements, 9, and DHCP, 16), 42,
/// 84, 99, and 186 to 192. Pick one other programs on the machine do not use,
/// such as one above 200.
///
/// One running process at a time holds a tag, on the systems that keep a
/// record of it: the first call of a second process with the tag fails
/// with [`ErrorKind::Refused`], rather than remove what the first holds.
/// The tag is free again when that process ends, however it ends. On Linux
/// and macOS the record is kept in `/run/nethertun` or
/// `/var/db/nethertun`, which must be the process's own account's: where
/// another account made it, as root, the first call with a tag fails with
/// [`ErrorKind::PermissionDenied`], since the process could not keep
/// another from removing what it holds. On Linux each network namespace
/// has records of its own in that folder, as its routes are its own: a tag
/// held in one is free in another, and cleaning up in one touches nothing
/// of another. Every process that uses the crate in one network namespace
/// shares `/run/nethertun` and a process namespace, so a container that
/// shares the host's network shares its `/run` and its processes too. A
/// process of another process namespace cannot be seen, and one that holds
/// an interface's resolvers there is taken to run while the system has the
/// interface, or until the next run with its tag, which takes them back.
/// A tag is used in one network namespace by a process, the one it makes
/// its changes in: a call from a thread in another fails with
/// [`ErrorKind::Refused`]. Before Linux 5.14, which gives a network
/// namespace a number an earlier one had and no sign of it, a run that
/// cannot see that it is in the machine's own, as in a container, leaves
/// the addresses and the forwarding a killed run set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag(u8);

impl Tag {
    /// Returns the tag `n`.
    ///
    /// # Errors
    ///
    /// Fails with [`ErrorKind::InvalidInput`] for a number the kernel or
    /// a routing program it names uses, and for 255, which marks the
    /// routing rules every program's routes share on Linux.
    pub fn new(n: u8) -> Result<Tag> {
        if matches!(n, 0..=4 | 8..=18 | 42 | 84 | 99 | 186..=192 | 255) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("the tag {n} is a routing protocol's number on Linux, or the crate's own"),
            ));
        }
        Ok(Tag(n))
    }

    /// Returns the tag's number.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for Tag {
    type Error = Error;

    /// Returns the tag `n`, as [`Tag::new`] does.
    fn try_from(n: u8) -> Result<Tag> {
        Tag::new(n)
    }
}

impl From<Tag> for u8 {
    fn from(tag: Tag) -> u8 {
        tag.0
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The description of an interface: what [`crate::Tun::create`] makes,
/// and what [`crate::Tun::apply`] changes a running interface to.
///
/// A description holds at most [`MAX_ENTRIES`] different addresses and
/// as many routes. Asking for more leaves the excess out and makes
/// the description invalid, even after a later removal. Build a new
/// description in that case. No part of an invalid description is applied.
///
/// # Examples
///
/// ```
/// use nethertun::{Config, Resolvers, Route, Tag};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let config = Config::new("tun0")
///     .with_tag(Tag::new(201)?)
///     .with_mtu(1400)
///     .with_address("10.9.0.2/24".parse()?)
///     .with_address("fd00:9::2/64".parse()?)
///     .with_route(Route::new("0.0.0.0/0".parse()?).preferred())
///     .with_resolvers(Resolvers::new(["10.9.0.1".parse()?]).preferred());
/// assert_eq!(config.name(), "tun0");
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Config {
    pub(crate) name: String,
    // Removing one item cannot recover any others that did not fit.
    pub(crate) overfull: bool,
    pub(crate) mtu: Option<u32>,
    pub(crate) addresses: Vec<Prefix>,
    pub(crate) routes: Vec<Route>,
    pub(crate) mac: Option<[u8; 6]>,
    pub(crate) tag: Option<Tag>,
    pub(crate) tap_mode: TapMode,
    pub(crate) router_advertisements: RouterAdvertisements,
    pub(crate) resolvers: Option<Resolvers>,
    pub(crate) forwarding: Option<Forwarding>,
}

/// What an interface takes from the IPv6 router advertisements and the
/// redirects that arrive on it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RouterAdvertisements {
    /// Whatever the system does: the crate changes nothing.
    #[default]
    System,
    /// Nothing: no route, address or default route from an advertisement,
    /// and no redirect.
    Ignore,
    /// The routes an advertisement names to prefixes of `shortest` bits or
    /// longer, and nothing else: never a default route, an address or a
    /// redirect.
    ///
    /// The crate reads each advertisement the program writes into the
    /// interface, sets the routes of its Route Information Options
    /// (RFC 4191) through the router's link-local address, and removes
    /// each when its lifetime ends; nothing else of the advertisement
    /// reaches the system. [`crate::Capability::UseAdvertisedRoutes`] says
    /// where it is supported.
    RoutesOnly {
        /// The shortest prefix taken, such as 48, so that no route as wide
        /// as a default route in all but name is taken. A default route
        /// itself, of 0 bits, is never taken, whatever this is, and a
        /// value above 128 takes none. Raising it takes back the routes
        /// taken that it leaves out.
        shortest: u8,
    },
}

/// Whether the system forwards packets between an interface and others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Forwarding {
    /// Whether it forwards IPv4.
    pub ipv4: bool,
    /// Whether it forwards IPv6.
    pub ipv6: bool,
}

impl Forwarding {
    /// Returns forwarding of IPv4 where `ipv4` holds, and of IPv6 where
    /// `ipv6` does.
    pub fn new(ipv4: bool, ipv6: bool) -> Forwarding {
        Forwarding { ipv4, ipv6 }
    }
}

/// How a TAP interface is made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TapMode {
    /// The system's own TAP interface where it has one, and the emulated
    /// one otherwise.
    #[default]
    Auto,
    /// The system's own TAP interface, which carries Ethernet frames of every
    /// EtherType, and which the system can put in a bridge of its own.
    ///
    /// Where the system has none, making it fails with
    /// [`ErrorKind::Unsupported`]: see [`crate::Capability::CreateNativeTap`].
    Native,
    /// A TAP interface the crate runs over a TUN interface, on every
    /// system: it carries IPv4 and IPv6, answers ARP and neighbour
    /// discovery for the system's addresses, and drops frames of any other
    /// EtherType. The system is one host behind the program's frames, and has
    /// a TUN interface, which cannot join a bridge of its own.
    ///
    /// See [`crate::Capability::CreateEmulatedTap`].
    Emulated,
}

impl Config {
    /// Returns the description of an interface named `name`, with no addresses
    /// or routes and the system's MTU.
    ///
    /// Where the system names interfaces itself, as macOS does, the name is a
    /// wish, and the interface reports the one it got. Use 1 to
    /// [`crate::MAX_NAME`] ASCII letters, digits, underscores or hyphens,
    /// with no leading hyphen. A longer name is stored as the empty
    /// name, which always fails validation.
    pub fn new(name: &str) -> Config {
        Config {
            name: if name.len() <= crate::MAX_NAME {
                name.to_string()
            } else {
                String::new()
            },
            overfull: false,
            mtu: None,
            addresses: Vec::new(),
            routes: Vec::new(),
            mac: None,
            tag: None,
            tap_mode: TapMode::default(),
            router_advertisements: RouterAdvertisements::default(),
            resolvers: None,
            forwarding: None,
        }
    }

    /// Sets the MTU: [`MIN_MTU`] to [`MAX_MTU`] bytes, and at least 1280
    /// where the description has an IPv6 address or route.
    #[must_use]
    pub fn with_mtu(mut self, mtu: u32) -> Config {
        self.mtu = Some(mtu);
        self
    }

    /// Adds an address, with its prefix: `10.7.0.1/24` gives the
    /// interface `10.7.0.1`, and the system routes `10.7.0.0/24` to it as
    /// it does for any address it is given. A description may give each
    /// address only one prefix length. To change it, remove the old
    /// prefix with [`Config::without_address`] before adding the new one.
    #[must_use]
    pub fn with_address(mut self, address: Prefix) -> Config {
        if !self.addresses.contains(&address) {
            if self.addresses.len() == MAX_ENTRIES {
                self.overfull = true;
            } else {
                self.addresses.push(address);
            }
        }
        self
    }

    /// Adds a route through the interface, as the program describes it:
    /// the crate sets it as it is, and chooses nothing of it.
    #[must_use]
    pub fn with_route(mut self, route: Route) -> Config {
        if !self.routes.contains(&route) {
            if self.routes.len() == MAX_ENTRIES {
                self.overfull = true;
            } else {
                self.routes.push(route);
            }
        }
        self
    }

    /// Sets the MAC of a TAP interface, the source of the system's frames: a
    /// unicast, locally administered one, whose first byte's two low bits are
    /// `10`, such as `02:..`, which every system takes.
    ///
    /// A TUN interface has none, and ignores a valid one. On Windows, where
    /// `tap-windows6` reads its MAC only when it starts, a running adapter
    /// takes a new one by restarting beneath the device the program holds,
    /// which pauses its frames for a moment.
    #[must_use]
    pub fn with_mac(mut self, mac: [u8; 6]) -> Config {
        self.mac = Some(mac);
        self
    }

    /// Sets what the interface takes from router advertisements and redirects.
    ///
    /// Where the system cannot make a mode hold, making the interface fails
    /// with [`ErrorKind::Unsupported`].
    #[must_use]
    pub fn with_router_advertisements(mut self, mode: RouterAdvertisements) -> Config {
        self.router_advertisements = mode;
        self
    }

    /// Sets the name servers the system asks while the interface is up.
    ///
    /// A description without them leaves the system's resolvers as they are.
    #[must_use]
    pub fn with_resolvers(mut self, resolvers: Resolvers) -> Config {
        self.resolvers = Some(resolvers);
        self
    }

    /// Sets whether the system forwards IPv4 and IPv6 that arrive on the
    /// interface to others.
    ///
    /// A description without it leaves the system's setting as it is. Where the
    /// system forwards for all interfaces at once, making the interface fails
    /// with [`ErrorKind::Unsupported`]: see
    /// [`crate::Capability::SetInterfaceForwarding`].
    #[must_use]
    pub fn with_forwarding(mut self, forwarding: Forwarding) -> Config {
        self.forwarding = Some(forwarding);
        self
    }

    /// Sets how a TAP interface is made; a TUN interface ignores it.
    ///
    /// A running interface keeps how it was made: applying a description
    /// that asks for the other mode fails with [`ErrorKind::InvalidInput`],
    /// and [`TapMode::Auto`] fits either.
    #[must_use]
    pub fn with_tap_mode(mut self, mode: TapMode) -> Config {
        self.tap_mode = mode;
        self
    }

    /// Marks what the interface adds to the system with `tag`.
    ///
    /// The first call of the process that names a tag, such as making an
    /// interface with this description, first removes what an earlier run
    /// with the same tag left, as [`Tag`] says; what this process holds
    /// under the tag then stays.
    #[must_use]
    pub fn with_tag(mut self, tag: Tag) -> Config {
        self.tag = Some(tag);
        self
    }

    /// Takes `route` out of the description, where it is there, such as to
    /// change a running interface with what [`crate::Tun::config`] returns.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use nethertun::{Config, Route, Tun};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let office = Route::new("10.30.0.0/16".parse()?);
    /// let tun = Tun::create(
    ///     &Config::new("tun0")
    ///         .with_address("10.7.0.1/24".parse()?)
    ///         .with_route(office),
    /// )?;
    /// tun.apply(&tun.config().without_route(office))?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn without_route(mut self, route: Route) -> Config {
        self.routes.retain(|r| *r != route);
        self
    }

    /// Takes `address` out of the description, where it is there.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::Config;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let address = "10.7.0.1/24".parse()?;
    /// let config = Config::new("tun0").with_address(address).without_address(address);
    /// assert!(config.addresses().is_empty());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn without_address(mut self, address: Prefix) -> Config {
        self.addresses.retain(|a| *a != address);
        self
    }

    /// Leaves the MTU to the system again.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::Config;
    ///
    /// assert_eq!(Config::new("tun0").with_mtu(1400).without_mtu().mtu(), None);
    /// ```
    #[must_use]
    pub fn without_mtu(mut self) -> Config {
        self.mtu = None;
        self
    }

    /// Leaves a TAP interface's MAC to the system, or to the crate for an
    /// emulated one.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::Config;
    ///
    /// let config = Config::new("tun0").with_mac([0x02, 0, 0, 0, 0, 1]).without_mac();
    /// assert_eq!(config.mac(), None);
    /// ```
    #[must_use]
    pub fn without_mac(mut self) -> Config {
        self.mac = None;
        self
    }

    /// Takes the resolvers out of the description, so the system asks its
    /// own again.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::{Config, Resolvers};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = Config::new("tun0")
    ///     .with_resolvers(Resolvers::new(["10.9.0.1".parse()?]))
    ///     .without_resolvers();
    /// assert!(config.resolvers().is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn without_resolvers(mut self) -> Config {
        self.resolvers = None;
        self
    }

    /// Leaves the interface's forwarding as the system has it.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::{Config, Forwarding};
    ///
    /// let config = Config::new("tun0")
    ///     .with_forwarding(Forwarding::new(true, true))
    ///     .without_forwarding();
    /// assert_eq!(config.forwarding(), None);
    /// ```
    #[must_use]
    pub fn without_forwarding(mut self) -> Config {
        self.forwarding = None;
        self
    }

    /// Takes the tag out of the description.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::{Config, Tag};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = Config::new("tun0").with_tag(Tag::new(201)?).without_tag();
    /// assert_eq!(config.tag(), None);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn without_tag(mut self) -> Config {
        self.tag = None;
        self
    }

    /// Returns the name asked for.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Checks the description before anything is made.
    pub(crate) fn check(&self) -> Result<()> {
        crate::check_name(&self.name)?;
        if self.overfull || self.addresses.len() > MAX_ENTRIES || self.routes.len() > MAX_ENTRIES {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("more than {MAX_ENTRIES} addresses or routes"),
            ));
        }
        if let Some(mtu) = self.mtu
            && !(MIN_MTU..=MAX_MTU).contains(&mtu)
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("an MTU of {MIN_MTU} to {MAX_MTU} bytes"),
            ));
        }
        // IPv6 needs 1280 bytes: Linux takes the IPv6 addresses off an
        // interface with less, and other systems refuse the MTU.
        if let Some(mtu) = self.mtu
            && mtu < 1280
            && (self.addresses.iter().any(|a| a.address().is_ipv6())
                || self
                    .routes
                    .iter()
                    .any(|r| r.destination.address().is_ipv6()))
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "an MTU of at least 1280 bytes on an interface with IPv6",
            ));
        }
        for (i, a) in self.addresses.iter().enumerate() {
            check_address(*a)?;
            // Windows keeps one prefix per address and macOS replaces
            // the first in place. Refuse the conflict before either call.
            if self.addresses[..i]
                .iter()
                .any(|b| b.address() == a.address())
            {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("two prefix lengths for {}", a.address()),
                ));
            }
        }
        for (i, r) in self.routes.iter().enumerate() {
            r.check()?;
            // Of a program's routes to one destination, one of each
            // preference, as on every system.
            if self.routes[..i].iter().any(|o| {
                o.destination == r.destination
                    && o.scoped == r.scoped
                    && o.table == r.table
                    && o.preference == r.preference
            }) {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("two routes of one preference to {}", r.destination),
                ));
            }
        }
        if let Some(r) = &self.resolvers {
            r.check()?;
        }
        // A locally administered unicast MAC, which every system takes for
        // an interface of its own.
        if let Some(m) = self.mac
            && m[0] & 0x03 != 0x02
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "a MAC that is unicast and locally administered: its first byte's two low bits 10",
            ));
        }
        Ok(())
    }

    /// Returns the MTU, where one is described.
    pub fn mtu(&self) -> Option<u32> {
        self.mtu
    }

    /// Returns the addresses.
    pub fn addresses(&self) -> &[Prefix] {
        &self.addresses
    }

    /// Returns the routes.
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// Returns the MAC, where one is described.
    pub fn mac(&self) -> Option<[u8; 6]> {
        self.mac
    }

    /// Returns what the interface takes from router advertisements.
    pub fn router_advertisements(&self) -> RouterAdvertisements {
        self.router_advertisements
    }

    /// Returns the resolvers, where some are described.
    pub fn resolvers(&self) -> Option<&Resolvers> {
        self.resolvers.as_ref()
    }

    /// Returns the forwarding, where it is described.
    pub fn forwarding(&self) -> Option<Forwarding> {
        self.forwarding
    }

    /// Returns how a TAP interface is made.
    pub fn tap_mode(&self) -> TapMode {
        self.tap_mode
    }

    /// Returns the tag, where there is one.
    pub fn tag(&self) -> Option<Tag> {
        self.tag
    }
}

/// The smallest MTU taken: IPv4's minimum.
pub const MIN_MTU: u32 = 576;
/// The largest MTU taken: the longest IP packet.
pub const MAX_MTU: u32 = 65_535;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gateway_and_an_address_are_unicast_of_their_version() {
        let route = |dst: &str, gw: &str| {
            Route::new(dst.parse().unwrap()).with_gateway(gw.parse().unwrap())
        };
        for good in [
            route("10.8.0.0/16", "10.7.0.1"),
            route("2001:db8::/32", "fe80::1"),
        ] {
            good.check().unwrap();
        }
        for bad in [
            route("10.8.0.0/16", "fe80::1"),
            route("2001:db8::/32", "10.7.0.1"),
            route("10.8.0.0/16", "0.0.0.0"),
            route("10.8.0.0/16", "224.0.0.1"),
            route("10.8.0.0/16", "255.255.255.255"),
            route("2001:db8::/32", "::"),
            route("2001:db8::/32", "ff02::1"),
        ] {
            let e = bad.check().unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{bad}: {e}");
            let e = Config::new("nt0").with_route(bad).check().unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{bad}: {e}");
        }
        Config::new("nt0")
            .with_address("10.7.0.1/24".parse().unwrap())
            .with_address("fd00::1/64".parse().unwrap())
            .check()
            .unwrap();
        for bad in [
            "0.0.0.0/24",
            "224.0.0.1/24",
            "255.255.255.255/32",
            "10.7.0.1/0",
            "::/64",
            "ff02::1/64",
            "fd00::1/0",
        ] {
            let e = Config::new("nt0")
                .with_address(bad.parse().unwrap())
                .check()
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{bad}: {e}");
        }
    }

    #[test]
    fn a_route_read_back_equals_the_route_described() {
        let dst: Prefix = "10.30.0.0/16".parse().unwrap();
        let gw: IpAddr = "10.7.0.9".parse().unwrap();
        let described = Route::new(dst).with_gateway(gw);
        let held = Route::held(dst, Some(gw), Some(100), None, false);
        assert_eq!(described, held);
        let mut set = std::collections::HashSet::new();
        set.insert(described);
        assert!(set.contains(&held));
    }

    #[test]
    fn a_routes_text_reads_back_as_the_route() {
        let dst: Prefix = "10.30.0.0/16".parse().unwrap();
        let routes = [
            Route::new(dst),
            Route::new(dst)
                .with_gateway("10.7.0.9".parse().unwrap())
                .preferred(),
            Route::new(dst).reserve().with_mtu(1280).with_onlink(),
            Route::new(dst).with_table(100).with_scope(),
            Route::new("fd00::/64".parse().unwrap()).with_gateway("fe80::1".parse().unwrap()),
        ];
        for r in routes {
            assert_eq!(r.to_string().parse::<Route>().unwrap(), r, "{r}");
        }
        for bad in [
            "",
            "10.0.0.0/8 via",
            "10.0.0.0/8 via x",
            "10.0.0.0/8 preferred reserve",
            "10.0.0.0/8 mtu 1280 mtu 1400",
            "10.0.0.0/8 table",
            "10.0.0.0/8 sideways",
            &format!("10.0.0.0/8{}", " onlink".repeat(40)),
        ] {
            assert_eq!(
                bad.parse::<Route>().unwrap_err().kind(),
                ErrorKind::InvalidInput,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_description_loses_what_it_is_told_to() {
        let r = Route::new("10.30.0.0/16".parse().unwrap());
        let a: Prefix = "10.7.0.1/24".parse().unwrap();
        let config = Config::new("nt0")
            .with_route(r)
            .with_address(a)
            .with_mtu(1400);
        let less = config
            .clone()
            .without_route(r)
            .without_address(a)
            .without_mtu();
        assert!(less.routes().is_empty() && less.addresses().is_empty());
        assert_eq!(less.mtu(), None);
        assert_eq!(less.name(), config.name());
    }

    #[test]
    fn a_tag_is_its_number() {
        let tag = Tag::try_from(201).unwrap();
        assert_eq!(u8::from(tag), 201);
        assert_eq!(tag.to_string(), "201");
        assert!(Tag::try_from(255).is_err());
        assert!(Tag::new(201).unwrap() < Tag::new(202).unwrap());
    }

    #[test]
    fn prefixes_are_read_and_their_networks_found() {
        let p: Prefix = "10.7.3.9/22".parse().unwrap();
        assert_eq!(p.prefix_len(), 22);
        assert_eq!(p.network().to_string(), "10.7.0.0/22");
        let p: Prefix = "fd00:1:2:3::9/64".parse().unwrap();
        assert_eq!(p.network().to_string(), "fd00:1:2:3::/64");
        assert_eq!("10.0.0.1".parse::<Prefix>().unwrap().prefix_len(), 32);
        assert!("0.0.0.0/0".parse::<Prefix>().unwrap().is_default());
        assert_eq!(
            "0.0.0.0/0".parse::<Prefix>().unwrap().network().to_string(),
            "0.0.0.0/0"
        );
        assert!("10.0.0.0/33".parse::<Prefix>().is_err());
        assert!("::/129".parse::<Prefix>().is_err());
        assert!("10.0.0.0/".parse::<Prefix>().is_err());
        assert!("tun0".parse::<Prefix>().is_err());
        assert!("1".repeat(100).parse::<Prefix>().is_err());
    }

    #[test]
    fn resolvers_are_checked() {
        let one: IpAddr = "10.7.0.1".parse().unwrap();
        let check = |r: Resolvers| Config::new("tun0").with_resolvers(r).check();
        assert!(check(Resolvers::new([one])).is_ok());
        assert!(check(Resolvers::new([one]).with_domain("Corp.Example")).is_ok());
        assert_eq!(
            Resolvers::new([one]).with_domain("Corp.Example").domains(),
            ["corp.example"]
        );
        assert_eq!(Resolvers::new([one, one]).servers().len(), 1);
        assert!(check(Resolvers::new([])).is_err());
        assert!(check(Resolvers::new(["0.0.0.0".parse().unwrap()])).is_err());
        assert!(check(Resolvers::new(["ff02::1".parse().unwrap()])).is_err());
        let many = (0..=MAX_SERVERS).map(|i| IpAddr::from([10, 0, 0, u8::try_from(i).unwrap()]));
        assert!(check(Resolvers::new(many)).is_err());
        for bad in [
            "", ".", "a..b", ".a", "a.", "-a.b", "a-.b", "a b", "a_b", "a/b", "*", "é.fi",
        ] {
            assert!(
                check(Resolvers::new([one]).with_domain(bad)).is_err(),
                "{bad:?}"
            );
        }
        assert!(check(Resolvers::new([one]).with_domain(&"a".repeat(64))).is_err());
        let long = vec!["a".repeat(63); 4].join(".");
        assert!(long.len() > 253);
        assert!(check(Resolvers::new([one]).with_domain(&long)).is_err());
        let mut r = Resolvers::new([one]);
        for i in 0..=MAX_DOMAINS {
            r = r.with_domain(&format!("d{i}.example"));
        }
        assert!(check(r).is_err());
    }

    #[test]
    fn a_description_is_checked() {
        assert!(Config::new("tun0").with_mtu(1400).check().is_ok());
        assert!(Config::new("tun0").with_mtu(100).check().is_err());
        assert!(Config::new("").check().is_err());
        let c = Config::new("tun0")
            .with_route("10.7.3.9/16".parse().unwrap())
            .with_route("10.7.0.0/16".parse().unwrap());
        assert_eq!(c.routes.len(), 1);
        let r: Route = "10.7.3.9/16".parse().unwrap();
        assert_eq!(r.destination().to_string(), "10.7.0.0/16");
        let held = Route::held(r.destination(), None, Some(1024), Some(254), false);
        assert!(r.matches_row(&held));
        assert!(!r.matches_row(&held.with_table(333)));
        assert!(!r.matches_row(&held.reserve()));
        assert!(!r.matches_row(&held.with_gateway([10, 7, 0, 1].into())));
        assert!(!r.reserve().matches(&held));
        assert!(
            r.reserve()
                .matches(&held.held_preference(Some(Preference::Reserve)))
        );
        assert!(!r.with_onlink().matches(&held));
        assert!(!r.with_gateway("10.7.0.1".parse().unwrap()).matches(&held));
        assert_eq!(
            r.with_gateway("10.7.0.1".parse().unwrap())
                .preferred()
                .to_string(),
            "10.7.0.0/16 via 10.7.0.1 preferred"
        );
    }

    #[test]
    fn a_full_description_never_applies_a_shorter_list() {
        let mut c = Config::new("nt0");
        let entry = |n: usize| {
            let ip = std::net::Ipv4Addr::from(0x0a00_0001 + u32::try_from(n).unwrap());
            Prefix::new(ip.into(), 32).unwrap()
        };
        for i in 0..MAX_ENTRIES {
            let a = entry(i);
            c = c.with_address(a).with_route(Route::new(a));
        }
        let first = entry(0);
        let full = c.clone().with_address(first).with_route(Route::new(first));
        assert_eq!(c, full);
        full.check().unwrap();
        let extra = entry(MAX_ENTRIES);
        let addresses = c.clone().with_address(extra);
        let routes = c.with_route(Route::new(extra));
        assert_eq!(addresses.addresses().len(), MAX_ENTRIES);
        assert_eq!(routes.routes().len(), MAX_ENTRIES);
        for bad in [
            addresses.clone(),
            routes.clone(),
            addresses.without_address(first),
            routes.without_route(Route::new(first)),
        ] {
            assert_eq!(bad.check().unwrap_err().kind(), ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn resolver_input_stops_at_its_bounds_even_with_duplicates() {
        let ip = IpAddr::from([10, 0, 0, 1]);
        let same = std::iter::repeat(ip);
        Resolvers::new(same.clone().take(MAX_ENTRIES))
            .check()
            .unwrap();
        let many = Resolvers::new(same.take(MAX_ENTRIES + 2));
        assert_eq!(many.servers(), &[ip]);
        assert_eq!(many.check().unwrap_err().kind(), ErrorKind::InvalidInput);
        let many = Resolvers::new((1..=255).map(|i| IpAddr::from([10, 0, 0, i])));
        assert_eq!(many.servers().len(), MAX_SERVERS);
        assert!(many.check().is_err());
        let mut r = Resolvers::new([ip]);
        for i in 0..MAX_DOMAINS {
            r = r.with_domain(&format!("d{i}.example"));
        }
        r = r.with_domain("D0.EXAMPLE");
        r.check().unwrap();
        for bad in [
            r.clone().with_domain("extra.example"),
            r.with_domain(&"a".repeat(MAX_DOMAIN + 1)),
        ] {
            assert_eq!(bad.domains().len(), MAX_DOMAINS);
            assert_eq!(bad.check().unwrap_err().kind(), ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn a_name_or_domain_never_supplies_another_argument_or_line() {
        let ip = IpAddr::from([10, 0, 0, 1]);
        for name in [
            "-a", "nt 1", "nt\n1", "nt\r1", "nt\x001", "nt;1", "nt/1", "nt|1", "nt'1",
        ] {
            assert_eq!(
                Config::new(name).check().unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
            assert_eq!(
                Resolvers::new([ip])
                    .with_domain(name)
                    .check()
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidInput
            );
        }
        let long = Config::new(&"a".repeat(crate::MAX_NAME + 1));
        assert_eq!(long.name(), "");
        assert!(long.check().is_err());
    }

    #[test]
    fn tags_leave_the_kernels_numbers_alone() {
        assert!(Tag::new(4).is_err());
        assert!(Tag::new(255).is_err());
        assert_eq!(Tag::new(201).unwrap().get(), 201);
    }
}
