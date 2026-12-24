//! Route MTUs the crate holds to itself, on the interfaces it made, where the
//! system does not hold every packet to them: on Windows and in a tunnel the
//! system hands an app, which keep none, and on macOS, which keeps them and
//! holds TCP to them, but UDP only on a host route. Each packet the system
//! sends into the interface is looked up among the interface's routes, as the
//! system looked it up; one longer than its route's MTU never reaches the
//! program. An IPv4 packet that may be fragmented is cut into fragments no
//! longer than the MTU, as a system that keeps route MTUs sends it; the sender
//! of any other is told the MTU, with ICMP's "fragmentation needed" or ICMPv6's
//! "packet too big", as a router on the way would tell it, and sends shorter
//! packets after.
//!
//! Everything here reads packets the system wrote, so every length is
//! checked before it is read.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};

use crate::config::{Prefix, Route};
use crate::error::{Error, ErrorKind, Result};

/// The most fragments kept waiting to be read: those of one packet of the
/// longest length, cut to the smallest MTU, fit.
const MAX_PENDING: usize = 256;

/// What [`Mtus::judge`] makes of a packet.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The packet goes to the program as it is.
    Pass,
    /// The packet goes no further, and this answer goes back to the system.
    Answer(Vec<u8>),
    /// The packet goes to the program as these fragments.
    Fragments(Vec<Vec<u8>>),
    /// The packet goes no further, unanswered.
    Drop,
}

/// The routes of one interface, for the MTUs among them, and the
/// fragments waiting to be read.
#[derive(Debug, Default)]
pub(crate) struct Mtus {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    /// The routes of the description, and the networks of its addresses,
    /// which have none.
    described: Vec<(Prefix, Option<u32>)>,
    /// The routes of the description as described, for what the system
    /// keeps not of them, such as a gateway in an Android tunnel.
    routes: Vec<Route>,
    /// The networks of the description's addresses.
    networks: Vec<Prefix>,
    /// Connected networks added beside the description, and routes
    /// taken from advertisements. Neither carries an MTU of its own.
    beside: Vec<Prefix>,
    /// The routes added through the interface with [`crate::route::add`].
    added: Vec<(Route, Option<u32>)>,
    /// The routes of the description that a route through another
    /// interface took the place of, with [`crate::route::replace`]: the
    /// system holds them no more, and their MTUs limit nothing until they
    /// are added again.
    displaced: Vec<Route>,
    pending: VecDeque<Vec<u8>>,
    /// Whether the crate holds the routes in reserve out of the interface
    /// while the system has its own, as in a tunnel the system hands an
    /// app: such a route leads into it only while it is in.
    holds_reserve: bool,
    /// The routes in reserve in the interface now, by destination and
    /// gateway, where the crate holds them.
    reserve_in: Vec<(Prefix, Option<IpAddr>)>,
}

/// Returns the route MTUs of interface `index`, where the crate holds to
/// them.
fn of(index: u32) -> Option<Arc<Mtus>> {
    crate::state::mtus(index)
}

/// Returns `route` as the system is to be given it through interface
/// `index`: without its MTU where the crate holds to it, which it then
/// does. Where the system keeps route MTUs, the route is as it was.
///
/// # Errors
///
/// Fails with [`ErrorKind::Unsupported`] for a route with an MTU through an
/// interface the crate did not make, where the system keeps no route MTUs,
/// and with [`ErrorKind::Refused`], before the system is changed, where the
/// interface holds to as many routes as it may and not this one: a route
/// left out would lose its MTU.
pub(crate) fn add(index: u32, route: &Route, what: &dyn Fn() -> String) -> Result<Route> {
    if crate::supported(crate::Capability::ChangeRouteMtus) {
        return Ok(*route);
    }
    match of(index) {
        Some(m) => {
            let mut inner = m.lock();
            let kept = inner
                .added
                .iter()
                .any(|(r, _)| crate::prefer::exactly(r, r.preference(), route));
            if !kept && inner.added.len() >= crate::MAX_ENTRIES {
                return Err(Error::new(
                    ErrorKind::Refused,
                    format!(
                        "{}: the interface holds to the MTUs of as many routes as it may",
                        what()
                    ),
                ));
            }
            inner
                .added
                .retain(|(r, _)| !crate::prefer::exactly(r, r.preference(), route));
            inner.added.push((route.without_mtu(), route.mtu()));
            Ok(given(route))
        }
        None if route.mtu().is_some() => Err(unlimited(what)),
        None => Ok(*route),
    }
}

/// Fails as [`add`] does for the MTU of `route`, where interface `index` is
/// there and holds to none: before the call takes a tag or changes anything.
pub(crate) fn check(index: u32, route: &Route, what: &dyn Fn() -> String) -> Result<()> {
    if route.mtu().is_none()
        || crate::supported(crate::Capability::ChangeRouteMtus)
        || of(index).is_some()
    {
        return Ok(());
    }
    crate::route::present(index)?;
    Err(unlimited(what))
}

/// The refusal of a route's MTU through an interface the crate did not make.
fn unlimited(what: &dyn Fn() -> String) -> Error {
    Error::new(
        ErrorKind::Unsupported,
        format!(
            "{}: a route's MTU through an interface the crate did not make is not supported on {}",
            what(),
            std::env::consts::OS
        ),
    )
}

/// Returns `route` as the system was given it through interface `index`,
/// and stops holding to its MTU.
pub(crate) fn remove(index: u32, route: &Route) -> Route {
    if crate::supported(crate::Capability::ChangeRouteMtus) {
        return *route;
    }
    if let Some(m) = of(index) {
        m.lock()
            .added
            .retain(|(r, _)| !crate::prefer::exactly(r, r.preference(), route));
    }
    given(route)
}

/// Takes the MTU interface `index` holds `route` to as a route added beside
/// its description into the description, which takes the route in: the
/// route then has one MTU, the description's. Returns the route as it was
/// added, with its MTU, for an undoing of the change to put back.
pub(crate) fn adopt(index: u32, route: &Route) -> Option<Route> {
    let m = of(index)?;
    let mut inner = m.lock();
    let at = inner
        .added
        .iter()
        .position(|(r, _)| crate::prefer::exactly(r, r.preference(), route))?;
    let (r, mtu) = inner.added.remove(at);
    Some(r.held_mtu(mtu))
}

/// Has interface `index` hold `route` to its MTU as a route added beside
/// the description again, as [`adopt`] found it, where a change that took
/// it in is undone.
pub(crate) fn readopt(index: u32, route: &Route) {
    if let Some(m) = of(index) {
        let mut inner = m.lock();
        inner
            .added
            .retain(|(r, _)| !crate::prefer::exactly(r, r.preference(), route));
        if inner.added.len() < crate::MAX_ENTRIES {
            inner.added.push((route.without_mtu(), route.mtu()));
        }
    }
}

/// Has interface `index` hold no more to the MTU of `route` of its
/// description, which a route through another interface took the place of.
pub(crate) fn displace(index: u32, route: &Route) {
    if let Some(m) = of(index) {
        let mut inner = m.lock();
        let displaced = inner
            .routes
            .iter()
            .filter(|d| crate::prefer::exactly(d, d.preference(), route))
            .copied()
            .collect::<Vec<_>>();
        for d in displaced {
            if !inner.displaced.contains(&d) && inner.displaced.len() < crate::MAX_ENTRIES {
                inner.displaced.push(d);
            }
        }
    }
}

/// Has interface `index` hold to the MTU of `route` of its description
/// again, once the system holds it again.
pub(crate) fn reinstate(index: u32, route: &Route) {
    if let Some(m) = of(index) {
        m.lock()
            .displaced
            .retain(|d| !crate::prefer::exactly(d, d.preference(), route));
    }
}

/// Returns `route` as the system is given it: with its MTU where the system
/// keeps one, as macOS keeps one but holds UDP to it on a host route alone.
fn given(route: &Route) -> Route {
    if crate::sys::KEEPS_ROUTE_MTUS {
        *route
    } else {
        route.without_mtu()
    }
}

/// Returns `route`, which the system holds through interface `index`, with
/// what the crate holds for it that the system keeps not: the MTU it holds
/// to, and the gateway and preference of the route described, as a tunnel
/// handed to an app keeps neither. A route the system holds with a gateway
/// is the described route of that gateway alone: another route to the
/// destination, through another gateway, gives it nothing.
pub(crate) fn held(index: u32, route: Route) -> Route {
    of(index).map_or(route, |m| m.fill(route))
}

impl Mtus {
    /// Returns `route` with what the crate holds for it, as [`held`] does.
    fn fill(&self, route: Route) -> Route {
        let inner = self.lock();
        // A described route that a replacement took the place of holds
        // nothing while it is displaced.
        let of_scope = |d: &&Route| {
            d.destination() == route.destination()
                && d.is_scoped() == route.is_scoped()
                && !inner.displaced.contains(d)
        };
        // A tunnel the system hands an app keeps no gateway, so its route
        // without one is the described route of any; elsewhere the system
        // tells a direct route, which is the described direct route alone.
        let omits = inner.holds_reserve;
        let described = match route.gateway() {
            None if omits => inner
                .routes
                .iter()
                .filter(of_scope)
                .min_by_key(|r| crate::prefer::rank(r.preference(), true)),
            Some(g) => inner
                .routes
                .iter()
                .filter(of_scope)
                .find(|d| d.gateway() == Some(g)),
            None => inner
                .routes
                .iter()
                .filter(of_scope)
                .find(|d| d.gateway().is_none()),
        };
        let route = match described {
            Some(d) => {
                let filled = Route::held(
                    route.destination(),
                    route.gateway().or(d.gateway()),
                    route.held_metric(),
                    route.table(),
                    route.is_onlink() || d.is_onlink(),
                )
                .held_mtu(route.mtu());
                // A route the system tells has no preference keeps none.
                let filled = if route.is_told_plain() {
                    filled.told_plain()
                } else {
                    filled.held_preference(route.preference().or(d.preference()))
                };
                if route.is_scoped() {
                    filled.with_scope()
                } else {
                    filled
                }
            }
            None => route,
        };
        // iOS gives every route the MTU of its interface, so in a tunnel
        // handed to an app the system's says nothing of the route's own.
        if route.mtu().is_some() && !omits {
            return route;
        }
        // A route added beside the description is that route, whose MTU may be
        // none; only a route not added so is the described route's.
        let mtu = match inner.added.iter().find(|(r, _)| {
            (omits || r.gateway() == route.gateway()) && r.matches(&route.without_mtu())
        }) {
            Some((_, m)) => *m,
            None => described.and_then(Route::mtu),
        };
        route.held_mtu(mtu.or(route.mtu()))
    }
}

impl Mtus {
    /// Returns the route MTUs of an interface whose routes in reserve the
    /// crate holds out of it while the system has its own.
    pub(crate) fn holding_reserve() -> Mtus {
        let m = Mtus::default();
        m.lock().holds_reserve = true;
        m
    }

    /// Returns whether the interface is a tunnel the system handed an app.
    pub(crate) fn is_tunnels(&self) -> bool {
        self.lock().holds_reserve
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the route in reserve `route` as put into the interface, or
    /// with `false` as taken out of it.
    pub(crate) fn reserve_moved(&self, route: &Route, into: bool) {
        let mut inner = self.lock();
        let key = (route.destination(), route.gateway());
        inner.reserve_in.retain(|k| *k != key);
        if into && inner.reserve_in.len() < crate::MAX_ENTRIES {
            inner.reserve_in.push(key);
        }
    }

    /// Takes the networks through the interface beside its description.
    pub(crate) fn set_beside(&self, networks: Vec<Prefix>) {
        self.lock().beside = networks;
    }

    /// A waiting route gives an emulated TAP no next hop.
    pub(crate) fn leave_out_waiting(&self, routes: &mut Vec<Route>) {
        let inner = self.lock();
        if inner.holds_reserve {
            routes.retain(|r| {
                r.preference() != Some(crate::Preference::Reserve)
                    || inner.reserve_in.contains(&(r.destination(), r.gateway()))
            });
        }
    }

    /// Takes the routes and addresses of the interface's description.
    pub(crate) fn set(&self, addresses: &[Prefix], routes: &[Route]) {
        let mut inner = self.lock();
        inner.described = addresses
            .iter()
            .map(|a| (a.network(), None))
            .chain(routes.iter().map(|r| (r.destination(), r.mtu())))
            .collect();
        inner.routes = routes.to_vec();
        inner.networks = addresses.iter().map(Prefix::network).collect();
        inner.displaced.retain(|d| routes.contains(d));
    }

    /// Returns whether a packet may need judging: whether any route has an
    /// MTU.
    pub(crate) fn any(&self) -> bool {
        let inner = self.lock();
        inner.described.iter().any(|(_, m)| m.is_some())
            || inner.added.iter().any(|(_, m)| m.is_some())
    }

    /// Returns the MTU of the route to `dst`: that of the route the system
    /// takes among the interface's that hold it, the one of the longest
    /// prefix, and of those to one prefix the first by preference. A route
    /// in reserve the crate holds out of the interface leads nothing into
    /// it.
    ///
    /// Where that one is scoped and an unscoped one holds `dst` too, the first
    /// carries the sockets bound to the interface and the second the others.
    /// A packet does not tell which socket sent it, so the smaller MTU holds
    /// for both.
    fn mtu_to(&self, dst: IpAddr) -> Option<u32> {
        let inner = self.lock();
        // Windows puts even a preferred scoped route after every
        // unscoped route of the same length, and a tunnel the system
        // hands an app has the unscoped ones alone in its settings.
        let rank = |r: &Route| {
            (
                (cfg!(windows) || inner.holds_reserve) && r.is_scoped(),
                crate::prefer::rank(r.preference(), true),
            )
        };
        let held_out = |r: &Route| {
            inner.holds_reserve
                && r.preference() == Some(crate::Preference::Reserve)
                && !r.is_scoped()
                && !inner.reserve_in.contains(&(r.destination(), r.gateway()))
        };
        let networks = inner
            .networks
            .iter()
            .chain(&inner.beside)
            .map(|p| (*p, None, (false, crate::prefer::rank(None, true)), false));
        let routes = inner
            .routes
            .iter()
            .filter(|r| !held_out(r) && !inner.displaced.contains(r))
            .map(|r| (r.destination(), r.mtu(), rank(r), r.is_scoped()));
        let added = inner
            .added
            .iter()
            .map(|(r, m)| (r.destination(), *m, rank(r), r.is_scoped()));
        // A route to an address's network comes before the network, which
        // has no MTU of its own. A route added beside the description comes
        // before the described route of the same destination and
        // preference, as it does in what the crate reads back: it put its
        // MTU in place of the description's.
        let order = |(p, _, rank, _): &(Prefix, Option<u32>, _, bool)| {
            (std::cmp::Reverse(p.prefix_len()), *rank)
        };
        let holding: Vec<_> = added
            .chain(routes)
            .chain(networks)
            .filter(|(p, ..)| p.contains(dst))
            .collect();
        let first = holding.iter().min_by_key(|r| order(r))?;
        let others = holding
            .iter()
            .filter(|(.., scoped)| first.3 && !scoped)
            .min_by_key(|r| order(r));
        [Some(first), others]
            .into_iter()
            .flatten()
            .filter_map(|(_, m, ..)| *m)
            .min()
    }

    /// Keeps `fragments` to be read after the one read now.
    pub(crate) fn wait(&self, fragments: impl IntoIterator<Item = Vec<u8>>) {
        let mut inner = self.lock();
        for f in fragments {
            if inner.pending.len() < MAX_PENDING {
                inner.pending.push_back(f);
            }
        }
    }

    /// Returns the next fragment waiting to be read.
    pub(crate) fn next(&self) -> Option<Vec<u8>> {
        self.lock().pending.pop_front()
    }

    /// Returns whether a fragment waits to be read.
    pub(crate) fn waiting(&self) -> bool {
        !self.lock().pending.is_empty()
    }

    /// Judges `packet`, an IP packet the system sent into the interface,
    /// by the MTU of its route.
    pub(crate) fn judge(&self, packet: &[u8]) -> Verdict {
        match packet.first().map(|b| b >> 4) {
            Some(4) => self.judge_v4(packet),
            Some(6) => self.judge_v6(packet),
            _ => Verdict::Pass,
        }
    }

    fn judge_v4(&self, p: &[u8]) -> Verdict {
        if p.len() < 20 {
            return Verdict::Pass;
        }
        let ihl = usize::from(p[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([p[2], p[3]])).min(p.len());
        if ihl < 20 || total < ihl {
            return Verdict::Pass;
        }
        let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
        let Some(mtu) = self.mtu_to(IpAddr::V4(dst)) else {
            return Verdict::Pass;
        };
        let mtu = usize::try_from(mtu).unwrap_or(usize::MAX);
        if total <= mtu {
            return Verdict::Pass;
        }
        let field = u16::from_be_bytes([p[6], p[7]]);
        if field & 0x4000 == 0 {
            // A fragment whose data ends past the longest packet's end is of
            // none, and one cut from it would claim an offset it has not.
            if usize::from(field & 0x1fff) * 8 + total > usize::from(u16::MAX) {
                return Verdict::Drop;
            }
            return Verdict::Fragments(fragment_v4(&p[..total], ihl, mtu));
        }
        match too_big_v4(&p[..total], ihl, mtu) {
            Some(a) => Verdict::Answer(a),
            None => Verdict::Drop,
        }
    }

    fn judge_v6(&self, p: &[u8]) -> Verdict {
        if p.len() < 40 {
            return Verdict::Pass;
        }
        let total = (40 + usize::from(u16::from_be_bytes([p[4], p[5]]))).min(p.len());
        let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).unwrap_or([0; 16]));
        let Some(mtu) = self.mtu_to(IpAddr::V6(dst)) else {
            return Verdict::Pass;
        };
        let mtu = usize::try_from(mtu).unwrap_or(usize::MAX);
        if total <= mtu {
            return Verdict::Pass;
        }
        match too_big_v6(&p[..total], mtu) {
            Some(a) => Verdict::Answer(a),
            None => Verdict::Drop,
        }
    }
}

/// Returns the Internet checksum of `data`, starting from `sum`.
fn checksum(mut sum: u32, data: &[u8]) -> u16 {
    for w in data.chunks(2) {
        let hi = u32::from(w[0]) << 8;
        let lo = w.get(1).copied().map_or(0, u32::from);
        sum += hi | lo;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

/// Returns the IPv4 header options of `header` that every fragment
/// carries: those whose copied flag is set.
fn copied_options(header: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 20;
    while at < header.len() {
        match header[at] {
            // The end of the options.
            0 => break,
            // No operation, one byte.
            1 => at += 1,
            kind => {
                let Some(&len) = header.get(at + 1) else {
                    break;
                };
                let len = usize::from(len);
                if len < 2 || at + len > header.len() {
                    break;
                }
                if kind & 0x80 != 0 {
                    out.extend_from_slice(&header[at..at + len]);
                }
                at += len;
            }
        }
    }
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

/// Cuts `p`, an IPv4 packet whose header is `ihl` bytes long and which may
/// be fragmented, into fragments no longer than `mtu`, as RFC 791 sets out.
fn fragment_v4(p: &[u8], ihl: usize, mtu: usize) -> Vec<Vec<u8>> {
    let field = u16::from_be_bytes([p[6], p[7]]);
    let base = usize::from(field & 0x1fff) * 8;
    let more = field & 0x2000 != 0;
    let data = &p[ihl..];
    let mut later = p[..20].to_vec();
    later.extend_from_slice(&copied_options(&p[..ihl]));
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let header: &[u8] = if at == 0 { &p[..ihl] } else { &later };
        // Each fragment but the last carries a multiple of eight bytes.
        let room = (mtu.saturating_sub(header.len()) & !7).max(8);
        let n = room.min(data.len() - at);
        let last = at + n == data.len();
        let mut f = header.to_vec();
        f[0] = 0x40 | u8::try_from(header.len() / 4).unwrap_or(5);
        let total = u16::try_from(header.len() + n).unwrap_or(u16::MAX);
        f[2..4].copy_from_slice(&total.to_be_bytes());
        let offset = u16::try_from((base + at) / 8).unwrap_or(0x1fff) & 0x1fff;
        let mf = if last && !more { 0 } else { 0x2000 };
        f[6..8].copy_from_slice(&(offset | mf).to_be_bytes());
        f[10..12].copy_from_slice(&[0, 0]);
        let sum = checksum(0, &f);
        f[10..12].copy_from_slice(&sum.to_be_bytes());
        f.extend_from_slice(&data[at..at + n]);
        out.push(f);
        at += n;
    }
    out
}

/// Returns whether an IPv4 packet is one no error answers: an ICMP error
/// itself, or one from no single host.
fn unanswerable_v4(p: &[u8], ihl: usize) -> bool {
    let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
    let icmp_error = p[9] == 1 && p.get(ihl).is_some_and(|t| matches!(t, 3 | 4 | 5 | 11 | 12));
    let fragment = u16::from_be_bytes([p[6], p[7]]) & 0x1fff != 0;
    icmp_error
        || fragment
        || src.is_unspecified()
        || src.is_multicast()
        || src.is_broadcast()
        || dst.is_multicast()
        || dst.is_broadcast()
}

/// Returns ICMP's "fragmentation needed" for `p`, an IPv4 packet longer
/// than `mtu` that may not be fragmented, from its destination to its
/// source, as RFC 1191 sets out.
fn too_big_v4(p: &[u8], ihl: usize, mtu: usize) -> Option<Vec<u8>> {
    if unanswerable_v4(p, ihl) {
        return None;
    }
    // As much of the packet as fits in 576 bytes, which every host takes.
    let quoted = &p[..p.len().min(576 - 28)];
    let mut icmp = vec![3, 4, 0, 0, 0, 0];
    icmp.extend_from_slice(&u16::try_from(mtu).unwrap_or(u16::MAX).to_be_bytes());
    icmp.extend_from_slice(quoted);
    let sum = checksum(0, &icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    let total = u16::try_from(20 + icmp.len()).unwrap_or(u16::MAX);
    let mut a = vec![0x45, 0];
    a.extend_from_slice(&total.to_be_bytes());
    a.extend_from_slice(&[0, 0, 0, 0, 64, 1, 0, 0]);
    a.extend_from_slice(&p[16..20]);
    a.extend_from_slice(&p[12..16]);
    let sum = checksum(0, &a);
    a[10..12].copy_from_slice(&sum.to_be_bytes());
    a.extend_from_slice(&icmp);
    Some(a)
}

/// Returns ICMPv6's "packet too big" for `p`, an IPv6 packet longer than
/// `mtu`, from its destination to its source, as RFC 4443 sets out.
fn too_big_v6(p: &[u8], mtu: usize) -> Option<Vec<u8>> {
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&p[8..24]).ok()?);
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).ok()?);
    // An ICMPv6 error, whose type is below 128, is not answered, behind
    // extension headers or not; nor is a packet from no single host, nor
    // one to a group, which has no address to answer from.
    let icmp_error = crate::advert::icmpv6(p).is_some_and(|(at, _)| p[at] < 128);
    if icmp_error || src.is_unspecified() || src.is_multicast() || dst.is_multicast() {
        return None;
    }
    // As much of the packet as fits in 1280 bytes, IPv6's least MTU.
    let quoted = &p[..p.len().min(1280 - 48)];
    let mut icmp = vec![2, 0, 0, 0];
    icmp.extend_from_slice(&u32::try_from(mtu).unwrap_or(u32::MAX).to_be_bytes());
    icmp.extend_from_slice(quoted);
    let len = u32::try_from(icmp.len()).unwrap_or(0);
    // The pseudo-header: the source, the destination, the length and the
    // next header.
    let mut sum = 0u32;
    for w in dst.octets().chunks(2).chain(src.octets().chunks(2)) {
        sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    sum += (len >> 16) + (len & 0xffff) + 58;
    let c = checksum(sum, &icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let mut a = vec![0x60, 0, 0, 0];
    a.extend_from_slice(&u16::try_from(icmp.len()).unwrap_or(u16::MAX).to_be_bytes());
    a.extend_from_slice(&[58, 64]);
    a.extend_from_slice(&dst.octets());
    a.extend_from_slice(&src.octets());
    a.extend_from_slice(&icmp);
    Some(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tunnels_route_tells_its_own_mtu_not_the_interfaces() {
        let m = Mtus::holding_reserve();
        let slow = Route::new("10.85.2.0/24".parse().unwrap()).with_mtu(1100);
        let plain = Route::new("10.85.3.0/24".parse().unwrap());
        m.set(&[], &[slow, plain]);
        // As iOS tells both, with the interface's MTU of 1300.
        let told = |r: &Route| m.fill(r.without_mtu().held_mtu(Some(1300)));
        assert_eq!(told(&slow).mtu(), Some(1100));
        assert_eq!(told(&plain).limited(1300).mtu(), None);
        // And as Android does, with none.
        assert_eq!(m.fill(slow.without_mtu()).mtu(), Some(1100));
    }

    #[cfg(windows)]
    #[test]
    fn an_unscoped_route_supplies_the_mtu_before_a_scoped_one() {
        let limits = Mtus::default();
        let path = Route::new("10.76.0.0/16".parse().unwrap());
        let ordinary = path.with_gateway([10, 77, 0, 1].into()).with_mtu(1280);
        let scoped = path
            .with_gateway([10, 77, 0, 3].into())
            .with_scope()
            .preferred();
        for routes in [[ordinary, scoped], [scoped, ordinary]] {
            limits.set(&[], &routes);
            assert_eq!(limits.mtu_to("10.76.0.9".parse().unwrap()), Some(1280));
        }
        limits.set(&[], &[ordinary]);
        limits.lock().added.push((scoped, None));
        assert_eq!(limits.mtu_to("10.76.0.9".parse().unwrap()), Some(1280));
    }

    #[test]
    fn a_scoped_route_and_a_wider_one_hold_to_the_smaller_mtu() {
        let route = |r: &str, mtu| Route::new(r.parse().unwrap()).with_mtu(mtu);
        let wide = route("10.96.0.0/16", 1400);
        let to = |routes: &[Route], dst: &str| {
            let limits = Mtus::holding_reserve();
            limits.set(&["10.7.0.2/24".parse().unwrap()], routes);
            limits.mtu_to(dst.parse().unwrap())
        };
        let small = route("10.96.5.0/24", 1300).with_scope();
        let large = route("10.96.5.0/24", 1480).with_scope();
        assert_eq!(to(&[wide, small], "10.96.5.7"), Some(1300));
        assert_eq!(to(&[wide, large], "10.96.5.7"), Some(1400));
        assert_eq!(to(&[wide, small.without_mtu()], "10.96.5.7"), Some(1400));
        // Beside the scoped route, and with it alone.
        assert_eq!(to(&[wide, small], "10.96.6.7"), Some(1400));
        assert_eq!(to(&[large], "10.96.5.7"), Some(1480));
        // Of two unscoped ones, the longer is every socket's.
        let long = route("10.96.5.0/24", 1480);
        assert_eq!(to(&[wide, long], "10.96.5.7"), Some(1480));
    }

    #[test]
    fn a_tunnels_preferred_route_supplies_the_mtu_in_either_order() {
        let limits = Mtus::holding_reserve();
        let path = Route::new("10.76.0.0/16".parse().unwrap());
        let ordinary = path.with_mtu(1400);
        let first = path.preferred().with_mtu(1280);
        for routes in [[ordinary, first], [first, ordinary]] {
            limits.set(&[], &routes);
            assert_eq!(limits.fill(path), first);
            assert_eq!(limits.mtu_to("10.76.0.9".parse().unwrap()), Some(1280));
        }
    }

    #[test]
    fn a_network_added_beside_the_description_has_no_mtu_of_its_own() {
        let limits = Mtus::default();
        let wide = Route::new("10.0.0.0/8".parse().unwrap()).with_mtu(1000);
        let dst = "10.9.0.2".parse().unwrap();
        limits.set(&[], &[wide]);
        assert_eq!(limits.mtu_to(dst), Some(1000));
        limits.set_beside(vec!["10.9.0.0/24".parse().unwrap()]);
        assert_eq!(limits.mtu_to(dst), None);
        limits.set_beside(Vec::new());
        assert_eq!(limits.mtu_to(dst), Some(1000));
    }

    #[test]
    fn a_route_has_one_mtu_for_packets_and_what_is_read_back() {
        let _serial = crate::state::serial();
        let index = 9_400_011;
        let live = Arc::new(crate::iface::Live::new(String::new(), index));
        let mtus = Arc::new(Mtus::default());
        crate::state::made(&live, Some(&mtus), None, None);
        let described = Route::new("10.76.1.0/24".parse().unwrap()).with_mtu(1000);
        mtus.set(&["10.0.0.1/24".parse().unwrap()], &[described]);
        let dst = IpAddr::V4(Ipv4Addr::new(10, 76, 1, 9));
        let read = || held(index, described.without_mtu()).mtu();
        assert_eq!((mtus.mtu_to(dst), read()), (Some(1000), Some(1000)));
        // The same route put in place with another MTU: both say 1300.
        let what = String::new;
        let replaced = described.without_mtu().with_mtu(1300);
        if crate::supported(crate::Capability::ChangeRouteMtus) {
            mtus.lock().added.push((replaced.without_mtu(), Some(1300)));
        } else {
            add(index, &replaced, &what).unwrap();
        }
        assert_eq!((mtus.mtu_to(dst), read()), (Some(1300), Some(1300)));
        // Taken into the description, the route has the description's MTU
        // alone, and none once the description drops it.
        let added = adopt(index, &described).unwrap();
        assert_eq!(added.mtu(), Some(1300));
        assert_eq!((mtus.mtu_to(dst), read()), (Some(1000), Some(1000)));
        mtus.set(&["10.0.0.1/24".parse().unwrap()], &[]);
        assert_eq!((mtus.mtu_to(dst), read()), (None, None));
        // An undoing of the change that took it in puts it back.
        readopt(index, &added);
        assert_eq!(mtus.mtu_to(dst), Some(1300));
        crate::state::gone(index);
    }

    #[test]
    fn a_displaced_route_of_the_description_limits_nothing_until_it_is_back() {
        let _serial = crate::state::serial();
        let live = Arc::new(crate::iface::Live::new(String::new(), 9_400_002));
        let mtus = Arc::new(Mtus::default());
        crate::state::made(&live, Some(&mtus), None, None);
        let wide = Route::new("10.75.0.0/16".parse().unwrap());
        let narrow = Route::new("10.75.1.0/24".parse().unwrap())
            .with_gateway("10.0.0.2".parse().unwrap())
            .with_mtu(1000);
        mtus.set(&["10.0.0.1/24".parse().unwrap()], &[wide, narrow]);
        let dst = IpAddr::V4(Ipv4Addr::new(10, 75, 1, 9));
        assert_eq!(mtus.mtu_to(dst), Some(1000));
        displace(9_400_002, &narrow.without_mtu().with_onlink());
        assert_eq!(mtus.mtu_to(dst), None);
        // The description set again keeps it displaced; added again, it
        // holds.
        mtus.set(&["10.0.0.1/24".parse().unwrap()], &[wide, narrow]);
        assert_eq!(mtus.mtu_to(dst), None);
        reinstate(9_400_002, &narrow);
        assert_eq!(mtus.mtu_to(dst), Some(1000));
        crate::state::gone(9_400_002);
    }

    #[test]
    fn a_route_past_the_bound_is_refused_before_the_system_changes() {
        let _serial = crate::state::serial();
        if crate::supported(crate::Capability::ChangeRouteMtus) {
            return;
        }
        let live = Arc::new(crate::iface::Live::new(String::new(), 9_400_001));
        let mtus = Arc::new(Mtus::default());
        crate::state::made(&live, Some(&mtus), None, None);
        let what = || String::from("adding");
        for i in 0..crate::MAX_ENTRIES {
            let [a, b] = u16::try_from(i).unwrap().to_be_bytes();
            let r = Route::new(Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 73, a, b)), 32).unwrap());
            add(9_400_001, &r, &what).unwrap();
        }
        let more = Route::new("10.74.0.0/16".parse().unwrap()).with_mtu(1000);
        let e = add(9_400_001, &more, &what).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        // One held to already may change.
        let first = Route::new("10.73.0.0/32".parse().unwrap()).with_mtu(1000);
        add(9_400_001, &first, &what).unwrap();
        crate::state::gone(9_400_001);
    }

    fn mtus(routes: &[&str]) -> Mtus {
        let m = Mtus::default();
        let routes: Vec<Route> = routes
            .iter()
            .map(|r| {
                let (dst, mtu) = r.split_once(' ').unwrap_or((r, ""));
                let route = Route::new(dst.parse().unwrap());
                match mtu.parse() {
                    Ok(mtu) => route.with_mtu(mtu),
                    Err(_) => route,
                }
            })
            .collect();
        m.set(&["10.0.0.1/24".parse().unwrap()], &routes);
        m
    }

    fn v4(dst: [u8; 4], len: usize, df: bool) -> Vec<u8> {
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        p.extend_from_slice(&[0x12, 0x34, if df { 0x40 } else { 0 }, 0, 64, 17, 0, 0]);
        p.extend_from_slice(&[10, 0, 0, 1]);
        p.extend_from_slice(&dst);
        p.resize(len, 0xab);
        let sum = checksum(0, &p[..20]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p
    }

    fn v6(dst: &str, len: usize) -> Vec<u8> {
        let dst: Ipv6Addr = dst.parse().unwrap();
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&u16::try_from(len - 40).unwrap().to_be_bytes());
        p.extend_from_slice(&[17, 64]);
        p.extend_from_slice(&"fd00::1".parse::<Ipv6Addr>().unwrap().octets());
        p.extend_from_slice(&dst.octets());
        p.resize(len, 0xcd);
        p
    }

    #[test]
    fn a_packet_within_its_routes_mtu_passes() {
        let m = mtus(&["10.8.0.0/16 1000", "10.9.0.0/16"]);
        assert!(m.any());
        assert_eq!(m.judge(&v4([10, 8, 1, 1], 1000, true)), Verdict::Pass);
        assert_eq!(m.judge(&v4([10, 9, 1, 1], 1400, true)), Verdict::Pass);
        assert_eq!(m.judge(&v4([10, 0, 0, 9], 1400, true)), Verdict::Pass);
        assert!(!mtus(&["10.9.0.0/16"]).any());
    }

    #[test]
    fn the_longest_prefix_decides() {
        let m = mtus(&["10.8.0.0/16 1000", "10.8.5.0/24"]);
        assert_eq!(m.judge(&v4([10, 8, 5, 1], 1400, true)), Verdict::Pass);
        assert!(matches!(
            m.judge(&v4([10, 8, 6, 1], 1400, true)),
            Verdict::Answer(_)
        ));
    }

    #[test]
    fn the_sender_of_a_packet_that_may_not_be_cut_is_told_the_mtu() {
        let m = mtus(&["10.8.0.0/16 1000"]);
        let p = v4([10, 8, 1, 1], 1400, true);
        let Verdict::Answer(a) = m.judge(&p) else {
            panic!("no answer");
        };
        assert_eq!(checksum(0, &a[..20]), 0);
        assert_eq!(a[9], 1);
        assert_eq!((&a[12..16], &a[16..20]), (&p[16..20], &p[12..16]));
        assert_eq!((a[20], a[21]), (3, 4));
        assert_eq!(u16::from_be_bytes([a[26], a[27]]), 1000);
        assert_eq!(checksum(0, &a[20..]), 0);
        assert_eq!(&a[28..48], &p[..20]);
        assert!(a.len() <= 576);
        // No error answers an error.
        let mut e = too_big_v4(&p, 20, 1000).unwrap();
        e.resize(1400, 0);
        e[2..4].copy_from_slice(&1400u16.to_be_bytes());
        e[16..20].copy_from_slice(&[10, 8, 1, 1]);
        e[6] = 0x40;
        assert_eq!(m.judge(&e), Verdict::Drop);
    }

    #[test]
    fn a_packet_that_may_be_cut_goes_in_fragments() {
        let m = mtus(&["10.8.0.0/16 1000"]);
        let p = v4([10, 8, 1, 1], 2500, false);
        let Verdict::Fragments(f) = m.judge(&p) else {
            panic!("not cut");
        };
        assert_eq!(f.len(), 3);
        let mut data = Vec::new();
        for (i, x) in f.iter().enumerate() {
            assert!(x.len() <= 1000);
            assert_eq!(checksum(0, &x[..20]), 0);
            let field = u16::from_be_bytes([x[6], x[7]]);
            assert_eq!(usize::from(field & 0x1fff) * 8, data.len());
            assert_eq!(field & 0x2000 != 0, i < 2);
            assert_eq!(usize::from(u16::from_be_bytes([x[2], x[3]])), x.len());
            data.extend_from_slice(&x[20..]);
        }
        assert_eq!(data, p[20..]);
    }

    #[test]
    fn only_copied_options_are_in_later_fragments() {
        // A copied option of four bytes, then one that is not, then the end.
        let mut h = vec![0x48, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
        h.extend_from_slice(&[10, 0, 0, 1, 10, 8, 1, 1]);
        h.extend_from_slice(&[0x82, 4, 1, 2, 7, 3, 9, 0]);
        let mut p = h.clone();
        p.resize(2000, 1);
        p[0] = 0x47;
        p[2..4].copy_from_slice(&2000u16.to_be_bytes());
        let f = fragment_v4(&p, 28, 1000);
        assert_eq!(f[0][0] & 0x0f, 7);
        assert_eq!(f[1][0] & 0x0f, 6);
        assert_eq!(&f[1][20..24], &[0x82, 4, 1, 2]);
    }

    #[test]
    fn ipv6_is_told_the_mtu() {
        let m = Mtus::default();
        m.set(
            &[],
            &[Route::new("fd08::/32".parse().unwrap()).with_mtu(1280)],
        );
        let p = v6("fd08::9", 1500);
        let Verdict::Answer(a) = m.judge(&p) else {
            panic!("no answer");
        };
        assert_eq!(a[6], 58);
        assert_eq!((a[40], a[41]), (2, 0));
        assert_eq!(u32::from_be_bytes([a[44], a[45], a[46], a[47]]), 1280);
        assert!(a.len() <= 1280);
        assert_eq!(&a[8..24], &p[24..40]);
        assert_eq!(m.judge(&v6("fd08::9", 1280)), Verdict::Pass);
        assert_eq!(m.judge(&v6("ff02::1", 1500)), Verdict::Pass);
    }

    /// Returns an IPv4 packet with the options `options`, padded to whole
    /// words, the flags and offset `field`, and `body` of `protocol`.
    fn v4_with(options: &[u8], field: u16, protocol: u8, body: &[u8]) -> Vec<u8> {
        let mut options = options.to_vec();
        options.resize(options.len().next_multiple_of(4), 0);
        let ihl = 20 + options.len();
        let mut p = vec![0x40 | u8::try_from(ihl / 4).unwrap(), 0];
        p.extend_from_slice(&u16::try_from(ihl + body.len()).unwrap().to_be_bytes());
        p.extend_from_slice(&[0x12, 0x34]);
        p.extend_from_slice(&field.to_be_bytes());
        p.extend_from_slice(&[64, protocol, 0, 0, 10, 0, 0, 1, 10, 8, 1, 1]);
        p.extend_from_slice(&options);
        let sum = checksum(0, &p);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p.extend_from_slice(body);
        p
    }

    /// Returns an IPv6 packet whose payload, from the header `next` on, is
    /// `payload`.
    fn v6_with(next: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = v6("fd08::9", 40);
        p[4..6].copy_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        p[6] = next;
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn a_fragment_past_the_longest_packet_is_dropped() {
        let m = mtus(&["10.8.0.0/16 600"]);
        // Its data ends past the 65,535 bytes a packet may have, where no
        // fragment's offset reaches.
        let p = v4_with(&[], 0x1ff0, 17, &[7; 1200]);
        assert_eq!(m.judge(&p), Verdict::Drop);
        let p = v4_with(&[], 0x2000 | 0x100, 17, &[7; 1200]);
        assert!(matches!(m.judge(&p), Verdict::Fragments(f) if f.len() == 3));
    }

    #[test]
    fn no_error_answers_an_icmpv6_error_behind_extension_headers() {
        let m = Mtus::default();
        m.set(&[], &[Route::new("::/0".parse().unwrap()).with_mtu(1280)]);
        for (kind, answered) in [(1, false), (2, false), (128, true)] {
            let mut payload = vec![58, 0, 1, 4, 0, 0, 0, 0, kind, 0, 0, 0];
            payload.resize(1400, 0);
            let v = m.judge(&v6_with(0, &payload));
            assert_eq!(matches!(v, Verdict::Answer(_)), answered, "{kind}: {v:?}");
        }
    }

    /// Checks what [`Mtus::judge`] made of `p` against the limits `v4` and
    /// `v6`.
    fn check_verdict(p: &[u8], verdict: &Verdict, v4: usize, v6: usize) {
        match verdict {
            Verdict::Fragments(f) => {
                let ihl = usize::from(p[0] & 0x0f) * 4;
                let total = usize::from(u16::from_be_bytes([p[2], p[3]])).min(p.len());
                let first = u16::from_be_bytes([p[6], p[7]]);
                assert!(f.len() > 1 && f.len() <= MAX_PENDING);
                let mut data = Vec::new();
                for (i, x) in f.iter().enumerate() {
                    let header = usize::from(x[0] & 0x0f) * 4;
                    let field = u16::from_be_bytes([x[6], x[7]]);
                    assert!(x.len() <= v4);
                    assert_eq!(usize::from(u16::from_be_bytes([x[2], x[3]])), x.len());
                    assert_eq!(checksum(0, &x[..header]), 0);
                    assert_eq!(
                        usize::from(field & 0x1fff) * 8,
                        usize::from(first & 0x1fff) * 8 + data.len()
                    );
                    let more = i + 1 < f.len() || first & 0x2000 != 0;
                    assert_eq!(field & 0x2000 != 0, more);
                    data.extend_from_slice(&x[header..]);
                }
                assert_eq!(data, p[ihl..total]);
            }
            Verdict::Answer(a) if a[0] >> 4 == 4 => {
                assert!(a.len() <= 576 && v4 < p.len());
                assert_eq!(usize::from(u16::from_be_bytes([a[2], a[3]])), a.len());
                assert_eq!((checksum(0, &a[..20]), checksum(0, &a[20..])), (0, 0));
                assert_eq!(a[16..20], p[12..16]);
                let ihl = usize::from(p[0] & 0x0f) * 4;
                assert!(p[9] != 1 || !matches!(p.get(ihl), Some(3 | 4 | 5 | 11 | 12)));
            }
            Verdict::Answer(a) => {
                assert!(a.len() <= 1280 && v6 < p.len());
                assert_eq!(40 + usize::from(u16::from_be_bytes([a[4], a[5]])), a.len());
                assert_eq!(a[24..40], p[8..24]);
                assert!(crate::advert::icmpv6(p).is_none_or(|(at, _)| p[at] >= 128));
            }
            Verdict::Pass | Verdict::Drop => {}
        }
    }

    #[test]
    fn mangled_packets_never_panic() {
        use crate::fuzz::{Rng, mutate, rounds};
        let m = mtus(&["0.0.0.0/0 600"]);
        m.set(
            &[],
            &[
                Route::new("0.0.0.0/0".parse().unwrap()).with_mtu(600),
                Route::new("::/0".parse().unwrap()).with_mtu(1280),
            ],
        );
        // Options of every kind: copied and not, no operation, the end.
        let options = [
            0x82, 11, 1, 2, 3, 4, 5, 6, 7, 8, 9, 1, 7, 7, 4, 0, 0, 0, 0, 0x83, 7, 4, 10, 0, 0, 9, 0,
        ];
        let body = [0xab; 700];
        let icmp_error = [&[3, 1, 0, 0, 0, 0, 0, 0][..], &body].concat();
        let long = [0xcd; 1300];
        let samples = [
            v4([10, 8, 1, 1], 700, false),
            v4([10, 8, 1, 1], 700, true),
            v4_with(&options, 0, 17, &body),
            v4_with(&options, 0x4000, 17, &body),
            // A fragment in the middle of a packet, and one at the end of
            // the longest.
            v4_with(&options, 0x2000 | 0x64, 17, &body),
            v4_with(&[], 0x1fa0, 17, &body),
            v4_with(&[], 0x4000, 1, &icmp_error),
            v4_with(&options, 0x4000, 1, &icmp_error),
            v6("fd08::9", 1400),
            // Behind hop-by-hop options, in a fragment, and ICMPv6 errors
            // alone and behind both.
            v6_with(0, &[&[17, 0, 1, 4, 0, 0, 0, 0][..], &long].concat()),
            v6_with(44, &[&[17, 0, 0, 1, 1, 2, 3, 4][..], &long].concat()),
            v6_with(58, &[&[1, 0, 0, 0, 0, 0, 0, 0][..], &long].concat()),
            v6_with(
                0,
                &[
                    &[44, 0, 1, 4, 0, 0, 0, 0, 58, 0, 0, 1, 1, 2, 3, 4, 1, 0, 0, 0][..],
                    &long,
                ]
                .concat(),
            ),
        ];
        for p in &samples {
            for n in 0..p.len() {
                check_verdict(&p[..n], &m.judge(&p[..n]), 600, 1280);
            }
        }
        let mut rng = Rng::new(0x63);
        let (mut cut, mut answered) = (0, 0);
        for _ in 0..rounds() {
            let p = &samples[rng.below(samples.len())];
            // The headers alone most of the time, whose bytes decide.
            let q = if rng.below(4) == 0 {
                mutate(&mut rng, p)
            } else {
                let (head, tail) = p.split_at(72);
                [&mutate(&mut rng, head), tail].concat()
            };
            let verdict = m.judge(&q);
            check_verdict(&q, &verdict, 600, 1280);
            match verdict {
                Verdict::Fragments(_) => cut += 1,
                Verdict::Answer(_) => answered += 1,
                Verdict::Pass | Verdict::Drop => {}
            }
        }
        // The mutations leave enough whole to reach both.
        assert!(rounds() < 1000 || cut > 0 && answered > 0);
    }

    #[test]
    fn a_held_route_takes_nothing_of_another_gateways_route() {
        let net: Prefix = "10.8.0.0/16".parse().unwrap();
        let (a, b, c) = (
            "10.7.0.1".parse().unwrap(),
            "10.7.0.2".parse().unwrap(),
            "10.7.0.3".parse().unwrap(),
        );
        let m = Mtus::default();
        m.set(
            &["10.7.0.5/24".parse().unwrap()],
            &[
                Route::new(net).with_gateway(a).preferred().with_mtu(1100),
                Route::new(net).with_gateway(b).with_mtu(1200),
            ],
        );
        // As Windows reads them back: each with its gateway, on the link.
        let read = |g| Route::held(net, Some(g), Some(1), None, true);
        let second = m.fill(read(b));
        assert_eq!((second.preference(), second.mtu()), (None, Some(1200)));
        let first = m.fill(read(a));
        assert_eq!(
            (first.preference(), first.mtu()),
            (Some(crate::Preference::Preferred), Some(1100))
        );
        // A route added beside the description, without an MTU, has none.
        m.lock()
            .added
            .push((Route::new(net).with_gateway(c).reserve(), None));
        let added = m.fill(read(c).held_preference(Some(crate::Preference::Reserve)));
        assert_eq!(added.mtu(), None);
    }

    #[test]
    fn a_direct_route_the_system_tells_takes_nothing_of_a_gateways_route() {
        let net: Prefix = "10.8.0.0/16".parse().unwrap();
        let g = "10.7.0.1".parse().unwrap();
        let m = Mtus::default();
        m.set(
            &["10.7.0.5/24".parse().unwrap()],
            &[Route::new(net).with_gateway(g).preferred().with_mtu(1100)],
        );
        // A direct route added beside the description, with an MTU of its
        // own, and one in reserve without.
        m.lock().added.push((Route::new(net), Some(1200)));
        let direct = m.fill(Route::held(net, None, Some(1), None, false));
        assert_eq!(
            (direct.gateway(), direct.preference(), direct.mtu()),
            (None, None, Some(1200))
        );
        let gateway = m.fill(Route::held(net, Some(g), Some(0), None, true));
        assert_eq!(
            (gateway.gateway(), gateway.preference(), gateway.mtu()),
            (Some(g), Some(crate::Preference::Preferred), Some(1100))
        );
        m.lock().added.clear();
        m.lock().added.push((Route::new(net).reserve(), None));
        let reserve = m.fill(
            Route::held(net, None, Some(9000), None, false)
                .held_preference(Some(crate::Preference::Reserve)),
        );
        assert_eq!((reserve.gateway(), reserve.mtu()), (None, None));
        // A tunnel the system hands an app keeps no gateway: its route
        // without one is the described route.
        let t = Mtus::holding_reserve();
        t.set(
            &["10.7.0.5/24".parse().unwrap()],
            &[Route::new(net).with_gateway(g).with_mtu(1100)],
        );
        let told = t.fill(Route::held(net, None, None, None, false));
        assert_eq!((told.gateway(), told.mtu()), (Some(g), Some(1100)));
    }

    #[test]
    fn pending_fragments_are_bounded() {
        let m = Mtus::default();
        m.wait((0..1000).map(|i| vec![u8::try_from(i % 256).unwrap()]));
        let mut n = 0;
        while m.next().is_some() {
            n += 1;
        }
        assert_eq!(n, MAX_PENDING);
        assert!(!m.waiting());
    }

    #[test]
    fn of_routes_to_one_prefix_the_one_the_system_takes_limits() {
        let dst: IpAddr = "10.1.2.3".parse().unwrap();
        let default: Prefix = "0.0.0.0/0".parse().unwrap();
        let preferred = Route::new(default).preferred().with_mtu(1000);
        let reserve = Route::new(default).reserve();
        for m in [Mtus::default(), Mtus::holding_reserve()] {
            // Either order: the preferred route is the one taken.
            m.set(&[], &[preferred, reserve]);
            assert_eq!(m.mtu_to(dst), Some(1000));
            m.set(&[], &[reserve, preferred]);
            assert_eq!(m.mtu_to(dst), Some(1000));
        }
        // A route in reserve held out of the tunnel leads nothing into it;
        // put in, it does.
        let m = Mtus::holding_reserve();
        m.set(&["10.9.0.1/24".parse().unwrap()], &[reserve.with_mtu(1100)]);
        assert_eq!(m.mtu_to(dst), None);
        m.reserve_moved(&reserve.held_preference(None), true);
        assert_eq!(m.mtu_to(dst), Some(1100));
        m.reserve_moved(&reserve.held_preference(None), false);
        assert_eq!(m.mtu_to(dst), None);
        // A route to an address's network is what limits it.
        let m = Mtus::default();
        m.set(
            &["10.1.2.1/24".parse().unwrap()],
            &[Route::new("10.1.2.0/24".parse().unwrap()).with_mtu(1200)],
        );
        assert_eq!(m.mtu_to(dst), Some(1200));
        // One in reserve too: the address brings no plain one beside it.
        let network = Route::new("10.1.2.0/24".parse().unwrap())
            .reserve()
            .with_mtu(1200);
        let config = crate::Config::new("nt0")
            .with_address("10.1.2.1/24".parse().unwrap())
            .with_network_preference(crate::Preference::Reserve)
            .with_route(network)
            .with_networks()
            .unwrap();
        for m in [Mtus::default(), Mtus::holding_reserve()] {
            m.set(&config.bringing(), config.routes());
            m.reserve_moved(&network.held_preference(None), true);
            assert_eq!(m.mtu_to(dst), Some(1200));
        }
        // Where the system holds routes in reserve itself, they count.
        let m = Mtus::default();
        m.set(&[], &[reserve.with_mtu(1100)]);
        assert_eq!(m.mtu_to(dst), Some(1100));
    }
}
