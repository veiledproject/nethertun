//! The netlink messages that set an interface's MTU, state, MAC,
//! addresses and routes, and the rules (`rtnetlink(7)`); the dumps that
//! read them back; and the kernel's answers.
//!
//! Every message is a `struct nlmsghdr`, its body and its attributes, each
//! padded to four bytes, in the machine's byte order.
//!
//! One call safe Rust cannot make is here, written by hand: `recvfrom`,
//! which says who sent a datagram. The changes of routes of every process
//! on the machine are held to one at a time by a turn of the ledgers'.
//!
//! An Android app reads the system through Java instead, and changes
//! nothing of it here, so most of this serves Linux alone.
#![cfg_attr(
    target_os = "android",
    expect(dead_code, reason = "Android reads the system through Java")
)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_int, c_void};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use crate::config::{Preference, Prefix, Route};
use crate::route::DefaultRoute;
use crate::rule::Rule;

unsafe extern "C" {
    fn recvfrom(
        fd: c_int,
        buf: *mut c_void,
        len: usize,
        flags: c_int,
        from: *mut c_void,
        from_len: *mut u32,
    ) -> isize;
}

/// `MSG_DONTWAIT`: a read that does not wait.
const MSG_DONTWAIT: c_int = 0x40;
/// `MSG_TRUNC`: `recvfrom` returns the whole length of a datagram longer
/// than the buffer, so that one cut short is told.
const MSG_TRUNC: c_int = 0x20;
/// `AF_NETLINK`, as a socket's address names it.
const AF_NETLINK: u16 = 16;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
/// Asks for the settings of each interface, forwarding among them.
#[cfg(target_os = "android")]
const RTM_GETNETCONF: u16 = 82;
/// The attributes of an answer to it: the interface, [`NETCONF_ALL`] for the
/// system's own setting, and whether it forwards.
#[cfg(target_os = "android")]
const NETCONFA_IFINDEX: u16 = 1;
#[cfg(target_os = "android")]
const NETCONFA_FORWARDING: u16 = 2;
#[cfg(target_os = "android")]
const NETCONF_ALL: u32 = u32::MAX;
#[cfg(target_os = "android")]
const EOPNOTSUPP: i32 = 95;
const FRA_PRIORITY: u16 = 6;
const FRA_OIFNAME: u16 = 17;
const FRA_PROTOCOL: u16 = 21;
/// The tables of the routes scoped to an interface, one for each: this
/// number and the interface's index. Linux has no scoped routes; a table
/// and a rule that sends the packets of sockets bound to the interface to
/// it do the same.
const SCOPED_TABLES: u32 = 0x5654_0000;
/// The priority of those rules: before the main table's, 32766.
const SCOPED_PRIORITY: u32 = 30_292;
/// The tables of the preferred routes, one for each length of prefix:
/// this number and the length. Rules have the system look in the main table
/// for a route more specific than the length first, then in the table, so
/// a preferred route is taken over every other to its destination and a
/// more specific route still wins, as with a lower metric.
const PREFERRED_TABLES: u32 = 0x5655_0000;
/// The tables of the routes without a preference, one for each length of
/// prefix, which the rules look in after the preferred ones: so such a
/// route is taken over the system's own routes to its destination, as on
/// every system.
const PLAIN_TABLES: u32 = 0x5657_0000;
/// The priority of the first of those rules, those of the longest
/// prefixes first: three for each length, all before the scoped rules.
const PREFERRED_PRIORITY: u32 = 29_000;
/// The protocol number of the rules that the programs on the machine
/// share: those of the tables above, which serve every program's routes
/// alike. No program's tag is this number, so that removing what a tag
/// left removes none of them while another program's routes need them;
/// each goes when its tables hold no route.
const SHARED: u8 = 255;
/// The metric of a route in reserve: the highest the crate gives, above
/// every metric the system gives its own. IPv6 routes in reserve take
/// the metrics from [`RESERVE_FIRST`] up to it.
const RESERVE_METRIC: u32 = 0x7fff_ffff;
const RESERVE_FIRST: u32 = 0x7fff_fff0;
/// The metric of a preferred route in a table of the program's own or a
/// scoped one, where no rule is needed: the lowest IPv6 takes too. IPv6
/// routes take the metrics from it up to [`PREFERRED_LAST`].
const PREFERRED_METRIC: u32 = 1;
const PREFERRED_LAST: u32 = 15;
/// The metric of a route without a preference in such a table: after the
/// preferred ones and before those in reserve, for both versions, since
/// a route of IPv4 without a metric would come before a preferred one.
/// IPv6 routes take the metrics from it up to [`PLAIN_LAST`].
const PLAIN_METRIC: u32 = 16;
const PLAIN_LAST: u32 = 31;
/// The metrics of the IPv6 routes in a table of the preferred routes or
/// of those without a preference, from the kernel's own metric for a
/// route that names none.
const ORDER_METRIC: u32 = 1024;
const ORDER_LAST: u32 = 1024 + 0xffff;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_UID_RANGE: u16 = 20;
/// A rule that looks a route up in a table.
const FR_ACT_TO_TBL: u8 = 1;
/// A rule that applies where its selector does not match.
const FIB_RULE_INVERT: u32 = 0x2;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// The kernel lost data of the answer.
const NLMSG_OVERRUN: u16 = 4;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;
const NLM_F_DUMP: u16 = 0x300;
/// A dump the kernel's tables changed under, which may miss objects.
const NLM_F_DUMP_INTR: u16 = 0x10;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
/// The next hops of a route of several, each a `struct rtnexthop` and its
/// attributes.
/// The source address the system gives packets by the route.
const RTA_PREFSRC: u16 = 7;
const RTA_METRICS: u16 = 8;
const RTA_MULTIPATH: u16 = 9;
/// The MTU among a route's metrics.
const RTAX_MTU: u16 = 2;
const RTA_TABLE: u16 = 15;
/// A next hop of another family, its family and its address.
const RTA_VIA: u16 = 18;
/// The next hop object a route goes through, by its number.
const RTA_NH_ID: u16 = 30;
/// A next hop object, and the question for all of them.
const RTM_NEWNEXTHOP: u16 = 104;
const RTM_GETNEXTHOP: u16 = 106;
/// The attributes of a next hop object: its number; the members of a
/// group, each a `struct nexthop_grp`; that it drops what it is given; its
/// interface's index; and its gateway.
const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_BLACKHOLE: u16 = 4;
const NHA_OIF: u16 = 5;
const NHA_GATEWAY: u16 = 6;
const IFLA_ADDRESS: u16 = 1;
const IFLA_MTU: u16 = 4;
const IFLA_IFNAME: u16 = 3;
#[cfg(target_os = "linux")]
const IFLA_LINKINFO: u16 = 18;
#[cfg(target_os = "linux")]
const IFLA_INFO_KIND: u16 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_FLAGS: u16 = 8;
/// The address's protocol, which marks who added it, where the kernel
/// keeps it: the crate reads back whether it does.
const IFA_PROTO: u16 = 11;
const IFA_F_NODAD: u32 = 0x02;
/// The kernel adds no route to the address's network.
const IFA_F_NOPREFIXROUTE: u32 = 0x200;
/// An IPv4 address that is not the first of its network on its interface.
const IFA_F_SECONDARY: u32 = 0x01;
const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_POINTOPOINT: u32 = 0x10;
/// `ARPHRD_ETHER` and `ARPHRD_NONE`, the link types of Ethernet and of a
/// link with no header, such as a TUN interface.
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_NONE: u16 = 0xfffe;
/// The most interfaces read: a system with more fails to list them, as a
/// listing cut short would tell the others as gone.
const MAX_LINKS: usize = 65_536;
/// The most next hops that routes through next hop objects are given: a
/// group may have thousands, and any number of routes name it.
const MAX_OBJECT_HOPS: usize = 1 << 20;
/// The most next hops of one route asked away.
const MAX_HOPS: usize = 256;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
/// The main table, where the system's ordinary routes are.
const RT_TABLE_MAIN: u8 = 254;
/// The table of the system's own addresses.
const RT_TABLE_LOCAL: u32 = 255;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
/// A gateway taken as on the link, whatever the interface's networks.
const RTNH_F_ONLINK: u32 = 0x4;
/// The most bytes of messages that one dump gives.
const MAX_DUMP: usize = 16 << 20;
/// How many times a dump that the kernel's tables changed under is asked
/// for again.
const DUMP_TRIES: usize = 3;
/// How long the kernel may take to answer a request.
const ANSWER: Duration = Duration::from_secs(5);
/// How long the kernel may take to give a whole dump.
const DUMP: Duration = Duration::from_secs(15);
/// How long a change of routes waits for another process's to end.
#[cfg(target_os = "linux")]
const TURN: Duration = Duration::from_secs(5);
/// The size of a read of a netlink socket: more than the largest message
/// the kernel sends in one datagram.
const READ: usize = 65_536;

/// A netlink socket to the kernel's routing tables.
#[derive(Debug)]
pub(crate) struct Netlink {
    socket: File,
    seq: u32,
}

fn attr(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    // Attributes here are a few bytes long.
    let len = u16::try_from(4 + data.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// Returns a message: its header, then `body`.
fn message(kind: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(16 + body.len()).unwrap_or(u32::MAX);
    let mut m = Vec::with_capacity(16 + body.len());
    m.extend_from_slice(&len.to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    // The kernel fills in the sender's port.
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(body);
    m
}

/// Returns the body of `RTM_NEWLINK` for interface `index`: a `struct
/// ifinfomsg` that changes the flags in `change` to `flags`.
fn link_body(index: u32, flags: u32, change: u32) -> Vec<u8> {
    let mut b = vec![0, 0, 0, 0];
    b.extend_from_slice(&index.to_ne_bytes());
    b.extend_from_slice(&flags.to_ne_bytes());
    b.extend_from_slice(&change.to_ne_bytes());
    b
}

/// Returns the family of an address of 4 or 16 bytes.
fn family(bytes: &[u8]) -> u8 {
    if bytes.len() == 4 { AF_INET } else { AF_INET6 }
}

/// Returns the body of `RTM_NEWADDR` or `RTM_DELADDR`: a `struct
/// ifaddrmsg` and the address.
fn address_body(index: u32, address: Prefix) -> Vec<u8> {
    address_body_as(index, address, false)
}

/// Returns the body as [`address_body`] does, with `bare` for an address
/// that brings no route to its network.
fn address_body_as(index: u32, address: Prefix, bare: bool) -> Vec<u8> {
    let route = if bare { IFA_F_NOPREFIXROUTE } else { 0 };
    let addr = address.octets();
    let family = family(&addr);
    let mut b = vec![family, address.prefix_len(), 0, 0];
    b.extend_from_slice(&index.to_ne_bytes());
    if family == AF_INET {
        attr(&mut b, IFA_LOCAL, &addr);
        if bare {
            attr(&mut b, IFA_FLAGS, &route.to_ne_bytes());
        }
    } else {
        // The interface's address is the program's to give: no check for
        // a duplicate on the link, which would hold it back for a second.
        attr(&mut b, IFA_FLAGS, &(IFA_F_NODAD | route).to_ne_bytes());
    }
    attr(&mut b, IFA_ADDRESS, &addr);
    b
}

/// Returns the bytes of an address.
fn bytes(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// Returns the metrics a route in its table takes, the first and the
/// last, or `None` in a table of the preferred routes or of those without
/// a preference, where the rules give the order.
fn window(route: &Route) -> Option<(u32, u32)> {
    let table = route.table().unwrap_or(u32::from(RT_TABLE_MAIN));
    match route.preference() {
        Some(Preference::Reserve) => Some((RESERVE_FIRST, RESERVE_METRIC)),
        _ if is_preferred(table) || is_plain(table) => None,
        Some(Preference::Preferred) => Some((PREFERRED_METRIC, PREFERRED_LAST)),
        _ => Some((PLAIN_METRIC, PLAIN_LAST)),
    }
}

/// Returns the metric of an IPv4 route in its table, which is the same
/// for every route of its preference: the kernel keeps IPv4 routes of
/// one metric in the order they came.
fn fixed_metric(route: &Route) -> Option<u32> {
    window(route).map(|(first, last)| {
        if route.preference() == Some(Preference::Reserve) {
            last
        } else {
            first
        }
    })
}

/// Returns the metric of the IPv6 route `placed` through interface
/// `index` among `routes`, the system's, and whether the route is there
/// already with it: the metric after every route to its destination in
/// its table, within the metrics of its preference.
///
/// The kernel joins IPv6 routes of one metric to one destination through
/// different gateways into one route that shares the packets among them,
/// whichever programs added them, and shows the protocol number of the
/// first alone. A metric of its own keeps each route apart, and after
/// those that came before it, as IPv4 routes of one metric are.
fn metric_among(routes: &[Dumped1], placed: &Route, index: u32, protocol: u8) -> (u32, bool) {
    let (first, last) = window(placed).unwrap_or((ORDER_METRIC, ORDER_LAST));
    let table = placed.table().unwrap_or(u32::from(RT_TABLE_MAIN));
    let mut next = first;
    for r in routes {
        if r.table != table
            || r.prefix != placed.destination()
            || !(first..=last).contains(&r.metric)
        {
            continue;
        }
        let own = r.protocol == protocol
            && r.hops
                .iter()
                .any(|(i, g, _)| *i == index && *g == placed.gateway());
        if own {
            return (r.metric, true);
        }
        next = next.max(r.metric.saturating_add(1));
    }
    // With every metric taken, the last: the route then shares it.
    (next.min(last), false)
}

/// Returns the metrics a removal of the IPv6 route `placed` through
/// interface `index` with `protocol` names, each to try in turn, among
/// `routes`, the system's: that of the route of the protocol, where the
/// system shows it; otherwise that of each route to its destination in
/// its table and within the metrics of its preference that has a next hop
/// through the interface and gateway, which may hold it behind another's
/// protocol number, as one of several next hops. None where there is no
/// such route: the route is gone, and a removal that named no metric
/// would take another of another metric in its place. A route without a
/// tag is found at the first metric of its preference alone: its protocol
/// number tells it from no administrator's route, and a removal is never
/// to take one of those.
fn removal_metrics(
    routes: &[Dumped1],
    placed: &Route,
    index: u32,
    protocol: u8,
) -> Vec<Option<u32>> {
    let (first, last) = window(placed).unwrap_or((ORDER_METRIC, ORDER_LAST));
    if protocol == crate::iface::UNTAGGED {
        // The protocol number of routes without a tag is the one an
        // administrator's static routes carry: of those, only one at the
        // metric the route takes alone may be the crate's, as with IPv4.
        let there = routes.iter().any(|r| {
            r.table == placed.table().unwrap_or(u32::from(RT_TABLE_MAIN))
                && r.prefix == placed.destination()
                && r.metric == first
                && r.protocol == protocol
                && r.hops
                    .iter()
                    .any(|(i, g, _)| *i == index && *g == placed.gateway())
        });
        return if there { vec![Some(first)] } else { Vec::new() };
    }
    let (metric, there) = metric_among(routes, placed, index, protocol);
    if there {
        return vec![Some(metric)];
    }
    let table = placed.table().unwrap_or(u32::from(RT_TABLE_MAIN));
    let mut out: Vec<Option<u32>> = Vec::new();
    for r in routes {
        if r.table == table
            && r.prefix == placed.destination()
            && (first..=last).contains(&r.metric)
            && r.hops
                .iter()
                .any(|(i, g, _)| *i == index && *g == placed.gateway())
            && !out.contains(&Some(r.metric))
            && out.len() < MAX_HOPS
        {
            out.push(Some(r.metric));
        }
    }
    out
}

/// Returns whether `routes`, the system's, hold the route `placed`
/// through interface `index` in a way a removal that names `protocol` and
/// `metric` does not match: with another protocol number, or with another
/// MTU than the route names. The kernel answers such a removal as for a
/// route that is not there.
fn held_otherwise(
    routes: &[Dumped1],
    placed: &Route,
    index: u32,
    protocol: u8,
    metric: Option<u32>,
) -> bool {
    let table = placed.table().unwrap_or(u32::from(RT_TABLE_MAIN));
    routes.iter().any(|r| {
        r.unicast
            && r.table == table
            && r.prefix == placed.destination()
            && metric.is_none_or(|m| m == r.metric)
            && r.hops
                .iter()
                .any(|(i, g, _)| *i == index && *g == placed.gateway())
            && (r.protocol != protocol || placed.mtu().is_some_and(|m| r.mtu != Some(m)))
    })
}

/// What names a route this process added: its interface, its table as
/// the kernel holds it, its destination, its gateway, its protocol number,
/// and the first metric of its preference's in that table, 0 where the
/// rules give the order. Two routes that differ in their preference alone
/// may share a table and all the rest.
type MadeKey = (u32, u32, Prefix, Option<IpAddr>, u8, u32);

/// A route this process added, and its metric, 0 where it named none, as
/// the kernel then holds it.
type Made = (MadeKey, u32);

/// The routes this process added, so that removing one names the metric
/// it was given rather than one found among the system's: a search could
/// take another program's route of the same destination for it.
static MADE: std::sync::Mutex<Vec<Made>> = std::sync::Mutex::new(Vec::new());

/// The most routes kept in [`MADE`]; past it, a removal searches.
const MAX_MADE: usize = 4 * crate::MAX_ENTRIES;

/// Returns the key of `placed`, a route through interface `index` as the
/// kernel holds it, with `protocol`, in [`MADE`].
fn made_key(index: u32, placed: &Route, protocol: u8) -> MadeKey {
    (
        index,
        placed.table().unwrap_or(u32::from(RT_TABLE_MAIN)),
        placed.destination(),
        placed.gateway(),
        protocol,
        window(placed).map_or(0, |(first, _)| first),
    )
}

/// Runs `f` on the routes this process added.
fn made<T>(f: impl FnOnce(&mut Vec<Made>) -> T) -> T {
    f(&mut MADE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner))
}

/// Keeps `placed`, added through interface `index` with `protocol` and
/// `metric`.
fn remember(index: u32, placed: &Route, protocol: u8, metric: Option<u32>) {
    let key = made_key(index, placed, protocol);
    made(|all| {
        all.retain(|m| m.0 != key);
        if all.len() < MAX_MADE {
            all.push((key, metric.unwrap_or(0)));
        }
    });
}

/// Returns the metric this process added `placed` through interface
/// `index` with, 0 where it named none, where it added it.
fn made_metric(index: u32, placed: &Route, protocol: u8) -> Option<u32> {
    let key = made_key(index, placed, protocol);
    made(|all| all.iter().find(|m| m.0 == key).map(|m| m.1))
}

/// Forgets `placed`, removed from interface `index`.
fn forget_made(index: u32, placed: &Route, protocol: u8) {
    let key = made_key(index, placed, protocol);
    made(|all| all.retain(|m| m.0 != key));
}

/// Returns whether `row`, a route of the system's, is the one this process
/// added as `made`.
fn is_made(row: &Dumped1, made: &Made) -> bool {
    let ((index, table, prefix, gateway, protocol, _), metric) = made;
    row.unicast
        && row.table == *table
        && row.prefix == *prefix
        && row.protocol == *protocol
        && row.metric == *metric
        && row.hops.iter().any(|(i, g, _)| i == index && g == gateway)
}

/// Returns whether one of `tables`, for routes of the version `ipv6`, is in
/// use by a route this process added, by `made`: one that `routes`, the
/// system's, hold, or one through interface `index` that the system dropped,
/// such as with the link. The routes there are then the crate's, even where
/// another program removed the rules that look in them.
fn in_use(made: &[Made], routes: &[Dumped1], index: u32, ipv6: bool, tables: &[u32]) -> bool {
    made.iter().any(|m| {
        let (through, table, prefix, ..) = m.0;
        prefix.address().is_ipv6() == ipv6
            && tables.contains(&table)
            && (through == index || routes.iter().any(|r| is_made(r, m)))
    })
}

/// Returns whether `held`, a rule of the system's, is `rule`, one of the
/// crate's shared rules as the crate adds it. One that takes fewer packets,
/// such as those of some users alone, is another.
#[cfg(target_os = "linux")]
fn holds_rule(held: &[u8], rule: &[u8]) -> bool {
    // The family, the action and the flags: the rest of the header says
    // what the attributes do.
    let same = |at: std::ops::Range<usize>| {
        held.get(at.clone())
            .is_some_and(|h| Some(h) == rule.get(at))
    };
    let (attrs, asked) = (attributes(held, 12), attributes(rule, 12));
    // What the kernel says of every rule, where none was asked for.
    let unset = |kind: u16, value: &[u8]| {
        kind == FRA_SUPPRESS_PREFIXLEN && u32_at(value, 0) == Some(u32::MAX)
    };
    same(0..4)
        && same(7..12)
        && asked
            .iter()
            .all(|(kind, value)| find(&attrs, *kind) == Some(*value))
        && attrs
            .iter()
            .all(|(kind, value)| find(&asked, *kind).is_some() || unset(*kind, value))
}

/// Returns whether `routes`, the system's, hold `placed` through interface
/// `index` with `protocol` at `metric`.
fn there_at(routes: &[Dumped1], placed: &Route, index: u32, protocol: u8, metric: u32) -> bool {
    let table = placed.table().unwrap_or(u32::from(RT_TABLE_MAIN));
    routes.iter().any(|r| {
        r.unicast
            && r.table == table
            && r.prefix == placed.destination()
            && r.metric == metric
            && r.protocol == protocol
            && r.hops
                .iter()
                .any(|(i, g, _)| *i == index && *g == placed.gateway())
    })
}

/// Returns the body of `RTM_NEWROUTE` or `RTM_DELROUTE`: a `struct rtmsg`
/// for a unicast route out of interface `index`, with the protocol number
/// `protocol`, the gateway and table the route sets, and `metric`. What
/// is unset, the kernel sets as for any route, the main table and its own
/// metric, and in a removal takes for any.
fn route_body(index: u32, route: &Route, protocol: u8, metric: Option<u32>) -> Vec<u8> {
    let dst = route.destination();
    let addr = dst.octets();
    let scope = if route.gateway().is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    let table = route.table().unwrap_or(u32::from(RT_TABLE_MAIN));
    let mut b = vec![
        family(&addr),
        dst.prefix_len(),
        0,
        0,
        // A table above 255 is named by its attribute alone.
        u8::try_from(table).unwrap_or(0),
        protocol,
        scope,
        RTN_UNICAST,
    ];
    let flags = if route.is_onlink() { RTNH_F_ONLINK } else { 0 };
    b.extend_from_slice(&flags.to_ne_bytes());
    attr(&mut b, RTA_TABLE, &table.to_ne_bytes());
    attr(&mut b, RTA_DST, &addr);
    attr(&mut b, RTA_OIF, &index.to_ne_bytes());
    if let Some(gateway) = route.gateway() {
        let g = bytes(gateway);
        if g.len() == addr.len() {
            attr(&mut b, RTA_GATEWAY, &g);
        } else {
            // A gateway of the other version, as an IPv4 route through an
            // IPv6 router: its family, then its address.
            let mut v = u16::from(family(&g)).to_ne_bytes().to_vec();
            v.extend_from_slice(&g);
            attr(&mut b, RTA_VIA, &v);
        }
    }
    if let Some(metric) = metric {
        attr(&mut b, RTA_PRIORITY, &metric.to_ne_bytes());
    }
    if let Some(mtu) = route.mtu() {
        let mut metrics = Vec::new();
        attr(&mut metrics, RTAX_MTU, &mtu.to_ne_bytes());
        attr(&mut b, RTA_METRICS, &metrics);
    }
    b
}

/// Returns the body of `RTM_NEWRULE` or `RTM_DELRULE`: a `struct
/// fib_rule_hdr` and the rule's attributes.
fn rule_body(rule: &Rule, protocol: u8) -> Vec<u8> {
    let family = if rule.ipv6 { AF_INET6 } else { AF_INET };
    // family, dst_len, src_len, tos, table (in its attribute), res1, res2,
    // action, then the flags.
    let mut b = vec![family, 0, 0, 0, 0, 0, 0, FR_ACT_TO_TBL];
    let flags = if rule.invert { FIB_RULE_INVERT } else { 0 };
    b.extend_from_slice(&flags.to_ne_bytes());
    attr(&mut b, FRA_PRIORITY, &rule.priority.to_ne_bytes());
    attr(&mut b, FRA_TABLE, &rule.table.to_ne_bytes());
    if let Some((first, last)) = rule.users {
        let mut range = first.to_ne_bytes().to_vec();
        range.extend_from_slice(&last.to_ne_bytes());
        attr(&mut b, FRA_UID_RANGE, &range);
    }
    if let Some(len) = rule.suppress_prefix {
        attr(&mut b, FRA_SUPPRESS_PREFIXLEN, &len.to_ne_bytes());
    }
    attr(&mut b, FRA_PROTOCOL, &[protocol]);
    b
}

/// Reads a rule of the system's from its message's body, where it looks a
/// route up in a table.
fn rule_of(body: &[u8]) -> Option<Rule> {
    let family = *body.first()?;
    // A dump of every family holds rules of others, such as those of
    // multicast routing, which are no rule of IP's.
    if family != AF_INET && family != AF_INET6 {
        return None;
    }
    if body.get(7) != Some(&FR_ACT_TO_TBL) {
        return None;
    }
    let flags = u32_at(body, 8)?;
    let attrs = attributes(body, 12);
    let table = find(&attrs, FRA_TABLE)
        .and_then(|t| u32_at(t, 0))
        .unwrap_or(u32::from(*body.get(4)?));
    let mut rule = Rule::new(
        find(&attrs, FRA_PRIORITY)
            .and_then(|t| u32_at(t, 0))
            .unwrap_or(0),
        table,
    );
    rule.ipv6 = family == AF_INET6;
    rule.invert = flags & FIB_RULE_INVERT != 0;
    rule.users = find(&attrs, FRA_UID_RANGE).and_then(|t| Some((u32_at(t, 0)?, u32_at(t, 4)?)));
    rule.suppress_prefix = find(&attrs, FRA_SUPPRESS_PREFIXLEN)
        .and_then(|t| u32_at(t, 0))
        .filter(|l| *l != u32::MAX);
    Some(rule)
}

/// Reads a dumped address of interface `index`: its prefix, whether it is
/// a secondary one of its network, and the protocol number that marks it.
fn address_row(b: &[u8], index: u32) -> Option<(Prefix, bool, Option<u8>)> {
    if b.len() < 8 || u32_at(b, 4) != Some(index) {
        return None;
    }
    let attrs = attributes(b, 8);
    let flags = find(&attrs, IFA_FLAGS)
        .and_then(|v| u32_at(v, 0))
        .unwrap_or(u32::from(b[2]));
    let local = find(&attrs, IFA_LOCAL)
        .or_else(|| find(&attrs, IFA_ADDRESS))
        .and_then(address)?;
    let mark = find(&attrs, IFA_PROTO).and_then(|v| v.first().copied());
    Some((
        Prefix::new(local, b[1]).ok()?,
        flags & IFA_F_SECONDARY != 0,
        mark,
    ))
}

/// Returns whether `removed` is the first IPv4 address of its network on
/// interface `index`, by `rows`, the dumped addresses: one the kernel
/// removes the others of its network with, where it promotes none.
fn is_first(rows: &[(u16, Vec<u8>)], index: u32, removed: Prefix) -> bool {
    removed.address().is_ipv4()
        && rows
            .iter()
            .filter(|(kind, _)| *kind == RTM_NEWADDR)
            .filter_map(|(_, b)| address_row(b, index))
            .any(|(p, secondary, _)| p == removed && !secondary)
}

/// Returns whether no other IPv4 address of interface `index` is in the
/// network of `removed`, by `rows`, the dumped addresses.
fn is_alone(rows: &[(u16, Vec<u8>)], index: u32, removed: Prefix) -> bool {
    !rows
        .iter()
        .filter(|(kind, _)| *kind == RTM_NEWADDR)
        .filter_map(|(_, b)| address_row(b, index))
        .any(|(p, _, _)| p != removed && p.network() == removed.network())
}

/// Returns the first IPv4 address of interface `index` whose network is
/// `net`, by `rows`, the dumped addresses.
fn source_in(rows: &[(u16, Vec<u8>)], index: u32, net: Prefix) -> Option<Prefix> {
    rows.iter()
        .filter(|(kind, _)| *kind == RTM_NEWADDR)
        .filter_map(|(_, b)| address_row(b, index))
        .find(|(p, secondary, _)| p.network() == net && p.address().is_ipv4() && !secondary)
        .map(|(p, ..)| p)
}

/// Returns the protocol number that marks the address `address` of
/// interface `index` among `rows`, the dumped addresses, where it is there
/// with one.
fn mark_of(rows: &[(u16, Vec<u8>)], index: u32, address: Prefix) -> Option<u8> {
    rows.iter()
        .filter(|(kind, _)| *kind == RTM_NEWADDR)
        .filter_map(|(_, b)| address_row(b, index))
        .find(|(p, _, _)| *p == address)
        .and_then(|(_, _, mark)| mark)
        // The kernel shows no mark of 0, which is none.
        .filter(|mark| *mark != 0)
}

/// What a removal of a rule would take, as [`removed_by`] tells.
#[derive(Debug, PartialEq, Eq)]
enum Removal {
    /// The rule is not there.
    Gone,
    /// The rule itself, the first the removal matches.
    Exact,
    /// Another rule the removal matches, which comes before the rule.
    Another,
}

/// Returns the user IDs a rule selects as the kernel holds them: a range
/// of every ID selects none in particular.
fn users_held(users: Option<(u32, u32)>) -> Option<(u32, u32)> {
    users.filter(|u| *u != (0, u32::MAX))
}

/// Returns the protocol number of `body`, a dumped rule.
fn rule_protocol(body: &[u8]) -> Option<u8> {
    find(&attributes(body, 12), FRA_PROTOCOL).and_then(|p| p.first().copied())
}

/// Returns whether the kernel may take `body`, a dumped rule, for a
/// removal named as `rule` with `protocol`: it compares only what the
/// removal names, its family, action, table, priority and protocol, and
/// its users and suppressed prefix where it names them.
fn rule_selects(body: &[u8], rule: &Rule, protocol: u8) -> bool {
    let Some(row) = rule_of(body) else {
        return false;
    };
    row.ipv6 == rule.ipv6
        && row.table == rule.table
        && row.priority == rule.priority
        && rule_protocol(body) == Some(protocol)
        && users_held(rule.users).is_none_or(|u| users_held(row.users) == Some(u))
        && rule
            .suppress_prefix
            .is_none_or(|l| row.suppress_prefix == Some(l))
}

/// Returns whether `body`, a dumped rule, is `rule` with `protocol`, and
/// selects nothing else: no part the crate does not set, such as a
/// source, an interface or a mark, which a rule of another program's
/// would have.
fn rule_is(body: &[u8], rule: &Rule, protocol: u8) -> bool {
    /// The attributes a rule the crate adds may have.
    const OWN: [u16; 5] = [
        FRA_PRIORITY,
        FRA_TABLE,
        FRA_UID_RANGE,
        FRA_SUPPRESS_PREFIXLEN,
        FRA_PROTOCOL,
    ];
    let Some(row) = rule_of(body) else {
        return false;
    };
    rule_selects(body, rule, protocol)
        && row.invert == rule.invert
        && users_held(row.users) == users_held(rule.users)
        && row.suppress_prefix == rule.suppress_prefix
        && body.get(1..4) == Some(&[0, 0, 0][..])
        && attributes(body, 12).iter().all(|(k, _)| OWN.contains(k))
}

/// Returns what a removal named as `rule` with `protocol` takes of `rows`,
/// the system's rules in the kernel's order: the first it matches.
fn removed_by(rows: &[Vec<u8>], rule: &Rule, protocol: u8) -> Removal {
    if !rows.iter().any(|b| rule_is(b, rule, protocol)) {
        return Removal::Gone;
    }
    match rows.iter().find(|b| rule_selects(b, rule, protocol)) {
        Some(b) if rule_is(b, rule, protocol) => Removal::Exact,
        _ => Removal::Another,
    }
}

/// The tables the crate numbers for itself: the scoped ones, those of the
/// preferred routes and those of the routes without a preference.
const CRATES_TABLES: std::ops::RangeInclusive<u32> = crate::config::CRATES_TABLES;
const _: () = assert!(
    *CRATES_TABLES.start() == SCOPED_TABLES && *CRATES_TABLES.end() == PLAIN_TABLES | 0xffff
);

/// Returns whether `table` is one the crate numbers for itself, which no
/// route the program describes may name.
fn crates_table(table: u32) -> bool {
    CRATES_TABLES.contains(&table)
}

/// Returns whether `routes`, the system's, hold a route of the version
/// `ipv6` in one of `tables`, of the crate's numbers, while none of the
/// crate's shared rules that look in them is there, by `rules`: a route
/// another program put there, which adding those rules would bring into
/// use.
fn foreign_in(rules: &[Vec<u8>], routes: &[Dumped1], ipv6: bool, tables: &[u32]) -> bool {
    let ours = rules.iter().any(|b| {
        rule_protocol(b) == Some(SHARED)
            && rule_of(b).is_some_and(|r| r.ipv6 == ipv6 && tables.contains(&r.table))
    });
    !ours
        && routes
            .iter()
            .any(|r| r.prefix.address().is_ipv6() == ipv6 && tables.contains(&r.table))
}

/// Returns the table of the routes scoped to interface `index`.
fn scoped_table(index: u32) -> io::Result<u32> {
    if index > 0xffff {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a scoped route through an interface whose index is above 65535",
        ));
    }
    Ok(SCOPED_TABLES | index)
}

/// Returns the table of the preferred routes whose prefix is `len` long.
fn preferred_table(len: u8) -> u32 {
    PREFERRED_TABLES | u32::from(len)
}

/// Returns whether `table` holds preferred routes.
fn is_preferred(table: u32) -> bool {
    table & 0xffff_ff00 == PREFERRED_TABLES
}

/// Returns the table of the routes without a preference whose prefix is
/// `len` long.
fn plain_table(len: u8) -> u32 {
    PLAIN_TABLES | u32::from(len)
}

/// Returns whether `table` holds routes without a preference.
fn is_plain(table: u32) -> bool {
    table & 0xffff_ff00 == PLAIN_TABLES
}

/// Returns the bodies of the three rules of the routes whose prefix is
/// `len` long, marked as shared: the main table's routes more specific
/// than `len`, then the table of the preferred ones, then that of those
/// without a preference.
fn preferred_rule_bodies(ipv6: bool, len: u8) -> [Vec<u8>; 3] {
    let family = if ipv6 { AF_INET6 } else { AF_INET };
    let first = PREFERRED_PRIORITY + 3 * (128 - u32::from(len));
    let body = |priority: u32, table: u32, suppress: Option<u32>| {
        let mut b = vec![family, 0, 0, 0, 0, 0, 0, FR_ACT_TO_TBL];
        b.extend_from_slice(&0u32.to_ne_bytes());
        attr(&mut b, FRA_PRIORITY, &priority.to_ne_bytes());
        attr(&mut b, FRA_TABLE, &table.to_ne_bytes());
        if let Some(len) = suppress {
            attr(&mut b, FRA_SUPPRESS_PREFIXLEN, &len.to_ne_bytes());
        }
        attr(&mut b, FRA_PROTOCOL, &[SHARED]);
        b
    };
    [
        body(first, u32::from(RT_TABLE_MAIN), Some(u32::from(len))),
        body(first + 1, preferred_table(len), None),
        body(first + 2, plain_table(len), None),
    ]
}

/// Returns whether `table` holds the routes scoped to interface `index`.
fn is_scoped(table: u32, index: u32) -> bool {
    table & 0xffff_0000 == SCOPED_TABLES && table & 0xffff == index
}

/// Returns the body of the rule that sends the packets of the sockets
/// bound to the interface `name` to its scoped table `table`, marked as
/// shared: two programs may scope routes to one interface.
fn scope_rule_body(ipv6: bool, name: &str, table: u32) -> Vec<u8> {
    let family = if ipv6 { AF_INET6 } else { AF_INET };
    let mut b = vec![family, 0, 0, 0, 0, 0, 0, FR_ACT_TO_TBL];
    b.extend_from_slice(&0u32.to_ne_bytes());
    attr(&mut b, FRA_PRIORITY, &SCOPED_PRIORITY.to_ne_bytes());
    attr(&mut b, FRA_TABLE, &table.to_ne_bytes());
    let mut n = name.as_bytes().to_vec();
    n.push(0);
    attr(&mut b, FRA_OIFNAME, &n);
    attr(&mut b, FRA_PROTOCOL, &[SHARED]);
    b
}

/// Returns whether `body` is a dumped rule of the crate's shared ones
/// whose tables hold no route of its version, by `used`, each version
/// and table that holds one: such a rule serves no route.
fn unused_rule(body: &[u8], used: &BTreeSet<(bool, u32)>) -> bool {
    let attrs = attributes(body, 12);
    if body.len() < 12
        || (body[0] != AF_INET && body[0] != AF_INET6)
        || find(&attrs, FRA_PROTOCOL) != Some(&[SHARED][..])
    {
        return false;
    }
    let ipv6 = body[0] == AF_INET6;
    let (Some(priority), Some(table)) = (
        find(&attrs, FRA_PRIORITY).and_then(|v| u32_at(v, 0)),
        find(&attrs, FRA_TABLE).and_then(|v| u32_at(v, 0)),
    ) else {
        return false;
    };
    if priority == SCOPED_PRIORITY && table & 0xffff_0000 == SCOPED_TABLES {
        return !used.contains(&(ipv6, table));
    }
    // The three rules of one length of prefix go together.
    let Some(len) = priority
        .checked_sub(PREFERRED_PRIORITY)
        .map(|at| at / 3)
        .and_then(|at| 128u32.checked_sub(at))
        .and_then(|len| u8::try_from(len).ok())
    else {
        return false;
    };
    let own = table == u32::from(RT_TABLE_MAIN)
        || table == preferred_table(len)
        || table == plain_table(len);
    own && !used.contains(&(ipv6, preferred_table(len)))
        && !used.contains(&(ipv6, plain_table(len)))
}

/// One process's turn to change the routes and the shared rules.
#[cfg(target_os = "linux")]
pub(crate) type Turn = crate::sys::ledger::Turn;
#[cfg(not(target_os = "linux"))]
pub(crate) struct Turn;

/// Waits at most [`TURN`] for the turn to change the routes and the rules
/// they share, so that no process removes a rule between another's adding
/// a route and its rules.
///
/// # Errors
///
/// Fails where the turn cannot be had, as [`crate::sys::ledger::turn`]
/// says: the change is then not made.
#[cfg_attr(
    not(target_os = "linux"),
    expect(clippy::unnecessary_wraps, reason = "the same signature as Linux")
)]
fn turn() -> io::Result<Turn> {
    #[cfg(target_os = "linux")]
    return crate::sys::ledger::turn(".routes", TURN);
    #[cfg(not(target_os = "linux"))]
    Ok(Turn)
}

/// Waits at most [`TURN`] for the turn to turn `promote_secondaries` on
/// for an address's removal and put it back, so that no process removes an
/// address while another puts the setting back under it.
#[cfg_attr(
    not(target_os = "linux"),
    expect(clippy::unnecessary_wraps, reason = "the same signature as Linux")
)]
pub(crate) fn promotion_turn() -> io::Result<Turn> {
    #[cfg(target_os = "linux")]
    return crate::sys::ledger::turn(".addresses", TURN);
    #[cfg(not(target_os = "linux"))]
    Ok(Turn)
}

/// The kernel's `promote_secondaries` for one interface, turned on while
/// the first IPv4 address of a network is removed, and put back: what it
/// held is recorded beside the ledgers first, so that a process killed
/// between the two leaves what the next removal, or the next run with a
/// tag, puts back. The caller holds [`promotion_turn`].
pub(crate) mod promotion {
    use std::io;

    /// The record of a setting turned on: the interface's index and name,
    /// and what the setting held.
    #[cfg(target_os = "linux")]
    fn record() -> io::Result<std::path::PathBuf> {
        Ok(crate::sys::ledger::records()?.join("promote"))
    }

    /// Returns the path of the setting of interface `name`.
    #[cfg(target_os = "linux")]
    fn setting(name: &str) -> String {
        format!("/proc/sys/net/ipv4/conf/{name}/promote_secondaries")
    }

    /// Reads the record's text, as untrusted input: the interface's index
    /// and name, and what its setting held, or `None` where it cannot be
    /// read.
    pub(crate) fn parse(text: &str) -> Option<(u32, &str, &str)> {
        let mut words = text.split_whitespace();
        let (index, name, before) = (words.next()?, words.next()?, words.next()?);
        let index_ok = (1..=10).contains(&index.len()) && index.bytes().all(|b| b.is_ascii_digit());
        let name_ok =
            (1..=15).contains(&name.len()) && name != "." && name != ".." && !name.contains('/');
        let before_ok =
            (1..=3).contains(&before.len()) && before.bytes().all(|b| b.is_ascii_digit());
        if !(index_ok && name_ok && before_ok && words.next().is_none()) {
            return None;
        }
        Some((index.parse().ok()?, name, before))
    }

    /// Puts back what a process killed while it removed an address left
    /// turned on, where the interface is still the one it changed, by its
    /// index and name, and the setting still holds what it wrote. Where the
    /// system does not say which interfaces it has, the record stays, for
    /// the next removal or run. One that may be of a namespace that ended,
    /// as [`super::super::netns::owns_records`] tells, only goes.
    #[cfg(target_os = "linux")]
    pub(crate) fn recover() -> io::Result<()> {
        use std::io::Read;
        let path = record()?;
        let Some(file) = crate::sys::ledger::open(&path)? else {
            return Ok(());
        };
        let mut text = String::new();
        file.take(256).read_to_string(&mut text)?;
        if let Some((index, name, before)) = parse(&text)
            && super::super::netns::owns_records()?
        {
            let names = super::Netlink::open()?.names()?;
            // Another interface given the name since has a setting of its
            // own, which is another's.
            if names.get(&index).is_some_and(|n| n == name) {
                put_back(name, before)?;
            }
        }
        crate::sys::ledger::remove_file(&path)
    }

    #[cfg(not(target_os = "linux"))]
    #[expect(clippy::unnecessary_wraps, reason = "the same signature as Linux")]
    pub(crate) fn recover() -> io::Result<()> {
        Ok(())
    }

    /// Puts the setting of interface `name` back as `before`, where it
    /// holds the 1 the crate wrote: a value written since is another's.
    #[cfg(target_os = "linux")]
    fn put_back(name: &str, before: &str) -> io::Result<()> {
        match super::super::read_small(&setting(name)) {
            Ok(now) if now.trim() == "1" => super::super::write_setting(&setting(name), before),
            // An interface that has gone took its setting with it.
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Runs `remove`, the removal of an address of interface `name`, with
    /// the interface's `promote_secondaries` on, and puts it back.
    ///
    /// The setting may be one the process cannot write, as in a container
    /// whose `/proc/sys` is read-only. Where the address is the only one of
    /// its network, `alone`, it goes without: no other is there to go with
    /// it.
    #[cfg(target_os = "linux")]
    pub(crate) fn during(
        index: u32,
        name: &str,
        alone: bool,
        remove: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let on = |path: &str| super::super::read_small(path).is_ok_and(|v| v.trim() != "0");
        if on(&setting("all")) || on(&setting(name)) {
            return remove();
        }
        let held = super::super::read_small(&setting(name))?;
        let before = held.trim();
        let line = format!("{index} {name} {before}\n");
        if parse(&line).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} holds what cannot be put back", setting(name)),
            ));
        }
        let record = record()?;
        crate::sys::ledger::replace(&record, line.as_bytes())?;
        if let Err(e) = super::super::write_setting(&setting(name), "1") {
            let _ = put_back(name, before);
            crate::sys::ledger::remove_file(&record)?;
            return if alone && super::super::unwritable(&e) {
                remove()
            } else {
                Err(e)
            };
        }
        let removed = remove();
        let back = put_back(name, before).and_then(|()| crate::sys::ledger::remove_file(&record));
        removed.and(back)
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn during(
        _index: u32,
        _name: &str,
        _alone: bool,
        remove: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        remove()
    }
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    let b = buf.get(at..at.checked_add(4)?)?;
    Some(u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
}

/// Reads a `u16` at `at` in `buf`, where it is there.
fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    let b = buf.get(at..at.checked_add(2)?)?;
    Some(u16::from_ne_bytes([b[0], b[1]]))
}

/// Reads the kernel's answer to message `seq`: `Ok` for an acknowledgement,
/// the error it names otherwise, and `None` where `buf` holds neither.
fn answer(buf: &[u8], seq: u32) -> Option<io::Result<()>> {
    let mut at = 0;
    while at + 16 <= buf.len() {
        let len = usize::try_from(u32_at(buf, at)?).ok()?;
        let kind = u16_at(buf, at + 4)?;
        let got = u32_at(buf, at + 8)?;
        if len < 16 || at + len > buf.len() {
            return None;
        }
        if kind == NLMSG_ERROR && got == seq && len >= 20 {
            let code = i32::from_ne_bytes(buf[at + 16..at + 20].try_into().ok()?);
            return Some(if code == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(code.saturating_neg()))
            });
        }
        at += (len + 3) & !3;
    }
    None
}

/// Messages of a dump, each its kind and body.
type Dumped = Vec<(u16, Vec<u8>)>;

/// Splits what a dump returned into messages, each its kind and body,
/// and says whether the dump is done. A message flagged as interrupted,
/// or one that says the kernel lost part of the answer, fails with
/// [`io::ErrorKind::Interrupted`], and the end of a dump that carries an
/// error fails with it. A datagram whose messages do not fill it whole,
/// an error message without its whole code, and an end that carries part
/// of a code fail with [`io::ErrorKind::InvalidData`]: what they held
/// cannot be told, so no dump is taken as whole from them.
fn messages(buf: &[u8], seq: u32) -> io::Result<(Dumped, bool)> {
    let malformed = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the kernel's answer has a message that cannot be read",
        )
    };
    let mut out = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        let (Some(len), Some(kind), Some(flags), Some(got)) = (
            u32_at(buf, at),
            u16_at(buf, at + 4),
            u16_at(buf, at + 6),
            u32_at(buf, at + 8),
        ) else {
            return Err(malformed());
        };
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        if len < 16 || len > buf.len() - at {
            return Err(malformed());
        }
        if got == seq {
            if flags & NLM_F_DUMP_INTR != 0 || kind == NLMSG_OVERRUN {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "the kernel's tables changed during the dump",
                ));
            }
            // The end of a dump carries a code of four bytes, which a
            // kernel of long ago left out; an error always carries one.
            let code = match (kind, len) {
                (NLMSG_DONE, 16) => 0,
                (NLMSG_DONE | NLMSG_ERROR, 20..) => buf
                    .get(at + 16..at + 20)
                    .map(|c| i32::from_ne_bytes([c[0], c[1], c[2], c[3]]))
                    .ok_or_else(malformed)?,
                (NLMSG_DONE | NLMSG_ERROR, _) => return Err(malformed()),
                _ => 0,
            };
            match kind {
                NLMSG_DONE => {
                    if code != 0 {
                        return Err(io::Error::from_raw_os_error(code.saturating_neg()));
                    }
                    return Ok((out, true));
                }
                NLMSG_ERROR => {
                    if code != 0 {
                        return Err(io::Error::from_raw_os_error(code.saturating_neg()));
                    }
                }
                _ => out.push((kind, buf[at + 16..at + len].to_vec())),
            }
        }
        at = at.saturating_add((len + 3) & !3);
    }
    Ok((out, false))
}

/// Returns whether the settings in `body`, a `struct netconfmsg` and its
/// attributes, say that they are of interface `index` and that it forwards.
#[cfg(target_os = "android")]
fn forwards(body: &[u8], index: u32) -> Option<bool> {
    let all = attributes(body, 4);
    let number = |kind: u16| {
        let (_, d) = all.iter().find(|(k, _)| *k == kind)?;
        Some(u32::from_ne_bytes((*d).try_into().ok()?))
    };
    (number(NETCONFA_IFINDEX)? == index).then_some(number(NETCONFA_FORWARDING)? != 0)
}

/// Returns the attributes of a message's body after its fixed part of
/// `skip` bytes, each its kind and its data.
fn attributes(body: &[u8], skip: usize) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut at = skip;
    while at + 4 <= body.len() {
        let len = usize::from(u16::from_ne_bytes([body[at], body[at + 1]]));
        // The kind's top bits are flags.
        let kind = u16::from_ne_bytes([body[at + 2], body[at + 3]]) & 0x3fff;
        if len < 4 || at + len > body.len() {
            break;
        }
        out.push((kind, &body[at + 4..at + len]));
        at += (len + 3) & !3;
    }
    out
}

/// Returns the data of the first attribute of `kind`.
fn find<'a>(attrs: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    attrs.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v)
}

/// Reads an address of 4 or 16 bytes.
fn address(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
        16 => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
        _ => None,
    }
}

/// A route of a dump: the parts the crate reads.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Dumped1 {
    prefix: Prefix,
    table: u32,
    protocol: u8,
    unicast: bool,
    metric: u32,
    /// The route's own MTU, where it has one.
    mtu: Option<u32>,
    /// Each next hop: its interface's index, its gateway, and whether the
    /// gateway is taken as on the link. A route of one hop has one.
    hops: Vec<Hop>,
    /// The next hop object whose next hops the route takes, where the
    /// kernel names the object alone, as it does with the setting
    /// `net.ipv4.nexthop_compat_mode` off. The route has no `hops` until
    /// [`through_objects`] gives it the object's.
    object: Option<u32>,
}

/// A next hop: its interface's index, its gateway, and whether the gateway
/// is taken as on the link.
type Hop = (u32, Option<IpAddr>, bool);

/// A next hop object.
#[derive(Clone, Debug, PartialEq, Eq)]
enum NextHop {
    /// One next hop.
    One(Hop),
    /// The numbers of a group's members.
    Group(Vec<u32>),
    /// One that drops what it is given.
    Blackhole,
}

/// Reads the body of one `RTM_NEWNEXTHOP` of a dump: the object's number
/// and the object.
fn next_hop(b: &[u8]) -> Option<(u32, NextHop)> {
    if b.len() < 8 {
        return None;
    }
    let attrs = attributes(b, 8);
    let id = find(&attrs, NHA_ID).and_then(|v| u32_at(v, 0))?;
    if let Some(members) = find(&attrs, NHA_GROUP) {
        // `struct nexthop_grp`: a member's number, then its weight.
        let members = members
            .as_chunks::<8>()
            .0
            .iter()
            .filter_map(|m| u32_at(m, 0));
        return Some((id, NextHop::Group(members.collect())));
    }
    if find(&attrs, NHA_BLACKHOLE).is_some() {
        return Some((id, NextHop::Blackhole));
    }
    let index = find(&attrs, NHA_OIF).and_then(|v| u32_at(v, 0))?;
    let onlink = u32_at(b, 4).is_some_and(|f| f & RTNH_F_ONLINK != 0);
    let gateway = find(&attrs, NHA_GATEWAY).and_then(address);
    Some((id, NextHop::One((index, gateway, onlink))))
}

/// Gives each of `routes` that goes through a next hop object the next hops
/// of its object among `objects`. A route through one that drops what it is
/// given is no unicast route.
///
/// # Errors
///
/// Fails with [`io::ErrorKind::Interrupted`] where an object is not among
/// them, as when it went between the two dumps, and where the routes would
/// have more than [`MAX_OBJECT_HOPS`] next hops.
fn through_objects(routes: &mut [Dumped1], objects: &BTreeMap<u32, NextHop>) -> io::Result<()> {
    let missing = |id: u32| {
        io::Error::new(
            io::ErrorKind::Interrupted,
            format!("the kernel shows no next hop object {id}, which a route names"),
        )
    };
    let mut total = 0usize;
    for r in routes {
        let Some(id) = r.object else { continue };
        let mut hops = Vec::new();
        match objects.get(&id).ok_or_else(|| missing(id))? {
            NextHop::One(hop) => hops.push(*hop),
            NextHop::Blackhole => {}
            NextHop::Group(members) => {
                total = total.saturating_add(members.len());
                if total > MAX_OBJECT_HOPS {
                    return Err(io::Error::other(format!(
                        "the routes through next hop objects have more than {MAX_OBJECT_HOPS} next hops"
                    )));
                }
                for m in members {
                    // A group holds no group, and one that drops what it is
                    // given is alone in its own.
                    if let NextHop::One(hop) = objects.get(m).ok_or_else(|| missing(*m))? {
                        hops.push(*hop);
                    }
                }
            }
        }
        r.unicast &= !hops.is_empty();
        r.hops = hops;
    }
    Ok(())
}

impl Dumped1 {
    /// Returns the route of the next hop through interface `index`, with
    /// every part the kernel holds: one in the interface's scoped table is
    /// a scoped route. A route a description places by itself, one of the
    /// main table preferred or without a preference, which the crate keeps
    /// in tables of its own, or one in reserve in the main table, comes
    /// with no table, as it was described, so that it is the same route
    /// and its removal finds it where it is.
    fn held(&self, index: u32, gateway: Option<IpAddr>, onlink: bool) -> Route {
        let reserve = (RESERVE_FIRST..=RESERVE_METRIC).contains(&self.metric);
        let route = if is_scoped(self.table, index) {
            Route::held(self.prefix, gateway, Some(self.metric), None, onlink)
                .held_mtu(self.mtu)
                .with_scope()
        } else if is_plain(self.table) {
            // A route without a preference of the main table, which the
            // rules take after the preferred ones.
            Route::held(self.prefix, gateway, Some(0), None, onlink).held_mtu(self.mtu)
        } else if is_preferred(self.table) {
            // A preferred route of the main table, which the rules take
            // first: the lowest metric there is.
            Route::held(self.prefix, gateway, Some(0), None, onlink)
                .held_mtu(self.mtu)
                .held_preference(Some(Preference::Preferred))
        } else if reserve && self.table == u32::from(RT_TABLE_MAIN) {
            Route::held(self.prefix, gateway, Some(self.metric), None, onlink).held_mtu(self.mtu)
        } else {
            Route::held(
                self.prefix,
                gateway,
                Some(self.metric),
                Some(self.table),
                onlink,
            )
            .held_mtu(self.mtu)
        };
        // The metric tells the preference where no rule does. A route of
        // the table of those without a preference, or at their metrics in
        // another, has none, whatever the crate recorded of a route beside
        // it that differs in its preference alone.
        let by_rules = is_preferred(self.table) || is_plain(self.table);
        if (RESERVE_FIRST..=RESERVE_METRIC).contains(&self.metric) {
            route.held_preference(Some(Preference::Reserve))
        } else if (PREFERRED_METRIC..=PREFERRED_LAST).contains(&self.metric) && !by_rules {
            route.held_preference(Some(Preference::Preferred))
        } else if is_plain(self.table)
            || ((PLAIN_METRIC..=PLAIN_LAST).contains(&self.metric) && !by_rules)
        {
            route.told_plain()
        } else {
            route
        }
    }
}

/// Returns the gateway in the attributes of a route or of one of its next
/// hops: its own, or the address of one of another family.
fn gateway(attrs: &[(u16, &[u8])]) -> Option<IpAddr> {
    find(attrs, RTA_GATEWAY).and_then(address).or_else(|| {
        find(attrs, RTA_VIA)
            .and_then(|v| v.get(2..))
            .and_then(address)
    })
}

/// Reads the body of one `RTM_NEWROUTE` of a dump.
fn route(b: &[u8]) -> Option<Dumped1> {
    if b.len() < 12 {
        return None;
    }
    let attrs = attributes(b, 12);
    // A dump of every family holds routes of others, such as MPLS's,
    // which are no route of IP's.
    let width = match b[0] {
        AF_INET => 4,
        AF_INET6 => 16,
        _ => return None,
    };
    // A default route names no destination.
    let dst = find(&attrs, RTA_DST).map_or_else(|| vec![0; width], <[u8]>::to_vec);
    if dst.len() != width {
        return None;
    }
    let prefix = Prefix::new(address(&dst)?, b[1]).ok()?;
    let table = find(&attrs, RTA_TABLE)
        .and_then(|v| u32_at(v, 0))
        .unwrap_or(u32::from(b[4]));
    let metric = find(&attrs, RTA_PRIORITY)
        .and_then(|v| u32_at(v, 0))
        .unwrap_or(0);
    let mtu = find(&attrs, RTA_METRICS)
        .and_then(|m| find(&attributes(m, 0), RTAX_MTU).and_then(|v| u32_at(v, 0)))
        .filter(|m| *m > 0);
    let oif = find(&attrs, RTA_OIF)
        .and_then(|v| u32_at(v, 0))
        .unwrap_or(0);
    // The kernel names the object beside the next hops too, unless told not
    // to: only a route without them needs it.
    let object = find(&attrs, RTA_NH_ID)
        .and_then(|v| u32_at(v, 0))
        .filter(|id| *id != 0 && oif == 0 && find(&attrs, RTA_MULTIPATH).is_none());
    let mut hops = Vec::new();
    if let Some(mut rest) = find(&attrs, RTA_MULTIPATH) {
        // Each next hop: `struct rtnexthop`, its length, flags, hops and
        // interface's index, then its attributes, padded to four bytes.
        while rest.len() >= 8 {
            let len = usize::from(u16::from_ne_bytes([rest[0], rest[1]]));
            if len < 8 || len > rest.len() {
                break;
            }
            let index = u32_at(rest, 4).unwrap_or(0);
            let onlink = u32::from(rest[2]) & RTNH_F_ONLINK != 0;
            hops.push((index, gateway(&attributes(&rest[..len], 8)), onlink));
            rest = rest.get((len + 3) & !3..).unwrap_or_default();
        }
    } else if object.is_none() {
        let onlink = u32_at(b, 8).is_some_and(|f| f & RTNH_F_ONLINK != 0);
        hops.push((oif, gateway(&attrs), onlink));
    }
    Some(Dumped1 {
        prefix,
        table,
        protocol: b[5],
        unicast: b[7] == RTN_UNICAST,
        metric,
        mtu,
        hops,
        object,
    })
}

/// Reads the interfaces of a dump of links.
///
/// # Errors
///
/// Fails where the dump lists more than [`MAX_LINKS`] interfaces.
fn interfaces(dumped: Dumped) -> io::Result<Vec<crate::system::SystemInterface>> {
    use crate::system::{InterfaceKind, SystemInterface};
    let mut out = Vec::new();
    for (kind, b) in dumped {
        if kind != RTM_NEWLINK {
            continue;
        }
        // A listing cut short would tell the interfaces left out as
        // gone, and what the crate recorded of them would be dropped.
        if out.len() >= MAX_LINKS {
            return Err(io::Error::other(format!(
                "the system has more than {MAX_LINKS} interfaces"
            )));
        }
        let (Some(index), Some(flags), Some(link)) = (
            u32_at(&b, 4),
            u32_at(&b, 8),
            b.get(2..4).map(|t| u16::from_ne_bytes([t[0], t[1]])),
        ) else {
            continue;
        };
        let attrs = attributes(&b, 16);
        let Some(name) = find(&attrs, IFLA_IFNAME)
            .map(|v| v.split(|c| *c == 0).next().unwrap_or_default())
            .filter(|n| (1..=64).contains(&n.len()))
            .map(|n| String::from_utf8_lossy(n).into_owned())
        else {
            continue;
        };
        out.push(SystemInterface {
            name,
            index,
            mtu: find(&attrs, IFLA_MTU)
                .and_then(|v| u32_at(v, 0))
                .unwrap_or(0),
            up: flags & IFF_UP != 0,
            kind: if flags & IFF_LOOPBACK != 0 {
                InterfaceKind::Loopback
            } else if flags & IFF_POINTOPOINT != 0 || link == ARPHRD_NONE {
                InterfaceKind::PointToPoint
            } else if link == ARPHRD_ETHER {
                InterfaceKind::Ethernet
            } else {
                InterfaceKind::Other
            },
            mac: find(&attrs, IFLA_ADDRESS).and_then(|v| <[u8; 6]>::try_from(v).ok()),
        });
    }
    Ok(out)
}

/// What [`Netlink::link`] reads of an interface.
#[derive(Debug, Default)]
pub(crate) struct Link {
    pub(crate) up: bool,
    pub(crate) mtu: u32,
    pub(crate) mac: Option<[u8; 6]>,
}

impl Netlink {
    pub(crate) fn open() -> io::Result<Netlink> {
        Ok(Netlink {
            socket: super::netlink_socket(0)?,
            seq: 0,
        })
    }

    /// Reads one datagram of the kernel's, waiting until `end` at most. A
    /// signal that cuts the wait or the read short does not end it, since
    /// the kernel has made the change the answer is about; a datagram of
    /// another sender than the kernel, whose port is 0, is dropped.
    fn receive(&mut self, buf: &mut [u8], end: Instant) -> io::Result<usize> {
        let fd = self.socket.as_raw_fd();
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the kernel did not answer",
                ));
            }
            // Not readable: the time has passed, or a signal cut the wait
            // short. The next round tells which.
            if !crate::sys::wait::readable(fd, left)? {
                continue;
            }
            let mut from = super::SockaddrNl {
                family: 0,
                pad: 0,
                pid: u32::MAX,
                groups: 0,
            };
            let mut from_len = u32::try_from(size_of::<super::SockaddrNl>()).unwrap_or(12);
            // SAFETY: `recvfrom` writes at most `buf.len()` bytes into
            // `buf`, and at most `from_len` bytes of the sender's address
            // into `from`, a `struct sockaddr_nl` of that size; all three
            // are live and writable for the call.
            let n = unsafe {
                recvfrom(
                    fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    MSG_DONTWAIT | MSG_TRUNC,
                    (&raw mut from).cast(),
                    &raw mut from_len,
                )
            };
            let Ok(n) = usize::try_from(n) else {
                let e = io::Error::last_os_error();
                match e.kind() {
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => continue,
                    _ => return Err(e),
                }
            };
            let whole = usize::try_from(from_len).unwrap_or(0) >= size_of::<super::SockaddrNl>();
            if whole && from.family == AF_NETLINK && from.pid == 0 {
                // A datagram longer than the buffer lost its end: what it
                // held cannot be told.
                if n > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("the kernel sent a datagram longer than {} bytes", buf.len()),
                    ));
                }
                return Ok(n);
            }
        }
    }

    fn request(&mut self, kind: u16, flags: u16, body: &[u8]) -> io::Result<()> {
        self.seq = self.seq.wrapping_add(1);
        let m = message(kind, NLM_F_REQUEST | NLM_F_ACK | flags, self.seq, body);
        self.socket.write_all(&m)?;
        let end = Instant::now() + ANSWER;
        let mut buf = vec![0; READ];
        loop {
            let n = self.receive(&mut buf, end)?;
            if let Some(r) = answer(&buf[..n], self.seq) {
                return r;
            }
        }
    }

    /// Asks the kernel for every object of a kind, and returns each
    /// message of its answer, its kind and its body. A dump the kernel's
    /// tables changed under is asked for again, up to [`DUMP_TRIES`]
    /// times.
    ///
    /// # Errors
    ///
    /// Fails where the kernel fails the dump, every try was interrupted,
    /// it gives more than [`MAX_DUMP`] bytes, or it takes longer than
    /// [`DUMP`].
    fn dump(&mut self, kind: u16, body: &[u8]) -> io::Result<Dumped> {
        let mut tries = 0;
        loop {
            match self.dump_once(kind, body) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted && tries + 1 < DUMP_TRIES => {
                    tries += 1;
                }
                other => return other,
            }
        }
    }

    fn dump_once(&mut self, kind: u16, body: &[u8]) -> io::Result<Dumped> {
        self.seq = self.seq.wrapping_add(1);
        let m = message(kind, NLM_F_REQUEST | NLM_F_DUMP, self.seq, body);
        self.socket.write_all(&m)?;
        let mut out = Vec::new();
        let mut bytes = 0usize;
        let end = Instant::now() + DUMP;
        let mut buf = vec![0; READ];
        loop {
            let n = match self.receive(&mut buf, end) {
                Ok(n) => n,
                Err(e) => {
                    // What the kernel has still to say of this dump is
                    // read away, so that the next answer is not taken for
                    // part of it.
                    self.drain();
                    return Err(e);
                }
            };
            let result = messages(&buf[..n], self.seq);
            let (got, done) = match result {
                Ok(r) => r,
                Err(e) => {
                    // The rest of an interrupted dump is still to come;
                    // read it away so that the next request's answer is
                    // not taken for part of it.
                    self.drain();
                    return Err(e);
                }
            };
            // Every byte counts, those of messages left out included.
            bytes = bytes.saturating_add(n);
            if bytes > MAX_DUMP {
                self.drain();
                return Err(io::Error::other(format!(
                    "the kernel's tables are larger than {MAX_DUMP} bytes"
                )));
            }
            out.extend(got);
            if done {
                return Ok(out);
            }
        }
    }

    /// Reads and drops what the kernel has still to say, for a short while.
    fn drain(&mut self) {
        let mut buf = vec![0; READ];
        for _ in 0..MAX_DUMP / READ {
            match crate::sys::wait::readable(self.socket.as_raw_fd(), Duration::from_millis(50)) {
                Ok(true) => match self.socket.read(&mut buf) {
                    Err(e) if e.kind() != io::ErrorKind::Interrupted => return,
                    _ => {}
                },
                _ => return,
            }
        }
    }

    /// Returns whether interface `index`, or with `None` the system, forwards
    /// IPv4 and IPv6. An app may not read the files of `/proc/sys` that say
    /// so, and may ask the kernel.
    ///
    /// # Errors
    ///
    /// Fails where the kernel refuses the question, or knows no such
    /// interface. A version the system does not have is not forwarded.
    #[cfg(target_os = "android")]
    pub(crate) fn forwarding(&mut self, index: Option<u32>) -> io::Result<(bool, bool)> {
        let wanted = index.unwrap_or(NETCONF_ALL);
        let mut on = |family: u8| -> io::Result<Option<bool>> {
            let rows = match self.dump(RTM_GETNETCONF, &[family, 0, 0, 0]) {
                Err(e) if e.raw_os_error() == Some(EOPNOTSUPP) => return Ok(None),
                rows => rows?,
            };
            Ok(rows
                .iter()
                .filter(|(_, b)| b.first() == Some(&family))
                .find_map(|(_, b)| forwards(b, wanted)))
        };
        match (on(AF_INET)?, on(AF_INET6)?) {
            (None, None) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the kernel does not say whether it forwards",
            )),
            (v4, v6) => Ok((v4.unwrap_or(false), v6.unwrap_or(false))),
        }
    }

    pub(crate) fn set_mtu(&mut self, index: u32, mtu: u32) -> io::Result<()> {
        let mut b = link_body(index, 0, 0);
        attr(&mut b, IFLA_MTU, &mtu.to_ne_bytes());
        self.request(RTM_NEWLINK, 0, &b)
    }

    pub(crate) fn set_mac(&mut self, index: u32, mac: [u8; 6]) -> io::Result<()> {
        let mut b = link_body(index, 0, 0);
        attr(&mut b, IFLA_ADDRESS, &mac);
        self.request(RTM_NEWLINK, 0, &b)
    }

    /// Removes the interface `index`. One already gone is no failure.
    #[cfg(target_os = "linux")]
    pub(crate) fn remove_link(&mut self, index: u32) -> io::Result<()> {
        match self.request(RTM_DELLINK, 0, &link_body(index, 0, 0)) {
            Err(e) if e.raw_os_error() == Some(ENODEV) => Ok(()),
            other => other,
        }
    }

    pub(crate) fn set_up(&mut self, index: u32, up: bool) -> io::Result<()> {
        let flags = if up { IFF_UP } else { 0 };
        self.request(RTM_NEWLINK, 0, &link_body(index, flags, IFF_UP))
    }

    /// Adds an address, and returns whether this call added it: one the
    /// interface holds already is no failure, and is not the caller's to
    /// take back.
    pub(crate) fn add_address(&mut self, index: u32, address: Prefix) -> io::Result<bool> {
        self.add_address_marked(index, address, None)
    }

    /// Adds an address as [`Netlink::add_address`] does, without the route
    /// to its network, which the crate adds itself.
    pub(crate) fn add_bare_address(&mut self, index: u32, address: Prefix) -> io::Result<bool> {
        self.new_address(&address_body_as(index, address, true))
    }

    /// Adds an address as [`Netlink::add_address`] does, marked with the
    /// protocol number `mark` where one is given, which a later run reads
    /// back to tell the address as the one its tag added. A kernel that
    /// keeps no mark ignores it, which a read of the mark tells.
    pub(crate) fn add_address_marked(
        &mut self,
        index: u32,
        address: Prefix,
        mark: Option<u8>,
    ) -> io::Result<bool> {
        let mut b = address_body(index, address);
        if let Some(mark) = mark {
            attr(&mut b, IFA_PROTO, &[mark]);
        }
        self.new_address(&b)
    }

    fn new_address(&mut self, body: &[u8]) -> io::Result<bool> {
        match self.request(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, body) {
            Ok(()) => Ok(true),
            Err(e) if e.raw_os_error() == Some(EEXIST) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Removes an address, and no other. One already gone is no failure.
    ///
    /// Linux removes with the first IPv4 address of a network on an
    /// interface the others of that network, unless `promote_secondaries`
    /// is on for it, when the next takes its place. So where the address
    /// is the first of its network, the setting is turned on for the
    /// interface while it is removed, whether or not others follow it now,
    /// since one may come between, and put back. The processes take turns
    /// at it, so that none removes an address under another's setting put
    /// back, and the setting as it was is recorded before it is changed,
    /// so that the next removal, or the next run with a tag, puts back
    /// what a process killed part way left. Where the setting cannot be
    /// written, an address with no other of its network goes without it.
    pub(crate) fn remove_address(&mut self, index: u32, address: Prefix) -> io::Result<()> {
        let body = address_body(index, address);
        let delete = |n: &mut Netlink| match n.request(RTM_DELADDR, 0, &body) {
            Err(e) if e.raw_os_error() == Some(EADDRNOTAVAIL) => Ok(()),
            other => other,
        };
        if address.address().is_ipv6() {
            return delete(self);
        }
        let _turn = promotion_turn()?;
        promotion::recover()?;
        let rows = self.dump(RTM_GETADDR, &[0; 8])?;
        if !is_first(&rows, index, address) {
            return delete(self);
        }
        let name = self
            .names()?
            .remove(&index)
            .ok_or_else(|| io::Error::from_raw_os_error(ENODEV))?;
        let alone = is_alone(&rows, index, address);
        promotion::during(index, &name, alone, || delete(self))
    }

    /// Returns the protocol number that marks the address `address` of
    /// interface `index`, where the system holds it with one.
    pub(crate) fn address_mark(&mut self, index: u32, address: Prefix) -> io::Result<Option<u8>> {
        let rows = self.dump(RTM_GETADDR, &[0; 8])?;
        Ok(mark_of(&rows, index, address))
    }

    /// Returns the route as the kernel holds it: one scoped to interface
    /// `index` in the interface's scoped table, and a preferred one of the
    /// main table in the preferred table of its prefix's length.
    ///
    /// # Errors
    ///
    /// Fails with [`io::ErrorKind::InvalidInput`] for a route that names one
    /// of the tables the crate numbers for itself, which its rules bring
    /// into use.
    fn placed(route: &Route, index: u32) -> io::Result<Route> {
        if route.table().is_some_and(crates_table) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the tables {:#x} to {:#x} are the crate's own, for the routes it orders by its rules",
                    CRATES_TABLES.start(),
                    CRATES_TABLES.end()
                ),
            ));
        }
        if route.is_scoped() {
            Ok(route.with_table(scoped_table(index)?))
        } else if Netlink::by_rules(route) {
            let len = route.destination().prefix_len();
            Ok(route.with_table(match route.preference() {
                Some(Preference::Preferred) => preferred_table(len),
                _ => plain_table(len),
            }))
        } else {
            Ok(*route)
        }
    }

    /// Returns whether `route` is ordered by the rules of its prefix's
    /// length: a route of the main table, preferred or without a
    /// preference.
    fn by_rules(route: &Route) -> bool {
        route.preference() != Some(Preference::Reserve)
            && route.table().is_none()
            && !route.is_scoped()
    }

    /// Adds the rules a route needs to be taken as described: for a
    /// scoped one, the rule that sends sockets bound to interface `index`
    /// to its scoped table; for one of the main table, the rules of the
    /// routes as long as it. Those there already are no failure.
    fn add_rules(&mut self, index: u32, route: &Route) -> io::Result<()> {
        let dst = route.destination();
        let ipv6 = dst.address().is_ipv6();
        let bodies = if route.is_scoped() {
            let name = self
                .names()?
                .remove(&index)
                .ok_or_else(|| io::Error::from_raw_os_error(ENODEV))?;
            vec![scope_rule_body(ipv6, &name, scoped_table(index)?)]
        } else if Netlink::by_rules(route) {
            preferred_rule_bodies(ipv6, dst.prefix_len()).to_vec()
        } else {
            Vec::new()
        };
        self.request_rules(&bodies)
    }

    /// Adds the rules `bodies`. Those there already are no failure.
    fn request_rules(&mut self, bodies: &[Vec<u8>]) -> io::Result<()> {
        for body in bodies {
            match self.request(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, body) {
                Err(e) if e.raw_os_error() == Some(EEXIST) => {}
                other => other?,
            }
        }
        Ok(())
    }

    /// Adds again the rules that the routes this process added need and that
    /// another program removed. Where none is missing it only reads, so that
    /// it works in a process that gave up its rights.
    #[cfg(target_os = "linux")]
    pub(crate) fn restore_rules(&mut self) -> io::Result<()> {
        if self.missing_rules()?.is_empty() {
            return Ok(());
        }
        // Another process may have been between a route and its rules: the
        // answer that counts is the one read in turn.
        let _turn = turn()?;
        let missing = self.missing_rules()?;
        self.request_rules(&missing)
    }

    /// Returns the rules that the system lacks of those that the routes this
    /// process added, and the system holds, need.
    #[cfg(target_os = "linux")]
    fn missing_rules(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let made: Vec<Made> = made(|all| {
            all.iter()
                .filter(|m| crates_table(m.0.1))
                .copied()
                .collect()
        });
        if made.is_empty() {
            return Ok(Vec::new());
        }
        // The system's routes in the crate's tables, by what an added one is
        // looked up with.
        let mut held: BTreeMap<(u32, Prefix), Vec<Dumped1>> = BTreeMap::new();
        for r in self.routes()? {
            if crates_table(r.table) {
                held.entry((r.table, r.prefix)).or_default().push(r);
            }
        }
        // One route of each version, interface and table is enough.
        let needed: BTreeSet<(bool, u32, u32, u8)> = made
            .iter()
            .filter(|m| {
                held.get(&(m.0.1, m.0.2))
                    .is_some_and(|rows| rows.iter().any(|r| is_made(r, m)))
            })
            .map(|m| (m.0.2.address().is_ipv6(), m.0.0, m.0.1, m.0.2.prefix_len()))
            .collect();
        if needed.is_empty() {
            return Ok(Vec::new());
        }
        // Whether `table` holds a route this process did not add. Each
        // process puts back the rules of its own routes' tables: a rule for
        // another's would bring into use what may be no route of the
        // crate's.
        let others = |ipv6: bool, table: u32| {
            held.iter()
                .filter(|((t, p), _)| *t == table && p.address().is_ipv6() == ipv6)
                .flat_map(|(_, rows)| rows.iter())
                .any(|r| !made.iter().any(|m| is_made(r, m)))
        };
        let names = self.names()?;
        let mut bodies: Vec<Vec<u8>> = Vec::new();
        for (ipv6, index, table, len) in needed {
            let rules: Vec<Vec<u8>> = if is_scoped(table, index) {
                // An interface gone meanwhile took its routes with it.
                names
                    .get(&index)
                    .map(|name| scope_rule_body(ipv6, name, table))
                    .into_iter()
                    .collect()
            } else {
                let [first, preferred, plain] = preferred_rule_bodies(ipv6, len);
                let beside = |t: u32| t == table || !others(ipv6, t);
                let mut rules = vec![first];
                rules.extend(beside(preferred_table(len)).then_some(preferred));
                rules.extend(beside(plain_table(len)).then_some(plain));
                rules
            };
            for b in rules {
                if !bodies.contains(&b) {
                    bodies.push(b);
                }
            }
        }
        let rules = self.dump(RTM_GETRULE, &[0; 12])?;
        bodies.retain(|b| {
            !rules
                .iter()
                .any(|(kind, held)| *kind == RTM_NEWRULE && holds_rule(held, b))
        });
        Ok(bodies)
    }

    /// Removes the shared rules whose tables hold no route of their
    /// version: the rule of a scoped table, and the rules of the routes
    /// of one length. The caller holds the turn, so no other process is
    /// between adding a route and its rules.
    fn remove_unused_rules(&mut self) -> io::Result<()> {
        let used: BTreeSet<(bool, u32)> = self
            .routes()?
            .iter()
            .map(|r| (r.prefix.address().is_ipv6(), r.table))
            .collect();
        let unused: Vec<Vec<u8>> = self
            .dump(RTM_GETRULE, &[0; 12])?
            .into_iter()
            .filter(|(kind, b)| *kind == RTM_NEWRULE && unused_rule(b, &used))
            .map(|(_, b)| b)
            .collect();
        for body in unused {
            // The rule's own message names it exactly.
            match self.request(RTM_DELRULE, 0, &body) {
                Err(e) if e.raw_os_error() == Some(ENOENT) => {}
                other => other?,
            }
        }
        Ok(())
    }

    /// Returns the metric that `placed`, a route through interface
    /// `index` as the kernel holds it, takes, and whether the system is
    /// known to hold the route with it.
    fn metric_of(
        &mut self,
        index: u32,
        placed: &Route,
        protocol: u8,
    ) -> io::Result<(Option<u32>, bool)> {
        if placed.destination().address().is_ipv6() {
            let (metric, there) = metric_among(&self.routes()?, placed, index, protocol);
            Ok((Some(metric), there))
        } else {
            Ok((fixed_metric(placed), true))
        }
    }

    /// Adds the rules of `route`, whose message `body` the kernel took;
    /// where they fail, takes the route back if `added` says this call
    /// added it, since without its rules it is not taken as described.
    fn finish(&mut self, index: u32, route: &Route, body: &[u8], added: bool) -> io::Result<()> {
        let Err(e) = self.add_rules(index, route) else {
            return Ok(());
        };
        if added {
            let _ = self.request(RTM_DELROUTE, 0, body);
        }
        let _ = self.remove_unused_rules();
        Err(e)
    }

    /// Fails where the tables the rules of `route` through interface
    /// `index` look in hold another program's routes, which adding those
    /// rules would bring into use: the tables of the routes as long as a
    /// route of the main table, or the scoped table of the interface.
    fn check_tables(&mut self, index: u32, route: &Route) -> io::Result<()> {
        let dst = route.destination();
        let tables = if route.is_scoped() {
            vec![scoped_table(index)?]
        } else if Netlink::by_rules(route) {
            vec![
                preferred_table(dst.prefix_len()),
                plain_table(dst.prefix_len()),
            ]
        } else {
            return Ok(());
        };
        let rules: Vec<Vec<u8>> = self
            .dump(RTM_GETRULE, &[0; 12])?
            .into_iter()
            .filter(|(kind, _)| *kind == RTM_NEWRULE)
            .map(|(_, b)| b)
            .collect();
        let routes = self.routes()?;
        let ipv6 = dst.address().is_ipv6();
        if foreign_in(&rules, &routes, ipv6, &tables)
            && !made(|all| in_use(all, &routes, index, ipv6, &tables))
        {
            let named: Vec<String> = tables.iter().map(|t| format!("{t:#x}")).collect();
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "the tables {}, which the crate's rules would bring into use, hold another program's routes",
                    named.join(" and ")
                ),
            ));
        }
        Ok(())
    }

    /// Adds a route through interface `index`. One the system holds
    /// already is no failure.
    pub(crate) fn add_route(&mut self, index: u32, route: &Route, protocol: u8) -> io::Result<()> {
        // An unsuccessful lock attempt sent nothing to the kernel.
        // Removing the route would wait on the same lock a second time.
        let _turn = turn().map_err(|e| io::Error::new(e.kind(), crate::error::TakenBack(e)))?;
        let placed = Netlink::placed(route, index)?;
        self.check_tables(index, route)?;
        let (metric, _) = self.metric_of(index, &placed, protocol)?;
        let mut body = route_body(index, &placed, protocol, metric);
        self.name_source(&mut body, index, route)?;
        // Appended after a route of the same table and metric, such as
        // another program's IPv4 route to the same destination, which
        // stays first; the same route there already fails with `EEXIST`,
        // and is no failure.
        let added = match self.request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_APPEND, &body) {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(EEXIST) => false,
            Err(e) => return Err(e),
        };
        self.finish(index, route, &body, added)?;
        if added {
            remember(index, &placed, protocol, metric);
        }
        Ok(())
    }

    /// Names in `body`, that of a direct IPv4 route, the source address of
    /// its packets where the interface has one in just that network, as the
    /// kernel does for the route an address brings. Without it the kernel
    /// takes the interface's first address, of another network where it has
    /// several. For IPv6 the kernel chooses by the destination.
    fn name_source(&mut self, body: &mut Vec<u8>, index: u32, route: &Route) -> io::Result<()> {
        let net = route.destination().network();
        if route.gateway().is_some() || net.address().is_ipv6() || net.prefix_len() == 32 {
            return Ok(());
        }
        let source = source_in(&self.dump(RTM_GETADDR, &[0; 8])?, index, net);
        if let Some(source) = source {
            attr(body, RTA_PREFSRC, &source.octets());
        }
        Ok(())
    }

    /// Puts a route through interface `index` in place of every other
    /// route to its destination of its table and scope: the one of the same
    /// metric in one step, then the others, so the destination is never
    /// without a route.
    pub(crate) fn replace_route(
        &mut self,
        index: u32,
        route: &Route,
        protocol: u8,
    ) -> io::Result<()> {
        let _turn = turn()?;
        let placed = Netlink::placed(route, index)?;
        self.check_tables(index, route)?;
        let (metric, _) = self.metric_of(index, &placed, protocol)?;
        let mut body = route_body(index, &placed, protocol, metric);
        self.name_source(&mut body, index, route)?;
        self.request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, &body)?;
        remember(index, &placed, protocol, metric);
        self.finish(index, route, &body, false)?;
        let dst = route.destination();
        let placed_table = placed.table().unwrap_or(u32::from(RT_TABLE_MAIN));
        // The tables a route of the destination takes it in: its own, and
        // for one of the main table the preferred one too.
        let tables = if route.is_scoped() || route.table().is_some() {
            vec![placed_table]
        } else {
            vec![
                u32::from(RT_TABLE_MAIN),
                preferred_table(dst.prefix_len()),
                plain_table(dst.prefix_len()),
            ]
        };
        let others: Vec<Vec<u8>> = self
            .dump(RTM_GETROUTE, &[0; 12])?
            .into_iter()
            .filter(|(kind, b)| {
                *kind == RTM_NEWROUTE
                    && self::route(b).is_some_and(|r| {
                        // The route put in place, at its metric alone: one
                        // through the same hop at another metric, of another
                        // preference, is one it takes the place of.
                        r.unicast
                            && r.prefix == dst
                            && tables.contains(&r.table)
                            && !(r.table == placed_table
                                && r.metric == metric.unwrap_or(0)
                                && r.hops
                                    .iter()
                                    .any(|(i, g, _)| *i == index && *g == route.gateway()))
                    })
            })
            .map(|(_, b)| b)
            .collect();
        for b in others {
            match self.request(RTM_DELROUTE, 0, &b) {
                Err(e) if e.raw_os_error() == Some(ESRCH) => {}
                other => other?,
            }
        }
        made(|all| {
            all.retain(|(k, metric_of)| {
                !(k.2 == dst
                    && tables.contains(&k.1)
                    && (k.0, k.1, k.3, k.4, *metric_of)
                        != (
                            index,
                            placed_table,
                            route.gateway(),
                            protocol,
                            metric.unwrap_or(0),
                        ))
            });
        });
        // The rules of a route it took the place of, such as one without a
        // preference that a route in reserve replaced, go where their
        // tables hold no route now. The route is in place whatever this
        // does, and a rule left goes with the next change that collects
        // them.
        let _ = self.remove_unused_rules();
        Ok(())
    }

    /// Removes a route through interface `index`, and the shared rules
    /// that served it where their tables hold no other route. One already
    /// gone is no failure; one the system holds with another tag or MTU
    /// than those named is, as it stays.
    pub(crate) fn remove_route(
        &mut self,
        index: u32,
        route: &Route,
        protocol: u8,
    ) -> io::Result<()> {
        let _turn = turn()?;
        let placed = Netlink::placed(route, index)?;
        let routes = self.routes()?;
        let metrics = match made_metric(index, &placed, protocol) {
            // The metric this process gave the route.
            Some(metric) => vec![Some(metric).filter(|m| *m != 0)],
            None if placed.destination().address().is_ipv6() => {
                removal_metrics(&routes, &placed, index, protocol)
            }
            None => vec![fixed_metric(&placed)],
        };
        // A removal that names no metric takes the first route of its
        // table that matches it, whatever its metric: it is made only
        // while the route of metric 0, which the crate adds there, is.
        let metrics: Vec<Option<u32>> = metrics
            .into_iter()
            .filter(|m| m.is_some() || there_at(&routes, &placed, index, protocol, 0))
            .collect();
        let mut removed = false;
        for metric in &metrics {
            match self.request(
                RTM_DELROUTE,
                0,
                &route_body(index, &placed, protocol, *metric),
            ) {
                Err(e) if e.raw_os_error() == Some(ESRCH) => {}
                Err(e) => return Err(e),
                Ok(()) => {
                    removed = true;
                    break;
                }
            }
        }
        if !removed {
            let metric = metrics.first().copied().flatten();
            if held_otherwise(&routes, &placed, index, protocol, metric) {
                // The route is there still: a refusal of the removal.
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "the system holds the route with another tag or MTU than the removal names",
                ));
            }
        }
        forget_made(index, &placed, protocol);
        // Whatever the route, as a route in reserve that took the place of
        // one ordered by the rules leaves those rules unused.
        self.remove_unused_rules()?;
        Ok(())
    }

    /// Adds or removes a routing rule. One the system holds already, or one
    /// already gone, is no failure.
    ///
    /// The kernel removes the first rule that the selectors a removal names
    /// match, and takes those it does not name for any: a removal of a rule
    /// for every user would take one for some users alone, of the same
    /// priority, table and protocol, before it. So the rule is removed only
    /// where it is the first the removal matches; where another comes
    /// first, the removal fails, and where the rule is not there, nothing
    /// is removed.
    pub(crate) fn rule(&mut self, add: bool, rule: &Rule, protocol: u8) -> io::Result<()> {
        let body = rule_body(rule, protocol);
        if add {
            return match self.request(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, &body) {
                // The kernel takes a rule for one it holds without
                // comparing all of it, such as whether it is inverted: only
                // a rule that is this one, whatever its tag, makes the
                // addition no failure.
                Err(e) if e.raw_os_error() == Some(EEXIST) => {
                    let held = self
                        .dump(RTM_GETRULE, &[0; 12])?
                        .into_iter()
                        .filter(|(kind, _)| *kind == RTM_NEWRULE)
                        .any(|(_, b)| rule_is(&b, rule, rule_protocol(&b).unwrap_or(0)));
                    if held {
                        Ok(())
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "the system holds a rule it takes for this one, which differs from it",
                        ))
                    }
                }
                other => other,
            };
        }
        let _turn = turn()?;
        let rows: Vec<Vec<u8>> = self
            .dump(RTM_GETRULE, &[0; 12])?
            .into_iter()
            .filter(|(kind, _)| *kind == RTM_NEWRULE)
            .map(|(_, b)| b)
            .collect();
        match removed_by(&rows, rule, protocol) {
            Removal::Gone => Ok(()),
            Removal::Exact => match self.request(RTM_DELRULE, 0, &body) {
                Err(e) if e.raw_os_error() == Some(ENOENT) => Ok(()),
                other => other,
            },
            Removal::Another => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "another rule of the same priority, table and tag comes first, which the system would remove in this one's place",
            )),
        }
    }

    /// Reads interface `index`'s state, MTU and MAC.
    pub(crate) fn link(&mut self, index: u32) -> io::Result<Link> {
        for (kind, b) in self.dump(RTM_GETLINK, &[0; 16])? {
            if kind != RTM_NEWLINK || u32_at(&b, 4) != Some(index) {
                continue;
            }
            let attrs = attributes(&b, 16);
            return Ok(Link {
                up: u32_at(&b, 8).is_some_and(|f| f & IFF_UP != 0),
                mtu: find(&attrs, IFLA_MTU)
                    .and_then(|v| u32_at(v, 0))
                    .unwrap_or(0),
                mac: find(&attrs, IFLA_ADDRESS).and_then(|v| <[u8; 6]>::try_from(v).ok()),
            });
        }
        Err(io::Error::from_raw_os_error(ENODEV))
    }

    /// Returns the system's interfaces.
    pub(crate) fn system_interfaces(&mut self) -> io::Result<Vec<crate::system::SystemInterface>> {
        interfaces(self.dump(RTM_GETLINK, &[0; 16])?)
    }

    /// Returns each interface's name by its index, as the kernel gives
    /// them to this socket, which is in the process's own network
    /// namespace.
    pub(crate) fn names(&mut self) -> io::Result<BTreeMap<u32, String>> {
        Ok(self
            .system_interfaces()?
            .into_iter()
            .map(|i| (i.index, i.name))
            .collect())
    }

    /// Returns whether interface `index` is a TUN or TAP device, named
    /// `name` where that is given: the one the crate made, and not another
    /// the system gave the index or the name since.
    #[cfg(target_os = "linux")]
    pub(crate) fn is_tun(&mut self, index: u32, name: Option<&str>) -> io::Result<bool> {
        let text = |v: &[u8]| v.split(|c| *c == 0).next().unwrap_or_default().to_vec();
        Ok(self.dump(RTM_GETLINK, &[0; 16])?.iter().any(|(kind, b)| {
            let attrs = attributes(b, 16);
            *kind == RTM_NEWLINK
                && u32_at(b, 4) == Some(index)
                && name.is_none_or(|name| {
                    find(&attrs, IFLA_IFNAME).is_some_and(|n| text(n) == name.as_bytes())
                })
                && find(&attrs, IFLA_LINKINFO).is_some_and(|info| {
                    find(&attributes(info, 0), IFLA_INFO_KIND).is_some_and(|k| text(k) == b"tun")
                })
        }))
    }

    /// Returns the addresses of interface `index`.
    pub(crate) fn addresses(&mut self, index: u32) -> io::Result<Vec<Prefix>> {
        let mut out = Vec::new();
        for (kind, b) in self.dump(RTM_GETADDR, &[0; 8])? {
            if kind != RTM_NEWADDR || u32_at(&b, 4) != Some(index) {
                continue;
            }
            let attrs = attributes(&b, 8);
            let found = find(&attrs, IFA_LOCAL)
                .or_else(|| find(&attrs, IFA_ADDRESS))
                .and_then(address)
                .and_then(|a| Prefix::new(a, b[1]).ok());
            out.extend(found);
        }
        Ok(out)
    }

    /// Returns every route of the system, one through a next hop object with
    /// the object's next hops. Where the objects changed under the routes,
    /// both are asked for again.
    fn routes(&mut self) -> io::Result<Vec<Dumped1>> {
        let mut tries = 0;
        loop {
            let mut routes: Vec<Dumped1> = self
                .dump(RTM_GETROUTE, &[0; 12])?
                .iter()
                .filter(|(kind, _)| *kind == RTM_NEWROUTE)
                .filter_map(|(_, b)| route(b))
                .collect();
            if routes.iter().all(|r| r.object.is_none()) {
                return Ok(routes);
            }
            let objects = self
                .dump(RTM_GETNEXTHOP, &[0; 8])?
                .iter()
                .filter(|(kind, _)| *kind == RTM_NEWNEXTHOP)
                .filter_map(|(_, b)| next_hop(b))
                .collect();
            tries += 1;
            match through_objects(&mut routes, &objects) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted && tries < DUMP_TRIES => {}
                r => return r.map(|()| routes),
            }
        }
    }

    /// Returns the routes through interface `index` that carry the protocol
    /// number `protocol`, in every table, each with every part the kernel
    /// holds: one for each of its next hops through the interface.
    pub(crate) fn routes_of(&mut self, index: u32, protocol: u8) -> io::Result<Vec<Route>> {
        let mut out = Vec::new();
        for r in self.routes()? {
            if r.protocol != protocol {
                continue;
            }
            for (i, gateway, onlink) in &r.hops {
                if *i == index {
                    out.push(r.held(*i, *gateway, *onlink));
                }
            }
        }
        Ok(out)
    }

    /// Returns the system's rules that look a route up in a table.
    pub(crate) fn rules(&mut self) -> io::Result<Vec<Rule>> {
        Ok(self
            .dump(RTM_GETRULE, &[0; 12])?
            .into_iter()
            .filter(|(kind, _)| *kind == RTM_NEWRULE)
            .filter_map(|(_, b)| rule_of(&b))
            .collect())
    }

    /// Removes every route, in every table, that carries the protocol
    /// number `protocol`, the rules marked with it, and the shared rules
    /// whose tables then hold no route.
    pub(crate) fn remove_tagged(&mut self, protocol: u8) -> io::Result<()> {
        let _turn = turn()?;
        let mut tagged: Vec<Vec<u8>> = Vec::new();
        for (kind, b) in self.dump(RTM_GETROUTE, &[0; 12])? {
            if kind != RTM_NEWROUTE {
                continue;
            }
            if !matches!(b.first(), Some(&(AF_INET | AF_INET6))) {
                continue;
            }
            if b.get(5) == Some(&protocol) {
                // The route's own message names it exactly; of a route of
                // several next hops, the kernel removes those of this
                // protocol number.
                tagged.push(b);
            } else if let Some(r) = route(&b)
                && r.hops.len() > 1
                && r.prefix.address().is_ipv6()
            {
                // An IPv6 route of several next hops shows the protocol
                // number of its first alone, so one of the others may be
                // the tag's: asked to remove each as the tag's, the kernel
                // removes those that are and no other.
                for (index, gateway, onlink) in r.hops.into_iter().take(MAX_HOPS) {
                    let hop = Route::held(r.prefix, gateway, None, Some(r.table), onlink);
                    tagged.push(route_body(index, &hop, protocol, None));
                }
            }
        }
        for body in tagged {
            match self.request(RTM_DELROUTE, 0, &body) {
                Err(e) if e.raw_os_error() == Some(ESRCH) => {}
                other => other?,
            }
        }
        // The rules marked with it are the program's own.
        let rules: Vec<Vec<u8>> = self
            .dump(RTM_GETRULE, &[0; 12])?
            .into_iter()
            .filter(|(kind, b)| {
                *kind == RTM_NEWRULE
                    && matches!(b.first(), Some(&(AF_INET | AF_INET6)))
                    && find(&attributes(b, 12), FRA_PROTOCOL) == Some(&[protocol][..])
            })
            .map(|(_, b)| b)
            .collect();
        for body in rules {
            match self.request(RTM_DELRULE, 0, &body) {
                Err(e) if e.raw_os_error() == Some(ENOENT) => {}
                other => other?,
            }
        }
        made(|all| all.retain(|m| m.0.4 != protocol));
        self.remove_unused_rules()
    }

    /// Returns every unicast route but those of the table of the system's
    /// own addresses, one for each next hop.
    pub(crate) fn system_routes(&mut self) -> io::Result<Vec<crate::route::SystemRoute>> {
        let names = self.names().unwrap_or_default();
        let mut out = Vec::new();
        for r in self.routes()? {
            if !r.unicast || r.table == RT_TABLE_LOCAL {
                continue;
            }
            for &(index, gateway, onlink) in &r.hops {
                out.push(crate::route::SystemRoute {
                    interface: names
                        .get(&index)
                        .cloned()
                        .unwrap_or_else(|| index.to_string()),
                    index,
                    metric: None,
                    route: r.held(index, gateway, onlink),
                });
            }
        }
        Ok(out)
    }

    /// Returns every address of every interface.
    pub(crate) fn system_addresses(&mut self) -> io::Result<Vec<crate::system::SystemAddress>> {
        let names = self.names().unwrap_or_default();
        let mut out = Vec::new();
        for (kind, b) in self.dump(RTM_GETADDR, &[0; 8])? {
            if kind != RTM_NEWADDR || b.len() < 8 {
                continue;
            }
            let Some(index) = u32_at(&b, 4) else { continue };
            let attrs = attributes(&b, 8);
            let found = find(&attrs, IFA_LOCAL)
                .or_else(|| find(&attrs, IFA_ADDRESS))
                .and_then(address)
                .and_then(|a| Prefix::new(a, b[1]).ok());
            if let Some(address) = found {
                out.push(crate::system::SystemAddress {
                    interface: names
                        .get(&index)
                        .cloned()
                        .unwrap_or_else(|| index.to_string()),
                    index,
                    address,
                });
            }
        }
        Ok(out)
    }

    /// Returns the default routes of the main table, one for each next
    /// hop, in the order the system takes them: those of the crate's
    /// tables of preferred routes, whose rule comes first, then those of
    /// its tables of routes without a preference, then the main table's,
    /// each by its metric, and in the order the kernel holds them, as it
    /// keeps IPv4 routes of one metric. Every process's routes are there,
    /// so the order is the system's, not this process's alone.
    pub(crate) fn default_routes(&mut self) -> io::Result<Vec<DefaultRoute>> {
        let names = self.names().unwrap_or_default();
        let rules: Vec<Vec<u8>> = self
            .dump(RTM_GETRULE, &[0; 12])?
            .into_iter()
            .filter(|(kind, _)| *kind == RTM_NEWRULE)
            .map(|(_, b)| b)
            .collect();
        Ok(defaults_in_order(self.routes()?, &rules, &names))
    }
}

/// Returns the default routes of `routes`, the system's, as
/// [`Netlink::default_routes`] gives them, with `rules` the system's rules
/// and `names` the interfaces' names by index. A default route in one of
/// the crate's tables counts only where it is in the table of the default
/// routes and the crate's shared rule that looks in that table is there:
/// otherwise no lookup takes it, whatever its table's number says.
fn defaults_in_order(
    routes: Vec<Dumped1>,
    rules: &[Vec<u8>],
    names: &BTreeMap<u32, String>,
) -> Vec<DefaultRoute> {
    let looked_in = |ipv6: bool, table: u32| {
        rules.iter().any(|b| {
            rule_protocol(b) == Some(SHARED)
                && rule_of(b).is_some_and(|r| r.ipv6 == ipv6 && r.table == table)
        })
    };
    let mut out = Vec::new();
    for r in routes {
        let ipv6 = r.prefix.address().is_ipv6();
        let tier = if r.table == preferred_table(0) && looked_in(ipv6, r.table) {
            0
        } else if r.table == plain_table(0) && looked_in(ipv6, r.table) {
            1
        } else if r.table == u32::from(RT_TABLE_MAIN) {
            2
        } else {
            continue;
        };
        if !r.prefix.is_default() || !r.unicast {
            continue;
        }
        for (index, gateway, _) in r.hops {
            out.push((
                tier,
                r.metric,
                DefaultRoute {
                    interface: names
                        .get(&index)
                        .cloned()
                        .unwrap_or_else(|| index.to_string()),
                    index,
                    gateway,
                    // The rules take a route of the crate's tables
                    // before every other.
                    metric: if tier < 2 { 0 } else { r.metric },
                    ipv6: r.prefix.address().is_ipv6(),
                },
            ));
        }
    }
    // A stable sort: the kernel's order stays among routes of one
    // metric.
    out.sort_by_key(|(tier, metric, d)| (d.ipv6, *tier, *metric));
    out.into_iter().map(|(_, _, d)| d).collect()
}

/// `EEXIST`.
const EEXIST: i32 = 17;
/// `ESRCH`: no such route.
const ESRCH: i32 = 3;
/// `ENOENT`: no such rule.
const ENOENT: i32 = 2;
/// `ENODEV`.
const ENODEV: i32 = 19;
/// `EADDRNOTAVAIL`: no such address.
const EADDRNOTAVAIL: i32 = 99;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iface::UNTAGGED;

    fn prefix(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn messages_have_their_layout() {
        let mut b = link_body(3, IFF_UP, IFF_UP);
        attr(&mut b, IFLA_MTU, &1280u32.to_ne_bytes());
        let m = message(RTM_NEWLINK, NLM_F_REQUEST, 7, &b);
        assert_eq!(m.len(), 16 + 16 + 8);
        assert_eq!(u32_at(&m, 0), Some(40));
        let route: Route = "10.1.2.3/8".parse().unwrap();
        let r = route_body(3, &route, 201, None);
        // The header, then the table, destination and interface.
        assert_eq!(r.len(), 12 + 8 + 8 + 8);
        assert_eq!(r[..2], [AF_INET, 8]);
        assert_eq!((r[4], r[5], r[6]), (RT_TABLE_MAIN, 201, RT_SCOPE_LINK));
        // The route names the network, not the address it was given, and
        // no metric where the program set none.
        let attrs = attributes(&r, 12);
        assert_eq!(find(&attrs, RTA_DST), Some(&[10, 0, 0, 0][..]));
        assert_eq!(find(&attrs, RTA_PRIORITY), None);
        // A gateway, a metric and a table of the program's.
        let route = route
            .with_gateway("10.0.0.1".parse().unwrap())
            .reserve()
            .with_table(1000);
        let r = route_body(3, &route, 201, fixed_metric(&route));
        let attrs = attributes(&r, 12);
        assert_eq!((r[4], r[6]), (0, RT_SCOPE_UNIVERSE));
        assert_eq!(find(&attrs, RTA_GATEWAY), Some(&[10, 0, 0, 1][..]));
        assert_eq!(
            find(&attrs, RTA_PRIORITY),
            Some(&RESERVE_METRIC.to_ne_bytes()[..])
        );
        assert_eq!(find(&attrs, RTA_TABLE), Some(&1000u32.to_ne_bytes()[..]));
        assert_eq!(find(&attrs, RTA_METRICS), None);
        // An MTU among the route's metrics, which a dump reads back.
        let r = route_body(3, &route.with_mtu(1300), 201, None);
        let metrics = find(&attributes(&r, 12), RTA_METRICS).unwrap().to_vec();
        assert_eq!(
            find(&attributes(&metrics, 0), RTAX_MTU),
            Some(&1300u32.to_ne_bytes()[..])
        );
        assert_eq!(super::route(&r).unwrap().mtu, Some(1300));
        let a = address_body(3, prefix("100.64.0.5/22"));
        assert_eq!(a.len(), 8 + 8 + 8);
        assert_eq!(a[..2], [AF_INET, 22]);
    }

    #[test]
    fn a_route_takes_the_metric_of_its_preference() {
        use crate::fuzz::{Rng, mutate, rounds};
        const { assert!(PREFERRED_LAST < PLAIN_METRIC && PLAIN_LAST < RESERVE_FIRST) };
        for dst in ["10.1.0.0/16", "fd00:1::/64"] {
            let plain = Route::new(prefix(dst));
            // In a table of the program's own the metrics give the order:
            // a preferred route first, then one without a preference, then
            // one in reserve; and each is read back as it was described.
            let own = plain.with_table(1000);
            let all = [
                (
                    own.preferred(),
                    PREFERRED_METRIC,
                    Some(Preference::Preferred),
                ),
                (own, PLAIN_METRIC, None),
                (own.reserve(), RESERVE_METRIC, Some(Preference::Reserve)),
            ];
            for (described, metric, preference) in all {
                assert_eq!(fixed_metric(&described), Some(metric), "{described}");
                let body = route_body(3, &described, 201, Some(metric));
                assert_eq!(
                    find(&attributes(&body, 12), RTA_PRIORITY),
                    Some(&metric.to_ne_bytes()[..])
                );
                let held = route(&body).unwrap().held(3, None, false);
                assert_eq!(held.preference(), preference, "{described}");
                assert_eq!(held.table(), Some(1000));
                for cut in 0..body.len() {
                    let _ = route(&body[..cut]).map(|r| r.held(3, None, false));
                }
                let mut rng = Rng::new(0x4d);
                for _ in 0..rounds() / 16 {
                    let _ = route(&mutate(&mut rng, &body)).map(|r| r.held(3, None, false));
                }
            }
            // Every metric of a preference reads as it, for the IPv6
            // routes that each take one of their own.
            for (metric, preference) in [
                (PREFERRED_LAST, Some(Preference::Preferred)),
                (PLAIN_LAST, None),
                (RESERVE_FIRST, Some(Preference::Reserve)),
            ] {
                let body = route_body(3, &own, 201, Some(metric));
                let held = route(&body).unwrap().held(3, None, false);
                assert_eq!(held.preference(), preference);
            }
            // The same in a scoped table.
            let scoped = plain.with_scope().with_table(scoped_table(3).unwrap());
            assert_eq!(fixed_metric(&scoped), Some(PLAIN_METRIC));
            assert_eq!(fixed_metric(&scoped.preferred()), Some(PREFERRED_METRIC));
            let body = route_body(3, &scoped.preferred(), 201, Some(PREFERRED_METRIC));
            let held = route(&body).unwrap().held(3, None, false);
            assert!(held.is_scoped());
            assert_eq!(held.preference(), Some(Preference::Preferred));
            // In the tables the rules order, no metric is needed.
            let len = plain.destination().prefix_len();
            assert_eq!(fixed_metric(&plain.with_table(plain_table(len))), None);
            assert_eq!(
                fixed_metric(&plain.preferred().with_table(preferred_table(len))),
                None
            );
        }
    }

    #[test]
    fn an_ipv6_route_takes_a_metric_of_its_own() {
        let dst = prefix("fd00:1::/64");
        let gw = |n: u8| -> IpAddr { format!("fd00:a::{n}").parse().unwrap() };
        let table = plain_table(64);
        let there = |protocol: u8, metric: u32, index: u32, n: u8| Dumped1 {
            prefix: dst,
            table,
            protocol,
            unicast: true,
            metric,
            mtu: None,
            hops: vec![(index, Some(gw(n)), false)],
            object: None,
        };
        let placed = Route::new(dst).with_gateway(gw(1)).with_table(table);
        assert_eq!(metric_among(&[], &placed, 3, 201), (ORDER_METRIC, false));
        // After another program's route, which came first.
        let mut routes = vec![there(202, ORDER_METRIC, 4, 2)];
        assert_eq!(
            metric_among(&routes, &placed, 3, 201),
            (ORDER_METRIC + 1, false)
        );
        // Routes to another destination, in another table or outside the
        // metrics of the preference do not count.
        let mut far = there(202, ORDER_METRIC + 7, 4, 2);
        far.prefix = prefix("fd00:2::/64");
        routes.push(far);
        let mut other = there(202, ORDER_METRIC + 8, 4, 2);
        other.table = 1000;
        routes.push(other);
        routes.push(there(202, 5, 4, 2));
        assert_eq!(
            metric_among(&routes, &placed, 3, 201),
            (ORDER_METRIC + 1, false)
        );
        // The route itself, where the system holds it.
        routes.push(there(201, ORDER_METRIC + 3, 3, 1));
        assert_eq!(
            metric_among(&routes, &placed, 3, 201),
            (ORDER_METRIC + 3, true)
        );
        // The same next hop under another program's number is not it.
        assert_eq!(
            metric_among(&routes, &placed, 3, 203),
            (ORDER_METRIC + 4, false)
        );
        // With every metric taken, the last.
        let full = [there(202, ORDER_LAST, 4, 2)];
        assert_eq!(metric_among(&full, &placed, 3, 201), (ORDER_LAST, false));
        // In a table of the program's own, the metrics of the preference.
        let own = Route::new(dst).with_gateway(gw(1)).with_table(1000);
        assert_eq!(metric_among(&[], &own, 3, 201), (PLAIN_METRIC, false));
        assert_eq!(
            metric_among(&[], &own.preferred(), 3, 201),
            (PREFERRED_METRIC, false)
        );
        assert_eq!(
            metric_among(&[], &own.reserve(), 3, 201),
            (RESERVE_FIRST, false)
        );
    }

    #[test]
    fn shared_rules_go_with_the_last_route_of_their_tables() {
        use crate::fuzz::{Rng, mutate, rounds};
        let bodies = preferred_rule_bodies(false, 16);
        let none = BTreeSet::new();
        assert!(bodies.iter().all(|b| unused_rule(b, &none)));
        for table in [preferred_table(16), plain_table(16)] {
            let used = BTreeSet::from([(false, table)]);
            assert!(bodies.iter().all(|b| !unused_rule(b, &used)), "{table}");
            // Routes of the other version, or of another length, need
            // other rules.
            let v6 = BTreeSet::from([(true, table), (false, table + 1)]);
            assert!(bodies.iter().all(|b| unused_rule(b, &v6)));
        }
        let scoped = scoped_table(7).unwrap();
        let scope = scope_rule_body(true, "nt0", scoped);
        assert!(unused_rule(&scope, &none));
        assert!(!unused_rule(&scope, &BTreeSet::from([(true, scoped)])));
        assert!(unused_rule(&scope, &BTreeSet::from([(false, scoped)])));
        // A rule of a program's own is never one of them, whatever it
        // names.
        let own = rule_body(
            &Rule::new(PREFERRED_PRIORITY + 1, preferred_table(128)),
            201,
        );
        assert!(!unused_rule(&own, &none));
        // Nor is a shared one of a priority or table that is not the
        // crate's.
        let far = rule_body(&Rule::new(31_000, plain_table(16)), SHARED);
        assert!(!unused_rule(&far, &none));
        let mut rng = Rng::new(0x55);
        for body in bodies.iter().chain([&scope]) {
            for cut in 0..body.len() {
                let _ = unused_rule(&body[..cut], &none);
            }
            for _ in 0..rounds() / 4 {
                let _ = unused_rule(&mutate(&mut rng, body), &none);
            }
        }
    }

    #[test]
    fn answers_are_read() {
        let mut ack = message(NLMSG_ERROR, 0, 9, &0i32.to_ne_bytes());
        ack.extend_from_slice(&[0; 16]);
        let len = u32::try_from(ack.len()).unwrap();
        ack[..4].copy_from_slice(&len.to_ne_bytes());
        assert!(answer(&ack, 9).unwrap().is_ok());
        assert!(answer(&ack, 8).is_none());
        let mut err = message(NLMSG_ERROR, 0, 9, &(-17i32).to_ne_bytes());
        let len = u32::try_from(err.len()).unwrap();
        err[..4].copy_from_slice(&len.to_ne_bytes());
        assert_eq!(
            answer(&err, 9).unwrap().unwrap_err().raw_os_error(),
            Some(17)
        );
    }

    #[test]
    fn an_interrupted_or_failed_dump_fails() {
        let body = address_body(3, prefix("10.42.0.1/22"));
        let mut buf = message(RTM_NEWADDR, 0, 5, &body);
        buf.extend(message(NLMSG_DONE, 0, 5, &0i32.to_ne_bytes()));
        let (got, done) = messages(&buf, 5).unwrap();
        assert_eq!((got.len(), done), (1, true));
        let interrupted = message(RTM_NEWADDR, NLM_F_DUMP_INTR, 5, &body);
        assert_eq!(
            messages(&interrupted, 5).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        let failed = message(NLMSG_DONE, 0, 5, &(-16i32).to_ne_bytes());
        assert_eq!(messages(&failed, 5).unwrap_err().raw_os_error(), Some(16));
        // A dump the kernel says it lost part of is no whole dump, whatever
        // ends it.
        let mut lost = message(NLMSG_OVERRUN, 0, 5, &[]);
        lost.extend(message(NLMSG_DONE, 0, 5, &0i32.to_ne_bytes()));
        assert_eq!(
            messages(&lost, 5).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        // An end with part of a code, an error without its code, and a
        // message cut short or longer than the datagram leave the dump
        // unknown: none is taken as a whole dump.
        for part in 1..4 {
            let mut cut = message(NLMSG_DONE, 0, 5, &vec![0xff; part]);
            cut.resize(cut.len().next_multiple_of(4), 0);
            assert_eq!(
                messages(&cut, 5).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{part}"
            );
            let short = message(NLMSG_ERROR, 0, 5, &vec![0; part]);
            assert_eq!(
                messages(&short, 5).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        let empty = message(NLMSG_DONE, 0, 5, &[]);
        assert!(messages(&empty, 5).unwrap().1);
        for n in 1..buf.len() {
            if let Ok((_, done)) = messages(&buf[..n], 5) {
                assert!(!done || n == buf.len(), "{n}");
            }
        }
        let mut long = buf.clone();
        long[..4].copy_from_slice(&u32::try_from(buf.len() + 4).unwrap().to_ne_bytes());
        assert_eq!(
            messages(&long, 5).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a_listing_past_its_bound_fails_rather_than_drop_interfaces() {
        let link = |index: u32| {
            let mut b = vec![0, 0];
            b.extend_from_slice(&ARPHRD_ETHER.to_ne_bytes());
            b.extend_from_slice(&index.to_ne_bytes());
            b.extend_from_slice(&IFF_UP.to_ne_bytes());
            b.extend_from_slice(&0u32.to_ne_bytes());
            attr(&mut b, IFLA_IFNAME, format!("nt{index}\0").as_bytes());
            (RTM_NEWLINK, b)
        };
        let all: Dumped = (1..=u32::try_from(MAX_LINKS).unwrap()).map(link).collect();
        let read = interfaces(all.clone()).unwrap();
        assert_eq!(read.len(), MAX_LINKS);
        assert_eq!(read[MAX_LINKS - 1].name, format!("nt{MAX_LINKS}"));
        // One more, and the listing fails: an interface left out would be
        // taken for gone.
        let mut more = all;
        more.push(link(u32::try_from(MAX_LINKS).unwrap() + 1));
        assert!(interfaces(more).is_err());
    }

    /// Returns the body of a dumped route to `dst` with the given parts.
    fn dumped(dst: &str, protocol: u8, metric: u32, hops: &[(u32, [u8; 4])]) -> Vec<u8> {
        let p = prefix(dst);
        let mut b = vec![
            AF_INET,
            p.prefix_len(),
            0,
            0,
            RT_TABLE_MAIN,
            protocol,
            0,
            RTN_UNICAST,
        ];
        b.extend_from_slice(&0u32.to_ne_bytes());
        if p.prefix_len() > 0 {
            attr(&mut b, RTA_DST, &p.octets());
        }
        attr(&mut b, RTA_PRIORITY, &metric.to_ne_bytes());
        if let [(index, gw)] = hops {
            attr(&mut b, RTA_OIF, &index.to_ne_bytes());
            attr(&mut b, RTA_GATEWAY, gw);
        } else {
            let mut all = Vec::new();
            for (index, gw) in hops {
                let mut hop = vec![0, 0, 0, 0];
                hop.extend_from_slice(&index.to_ne_bytes());
                attr(&mut hop, RTA_GATEWAY, gw);
                let len = u16::try_from(hop.len()).unwrap();
                hop[..2].copy_from_slice(&len.to_ne_bytes());
                all.extend(hop);
            }
            attr(&mut b, RTA_MULTIPATH, &all);
        }
        b
    }

    #[test]
    fn a_route_held_with_another_tag_or_mtu_is_not_taken_for_gone() {
        let gw = [10, 9, 0, 1];
        let described = Route::new(prefix("10.9.0.0/16"))
            .with_gateway(IpAddr::from(gw))
            .with_table(254);
        let metric = fixed_metric(&described);
        let held = |protocol: u8, metric: u32, hops: &[(u32, [u8; 4])]| {
            vec![route(&dumped("10.9.0.0/16", protocol, metric, hops)).unwrap()]
        };
        let m = metric.unwrap();
        // With another tag, the route stays where the removal found none.
        assert!(held_otherwise(
            &held(202, m, &[(3, gw)]),
            &described,
            3,
            201,
            metric
        ));
        // The removal's own route, had it been there, was removed; another
        // interface's, gateway's, metric's or destination's is not this one.
        for (protocol, metric_held, hop) in [
            (201, m, (3, gw)),
            (202, m, (4, gw)),
            (202, m, (3, [10, 9, 0, 2])),
            (202, m + 1, (3, gw)),
        ] {
            let routes = held(protocol, metric_held, &[hop]);
            assert!(
                !held_otherwise(&routes, &described, 3, 201, metric),
                "{protocol} {metric_held} {hop:?}"
            );
        }
        let other = vec![route(&dumped("10.8.0.0/16", 202, m, &[(3, gw)])).unwrap()];
        assert!(!held_otherwise(&other, &described, 3, 201, metric));
        assert!(!held_otherwise(&[], &described, 3, 201, metric));
        // With the tag and another MTU than the one named, it stays too;
        // a removal that names no MTU matches any.
        let mut with_mtu = held(201, m, &[(3, gw)]);
        with_mtu[0].mtu = Some(1400);
        assert!(held_otherwise(
            &with_mtu,
            &described.with_mtu(1300),
            3,
            201,
            metric
        ));
        assert!(!held_otherwise(
            &with_mtu,
            &described.with_mtu(1400),
            3,
            201,
            metric
        ));
        assert!(!held_otherwise(&with_mtu, &described, 3, 201, metric));
        // One of several next hops behind another's protocol number.
        let joined = held(202, m, &[(4, [10, 9, 0, 2]), (3, gw)]);
        assert!(held_otherwise(&joined, &described, 3, 201, None));
    }

    #[test]
    fn an_ipv6_removal_names_the_metric_of_a_route_there_or_none() {
        let dst = prefix("2001:db8:1::/64");
        let described = Route::new(dst).with_table(100);
        let row = |protocol: u8, metric: u32, index: u32| Dumped1 {
            prefix: dst,
            table: 100,
            protocol,
            unicast: true,
            metric,
            mtu: None,
            hops: vec![(index, None, false)],
            object: None,
        };
        // An administrator's route of the same protocol and interface, at
        // a metric outside the route's own: the route is gone, and no
        // removal is sent that the kernel would take for it.
        assert_eq!(
            removal_metrics(&[row(UNTAGGED, 100, 5)], &described, 5, UNTAGGED),
            []
        );
        // The route of the protocol where the system shows it.
        assert_eq!(
            removal_metrics(
                &[row(UNTAGGED, 100, 5), row(UNTAGGED, 16, 5)],
                &described,
                5,
                UNTAGGED
            ),
            [Some(16)]
        );
        // One behind another's protocol number, as one of several next
        // hops, within the route's metrics: its metric, exactly.
        let mut joined = row(202, 17, 4);
        joined.hops.push((5, None, false));
        assert_eq!(removal_metrics(&[joined], &described, 5, 201), [Some(17)]);
        // An administrator's static route within the metrics of a route
        // without a tag, after the route went: nothing is taken for it.
        assert_eq!(
            removal_metrics(&[row(UNTAGGED, 20, 5)], &described, 5, UNTAGGED),
            []
        );
        // A tagged route there is the tag's, wherever in its metrics.
        assert_eq!(
            removal_metrics(&[row(201, 20, 5)], &described, 5, 201),
            [Some(20)]
        );
    }

    #[test]
    fn a_removal_names_the_metric_the_process_gave_the_route() {
        let placed = Route::new(prefix("2001:db8:7::/64")).with_table(100);
        let other = Route::new(prefix("2001:db8:8::/64")).with_table(100);
        remember(9, &placed, UNTAGGED, Some(17));
        assert_eq!(made_metric(9, &placed, UNTAGGED), Some(17));
        assert_eq!(made_metric(9, &placed, 201), None);
        assert_eq!(made_metric(8, &placed, UNTAGGED), None);
        assert_eq!(made_metric(9, &other, UNTAGGED), None);
        // Added again, it keeps the metric of the last addition alone.
        remember(9, &placed, UNTAGGED, Some(18));
        assert_eq!(made_metric(9, &placed, UNTAGGED), Some(18));
        forget_made(9, &placed, UNTAGGED);
        assert_eq!(made_metric(9, &placed, UNTAGGED), None);
        // Two routes in one table that differ in their preference alone
        // keep a metric each, added and removed in either order.
        let preferred = Route::new(prefix("10.3.0.0/16"))
            .with_table(100)
            .preferred();
        let plain = Route::new(prefix("10.3.0.0/16")).with_table(100);
        for (first, second) in [(&plain, &preferred), (&preferred, &plain)] {
            remember(9, first, 201, fixed_metric(first));
            remember(9, second, 201, fixed_metric(second));
            assert_eq!(made_metric(9, &plain, 201), Some(PLAIN_METRIC));
            assert_eq!(made_metric(9, &preferred, 201), Some(PREFERRED_METRIC));
            forget_made(9, first, 201);
            assert_eq!(made_metric(9, first, 201), None);
            assert_eq!(made_metric(9, second, 201), fixed_metric(second));
            forget_made(9, second, 201);
        }
        // A removal that names no metric is made only while the route of
        // metric 0 is there: another of the same protocol at another
        // metric, as an administrator's, is not taken for it.
        let v4 = Route::new(prefix("10.2.0.0/16"))
            .with_table(plain_table(16))
            .held_preference(None);
        let row = |metric: u32| Dumped1 {
            prefix: prefix("10.2.0.0/16"),
            table: plain_table(16),
            protocol: UNTAGGED,
            unicast: true,
            metric,
            mtu: None,
            hops: vec![(5, None, false)],
            object: None,
        };
        assert!(!there_at(&[row(77)], &v4, 5, UNTAGGED, 0));
        assert!(there_at(&[row(77), row(0)], &v4, 5, UNTAGGED, 0));
        assert!(!there_at(&[row(0)], &v4, 6, UNTAGGED, 0));
    }

    #[test]
    fn the_crates_tables_are_its_own() {
        // A route the program describes may name none of them.
        for table in [
            scoped_table(7).unwrap(),
            preferred_table(16),
            plain_table(0),
        ] {
            let r = Route::new(prefix("10.2.0.0/16")).with_table(table);
            assert_eq!(
                Netlink::placed(&r, 7).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert!(Netlink::placed(&Route::new(prefix("10.2.0.0/16")).with_table(100), 7).is_ok());
        // Another program's route in one, with none of the crate's rules
        // that would bring it into use, is told; with them, the routes
        // there are the crate's.
        let staged = Dumped1 {
            prefix: prefix("0.0.0.0/0"),
            table: plain_table(16),
            protocol: 4,
            unicast: true,
            metric: 0,
            mtu: None,
            hops: vec![(3, None, false)],
            object: None,
        };
        let rules = preferred_rule_bodies(false, 16).to_vec();
        let lengths = |len: u8| [preferred_table(len), plain_table(len)];
        assert!(foreign_in(
            &[],
            std::slice::from_ref(&staged),
            false,
            &lengths(16)
        ));
        assert!(!foreign_in(
            &rules,
            std::slice::from_ref(&staged),
            false,
            &lengths(16)
        ));
        assert!(!foreign_in(
            &[],
            std::slice::from_ref(&staged),
            true,
            &lengths(16)
        ));
        assert!(!foreign_in(
            &[],
            std::slice::from_ref(&staged),
            false,
            &lengths(24)
        ));
        assert!(!foreign_in(&[], &[], false, &lengths(16)));
        // A staged default in an interface's scoped table, with no scope
        // rule of the crate's, is another program's; with the rule, the
        // table is the crate's.
        let scoped = Dumped1 {
            table: scoped_table(5).unwrap(),
            hops: vec![(5, None, false)],
            ..staged
        };
        let tables = [scoped_table(5).unwrap()];
        assert!(foreign_in(
            &[],
            std::slice::from_ref(&scoped),
            false,
            &tables
        ));
        let rule = scope_rule_body(false, "eth0", tables[0]);
        assert!(!foreign_in(
            &[rule],
            std::slice::from_ref(&scoped),
            false,
            &tables
        ));
        assert!(!foreign_in(
            &[],
            std::slice::from_ref(&scoped),
            false,
            &[scoped_table(6).unwrap()]
        ));
    }

    #[test]
    fn a_table_this_process_uses_is_the_crates() {
        let table = plain_table(16);
        let made: Made = ((7, table, prefix("10.2.0.0/16"), None, 4, 0), 0);
        let row = Dumped1 {
            prefix: prefix("10.2.0.0/16"),
            table,
            protocol: 4,
            unicast: true,
            metric: 0,
            mtu: None,
            hops: vec![(7, None, false)],
            object: None,
        };
        let held = std::slice::from_ref(&row);
        // Held by the system, for a route through any interface.
        assert!(in_use(&[made], held, 9, false, &[table]));
        // Dropped by the system, for the interface it went through alone.
        assert!(in_use(&[made], &[], 7, false, &[table]));
        assert!(!in_use(&[made], &[], 9, false, &[table]));
        // Another version, another table, and nothing added.
        assert!(!in_use(&[made], held, 7, true, &[table]));
        assert!(!in_use(&[made], held, 7, false, &[plain_table(24)]));
        assert!(!in_use(&[], held, 7, false, &[table]));
        // Another program's route differs in a part of its key.
        for other in [
            Dumped1 {
                protocol: 5,
                ..row.clone()
            },
            Dumped1 {
                metric: 9,
                ..row.clone()
            },
            Dumped1 {
                hops: vec![(8, None, false)],
                ..row.clone()
            },
            Dumped1 {
                unicast: false,
                ..row.clone()
            },
        ] {
            assert!(!is_made(&other, &made));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_shared_rule_is_known_among_the_systems() {
        let rules = preferred_rule_bodies(false, 16);
        for (i, held) in rules.iter().enumerate() {
            // The kernel says of every dumped rule what it suppresses.
            let mut dumped = held.clone();
            if i > 0 {
                attr(&mut dumped, FRA_SUPPRESS_PREFIXLEN, &u32::MAX.to_ne_bytes());
            }
            // One for some users alone, or for one source, is another rule.
            let mut narrower = dumped.clone();
            attr(&mut narrower, FRA_UID_RANGE, &[0; 8]);
            assert!(!holds_rule(&narrower, held));
            let mut narrower = dumped.clone();
            narrower[2] = 24;
            assert!(!holds_rule(&narrower, held));
            for (j, rule) in rules.iter().enumerate() {
                assert_eq!(holds_rule(&dumped, rule), i == j, "{i} {j}");
            }
            assert!(!holds_rule(held, &preferred_rule_bodies(true, 16)[i]));
            assert!(!holds_rule(held, &preferred_rule_bodies(false, 17)[i]));
            // The last attribute is one byte and three of padding.
            for end in 0..held.len() - 3 {
                assert!(!holds_rule(&held[..end], held), "cut at {end}");
            }
        }
        // The rule of an interface under its former name is another.
        let table = scoped_table(5).unwrap();
        let (old, new) = (
            scope_rule_body(false, "nt0", table),
            scope_rule_body(false, "nt1", table),
        );
        assert!(holds_rule(&old, &old));
        assert!(!holds_rule(&old, &new));
    }

    #[test]
    fn default_routes_come_in_the_order_the_rules_take_them() {
        let row = |table: u32, metric: u32, index: u32| Dumped1 {
            prefix: prefix("0.0.0.0/0"),
            table,
            protocol: 4,
            unicast: true,
            metric,
            mtu: None,
            hops: vec![(index, Some(IpAddr::from([10, 0, 0, 1])), false)],
            object: None,
        };
        let rows = vec![
            row(u32::from(RT_TABLE_MAIN), 100, 7),
            row(plain_table(0), 0, 6),
            row(preferred_table(0), 0, 5),
            row(u32::from(RT_TABLE_MAIN), RESERVE_METRIC, 8),
            row(100, 0, 9),
            // A default in the table of the /16 routes, which no rule of
            // the default routes looks in.
            row(plain_table(16), 0, 10),
        ];
        let rules: Vec<Vec<u8>> = preferred_rule_bodies(false, 0).to_vec();
        // Another process's preferred default through 5, this one's plain
        // default through 6, and the system's own through 7: the rules
        // take 5, then 6, then 7, whichever process added which.
        let order = |rules: &[Vec<u8>]| -> Vec<u32> {
            defaults_in_order(rows.clone(), rules, &BTreeMap::new())
                .iter()
                .map(|d| d.index)
                .collect()
        };
        assert_eq!(order(&rules), [5, 6, 7, 8]);
        // Without the rules, the crate's tables are not looked in: the
        // defaults there serve no packet, and the main table's come alone.
        assert_eq!(order(&[]), [7, 8]);
        // A rule of the same table that another program added does not
        // bring them into use as the crate's.
        let mut foreign = rules[1].clone();
        let at = foreign.len() - 8;
        foreign[at + 4] = 4;
        assert_eq!(order(&[foreign]), [7, 8]);
    }

    #[test]
    fn a_route_read_back_is_the_route_described() {
        let dst = prefix("10.2.0.0/16");
        let gw = Some(IpAddr::from([10, 1, 1, 9]));
        let row = |table: u32, metric: u32| Dumped1 {
            prefix: dst,
            table,
            protocol: 201,
            unicast: true,
            metric,
            mtu: None,
            hops: vec![(5, gw, false)],
            object: None,
        };
        let described = Route::new(dst).with_gateway(IpAddr::from([10, 1, 1, 9]));
        // Each as the description put it, so that its removal, and its
        // removal from the description, find it.
        assert_eq!(row(plain_table(16), 0).held(5, gw, false), described);
        assert_eq!(
            row(preferred_table(16), 0).held(5, gw, false),
            described.preferred()
        );
        assert_eq!(
            row(u32::from(RT_TABLE_MAIN), RESERVE_METRIC).held(5, gw, false),
            described.reserve()
        );
        // A table the program named stays named, the main one included.
        assert_eq!(
            row(u32::from(RT_TABLE_MAIN), PLAIN_METRIC).held(5, gw, false),
            described.with_table(254)
        );
        assert_eq!(
            row(100, PLAIN_METRIC).held(5, gw, false),
            described.with_table(100)
        );
        let listed = row(plain_table(16), 0).held(5, gw, false);
        assert_eq!(
            Netlink::placed(&listed, 5).unwrap().table(),
            Some(plain_table(16))
        );
        // The plain one of a pair that differs in its preference alone
        // reads as plain, whichever the crate recorded first, and its
        // removal finds the plain table.
        let index = 0x5600_0005;
        crate::prefer::record(index, &described.preferred(), 201);
        crate::prefer::record(index, &described, 201);
        let plain = crate::prefer::held(index, row(plain_table(16), 0).held(index, gw, false));
        assert_eq!(plain.preference(), None);
        assert_eq!(
            Netlink::placed(&plain, index).unwrap().table(),
            Some(plain_table(16))
        );
        let at = crate::prefer::held(index, row(100, PLAIN_METRIC).held(index, gw, false));
        assert_eq!(at.preference(), None);
        crate::prefer::forget(index, &described.preferred());
        crate::prefer::forget(index, &described);
    }

    #[test]
    fn routes_are_read_with_each_next_hop() {
        let r = route(&dumped("0.0.0.0/0", 16, 100, &[(2, [192, 168, 1, 1])])).unwrap();
        assert!(r.prefix.is_default());
        assert_eq!((r.protocol, r.metric, r.table), (16, 100, 254));
        assert_eq!(r.hops, [(2, Some(IpAddr::from([192, 168, 1, 1])), false)]);
        let b = dumped(
            "10.0.0.0/8",
            4,
            0,
            &[(2, [192, 168, 1, 1]), (3, [192, 168, 2, 1])],
        );
        let r = route(&b).unwrap();
        assert_eq!(r.prefix, prefix("10.0.0.0/8"));
        assert_eq!(r.hops.len(), 2);
        assert_eq!(r.hops[1], (3, Some(IpAddr::from([192, 168, 2, 1])), false));
        for n in 0..b.len() {
            let _ = route(&b[..n]);
        }
    }

    /// Returns the body of a next hop object with the given attributes.
    fn object(id: u32, attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut b = vec![AF_INET, 0, 4, 0];
        b.extend_from_slice(&0u32.to_ne_bytes());
        attr(&mut b, NHA_ID, &id.to_ne_bytes());
        for (kind, data) in attrs {
            attr(&mut b, *kind, data);
        }
        b
    }

    /// Returns the body of a dumped route to `dst` that names the next hop
    /// object `id` alone.
    fn dumped_through(dst: &str, id: u32) -> Vec<u8> {
        let mut b = dumped(dst, 4, 0, &[(0, [0; 4])]);
        b.truncate(b.len() - 16);
        attr(&mut b, RTA_NH_ID, &id.to_ne_bytes());
        b
    }

    #[test]
    fn a_route_takes_the_next_hops_of_its_object() {
        let one = object(
            7,
            &[
                (NHA_OIF, &2u32.to_ne_bytes()),
                (NHA_GATEWAY, &[10, 77, 0, 9]),
            ],
        );
        let direct = object(8, &[(NHA_OIF, &3u32.to_ne_bytes())]);
        let mut members = Vec::new();
        for id in [7u32, 8] {
            members.extend_from_slice(&id.to_ne_bytes());
            members.extend_from_slice(&[0; 4]);
        }
        let group = object(9, &[(NHA_GROUP, &members)]);
        let drops = object(10, &[(NHA_BLACKHOLE, &[])]);
        let all: BTreeMap<u32, NextHop> = [&one, &direct, &group, &drops]
            .iter()
            .filter_map(|b| next_hop(b))
            .collect();
        assert_eq!(all.len(), 4);
        let via = (2, Some(IpAddr::from([10, 77, 0, 9])), false);
        let held = |id: u32| {
            let mut r = [route(&dumped_through("10.90.0.0/16", id)).unwrap()];
            assert_eq!((r[0].object, r[0].hops.len()), (Some(id), 0));
            through_objects(&mut r, &all).map(|()| r[0].clone())
        };
        assert_eq!(held(7).unwrap().hops, [via]);
        assert_eq!(held(9).unwrap().hops, [via, (3, None, false)]);
        let none = held(10).unwrap();
        assert!(!none.unicast && none.hops.is_empty());
        // An object that is not there is no route of interface 0.
        assert_eq!(held(11).unwrap_err().kind(), io::ErrorKind::Interrupted);
        // A route the kernel gives with its next hop needs no object.
        let mut whole = dumped("10.0.0.0/8", 4, 0, &[(2, [1, 2, 3, 4])]);
        attr(&mut whole, RTA_NH_ID, &7u32.to_ne_bytes());
        assert_eq!(route(&whole).unwrap().object, None);
        for b in [&one, &group] {
            for n in 0..b.len() {
                let _ = next_hop(&b[..n]);
            }
        }
    }

    #[test]
    fn routes_through_objects_are_bounded() {
        let many = NextHop::Group(vec![1; MAX_OBJECT_HOPS / 2 + 1]);
        let objects = BTreeMap::from([(1, NextHop::One((2, None, false))), (9, many)]);
        let r = route(&dumped_through("10.90.0.0/16", 9)).unwrap();
        through_objects(&mut [r.clone()], &objects).unwrap();
        let e = through_objects(&mut [r.clone(), r], &objects).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Other);
    }

    #[test]
    fn an_address_is_alone_where_no_other_is_in_its_network() {
        let rows: Vec<(u16, Vec<u8>)> = ["10.42.0.1/22", "10.42.1.1/22", "10.50.0.1/24"]
            .iter()
            .map(|a| (RTM_NEWADDR, address_body(3, prefix(a))))
            .collect();
        assert!(!is_alone(&rows, 3, prefix("10.42.0.1/22")));
        assert!(is_alone(&rows, 3, prefix("10.50.0.1/24")));
        assert!(is_alone(&rows, 4, prefix("10.42.0.1/22")));
    }

    #[test]
    fn mangled_answers_never_panic() {
        let body = address_body(3, prefix("10.42.0.1/22"));
        let mut buf = message(RTM_NEWADDR, 0, 5, &body);
        buf.extend(message(NLMSG_DONE, 0, 5, &[0; 4]));
        buf.extend(message(
            RTM_NEWROUTE,
            0,
            5,
            &dumped("10.0.0.0/8", 4, 0, &[(2, [1, 2, 3, 4])]),
        ));
        for n in 0..buf.len() {
            let _ = messages(&buf[..n], 5);
            let _ = answer(&buf[..n], 5);
            let _ = attributes(&buf[16..n.max(16)], 8);
            let _ = route(&buf[n.min(buf.len())..]);
        }
        for i in 0..buf.len() {
            for x in [0x01, 0x80, 0xff] {
                let mut c = buf.clone();
                c[i] ^= x;
                let _ = messages(&c, 5);
                let _ = answer(&c, 5);
                let _ = attributes(&c[16..], 8);
                let _ = route(&c[16..]);
            }
        }
    }

    #[test]
    fn random_answers_never_panic() {
        use crate::fuzz::{Rng, mutate, rounds};
        let mut rng = Rng::new(0x41);
        let body = address_body(3, prefix("10.42.0.1/22"));
        let mut dump = message(RTM_NEWADDR, 0, 5, &body);
        dump.extend(message(
            RTM_NEWROUTE,
            0,
            5,
            &dumped("10.0.0.0/8", 4, 0, &[(2, [1, 2, 3, 4]), (3, [5, 6, 7, 8])]),
        ));
        dump.extend(message(NLMSG_DONE, 0, 5, &[0; 4]));
        let mut ack = message(NLMSG_ERROR, 0, 5, &(-17i32).to_ne_bytes());
        ack.extend_from_slice(&[0; 16]);
        let hop = object(7, &[(NHA_OIF, &2u32.to_ne_bytes()), (NHA_GROUP, &[1; 16])]);
        let hops = message(RTM_NEWNEXTHOP, 0, 5, &hop);
        let samples = [dump, ack, hops];
        for _ in 0..rounds() {
            let m = {
                let i = rng.below(samples.len());
                mutate(&mut rng, &samples[i])
            };
            let _ = messages(&m, 5);
            let _ = answer(&m, 5);
            for skip in [8, 12, 16] {
                let _ = attributes(&m, skip);
            }
            let _ = route(m.get(16..).unwrap_or_default());
            let _ = next_hop(m.get(16..).unwrap_or_default());
        }
    }

    #[test]
    fn the_first_address_of_a_network_is_told_with_its_mark() {
        let row = |address: &str, secondary: bool, index: u32| {
            let mut b = address_body(index, prefix(address));
            b[2] = u8::from(secondary);
            (RTM_NEWADDR, b)
        };
        let first = prefix("192.0.2.5/24");
        let rows = [row("192.0.2.5/24", false, 3), row("192.0.2.6/24", true, 3)];
        assert!(is_first(&rows, 3, first));
        // The first is told whether or not others follow it now, since one
        // may come between the look and the removal; a secondary, an
        // address of another interface or one not there is not.
        assert!(is_first(&rows[..1], 3, first));
        assert!(!is_first(&rows, 3, prefix("192.0.2.6/24")));
        assert!(!is_first(&rows, 4, first));
        assert!(!is_first(&rows, 3, prefix("192.0.2.7/24")));
        assert!(!is_first(&rows, 3, prefix("fd00::5/64")));
        // The mark a tagged addition gives is read back.
        let mut marked = address_body(3, prefix("192.0.2.9/24"));
        attr(&mut marked, IFA_PROTO, &[201]);
        let marked = [(RTM_NEWADDR, marked), rows[0].clone()];
        assert_eq!(mark_of(&marked, 3, prefix("192.0.2.9/24")), Some(201));
        assert_eq!(mark_of(&marked, 3, first), None);
        assert_eq!(mark_of(&marked, 4, prefix("192.0.2.9/24")), None);
        let body = &marked[0].1;
        for n in 0..body.len() {
            let cut = [(RTM_NEWADDR, body[..n].to_vec())];
            let _ = is_first(&cut, 3, first);
            let _ = mark_of(&cut, 3, first);
        }
    }

    #[test]
    fn the_record_of_promotion_is_read_as_untrusted() {
        assert_eq!(promotion::parse("7 eth0 0\n"), Some((7, "eth0", "0")));
        for bad in [
            "",
            "eth0 0",
            "7 eth0",
            "7 eth0 x",
            "7 eth0 1 2",
            "x eth0 0",
            "99999999999 eth0 0",
            "7 ../x 0",
            "7 . 0",
            "7 a/b 0",
            "7 0123456789abcdef 0",
            "7 eth0 1234",
        ] {
            assert_eq!(promotion::parse(bad), None, "{bad:?}");
        }
        let line = "12 nt-uplink 0\n";
        for n in 0..line.len() {
            let _ = promotion::parse(&line[..n]);
        }
        let mut rng = crate::fuzz::Rng::new(0x70);
        for _ in 0..crate::fuzz::rounds() {
            let cut = crate::fuzz::mutate(&mut rng, line.as_bytes());
            let _ = promotion::parse(&String::from_utf8_lossy(&cut));
        }
    }

    #[test]
    fn objects_of_another_family_are_no_routes_or_rules_of_ip() {
        let mut mpls = dumped("10.0.0.0/8", 4, 0, &[(2, [1, 2, 3, 4])]);
        assert!(route(&mpls).is_some());
        // MPLS, family 28, whose destination is a label of four bytes.
        mpls[0] = 28;
        assert!(route(&mpls).is_none());
        // An IPv6 route whose destination has the width of IPv4's.
        let mut cut = dumped("10.0.0.0/8", 4, 0, &[(2, [1, 2, 3, 4])]);
        cut[0] = AF_INET6;
        assert!(route(&cut).is_none());
        let mut rule = rule_body(&Rule::new(32767, 254), UNTAGGED);
        assert!(rule_of(&rule).is_some());
        // The rule of multicast routing, family 128.
        rule[0] = 128;
        assert!(rule_of(&rule).is_none());
    }

    #[test]
    fn a_rule_is_removed_only_where_it_comes_first() {
        let broad = Rule::new(1000, 100);
        let narrow = broad.with_users(1000..=1000);
        let (b, n) = (rule_body(&broad, UNTAGGED), rule_body(&narrow, UNTAGGED));
        // The broad rule alone, or first: it is what the removal takes.
        assert_eq!(
            removed_by(std::slice::from_ref(&b), &broad, UNTAGGED),
            Removal::Exact
        );
        assert_eq!(
            removed_by(&[b.clone(), n.clone()], &broad, UNTAGGED),
            Removal::Exact
        );
        // Another program's narrower rule first: the kernel would take it
        // in the broad one's place, so nothing is removed.
        assert_eq!(
            removed_by(&[n.clone(), b.clone()], &broad, UNTAGGED),
            Removal::Another
        );
        // The broad rule gone: nothing is removed, the narrower one stays.
        assert_eq!(
            removed_by(std::slice::from_ref(&n), &broad, UNTAGGED),
            Removal::Gone
        );
        // A removal that names the users takes their rule alone.
        assert_eq!(
            removed_by(&[b.clone(), n.clone()], &narrow, UNTAGGED),
            Removal::Exact
        );
        // Another tag, family or a part the crate never sets is not it.
        assert_eq!(
            removed_by(&[rule_body(&broad, 202)], &broad, UNTAGGED),
            Removal::Gone
        );
        assert_eq!(
            removed_by(&[rule_body(&broad.with_ipv6(), UNTAGGED)], &broad, UNTAGGED),
            Removal::Gone
        );
        let mut marked = b.clone();
        attr(&mut marked, 10, &7u32.to_ne_bytes());
        assert_eq!(
            removed_by(&[marked.clone()], &broad, UNTAGGED),
            Removal::Gone
        );
        assert_eq!(removed_by(&[marked, b], &broad, UNTAGGED), Removal::Another);
    }

    #[test]
    fn rules_are_read_back_and_mangled_ones_never_panic() {
        use crate::fuzz::{Rng, mutate, rounds};
        let rule = Rule::new(31_000, 1000)
            .with_users(10..=20)
            .inverted()
            .with_suppressed_prefix(0);
        let body = rule_body(&rule, 232);
        assert_eq!(rule_of(&body), Some(rule));
        assert_eq!(
            rule_of(&rule_body(&rule.with_ipv6(), 232)),
            Some(rule.with_ipv6())
        );
        for cut in 0..body.len() {
            let _ = rule_of(&body[..cut]);
        }
        let mut rng = Rng::new(0x52);
        for _ in 0..rounds() {
            let _ = rule_of(&mutate(&mut rng, &body));
        }
    }

    #[test]
    fn a_routes_source_is_the_interfaces_first_address_in_its_network() {
        let row = |index, a| (RTM_NEWADDR, address_body(index, prefix(a)));
        let rows = [
            row(4, "10.7.1.9/24"),
            row(3, "10.7.0.5/24"),
            row(3, "2001:db8::5/64"),
            row(3, "10.7.1.5/24"),
            row(3, "10.7.1.6/24"),
        ];
        let of = |net| source_in(&rows, 3, prefix(net));
        assert_eq!(of("10.7.1.0/24"), Some(prefix("10.7.1.5/24")));
        // Another length is another network, and IPv6 chooses for itself.
        assert_eq!(of("10.7.0.0/16"), None);
        assert_eq!(of("2001:db8::/64"), None);
        for n in 0..rows[3].1.len() {
            let _ = source_in(
                &[(RTM_NEWADDR, rows[3].1[..n].to_vec())],
                3,
                prefix("10.7.1.0/24"),
            );
        }
    }
}
