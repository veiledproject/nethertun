//! Routes taken alone from IPv6 router advertisements,
//! [`crate::RouterAdvertisements::RoutesOnly`], where the system cannot take
//! them alone: macOS takes a router's routes, default route and addresses
//! together or nothing, Windows the same, a tunnel the system hands an app
//! nothing, and Linux's kernel routes alone only where it was built for
//! them. An advertisement reaches the
//! system through the program's own writes to the interface, since the
//! program is the other end of its link, so the crate reads each one the
//! program writes: it takes the routes of its Route Information Options
//! (RFC 4191) to prefixes of the shortest length or longer, never a default
//! route, through the router's link-local address, removes one whose
//! lifetime is 0, and lets nothing of the advertisement reach the system,
//! valid or not. A packet with more than eight extension headers, which may
//! hide one, goes no further either. One behind an Authentication Header
//! goes on: the system takes nothing behind such a header it knows no key
//! for. Redirects go no further, and the same holds for an
//! interface that ignores advertisements,
//! [`crate::RouterAdvertisements::Ignore`]. One advertisement gives at most 32 routes, and
//! withdraws at most 256. A thread of
//! its own removes each route when its lifetime ends, as Linux's kernel
//! does.
//!
//! Each route taken is kept with the interface that took it, which an
//! Android tunnel established anew moves to another index while routes are
//! taken, withdrawn or expire: the index is read under the lock of what the
//! crate keeps, where every move happens.
//!
//! Everything here reads a packet the program wrote, so every length is
//! checked before it is read, and an advertisement is taken only where it
//! is whole and valid (RFC 4861, section 6.1.2).

use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use crate::config::{Preference, Prefix, Route, Tag};
use crate::iface::Live;
use crate::state::lock;

/// The most routes taken from advertisements kept for one interface.
const MAX: usize = 256;
/// `shortest` while the interface takes no routes from advertisements.
const OFF: u16 = u16::MAX;
/// How long a route whose removal failed waits before it is tried again.
const RETRY: Duration = Duration::from_secs(5);

/// Adds a route through the interface, or with `false` removes it: through
/// the system's routes, or a tunnel's settings, whose routes are its own.
pub(crate) type Apply = Box<dyn Fn(&Route, bool, Option<Tag>) -> crate::Result<()> + Send + Sync>;
/// Returns whether the system holds a route through the interface already,
/// which the crate then neither takes nor removes.
pub(crate) type Held = Box<dyn Fn(&Route) -> bool + Send + Sync>;

/// What an interface takes from the advertisements the program writes.
pub(crate) struct Advertised {
    /// Itself, which each route it takes is kept with.
    me: Weak<Advertised>,
    /// The interface's name and index, which an Android tunnel established
    /// anew changes.
    live: Arc<Live>,
    /// The shortest prefix taken, or [`OFF`].
    shortest: AtomicU16,
    /// Whether the interface takes nothing of advertisements,
    /// [`crate::RouterAdvertisements::Ignore`].
    ignoring: AtomicBool,
    tag: Mutex<Option<Tag>>,
    /// The preference of the routes taken.
    preference: Mutex<Option<Preference>>,
    /// The destinations of the routes the program described, which no
    /// advertisement takes or removes.
    described: Mutex<Vec<Prefix>>,
    apply: Apply,
    held: Held,
    /// Set once the interface is dropped: a route whose removal is tried
    /// again is kept no more, so that none outlives the interface under
    /// an index the system gives another.
    retired: AtomicBool,
    /// Serialises taking, refreshing, withdrawing and expiring the routes
    /// of this interface, each with the system's change it makes, so that
    /// an expiry that read a route before a refresh never removes the
    /// refreshed one.
    changing: Mutex<()>,
    /// The routes the advertisements written named last, each with the
    /// number of the advertisement and when the lifetime it gave ends,
    /// where it does, at most [`MAX`], and the number of the last one that
    /// a route left out for room named: what [`Advertised::restore`] tells
    /// a route an advertisement named since a change by, and the lifetime
    /// it gave, which a withdrawal gives as ended.
    named: Mutex<(Vec<NamedSince>, u64)>,
}

impl std::fmt::Debug for Advertised {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Advertised")
            .field("index", &self.live.index())
            .field("shortest", &self.shortest)
            .finish_non_exhaustive()
    }
}

/// A route taken from an advertisement: its interface's index, its tag,
/// the route, when its lifetime ends, where it does, what took it, which
/// follows the interface wherever its index goes, and the number of the
/// advertisement that gave its lifetime, which a refresh changes.
pub(crate) type Taken = (
    u32,
    Option<Tag>,
    Route,
    Option<Instant>,
    Weak<Advertised>,
    u64,
);

/// The number of the next lifetime a route is given.
static LIFETIMES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
/// A route [`Advertised::set`] removed: its tag, the route, when its
/// lifetime ends, where it does, and the number of the last advertisement
/// written before.
pub(crate) type Withdrawn = (Option<Tag>, Route, Option<Instant>, u64);

/// The number of the last advertisement written to any interface.
static ADVERTISEMENTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The most routes taken from one advertisement: the rest of its options
/// that give a lifetime are left out, so that one advertisement makes a
/// bounded number of changes inside the program's write.
const MAX_NAMED: usize = 32;
/// The most routes withdrawn by one advertisement: as many as an interface
/// keeps, so that none it took is left past its withdrawal.
const MAX_WITHDRAWN: usize = MAX;
/// Whether the thread that removes routes whose lifetime ended runs.
static EXPIRING: AtomicBool = AtomicBool::new(false);

/// A route an advertisement names: its prefix and its lifetime in seconds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Named {
    pub(crate) prefix: Prefix,
    pub(crate) lifetime: u32,
}

/// The most extension headers looked through for an ICMPv6 message.
const MAX_HEADERS: usize = 8;

/// Returns where the ICMPv6 message of `p`, an IPv6 packet, starts, after
/// any Hop-by-Hop Options, Destination Options, Routing and Fragment
/// headers (RFC 8200, section 4), and whether it came without a Fragment
/// or Routing header; or `None` where `p` carries no ICMPv6 message within
/// its length and [`MAX_HEADERS`] extension headers, or is a fragment other
/// than the first, which carries none of its header.
pub(crate) fn icmpv6(p: &[u8]) -> Option<(usize, bool)> {
    match find(p) {
        Found::At(at, plain) => Some((at, plain)),
        Found::Nothing | Found::TooDeep => None,
    }
}

/// What a search for an ICMPv6 message in a packet comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Found {
    /// The message starts there, and came without a Fragment or Routing
    /// header.
    At(usize, bool),
    /// The packet carries none.
    Nothing,
    /// More than [`MAX_HEADERS`] extension headers come before whatever the
    /// packet carries.
    TooDeep,
}

/// Looks for an ICMPv6 message in `p`, as [`icmpv6`] says.
fn find(p: &[u8]) -> Found {
    if p.len() <= 40 || p[0] >> 4 != 6 {
        return Found::Nothing;
    }
    let end = match u16::from_be_bytes([p[4], p[5]]) {
        // The form of a jumbogram (RFC 2675): Linux reads one to the end of
        // what it was given, whether or not an option names its length.
        0 if p[6] == 0 => p.len(),
        payload => (40 + usize::from(payload)).min(p.len()),
    };
    let (mut next, mut at, mut plain) = (p[6], 40, true);
    for _ in 0..=MAX_HEADERS {
        let len = match next {
            58 if at < end => return Found::At(at, plain),
            // Hop-by-Hop Options, Routing and Destination Options: their
            // length in units of 8 bytes, after the first 8.
            0 | 43 | 60 => match p.get(at + 1) {
                Some(units) => (usize::from(*units) + 1) * 8,
                None => return Found::Nothing,
            },
            // A Fragment header, of 8 bytes.
            44 => 8,
            _ => return Found::Nothing,
        };
        if at + len > end {
            return Found::Nothing;
        }
        // Only the first fragment carries the message's header: in a later
        // one, what follows is the message's middle (RFC 8200, section
        // 4.5).
        if next == 44 && u16::from_be_bytes([p[at + 2], p[at + 3]]) >> 3 != 0 {
            return Found::Nothing;
        }
        // A fragment is never taken (RFC 6980, section 5), and a Routing
        // header changes the destination the checksum covers.
        plain &= next != 43 && next != 44;
        next = p[at];
        at += len;
    }
    Found::TooDeep
}

/// Returns whether `p`, an IP packet, has the shape of a redirect: ICMPv6 of
/// type 137 (RFC 4861, section 4.5), or ICMP of type 5 (RFC 792) that is no
/// later fragment.
fn redirects(p: &[u8]) -> bool {
    match p.first().map(|b| b >> 4) {
        Some(6) => icmpv6(p).is_some_and(|(at, _)| p[at] == 137),
        Some(4) => {
            let at = usize::from(p[0] & 15) * 4;
            at >= 20 && p.len() > at && p[9] == 1 && (p[6] & 0x1f, p[7]) == (0, 0) && p[at] == 5
        }
        _ => false,
    }
}

/// Returns whether `p`, an IP packet, has the shape of a router
/// advertisement, valid or not: IPv6, ICMPv6 of type 134, behind any
/// extension headers. While the interface takes routes from
/// advertisements, none of these reaches the system.
fn shaped(p: &[u8]) -> bool {
    icmpv6(p).is_some_and(|(at, _)| p[at] == 134)
}

/// Returns whether the ICMPv6 message `icmp` of the IPv6 packet whose
/// source and destination are the 32 bytes of `addresses` carries a right
/// checksum (RFC 8200, section 8.1).
fn checksum_ok(addresses: &[u8], icmp: &[u8]) -> bool {
    let words = |b: &[u8]| -> u64 {
        b.chunks(2)
            .map(|c| u64::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
            .sum()
    };
    let len = icmp.len() as u64;
    let mut sum = words(addresses) + (len >> 16) + (len & 0xffff) + 58 + words(icmp);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// Reads `p`, an IP packet, as a router advertisement: returns its router,
/// the link-local source, and the routes its Route Information Options
/// name, or `None` where it is not one, or not a whole and valid one.
///
/// The packet must be IPv6 with its whole payload, ICMPv6 with a right
/// checksum behind any Hop-by-Hop or Destination Options headers but no
/// Fragment or Routing header, a hop limit of 255 from a link-local
/// address, type 134 and
/// code 0, and every option must have a length within the message, none of
/// 0 (RFC 4861, section 6.1.2). A Route Information Option whose length
/// does not fit its prefix's, or whose preference is the reserved one, is
/// left out (RFC 4191, section 2.3). A prefix named twice is named once,
/// with the last lifetime. Past [`MAX_NAMED`] prefixes with a lifetime the
/// rest of those are left out, and past [`MAX_WITHDRAWN`] withdrawals,
/// with a lifetime of 0, the rest of those, a prefix named again among
/// them.
pub(crate) fn read(p: &[u8]) -> Option<(Ipv6Addr, Vec<Named>)> {
    if p.len() < 56 || p[0] >> 4 != 6 || p[7] != 255 {
        return None;
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&p[8..24]).ok()?);
    if source.segments()[0] & 0xffc0 != 0xfe80 {
        return None;
    }
    let end = 40 + usize::from(u16::from_be_bytes([p[4], p[5]]));
    if end > p.len() {
        return None;
    }
    let (icmp, plain) = icmpv6(p)?;
    // Type 134, code 0: a router advertisement, whose options follow its
    // 16 bytes.
    if !plain || end < icmp + 16 || p[icmp] != 134 || p[icmp + 1] != 0 {
        return None;
    }
    if !checksum_ok(&p[8..40], &p[icmp..end]) {
        return None;
    }
    let mut named = Vec::new();
    let (mut lives, mut withdrawals) = (0, 0);
    let mut at = icmp + 16;
    while at < end {
        let len = usize::from(*p.get(at + 1).filter(|_| at + 2 <= end)?) * 8;
        if len == 0 || at + len > end {
            return None;
        }
        let option = &p[at..at + len];
        // Type 24: a route, its prefix's length, its preference, its
        // lifetime, then as much of the prefix as its length needs.
        if option[0] == 24 {
            let bits = option[2];
            let reserved = (option[3] >> 3) & 0b11 == 0b10;
            let fits = match option[1] {
                1 => bits == 0,
                2 => bits <= 64,
                3 => bits <= 128,
                _ => false,
            };
            if fits && !reserved {
                let lifetime = u32::from_be_bytes([option[4], option[5], option[6], option[7]]);
                let mut octets = [0u8; 16];
                let have = (len - 8).min(16);
                octets[..have].copy_from_slice(&option[8..8 + have]);
                if let Ok(prefix) = Prefix::new(IpAddr::V6(Ipv6Addr::from(octets)), bits) {
                    let prefix = prefix.network();
                    // A prefix named again takes the last lifetime given,
                    // and is counted as what that gives it.
                    let at = named.iter().position(|n: &Named| n.prefix == prefix);
                    if let Some(i) = at {
                        if named[i].lifetime == 0 {
                            withdrawals -= 1;
                        } else {
                            lives -= 1;
                        }
                    }
                    let room = if lifetime == 0 {
                        withdrawals < MAX_WITHDRAWN
                    } else {
                        lives < MAX_NAMED
                    };
                    if room {
                        if lifetime == 0 {
                            withdrawals += 1;
                        } else {
                            lives += 1;
                        }
                    }
                    match (at, room) {
                        (Some(i), true) => named[i].lifetime = lifetime,
                        (Some(i), false) => {
                            named.remove(i);
                        }
                        (None, true) => named.push(Named { prefix, lifetime }),
                        (None, false) => {}
                    }
                }
            }
        }
        at += len;
    }
    Some((source, named))
}

/// Returns when a lifetime of `lifetime` seconds given at `now` ends, or
/// `None` for the infinite one: a lifetime of 0 has ended at once.
/// A lifetime past what the system's clock can hold is taken as infinite.
fn ends_of(lifetime: u32, now: Instant) -> Option<Instant> {
    if lifetime == u32::MAX {
        return None;
    }
    now.checked_add(Duration::from_secs(u64::from(lifetime)))
}

/// A route an advertisement named: the route, the number of the
/// advertisement, and when the lifetime it gave ends, where it does.
type NamedSince = (Route, u64, Option<Instant>);

/// What an advertisement written since a change gave a route the change
/// withdrew.
#[derive(Debug, PartialEq, Eq)]
enum Since {
    /// None named it.
    Not,
    /// One named it, with a lifetime that ends then, where it does.
    Gave(Option<Instant>),
    /// One may have, but its record made room for another's.
    Unknown,
}

/// Returns whether `prefix` may be taken where the shortest prefix taken
/// is `shortest`: never a default route, whatever `shortest` is.
fn admitted(prefix: Prefix, shortest: u16) -> bool {
    prefix.prefix_len() > 0 && u16::from(prefix.prefix_len()) >= shortest
}

impl Advertised {
    pub(crate) fn new(live: Arc<Live>, apply: Apply, held: Held) -> Arc<Advertised> {
        Arc::new_cyclic(|me| Advertised {
            me: me.clone(),
            live,
            shortest: AtomicU16::new(OFF),
            ignoring: AtomicBool::new(false),
            tag: Mutex::new(None),
            preference: Mutex::new(None),
            described: Mutex::new(Vec::new()),
            apply,
            held,
            retired: AtomicBool::new(false),
            changing: Mutex::new(()),
            named: Mutex::new((Vec::new(), 0)),
        })
    }

    /// Keeps no route for the interface from now on, as it goes. A change
    /// in progress, such as an expiry, ends first, and none acts after.
    pub(crate) fn retire(&self) {
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        self.retired.store(true, Ordering::Release);
    }

    /// Takes routes to prefixes of `shortest` or longer, or with `None`
    /// none, marked with `tag`, and none to the destination of a route of
    /// `described`, the program's own; removes those taken that this leaves
    /// out, each with the tag it was taken with, and adds each it removed
    /// to `withdrawn`, for [`Advertised::restore`] to put back where the
    /// change this is part of fails.
    ///
    /// # Errors
    ///
    /// Fails where the removal of a route taken fails: the crate keeps the
    /// route, which a later change, its withdrawal or the end of its
    /// lifetime removes.
    pub(crate) fn set(
        &self,
        shortest: Option<u8>,
        tag: Option<Tag>,
        described: &[Route],
        withdrawn: &mut Vec<Withdrawn>,
    ) -> crate::Result<()> {
        let limit = shortest.map_or(OFF, u16::from);
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        // Taken routes go where the interface takes none any more, where
        // the new policy refuses their prefix, and where a route of the
        // program's own comes to their destination.
        let seen = ADVERTISEMENTS.load(Ordering::Acquire);
        let gone: Vec<Withdrawn> = lock()
            .taken
            .iter()
            .filter(|t| {
                Weak::ptr_eq(&t.4, &self.me)
                    && (shortest.is_none()
                        || !admitted(t.2.destination(), limit)
                        || described
                            .iter()
                            .any(|d| d.destination() == t.2.destination()))
            })
            .map(|t| (t.1, t.2, t.3, seen))
            .collect();
        self.shortest.store(limit, Ordering::Release);
        *self.tag.lock().unwrap_or_else(PoisonError::into_inner) = tag;
        *self
            .described
            .lock()
            .unwrap_or_else(PoisonError::into_inner) =
            described.iter().map(Route::destination).collect();
        let mut failed = None;
        for (t, r, ends, seen) in gone {
            match (self.apply)(&r, false, t) {
                Ok(()) => {
                    self.forget(&r);
                    withdrawn.push((t, r, ends, seen));
                }
                Err(e) => {
                    failed.get_or_insert(e);
                }
            }
        }
        if let Err(e) = self.reorder(seen, withdrawn) {
            failed.get_or_insert(e);
        }
        failed.map_or(Ok(()), Err)
    }

    /// Has the routes taken from now on carry `preference`; those taken
    /// before follow at the next [`Advertised::set`].
    pub(crate) fn prefer(&self, preference: Option<Preference>) {
        *self
            .preference
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = preference;
    }

    fn preference(&self) -> Option<Preference> {
        *self
            .preference
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds each route taken with another preference than the interface's
    /// again with that one, in the turn at changing them. One that cannot
    /// be is added to `withdrawn`, with `seen`, the last advertisement
    /// written before.
    fn reorder(&self, seen: u64, withdrawn: &mut Vec<Withdrawn>) -> crate::Result<()> {
        let preference = self.preference();
        let others: Vec<Taken> = lock()
            .taken
            .iter()
            .filter(|t| Weak::ptr_eq(&t.4, &self.me) && t.2.preference() != preference)
            .cloned()
            .collect();
        let mut failed = None;
        for (index, tag, old, ends, ..) in others {
            // The program holds the same route with that preference itself:
            // it stays the program's, and this one as it was taken.
            if crate::prefer::entry(index, &old.held_preference(preference)).is_some() {
                continue;
            }
            if let Err(e) = (self.apply)(&old, false, tag) {
                failed.get_or_insert(e);
                continue;
            }
            self.forget(&old);
            let new = old.held_preference(preference);
            let added = match self.keep(tag, new, ends) {
                Ok(()) => (self.apply)(&new, true, tag).inspect_err(|_| self.forget(&new)),
                Err(Refusal::Retired) => continue,
                Err(e) => Err(e.error(&new)),
            };
            if let Err(e) = added {
                withdrawn.push((tag, old, ends, seen));
                failed.get_or_insert(e);
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Takes again each route of `withdrawn`, which [`Advertised::set`]
    /// removed for a change that failed, with its tag and what is left of
    /// its lifetime, or the lifetime an advertisement gave it since; one
    /// whose lifetime ended meanwhile stays out, and so does one an
    /// advertisement withdrew since, one taken again since, and one the
    /// system holds now, as another's.
    ///
    /// # Errors
    ///
    /// Fails where the system refuses a route, or where the crate cannot
    /// keep one whose lifetime has not ended, such as where the thread that
    /// ends lifetimes cannot start: the route then stays out until an
    /// advertisement names it again, and the rest are taken.
    pub(crate) fn restore(&self, withdrawn: &[Withdrawn]) -> crate::Result<()> {
        // Taken under the same turn as every other change of the routes,
        // so that an expiry never acts on a route halfway restored.
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let mut failed = None;
        for (tag, route, ends, seen) in withdrawn {
            // An advertisement written since gives the route its lifetime,
            // whether or not the policy of the change let it take the
            // route; a withdrawal gives one that has ended.
            let ends = match self.named_since(route, *seen) {
                Since::Not => *ends,
                Since::Gave(ends) => ends,
                Since::Unknown => continue,
            };
            // A route whose lifetime ended meanwhile stays out, and so does
            // one taken again since, one the system holds as another's, and
            // every route of an interface that goes.
            if ends.is_some_and(|e| e <= now) || self.owns(route).is_some() || (self.held)(route) {
                continue;
            }
            match self.keep(*tag, *route, ends) {
                Ok(()) => {}
                Err(Refusal::Retired) => continue,
                Err(e) => {
                    failed.get_or_insert(e.error(route));
                    continue;
                }
            }
            if let Err(e) = (self.apply)(route, true, *tag) {
                self.forget(route);
                failed.get_or_insert(e);
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Records that the advertisement numbered `number` named `route`,
    /// with a lifetime that ends at `ends`, where it does.
    fn name(&self, route: Route, number: u64, ends: Option<Instant>) {
        let mut named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
        let (all, floor) = &mut *named;
        all.retain(|(r, _, _)| *r != route);
        if all.len() >= MAX {
            // The oldest makes room; what it named is taken as named by
            // the last advertisement left out, with a lifetime not known,
            // which no restore passes.
            let oldest = all.remove(0);
            *floor = (*floor).max(oldest.1);
        }
        all.push((route, number, ends));
    }

    /// Returns what an advertisement numbered after `seen` gave `route`.
    fn named_since(&self, route: &Route, seen: u64) -> Since {
        let named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
        let (all, floor) = &*named;
        // Named as advertised, without the preference it is taken with.
        let route = route.held_preference(None);
        match all.iter().find(|(r, _, _)| *r == route) {
            Some((_, n, ends)) if *n > seen => Since::Gave(*ends),
            Some(_) => Since::Not,
            None if *floor > seen => Since::Unknown,
            None => Since::Not,
        }
    }

    /// Keeps whether the interface ignores advertisements and redirects,
    /// which then go no further than [`Advertised::written`]. A system that
    /// has a setting for it is told as well; an app on Android cannot set
    /// one, and its tunnel would take an address from an advertisement.
    pub(crate) fn ignore(&self, ignoring: bool) {
        self.ignoring.store(ignoring, Ordering::Release);
    }

    /// Returns whether anything the program writes goes no further here.
    pub(crate) fn filters(&self) -> bool {
        self.ignoring.load(Ordering::Acquire) || self.active()
    }

    /// Returns whether the interface takes routes from advertisements.
    pub(crate) fn active(&self) -> bool {
        self.shortest.load(Ordering::Acquire) != OFF
    }

    /// Takes the routes of `ip`, an IP packet the program writes, where it
    /// is a whole and valid router advertisement and the interface takes
    /// them, and returns whether it goes no further: where the interface
    /// takes those routes alone or ignores advertisements, that is anything
    /// with the shape of an advertisement or a redirect, valid or not, and a
    /// packet with more extension headers than the crate reads through.
    pub(crate) fn written(&self, ip: &[u8]) -> bool {
        let ignoring = self.ignoring.load(Ordering::Acquire);
        if (ignoring || self.active()) && (redirects(ip) || find(ip) == Found::TooDeep) {
            return true;
        }
        if !shaped(ip) {
            return false;
        }
        let Some((router, named)) = read(ip) else {
            return ignoring || self.active();
        };
        // The advertisement is numbered, and what it names recorded, under
        // the turn that a change of the policy takes too, even while the
        // interface takes nothing: a change that withdraws a route reads
        // the number of the last advertisement under that turn, so an
        // advertisement written beside it comes wholly before or after,
        // and an undoing never restores a route a withdrawal written
        // meanwhile named.
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let number = ADVERTISEMENTS.fetch_add(1, Ordering::AcqRel) + 1;
        let now = Instant::now();
        for n in &named {
            self.name(
                Route::new(n.prefix).with_gateway(IpAddr::V6(router)),
                number,
                ends_of(n.lifetime, now),
            );
        }
        // The limit, tag and destinations of one policy, read under that
        // turn; an interface that goes takes nothing more.
        let shortest = self.shortest.load(Ordering::Acquire);
        if shortest == OFF {
            return ignoring;
        }
        if self.retired.load(Ordering::Acquire) {
            return true;
        }
        let tag = *self.tag.lock().unwrap_or_else(PoisonError::into_inner);
        let preference = self.preference();
        let described = self
            .described
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for n in named {
            let route = Route::new(n.prefix).with_gateway(IpAddr::V6(router));
            let ours = self.owns(&route);
            // A route taken already is refreshed and withdrawn as taken.
            let route = ours.map_or(route.held_preference(preference), |(r, _)| r);
            if n.lifetime == 0 {
                // Only a route an advertisement gave goes with one, whatever
                // the interface takes now; it stays kept where its removal
                // fails, for a later one.
                if let Some((_, t)) = ours
                    && (self.apply)(&route, false, t).is_ok()
                {
                    self.forget(&route);
                }
                continue;
            }
            if !admitted(n.prefix, shortest) || described.contains(&n.prefix) {
                continue;
            }
            // A route the system holds already is not the advertisement's
            // to take, nor later to remove.
            if ours.is_none() && (self.held)(&route) {
                continue;
            }
            // A new route is kept first, so that the interface's check
            // knows it as an advertisement's; a route the table has no room
            // for is not taken. A refreshed route keeps the tag it was
            // taken with, which the system holds it with, until it goes,
            // and takes its new lifetime only once the system holds it
            // again: where that fails, it keeps the lifetime it had.
            let ends = ends_of(n.lifetime, now);
            let tag = ours.map_or(tag, |(_, t)| t);
            // A refresh the system refuses leaves the route as it was kept,
            // with its lifetime: the system still holds it.
            let before = self.kept(&route);
            if self.keep(tag, route, ends).is_ok() && (self.apply)(&route, true, tag).is_err() {
                match before {
                    Some(t) => self.put_back(t),
                    None => self.forget(&route),
                }
            }
        }
        true
    }

    /// Returns what this interface keeps of `route`, where it took it.
    fn kept(&self, route: &Route) -> Option<Taken> {
        lock()
            .taken
            .iter()
            .find(|t| Weak::ptr_eq(&t.4, &self.me) && t.2 == *route)
            .cloned()
    }

    /// Keeps `taken` again in place of what is kept of its route, and
    /// gives the emulators what is kept now.
    ///
    /// A route whose lifetime ends needs the thread that removes it, which
    /// may have stopped while the refresh that failed gave the route none:
    /// it starts again here.
    fn put_back(&self, taken: Taken) {
        {
            let mut state = lock();
            let ends = taken.3.is_some();
            state
                .taken
                .retain(|t| !(Weak::ptr_eq(&t.4, &self.me) && t.2 == taken.2));
            state.taken.push(taken);
            // Started under the lock, where the thread says it has stopped.
            // Where it cannot start, the route stays until the next route
            // whose lifetime ends starts it, as nothing else can remove it.
            if ends && !EXPIRING.load(Ordering::Acquire) && expiring().is_ok() {
                EXPIRING.store(true, Ordering::Release);
            }
        }
        crate::iface::refresh_emulators();
    }

    /// Returns the route this interface took from an advertisement that is
    /// `route`, with the tag it was taken with: its destination and gateway
    /// tell it.
    fn owns(&self, route: &Route) -> Option<(Route, Option<Tag>)> {
        lock()
            .taken
            .iter()
            .find(|t| {
                Weak::ptr_eq(&t.4, &self.me)
                    && t.2.destination() == route.destination()
                    && t.2.gateway() == route.gateway()
            })
            .map(|t| (t.2, t.1))
    }

    /// Keeps `route`, taken with `tag`, until `ends`, under the index the
    /// interface has now, and fails where it keeps it not: the interface
    /// keeps [`MAX`] at most, and a route whose lifetime ends is kept only
    /// where the thread that removes it runs, so that none is left past
    /// its lifetime. Where that thread cannot start, what was kept stays
    /// as it was.
    fn keep(&self, tag: Option<Tag>, route: Route, ends: Option<Instant>) -> Result<(), Refusal> {
        let mut state = lock();
        // Read under the lock, which the interface's drop takes after it
        // retires this, to forget what it kept.
        if self.retired.load(Ordering::Acquire) {
            return Err(Refusal::Retired);
        }
        // Read under the lock, where every move of the index happens.
        let index = self.live.index();
        let all = &mut state.taken;
        let others = all
            .iter()
            .filter(|t| Weak::ptr_eq(&t.4, &self.me) && t.2 != route)
            .count();
        if others >= MAX {
            return Err(Refusal::Full);
        }
        // Started under the lock, where the thread says it has stopped.
        if ends.is_some() && !EXPIRING.load(Ordering::Acquire) {
            expiring().map_err(Refusal::Thread)?;
            EXPIRING.store(true, Ordering::Release);
        }
        all.retain(|t| !(Weak::ptr_eq(&t.4, &self.me) && t.2 == route));
        let lifetime = LIFETIMES.fetch_add(1, Ordering::Relaxed);
        all.push((index, tag, route, ends, self.me.clone(), lifetime));
        Ok(())
    }

    /// Forgets `route`, which this interface took, and gives the emulators
    /// what is kept now: the system's change came before, and an emulator
    /// that read the routes during it read this one still there.
    fn forget(&self, route: &Route) {
        lock()
            .taken
            .retain(|t| !(Weak::ptr_eq(&t.4, &self.me) && t.2 == *route));
        crate::iface::refresh_emulators();
    }
}

/// Starts the thread that removes routes whose lifetime ended. The caller
/// holds the lock of what the crate keeps, and marks it started.
fn expiring() -> std::io::Result<()> {
    // The thread stays in the network namespace of the one that starts it.
    #[cfg(target_os = "linux")]
    crate::sys::netns::here()?;
    refused_here().and_then(|()| {
        std::thread::Builder::new()
            .name("nethertun-advertised".to_string())
            .spawn(expire)
            .map(drop)
    })
}

/// Why a route is not kept.
#[derive(Debug)]
enum Refusal {
    /// The interface goes.
    Retired,
    /// The interface keeps [`MAX`] routes already.
    Full,
    /// The thread that removes routes whose lifetime ends could not start.
    Thread(std::io::Error),
}

impl Refusal {
    /// Returns the error of keeping `route` refused.
    fn error(self, route: &Route) -> crate::Error {
        let what = format!("keeping the advertised route {route}");
        match self {
            Refusal::Retired => crate::Error::new(
                crate::ErrorKind::Gone,
                format!("{what}: the interface is going"),
            ),
            Refusal::Full => crate::Error::new(
                crate::ErrorKind::Refused,
                format!("{what}: the interface keeps {MAX} advertised routes already"),
            ),
            Refusal::Thread(e) => crate::Error::system(what, e),
        }
    }
}

/// Returns whether interface `index` holds `route` from an advertisement:
/// a route the program did not describe, which the interface's check
/// leaves out. Its destination and gateway are what tell it.
pub(crate) fn taken(index: u32, route: &Route) -> bool {
    lock().taken.iter().any(|t| {
        t.0 == index && t.2.destination() == route.destination() && t.2.gateway() == route.gateway()
    })
}

/// Returns whether an advertisement holds this particular route. Other
/// tables, preferences and scopes have their own claims.
pub(crate) fn owns(index: u32, route: &Route) -> bool {
    lock()
        .taken
        .iter()
        .any(|t| t.0 == index && crate::prefer::exactly(&t.2, t.2.preference(), route))
}

/// Forgets the lifetime of an advertised route that the program replaced.
/// Its gateway must leave the emulator with the route, and expiry must
/// not remove a replacement with the same gateway.
pub(crate) fn replaced(index: u32, route: &Route) {
    lock()
        .taken
        .retain(|t| t.0 != index || !crate::prefer::exactly(&t.2, t.2.preference(), route));
}

/// Returns the routes interface `index` holds from advertisements.
pub(crate) fn routes_of(index: u32) -> Vec<Route> {
    lock()
        .taken
        .iter()
        .filter(|t| t.0 == index)
        .map(|t| t.2)
        .collect()
}

/// Returns whether interface `index` holds a route to `destination` from
/// an advertisement: one that goes when the program describes a route of
/// its own there.
pub(crate) fn takes(index: u32, destination: Prefix) -> bool {
    lock()
        .taken
        .iter()
        .any(|t| t.0 == index && t.2.destination() == destination)
}

/// Removes each route whose lifetime ended, until none is left that ends,
/// through the interface that took it, wherever its index went. One whose
/// removal fails is tried again after [`RETRY`], while its interface is
/// there.
///
/// Each route is looked at again under its interface's serialisation
/// before it is removed: one refreshed since it was read keeps its new
/// lifetime, and its route stays.
fn expire() {
    loop {
        let now = Instant::now();
        let ended: Vec<(Weak<Advertised>, Route, u64)> = lock()
            .taken
            .iter()
            .filter(|t| t.3.is_some_and(|e| e <= now))
            .map(|t| (t.4.clone(), t.2, t.5))
            .collect();
        for (owner, route, lifetime) in ended {
            let Some(a) = owner.upgrade() else {
                // An interface that went took its routes with it.
                lock()
                    .taken
                    .retain(|t| !(Weak::ptr_eq(&t.4, &owner) && t.5 == lifetime));
                continue;
            };
            a.end(&route, lifetime);
        }
        {
            let state = lock();
            if !state.taken.iter().any(|t| t.3.is_some()) {
                EXPIRING.store(false, Ordering::Release);
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

impl Advertised {
    /// Removes `route`, whose lifetime numbered `lifetime` ended, where it
    /// still has that lifetime: outside the lock of what the crate keeps,
    /// as the removal may reach the system, and under this interface's
    /// serialisation, so that no refresh comes between.
    fn end(&self, route: &Route, lifetime: u64) {
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        // The interface went: what it kept goes with it, not through an
        // index the system may give another.
        if self.retired.load(Ordering::Acquire) {
            lock()
                .taken
                .retain(|t| !(Weak::ptr_eq(&t.4, &self.me) && t.5 == lifetime));
            return;
        }
        let tag = lock()
            .taken
            .iter()
            .find(|t| Weak::ptr_eq(&t.4, &self.me) && t.2 == *route && t.5 == lifetime)
            .map(|t| t.1);
        let Some(tag) = tag else {
            return;
        };
        let removed = (self.apply)(route, false, tag).is_ok();
        {
            let mut state = lock();
            let all = &mut state.taken;
            if removed {
                all.retain(|t| !(Weak::ptr_eq(&t.4, &self.me) && t.5 == lifetime));
            } else if let Some(t) = all
                .iter_mut()
                .find(|t| Weak::ptr_eq(&t.4, &self.me) && t.5 == lifetime)
            {
                t.3 = Some(Instant::now() + RETRY);
            }
        }
        // The emulators follow what is kept once the route is gone from it.
        if removed {
            crate::iface::refresh_emulators();
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Whether the system refuses the next thread this thread starts, once.
    static REFUSE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Refuses a thread where a test asked; never outside the crate's own
/// tests.
#[cfg(test)]
fn refused_here() -> std::io::Result<()> {
    if REFUSE.take() {
        return Err(std::io::Error::other("refused, as the test asked"));
    }
    Ok(())
}

#[cfg(not(test))]
#[expect(clippy::unnecessary_wraps, reason = "fails in the crate's own tests")]
fn refused_here() -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Each addition or removal, with its tag.
    type Calls = Arc<Mutex<Vec<(bool, Option<Tag>)>>>;

    /// Returns an interface taking routes whose additions and removals are
    /// recorded, each with its tag.
    fn tagged(index: u32) -> (Arc<Advertised>, Calls) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&calls);
        let apply: Apply = Box::new(move |_, add, tag| {
            seen.lock().unwrap().push((add, tag));
            Ok(())
        });
        let live = Arc::new(Live::new(String::new(), index));
        (Advertised::new(live, apply, Box::new(|_| false)), calls)
    }

    #[test]
    fn a_refreshed_route_keeps_the_tag_the_system_holds_it_with() {
        let _serial = crate::state::serial();
        let (a, calls) = tagged(9_200_001);
        let (t1, t2) = (Tag::new(201).ok(), Tag::new(202).ok());
        a.set(Some(48), t1, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:a::", 48, 1800)));
        // The tag changes, the same advertisement refreshes the route, and
        // a withdrawal takes it: with the tag the system holds it with.
        a.set(Some(48), t2, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:a::", 48, 1800)));
        a.written(&advertisement(&route_option("2001:db8:a::", 48, 0)));
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            [(true, t1), (true, t1), (false, t1)]
        );
        // A new route takes the new tag.
        a.written(&advertisement(&route_option("2001:db8:b::", 48, u32::MAX)));
        assert_eq!(calls.lock().unwrap().last(), Some(&(true, t2)));
        crate::state::gone(9_200_001);
    }

    #[test]
    fn an_expiry_read_before_a_refresh_leaves_the_refreshed_route() {
        let _serial = crate::state::serial();
        let (a, calls) = tagged(9_200_002);
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:c::", 48, 1)));
        let route =
            Route::new("2001:db8:c::/48".parse().unwrap()).with_gateway("fe80::1".parse().unwrap());
        let lifetime = |a: &Advertised| {
            lock()
                .taken
                .iter()
                .find(|t| Weak::ptr_eq(&t.4, &a.me) && t.2 == route)
                .map(|t| t.5)
                .unwrap()
        };
        let old = lifetime(&a);
        // A refresh for an hour comes between the expiry's reading and its
        // removal: the route stays, with its new lifetime.
        a.written(&advertisement(&route_option("2001:db8:c::", 48, 3600)));
        a.end(&route, old);
        assert!(taken(9_200_002, &route));
        assert!(!calls.lock().unwrap().iter().any(|(add, _)| !add));
        // The expiry of the lifetime it has goes through.
        let new = lifetime(&a);
        a.end(&route, new);
        assert!(!taken(9_200_002, &route));
        crate::state::gone(9_200_002);
    }

    #[test]
    fn a_route_with_a_lifetime_is_not_taken_without_its_expiry() {
        let _serial = crate::state::serial();
        // Where no expiring thread runs, one must start for the route: the
        // one another test started ends once its routes have gone.
        let end = Instant::now() + Duration::from_secs(10);
        while EXPIRING.load(Ordering::Acquire) {
            assert!(Instant::now() < end, "the expiring thread did not end");
            std::thread::sleep(Duration::from_millis(50));
        }
        let (a, calls) = tagged(9_200_003);
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        REFUSE.set(true);
        a.written(&advertisement(&route_option("2001:db8:d::", 48, 1800)));
        let route =
            Route::new("2001:db8:d::/48".parse().unwrap()).with_gateway("fe80::1".parse().unwrap());
        assert!(!taken(9_200_003, &route));
        assert!(calls.lock().unwrap().is_empty());
        // Once a thread can start, the route is taken.
        a.written(&advertisement(&route_option("2001:db8:d::", 48, 1800)));
        assert!(taken(9_200_003, &route));
        crate::state::gone(9_200_003);
    }

    #[test]
    fn an_emulated_tap_forgets_the_next_hop_of_a_withdrawn_route() {
        let _serial = crate::state::serial();
        let index = 9_200_004;
        let live = Arc::new(Live::new(String::new(), index));
        let emulator = Arc::new(Mutex::new(crate::emulate::Emulator::new(
            [2, 0, 0, 0, 0, 1],
            &[],
            &[],
        )));
        crate::state::made(&live, None, None, Some(&emulator));
        // The system's change refreshes the emulators while the route is
        // still kept, as a desktop's removal of a route does.
        let apply: Apply = Box::new(|_, _, _| {
            crate::iface::refresh_emulators();
            Ok(())
        });
        let a = Advertised::new(Arc::clone(&live), apply, Box::new(|_| false));
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:a::", 48, u32::MAX)));
        assert_eq!(emulator.lock().unwrap().routes().len(), 1);
        a.written(&advertisement(&route_option("2001:db8:a::", 48, 0)));
        assert_eq!(emulator.lock().unwrap().routes(), &[]);
        // And so where its lifetime ends.
        a.written(&advertisement(&route_option("2001:db8:b::", 48, 1)));
        assert_eq!(emulator.lock().unwrap().routes().len(), 1);
        let route =
            Route::new("2001:db8:b::/48".parse().unwrap()).with_gateway("fe80::1".parse().unwrap());
        let lifetime = a.kept(&route).unwrap().5;
        a.end(&route, lifetime);
        assert_eq!(emulator.lock().unwrap().routes(), &[]);
        crate::state::gone(index);
    }

    #[test]
    fn a_refused_refresh_keeps_the_route_and_its_lifetime() {
        let _serial = crate::state::serial();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        // The second addition, the refresh, fails.
        let apply: Apply = Box::new(move |_, add, _| {
            if add && seen.fetch_add(1, Ordering::AcqRel) == 1 {
                return Err(crate::Error::new(crate::ErrorKind::Other, "refused"));
            }
            Ok(())
        });
        let live = Arc::new(Live::new(String::new(), 9_200_005));
        let a = Advertised::new(live, apply, Box::new(|_| false));
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:e::", 48, 1800)));
        let route =
            Route::new("2001:db8:e::/48".parse().unwrap()).with_gateway("fe80::1".parse().unwrap());
        let before = a.kept(&route).unwrap();
        a.written(&advertisement(&route_option("2001:db8:e::", 48, 3600)));
        let after = a.kept(&route).unwrap();
        assert_eq!((after.3, after.5), (before.3, before.5));
        crate::state::gone(9_200_005);
    }

    #[test]
    fn a_rollback_that_cannot_keep_a_live_route_says_so() {
        let _serial = crate::state::serial();
        let end = Instant::now() + Duration::from_secs(10);
        while EXPIRING.load(Ordering::Acquire) {
            assert!(Instant::now() < end, "the expiring thread did not end");
            std::thread::sleep(Duration::from_millis(50));
        }
        let (a, calls) = tagged(9_200_006);
        let route =
            Route::new("2001:db8:f::/48".parse().unwrap()).with_gateway("fe80::1".parse().unwrap());
        let live = Some(Instant::now() + Duration::from_secs(600));
        let expired = Some(Instant::now());
        let other =
            Route::new("2001:db8:9::/48".parse().unwrap()).with_gateway("fe80::1".parse().unwrap());
        // The thread for the live route's lifetime is refused: the rollback
        // fails, and an expired route is left out quietly.
        REFUSE.set(true);
        let e = a
            .restore(&[
                (None, other, expired, u64::MAX),
                (None, route, live, u64::MAX),
            ])
            .unwrap_err();
        assert_eq!(e.kind(), crate::ErrorKind::Other, "{e}");
        assert!(calls.lock().unwrap().is_empty());
        a.restore(&[(None, route, live, u64::MAX)]).unwrap();
        assert!(taken(9_200_006, &route));
        crate::state::gone(9_200_006);
    }

    #[test]
    fn an_advertisement_behind_extension_headers_is_read() {
        let plain = advertisement(&route_option("2001:db8:1::", 48, 1800));
        // A Destination Options header of 8 bytes, padding alone, between
        // the IPv6 header and the message.
        let with = |next: u8, header: &[u8]| {
            let mut p = plain[..40].to_vec();
            let len = u16::from_be_bytes([p[4], p[5]]) + u16::try_from(header.len()).unwrap();
            p[4..6].copy_from_slice(&len.to_be_bytes());
            p[6] = next;
            p.extend_from_slice(header);
            p.extend_from_slice(&plain[40..]);
            p
        };
        let options = with(60, &[58, 0, 1, 4, 0, 0, 0, 0]);
        assert!(shaped(&options));
        assert_eq!(read(&options).unwrap().1, read(&plain).unwrap().1);
        // A fragment is never taken, but goes no further.
        let fragment = with(44, &[58, 0, 0, 0, 0, 0, 0, 1]);
        assert!(shaped(&fragment));
        assert!(read(&fragment).is_none());
        // A later fragment, whose payload starts with 134 as it may, is no
        // advertisement and goes on to the system.
        let later = with(44, &[58, 0, 0, 0x08, 0, 0, 0, 1]);
        assert!(!shaped(&later));
        // Cut at every length, neither panics.
        for n in 0..options.len() {
            let _ = shaped(&options[..n]);
            let _ = read(&options[..n]);
        }
    }

    /// Returns a router advertisement from `fe80::1` with `options`, with
    /// its checksum.
    fn advertisement(options: &[u8]) -> Vec<u8> {
        let len = u16::try_from(16 + options.len()).unwrap();
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&len.to_be_bytes());
        p.extend_from_slice(&[58, 255]);
        p.extend_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
        p.extend_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
        p.extend_from_slice(&[134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(options);
        sum(&mut p);
        p
    }

    /// Gives the advertisement `p` its checksum.
    fn sum(p: &mut [u8]) {
        p[42] = 0;
        p[43] = 0;
        let mut acc: u64 = p[8..40]
            .chunks(2)
            .chain(p[40..].chunks(2))
            .map(|c| u64::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
            .sum();
        acc += (p.len() - 40) as u64 + 58;
        while acc > 0xffff {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        let checksum = !u16::try_from(acc).unwrap();
        p[42..44].copy_from_slice(&checksum.to_be_bytes());
    }

    fn route_option(prefix: &str, bits: u8, lifetime: u32) -> Vec<u8> {
        let octets = prefix.parse::<Ipv6Addr>().unwrap().octets();
        let mut o = vec![24, 3, bits, 0];
        o.extend_from_slice(&lifetime.to_be_bytes());
        o.extend_from_slice(&octets);
        o
    }

    #[test]
    fn routes_are_read_from_an_advertisement() {
        let mut options = route_option("2001:db8:1::", 48, 1800);
        // A prefix information option, which names no route here.
        options.extend_from_slice(&[3, 4, 64, 0xc0]);
        options.extend_from_slice(&[0; 28]);
        options.extend(route_option("2001:db8:2::", 32, u32::MAX));
        let (router, named) = read(&advertisement(&options)).unwrap();
        assert_eq!(router, "fe80::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(
            named,
            [
                Named {
                    prefix: "2001:db8:1::/48".parse().unwrap(),
                    lifetime: 1800
                },
                Named {
                    prefix: "2001:db8::/32".parse().unwrap(),
                    lifetime: u32::MAX
                },
            ]
        );
        // The shorter lengths an option may have for its prefix.
        let mut short = route_option("2001:db8:3::", 48, 60);
        short.truncate(16);
        short[1] = 2;
        let mut default = route_option("::", 0, 60);
        default.truncate(8);
        default[1] = 1;
        short.extend(default);
        let (_, named) = read(&advertisement(&short)).unwrap();
        assert_eq!(named.len(), 2);
    }

    #[test]
    fn what_is_not_an_advertisement_is_left() {
        let mut p = advertisement(&route_option("2001:db8:1::", 48, 1800));
        assert!(read(&p).is_some());
        p[7] = 64;
        assert!(read(&p).is_none());
        let mut p = advertisement(&[]);
        p[8] = 0x20;
        assert!(read(&p).is_none());
    }

    #[test]
    fn an_advertisement_is_taken_only_whole_and_valid() {
        let valid = route_option("2001:db8:1::", 48, 1800);
        // A wrong checksum.
        let mut p = advertisement(&valid);
        p[43] ^= 1;
        assert!(read(&p).is_none());
        // A payload longer than the packet: cut short on the way.
        let mut p = advertisement(&valid);
        p.truncate(p.len() - 1);
        assert!(read(&p).is_none());
        // An option of length 0 after a valid one, or one past the end:
        // the whole message goes.
        let mut zero = valid.clone();
        zero.extend_from_slice(&[24, 0, 0, 0, 0, 0, 0, 0]);
        assert!(read(&advertisement(&zero)).is_none());
        let mut past = valid.clone();
        past.extend_from_slice(&[24, 4, 0, 0, 0, 0, 0, 0]);
        assert!(read(&advertisement(&past)).is_none());
        // An option of the reserved preference, or whose length does not
        // fit its prefix, is left out alone.
        let mut reserved = route_option("2001:db8:2::", 48, 1800);
        reserved[3] = 0b10 << 3;
        let mut unfit = route_option("2001:db8:3::", 72, 1800);
        unfit.truncate(16);
        unfit[1] = 2;
        let mut both = valid.clone();
        both.extend(reserved);
        both.extend(unfit);
        let (_, named) = read(&advertisement(&both)).unwrap();
        assert_eq!(named.len(), 1);
    }

    #[test]
    fn mangled_advertisements_never_panic() {
        let p = advertisement(&route_option("2001:db8:1::", 48, 1800));
        for n in 0..p.len() {
            let _ = read(&p[..n]);
        }
        let mut rng = crate::fuzz::Rng::new(0x61);
        for _ in 0..crate::fuzz::rounds() {
            let mut m = crate::fuzz::mutate(&mut rng, &p);
            let _ = read(&m);
            // With its checksum made right, so the options are read too.
            if m.len() >= 44 {
                sum(&mut m);
                let _ = read(&m);
            }
        }
    }

    /// Gives `p`, an IPv6 packet, the checksum its ICMPv6 message needs,
    /// wherever its extension headers leave it.
    fn seal(p: &mut [u8]) {
        let Some((at, _)) = icmpv6(p) else { return };
        let end = (40 + usize::from(u16::from_be_bytes([p[4], p[5]]))).min(p.len());
        if end < at + 4 {
            return;
        }
        p[at + 2..at + 4].copy_from_slice(&[0, 0]);
        let mut acc: u64 = p[8..40]
            .chunks(2)
            .chain(p[at..end].chunks(2))
            .map(|c| u64::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
            .sum();
        acc += (end - at) as u64 + 58;
        while acc > 0xffff {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        let checksum = !u16::try_from(acc).unwrap();
        p[at + 2..at + 4].copy_from_slice(&checksum.to_be_bytes());
    }

    /// Returns an advertisement of random routes, a few most of the time
    /// and more than one may take or withdraw at times, at times behind
    /// extension headers, and at times mutated.
    fn random_advertisement(rng: &mut crate::fuzz::Rng) -> Vec<u8> {
        let (count, only) = match rng.below(64) {
            0 => (300, Some(0)),
            1 => (60, Some(u32::MAX)),
            _ => (rng.below(6), None),
        };
        let mut options = Vec::new();
        for _ in 0..count {
            let lifetime = only.unwrap_or([0, 1, 2, 1800, u32::MAX][rng.below(5)]);
            let bits = [0, 40, 48, 64][rng.below(4)];
            options.extend(route_option(
                &format!("2001:db8:{:x}::", rng.below(700)),
                bits,
                lifetime,
            ));
        }
        let mut p = advertisement(&options);
        for _ in 0..[0, 0, 0, 1, 2, 9][rng.below(6)] {
            // Hop-by-Hop or Destination Options, a Routing or a Fragment
            // header, before what was first.
            let kind = [0, 60, 60, 60, 43, 44][rng.below(6)];
            let first = std::mem::replace(&mut p[6], kind);
            let header = [first, 0, 0, 0, 0, 0, 0, 0];
            p.splice(40..40, header);
            let len = u16::try_from(p.len() - 40).unwrap();
            p[4..6].copy_from_slice(&len.to_be_bytes());
        }
        if rng.below(2) == 0 {
            p = crate::fuzz::mutate(rng, &p);
        }
        if rng.below(8) != 0 {
            seal(&mut p);
        }
        p
    }

    /// Writes random advertisements to an interface amid changes of its
    /// policy and their undoing, and checks after each that every bound
    /// holds and that the crate keeps the routes the system holds, where
    /// the system refuses one change in `refusing`, or none for 0.
    fn random_advertisements(index: u32, refusing: usize) {
        use crate::fuzz::Rng;
        let _serial = crate::state::serial();
        let system: Arc<Mutex<Vec<Route>>> = Arc::default();
        let (added, removed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let apply: Apply = {
            let (system, a, r) = (system.clone(), added.clone(), removed.clone());
            let here = std::thread::current().id();
            let rng = Mutex::new(Rng::new(0x72));
            Box::new(move |route, add, _| {
                // The thread that ends lifetimes makes changes of its own.
                if std::thread::current().id() == here {
                    if add { &a } else { &r }.fetch_add(1, Ordering::Relaxed);
                }
                if refusing > 0 && rng.lock().unwrap().below(refusing) == 0 {
                    return Err(crate::Error::new(
                        crate::ErrorKind::Refused,
                        "refused, as the test asked",
                    ));
                }
                let mut system = system.lock().unwrap();
                system.retain(|x| x != route);
                if add {
                    system.push(*route);
                }
                Ok(())
            })
        };
        // The system holds the routes of one network already, as its own.
        let foreign: Prefix = "2001:db8:10::/44".parse().unwrap();
        let held: Held = Box::new(move |r| foreign.contains(r.destination().address()));
        let live = Arc::new(Live::new(String::new(), index));
        let a = Advertised::new(live, apply, held);
        let mine = |a: &Advertised| -> Vec<Route> {
            lock()
                .taken
                .iter()
                .filter(|t| Weak::ptr_eq(&t.4, &a.me))
                .map(|t| t.2)
                .collect()
        };
        let own = Route::new("2001:db8:7::/48".parse().unwrap());
        let mut rng = Rng::new(0x61 + refusing as u64);
        let mut most = 0;
        for _ in 0..crate::fuzz::rounds() {
            added.store(0, Ordering::Relaxed);
            removed.store(0, Ordering::Relaxed);
            if rng.below(32) == 0 {
                let shortest = [None, Some(0), Some(48), Some(48), Some(64)][rng.below(5)];
                let described: &[Route] = if rng.below(2) == 0 { &[own] } else { &[] };
                let mut withdrawn = Vec::new();
                let set = a.set(shortest, None, described, &mut withdrawn);
                assert!(set.is_ok() || refusing > 0);
                if set.is_ok() {
                    let _changing = a.changing.lock().unwrap();
                    for r in mine(&a) {
                        let bits = r.destination().prefix_len();
                        assert!(shortest.is_some_and(|s| bits >= s), "{r}");
                        assert!(!described.contains(&Route::new(r.destination())), "{r}");
                    }
                }
                if rng.below(2) == 0 {
                    let _ = a.written(&random_advertisement(&mut rng));
                    let restored = a.restore(&withdrawn);
                    assert!(restored.is_ok() || refusing > 0 || mine(&a).len() == MAX);
                }
            } else {
                let p = random_advertisement(&mut rng);
                let taken = a.written(&p);
                let deep = find(&p) == Found::TooDeep;
                assert_eq!(taken, a.active() && (shaped(&p) || redirects(&p) || deep));
                assert!(added.load(Ordering::Relaxed) <= MAX_NAMED);
                assert!(removed.load(Ordering::Relaxed) <= MAX_WITHDRAWN);
            }
            // Under the turn of every change, the expiry's included.
            let _changing = a.changing.lock().unwrap();
            let kept = mine(&a);
            most = most.max(kept.len());
            assert!(kept.len() <= MAX);
            assert!(a.named.lock().unwrap().0.len() <= MAX);
            let system = system.lock().unwrap();
            assert_eq!(kept.len(), system.len());
            for r in &kept {
                assert!(system.contains(r), "{r} is kept, and the system lacks it");
                assert!(r.destination().prefix_len() > 0);
                assert!(!foreign.contains(r.destination().address()), "{r}");
            }
        }
        // The table fills, so its bound was reached.
        assert!(crate::fuzz::rounds() < 20_000 || most == MAX, "{most}");
        a.retire();
        lock().taken.retain(|t| !Weak::ptr_eq(&t.4, &a.me));
    }

    #[test]
    fn random_advertisements_keep_every_bound_and_the_systems_routes() {
        random_advertisements(9_600_001, 0);
    }

    #[test]
    fn random_advertisements_keep_the_systems_routes_where_it_refuses_some() {
        random_advertisements(9_600_002, 5);
    }

    /// Returns an interface's advertisements' holder whose additions and
    /// removals are counted.
    fn counted(index: u32) -> (Arc<Advertised>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let (added, removed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (a, r) = (Arc::clone(&added), Arc::clone(&removed));
        let apply: Apply = Box::new(move |_, add, _| {
            if add { &a } else { &r }.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });
        let live = Arc::new(Live::new(String::new(), index));
        let advertised = Advertised::new(live, apply, Box::new(|_| false));
        (advertised, added, removed)
    }

    fn counts(added: &AtomicUsize, removed: &AtomicUsize) -> (usize, usize) {
        (
            added.load(Ordering::Relaxed),
            removed.load(Ordering::Relaxed),
        )
    }

    #[test]
    fn no_more_routes_are_taken_than_kept() {
        let _serial = crate::state::serial();
        let (a, added, _) = counted(9_000_001);
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        let mut options = Vec::new();
        for n in 0..300u16 {
            let b = n.to_be_bytes();
            options.extend(route_option(
                &format!("2001:db8:{:x}{:02x}::", b[0], b[1]),
                48,
                1800,
            ));
        }
        // Each advertisement carries as many as one takes.
        for chunk in options.chunks(24 * MAX_NAMED) {
            assert!(a.written(&advertisement(chunk)));
        }
        assert_eq!(added.load(Ordering::Relaxed), MAX);
        crate::state::gone(9_000_001);
    }

    #[test]
    fn only_an_advertisements_route_goes_with_one() {
        let _serial = crate::state::serial();
        let (a, added, removed) = counted(9_000_002);
        let described = Route::new("2001:db8:5::/48".parse().unwrap());
        a.set(Some(48), None, &[described], &mut Vec::new())
            .unwrap();
        // The program's own route is neither taken nor removed.
        a.written(&advertisement(&route_option("2001:db8:5::", 48, 1800)));
        a.written(&advertisement(&route_option("2001:db8:5::", 48, 0)));
        // Nor one no advertisement gave.
        a.written(&advertisement(&route_option("2001:db8:6::", 48, 0)));
        assert_eq!(counts(&added, &removed), (0, 0));
        a.written(&advertisement(&route_option("2001:db8:6::", 48, 1800)));
        a.written(&advertisement(&route_option("2001:db8:6::", 48, 0)));
        assert_eq!(counts(&added, &removed), (1, 1));
        crate::state::gone(9_000_002);
    }

    #[test]
    fn an_interface_that_ignores_advertisements_lets_none_by() {
        let _serial = crate::state::serial();
        let index = 9_000_004;
        let (a, added, removed) = counted(index);
        let whole = advertisement(&route_option("2001:db8:7::", 48, 1800));
        // One with a wrong checksum too, which the kernel is left to judge
        // nowhere.
        let mut wrong = whole.clone();
        wrong[42] ^= 1;
        let mut redirect6 = whole.clone();
        redirect6[40] = 137;
        // An IPv4 packet of ICMP type 5, and a later fragment of one.
        let mut redirect4 = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0];
        redirect4.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2, 5, 1, 0, 0, 0, 0, 0, 0]);
        let mut fragment = redirect4.clone();
        fragment[7] = 1;
        let mut echo = redirect4.clone();
        echo[20] = 8;
        // A payload length of 0 behind a Hop-by-Hop header, as a jumbogram
        // has, which the kernel reads to the end of the packet.
        let jumbo = |p: &[u8]| {
            let mut j = p.to_vec();
            (j[4], j[5], j[6]) = (0, 0, 0);
            j.splice(40..40, [58, 0, 1, 4, 0, 0, 0, 0]);
            j
        };
        let (jumbo_whole, jumbo_redirect) = (jumbo(&whole), jumbo(&redirect6));
        // Nine headers of options before the redirect.
        let mut deep = redirect6.clone();
        for _ in 0..9 {
            let next = std::mem::replace(&mut deep[6], 60);
            deep.splice(40..40, [next, 0, 1, 4, 0, 0, 0, 0]);
        }
        let length = u16::try_from(deep.len() - 40).unwrap().to_be_bytes();
        deep[4..6].copy_from_slice(&length);
        let all = [
            &whole,
            &wrong,
            &redirect6,
            &redirect4,
            &jumbo_whole,
            &jumbo_redirect,
            &deep,
        ];
        assert!(all.iter().all(|p| !a.written(p)), "the system's own way");
        assert!(!a.filters());
        a.ignore(true);
        assert!(a.filters());
        assert!(all.iter().all(|p| a.written(p)));
        assert!(!a.written(&fragment) && !a.written(&echo));
        for cut in 0..whole.len().min(redirect4.len()) {
            let _ = a.written(&whole[..cut]);
            let _ = a.written(&redirect4[..cut]);
        }
        assert_eq!(counts(&added, &removed), (0, 0));
        a.ignore(false);
        assert!(!a.written(&whole));
        crate::state::gone(index);
    }

    #[test]
    fn headers_past_the_most_looked_through_are_told_from_none() {
        let deep = |headers: usize| {
            let mut p = vec![0x60, 0, 0, 0, 0, 0, 60, 255];
            p.extend_from_slice(&[0; 32]);
            for i in 0..headers {
                let next = if i + 1 == headers { 58 } else { 60 };
                p.extend_from_slice(&[next, 0, 1, 4, 0, 0, 0, 0]);
            }
            p.extend_from_slice(&[134, 0, 0, 0]);
            let len = u16::try_from(p.len() - 40).unwrap();
            p[4..6].copy_from_slice(&len.to_be_bytes());
            p
        };
        assert_eq!(
            find(&deep(MAX_HEADERS)),
            Found::At(40 + 8 * MAX_HEADERS, true)
        );
        assert_eq!(find(&deep(MAX_HEADERS + 1)), Found::TooDeep);
        assert_eq!(find(&deep(1)[..41]), Found::Nothing);
    }

    #[test]
    fn a_replaced_advertised_route_leaves_no_gateway_or_lifetime() {
        let _serial = crate::state::serial();
        let index = 9_000_002;
        let (a, added, removed) = counted(index);
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:6::", 48, 1800)));
        let route = routes_of(index)[0];
        replaced(index, &route.with_onlink());
        assert_eq!(routes_of(index), []);
        a.written(&advertisement(&route_option("2001:db8:6::", 48, 0)));
        assert_eq!(counts(&added, &removed), (1, 0));
        crate::state::gone(index);
    }

    #[test]
    fn a_default_route_is_never_taken() {
        let _serial = crate::state::serial();
        let (a, added, _) = counted(9_000_003);
        a.set(Some(0), None, &[], &mut Vec::new()).unwrap();
        let mut default = route_option("::", 0, 1800);
        default.truncate(8);
        default[1] = 1;
        // Swallowed, as every advertisement is, and nothing taken.
        assert!(a.written(&advertisement(&default)));
        assert!(a.written(&advertisement(&route_option("::", 0, 1800))));
        assert_eq!(added.load(Ordering::Relaxed), 0);
        // An invalid one reaches the system no more than a valid one.
        let mut bad = advertisement(&route_option("2001:db8:7::", 48, 1800));
        bad[43] ^= 1;
        assert!(a.written(&bad));
        assert_eq!(added.load(Ordering::Relaxed), 0);
        crate::state::gone(9_000_003);
    }

    #[test]
    fn a_stricter_policy_takes_back_what_it_refuses() {
        let _serial = crate::state::serial();
        let (a, added, removed) = counted(9_000_004);
        a.set(Some(32), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8::", 32, u32::MAX)));
        a.written(&advertisement(&route_option("2001:db8:8::", 48, u32::MAX)));
        assert_eq!(counts(&added, &removed), (2, 0));
        // The /32 is shorter than the new shortest: it goes, and the /48
        // stays.
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        assert_eq!(counts(&added, &removed), (2, 1));
        assert!(taken(
            9_000_004,
            &Route::new("2001:db8:8::/48".parse().unwrap())
                .with_gateway("fe80::1".parse().unwrap())
        ));
        // A withdrawal of a route taken goes through whatever the policy
        // takes now.
        a.set(Some(64), None, &[], &mut Vec::new()).unwrap();
        assert_eq!(counts(&added, &removed), (2, 2));
        crate::state::gone(9_000_004);
    }

    #[test]
    fn a_retired_interface_keeps_no_route() {
        let _serial = crate::state::serial();
        let (a, _, _) = counted(9_000_009);
        a.set(Some(32), None, &[], &mut Vec::new()).unwrap();
        let route =
            Route::new("2001:db8:c::/48".parse().unwrap()).with_gateway("fe80::1".parse().unwrap());
        assert!(a.keep(None, route, None).is_ok());
        // The interface goes: a retry of a removal, as `expire` makes,
        // keeps nothing under its index after.
        a.retire();
        crate::state::gone(9_000_009);
        assert!(a.keep(None, route, Some(Instant::now() + RETRY)).is_err());
        assert!(!taken(9_000_009, &route));
        assert_eq!(routes_of(9_000_009), []);
    }

    #[test]
    fn a_route_a_failed_change_took_back_is_taken_again() {
        let _serial = crate::state::serial();
        let (a, added, removed) = counted(9_000_008);
        a.set(Some(32), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:a::", 48, u32::MAX)));
        a.written(&advertisement(&route_option("2001:db8:b::", 48, 1800)));
        assert_eq!(counts(&added, &removed), (2, 0));
        // A stricter policy takes both back, and the change it was part
        // of fails: the old policy and both routes come back, the second
        // with what is left of its lifetime.
        let mut withdrawn = Vec::new();
        a.set(Some(64), None, &[], &mut withdrawn).unwrap();
        assert_eq!(counts(&added, &removed), (2, 2));
        assert_eq!(withdrawn.len(), 2);
        a.set(Some(32), None, &[], &mut Vec::new()).unwrap();
        a.restore(&withdrawn).unwrap();
        assert_eq!(counts(&added, &removed), (4, 2));
        let ends: Vec<Option<Instant>> = lock()
            .taken
            .iter()
            .filter(|t| t.0 == 9_000_008)
            .map(|t| t.3)
            .collect();
        assert_eq!(ends, [withdrawn[0].2, withdrawn[1].2]);
        assert!(ends[0].is_none() && ends[1].is_some());
        // One whose lifetime ended meanwhile stays out.
        a.set(Some(64), None, &[], &mut Vec::new()).unwrap();
        let ended = [(None, withdrawn[1].1, Some(Instant::now()), withdrawn[1].3)];
        a.restore(&ended).unwrap();
        assert_eq!(counts(&added, &removed), (4, 4));
        crate::state::gone(9_000_008);
    }

    #[test]
    fn one_advertisement_names_a_bounded_number_of_routes() {
        let mut options = Vec::new();
        for i in 0..200u16 {
            options.extend(route_option(&format!("2001:db8:{i:x}::"), 48, 60));
        }
        // The first prefix again, with another lifetime: the last one given.
        options.extend(route_option("2001:db8:0::", 48, 90));
        let (_, named) = read(&advertisement(&options)).unwrap();
        assert_eq!(named.len(), MAX_NAMED);
        assert_eq!(named[0].lifetime, 90);
        let prefixes: std::collections::BTreeSet<Prefix> = named.iter().map(|n| n.prefix).collect();
        assert_eq!(prefixes.len(), named.len());
        // Withdrawals past the routes given are read, up to as many as an
        // interface keeps.
        let mut options = Vec::new();
        for i in 0..40u16 {
            options.extend(route_option(&format!("2001:db8:{i:x}::"), 48, 60));
        }
        for i in 0..300u16 {
            options.extend(route_option(&format!("2001:db8:1:{i:x}::"), 64, 0));
        }
        let (_, named) = read(&advertisement(&options)).unwrap();
        let withdrawn = named.iter().filter(|n| n.lifetime == 0).count();
        assert_eq!(named.len() - withdrawn, MAX_NAMED);
        assert_eq!(withdrawn, MAX_WITHDRAWN);
        // Withdrawals named again with a lifetime give no more routes than
        // the bound.
        for i in 0..300u16 {
            options.extend(route_option(&format!("2001:db8:1:{i:x}::"), 64, 60));
        }
        let (_, named) = read(&advertisement(&options)).unwrap();
        assert!(named.iter().filter(|n| n.lifetime != 0).count() <= MAX_NAMED);
    }

    #[test]
    fn a_restore_gives_a_route_the_lifetime_named_since() {
        let _serial = crate::state::serial();
        let (a, added, removed) = counted(9_000_014);
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:e::", 48, 3600)));
        let mut withdrawn = Vec::new();
        a.set(None, None, &[], &mut withdrawn).unwrap();
        assert_eq!(counts(&added, &removed), (1, 1));
        // The router names the route again while the interface takes
        // nothing; the change fails, and the route comes back with the
        // lifetime the router gave last.
        let written = Instant::now();
        a.written(&advertisement(&route_option("2001:db8:e::", 48, 60)));
        assert_eq!(counts(&added, &removed), (1, 1));
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.restore(&withdrawn).unwrap();
        assert_eq!(counts(&added, &removed), (2, 1));
        let ends = lock()
            .taken
            .iter()
            .find(|t| t.0 == 9_000_014)
            .and_then(|t| t.3)
            .unwrap();
        assert!(ends >= written + Duration::from_secs(60));
        assert!(ends <= Instant::now() + Duration::from_secs(60));
        crate::state::gone(9_000_014);
    }

    #[test]
    fn a_restore_leaves_out_a_route_withdrawn_since() {
        let _serial = crate::state::serial();
        let (a, added, removed) = counted(9_000_012);
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:d::", 48, 3600)));
        assert_eq!(counts(&added, &removed), (1, 0));
        let mut withdrawn = Vec::new();
        a.set(Some(64), None, &[], &mut withdrawn).unwrap();
        assert_eq!(withdrawn.len(), 1);
        // The undoing brings the old policy back; before the route is
        // restored, the router refreshes it and then withdraws it.
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:d::", 48, 3600)));
        a.written(&advertisement(&route_option("2001:db8:d::", 48, 0)));
        let before = counts(&added, &removed);
        a.restore(&withdrawn).unwrap();
        assert_eq!(counts(&added, &removed), before);
        assert!(!taken(9_000_012, &withdrawn[0].1));
        // A withdrawal written while the stricter policy took nothing of
        // it counts the same.
        a.written(&advertisement(&route_option("2001:db8:d::", 48, 3600)));
        let mut withdrawn = Vec::new();
        a.set(None, None, &[], &mut withdrawn).unwrap();
        a.written(&advertisement(&route_option("2001:db8:d::", 48, 0)));
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.restore(&withdrawn).unwrap();
        assert!(!taken(9_000_012, &withdrawn[0].1));
        crate::state::gone(9_000_012);
    }

    #[test]
    fn a_failed_refresh_keeps_the_lifetime_the_route_had() {
        let _serial = crate::state::serial();
        let refuse = Arc::new(AtomicBool::new(false));
        let no = Arc::clone(&refuse);
        let apply: Apply = Box::new(move |_, add, _| {
            if add && no.load(Ordering::Relaxed) {
                return Err(crate::Error::new(crate::ErrorKind::Other, "refused"));
            }
            Ok(())
        });
        let live = Arc::new(Live::new(String::new(), 9_000_010));
        let a = Advertised::new(live, apply, Box::new(|_| false));
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:e::", 48, 1800)));
        let route =
            Route::new("2001:db8:e::/48".parse().unwrap()).with_gateway("fe80::1".parse().unwrap());
        let ends = || {
            lock()
                .taken
                .iter()
                .find(|t| t.0 == 9_000_010 && t.2 == route)
                .map(|t| t.3)
        };
        let before = ends();
        assert!(before.is_some_and(|e| e.is_some()));
        // The system refuses the refresh: the route stays, with the
        // lifetime it had, for its expiry and its withdrawal to reach.
        refuse.store(true, Ordering::Relaxed);
        a.written(&advertisement(&route_option("2001:db8:e::", 48, 3600)));
        assert_eq!(ends(), before);
        refuse.store(false, Ordering::Relaxed);
        a.written(&advertisement(&route_option("2001:db8:e::", 48, 3600)));
        assert!(ends().unwrap() > before.unwrap());
        a.written(&advertisement(&route_option("2001:db8:e::", 48, 0)));
        assert!(!taken(9_000_010, &route));
        crate::state::gone(9_000_010);
    }

    #[test]
    fn a_restore_leaves_a_route_taken_again_since_and_says_what_it_could_not() {
        let _serial = crate::state::serial();
        let (a, calls) = tagged(9_200_004);
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:f::", 48, 60)));
        let mut withdrawn = Vec::new();
        a.set(Some(64), None, &[], &mut withdrawn).unwrap();
        assert_eq!(withdrawn.len(), 1);
        // The old policy comes back, and an advertisement takes the route
        // again for an hour before the withdrawn one is restored: the
        // newer lifetime stays.
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:f::", 48, 3600)));
        let route = withdrawn[0].1;
        let newer = lock()
            .taken
            .iter()
            .find(|t| t.0 == 9_200_004 && t.2 == route)
            .and_then(|t| t.3);
        let added = calls.lock().unwrap().len();
        a.restore(&withdrawn).unwrap();
        let after = lock()
            .taken
            .iter()
            .find(|t| t.0 == 9_200_004 && t.2 == route)
            .and_then(|t| t.3);
        assert_eq!(after, newer);
        assert_eq!(calls.lock().unwrap().len(), added);
        // Withdrawn again, a route that cannot be kept fails the restore.
        let mut withdrawn = Vec::new();
        a.set(Some(64), None, &[], &mut withdrawn).unwrap();
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        while EXPIRING.load(Ordering::Acquire) {
            assert!(Instant::now() < end, "the expiring thread did not end");
            std::thread::sleep(Duration::from_millis(50));
        }
        REFUSE.set(true);
        assert!(a.restore(&withdrawn).is_err());
        assert!(!taken(9_200_004, &route));
        crate::state::gone(9_200_004);
    }

    #[test]
    fn a_withdrawal_reaches_a_route_whose_policy_tightened_since() {
        let _serial = crate::state::serial();
        let (a, added, removed) = counted(9_000_005);
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8:9::", 48, u32::MAX)));
        assert_eq!(counts(&added, &removed), (1, 0));
        // Under a stricter policy that kept it, as where its removal
        // failed: the withdrawal is not held to the policy.
        a.shortest.store(64, Ordering::Release);
        a.written(&advertisement(&route_option("2001:db8:9::", 48, 0)));
        assert_eq!(counts(&added, &removed), (1, 1));
        crate::state::gone(9_000_005);
    }

    #[test]
    fn a_route_whose_removal_fails_stays_kept() {
        let _serial = crate::state::serial();
        let refuse = Arc::new(AtomicBool::new(false));
        let no = Arc::clone(&refuse);
        let apply: Apply = Box::new(move |_, add, _| {
            if !add && no.load(Ordering::Relaxed) {
                return Err(crate::Error::new(crate::ErrorKind::Other, "refused"));
            }
            Ok(())
        });
        let live = Arc::new(Live::new(String::new(), 9_000_006));
        let a = Advertised::new(live, apply, Box::new(|_| false));
        a.set(Some(32), None, &[], &mut Vec::new()).unwrap();
        a.written(&advertisement(&route_option("2001:db8::", 32, u32::MAX)));
        let route =
            Route::new("2001:db8::/32".parse().unwrap()).with_gateway("fe80::1".parse().unwrap());
        refuse.store(true, Ordering::Relaxed);
        assert!(a.set(Some(48), None, &[], &mut Vec::new()).is_err());
        assert!(taken(9_000_006, &route));
        refuse.store(false, Ordering::Relaxed);
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        assert!(!taken(9_000_006, &route));
        crate::state::gone(9_000_006);
    }

    #[test]
    fn routes_follow_an_interface_moved_while_they_are_taken() {
        let _serial = crate::state::serial();
        let removed = Arc::new(AtomicUsize::new(0));
        let live = Arc::new(Live::new("t0".to_string(), 9_100_001));
        let (moves, gone) = (Arc::clone(&live), Arc::clone(&removed));
        // Each addition establishes the tunnel anew, as on Android, under
        // the next index.
        let apply: Apply = Box::new(move |_, add, _| {
            if add {
                let next = moves.index() + 1;
                crate::state::moved(&moves, "t".to_string(), next);
            } else {
                gone.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        });
        let a = Advertised::new(Arc::clone(&live), apply, Box::new(|_| false));
        a.set(Some(48), None, &[], &mut Vec::new()).unwrap();
        let mut options = route_option("2001:db8:a::", 48, 1);
        options.extend(route_option("2001:db8:b::", 48, u32::MAX));
        a.written(&advertisement(&options));
        assert_eq!(live.index(), 9_100_003);
        let indices: Vec<u32> = lock()
            .taken
            .iter()
            .filter(|t| Weak::ptr_eq(&t.4, &a.me))
            .map(|t| t.0)
            .collect();
        assert_eq!(indices, [9_100_003, 9_100_003]);
        // The one whose lifetime ends goes from the tunnel it is in now,
        // and the other with its withdrawal.
        let end = Instant::now() + Duration::from_secs(5);
        while removed.load(Ordering::Relaxed) == 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(removed.load(Ordering::Relaxed), 1);
        a.written(&advertisement(&route_option("2001:db8:b::", 48, 0)));
        assert_eq!(removed.load(Ordering::Relaxed), 2);
        crate::state::gone(9_100_003);
    }
}
