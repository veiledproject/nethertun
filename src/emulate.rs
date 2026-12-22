//! A TAP interface over a TUN interface, for a system that has no TAP
//! interface of its own: the system's side carries IP packets, and the
//! program reads and writes Ethernet frames as on any TAP interface.
//!
//! The emulator plays the system's side of an Ethernet link, as the system
//! would on a TAP interface:
//!
//! - a packet the system sends leaves as a frame from the interface's MAC
//!   to the next hop's MAC, which the emulator learns as the system would:
//!   by ARP for IPv4 and by neighbour solicitation for IPv6, holding the
//!   packet until the answer comes;
//! - the emulator answers ARP requests and neighbour solicitations for the
//!   system's own addresses;
//! - a frame of IPv4 or IPv6 to the interface's MAC, or to a broadcast or
//!   multicast address, reaches the system as its packet.
//!
//! Frames of any other EtherType cannot reach a system without an
//! Ethernet layer, and are dropped. Neighbour solicitations and
//! advertisements stay with the emulator; other ICMPv6, router
//! advertisements and redirects included, reaches the system as any
//! packet does, and the system takes from it what its settings say.
//!
//! The emulator does no input or output and reads no clock: the device
//! around it gives it each packet and frame, and the time.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use crate::config::{Prefix, Route};

const ETH_HEADER: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const BROADCAST: [u8; 6] = [0xff; 6];
const ARP_LEN: usize = 28;
const ARP_REQUEST: u16 = 1;
const ARP_REPLY: u16 = 2;
const ICMPV6: u8 = 58;
const NEIGHBOR_SOLICITATION: u8 = 135;
const NEIGHBOR_ADVERTISEMENT: u8 = 136;
/// The hop limit of neighbour discovery, which a receiver checks.
const ND_HOP_LIMIT: u8 = 255;

/// The most neighbours remembered; the one unused longest goes first.
const MAX_NEIGHBOURS: usize = 1024;
/// How long a neighbour is remembered without being heard from.
const NEIGHBOUR_LIFE: Duration = Duration::from_secs(300);
/// The most packets held while their next hop's MAC is asked for, the
/// fragments of one packet counting as one.
const MAX_HELD: usize = 64;
/// How long a held packet waits for an answer before it is dropped.
const HOLD: Duration = Duration::from_secs(3);
/// How often the MAC of one next hop is asked for, at most.
const ASK_EVERY: Duration = Duration::from_secs(1);
/// The most frames waiting for the program to read.
const MAX_OUT: usize = 256;

/// What the program's frame becomes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ToSystem<'a> {
    /// An IP packet for the system.
    Packet(&'a [u8]),
    /// Nothing for the system: the frame was answered, learnt from or
    /// dropped.
    Nothing,
}

/// A neighbour on the link: its MAC, and when it was last heard from.
#[derive(Clone, Copy, Debug)]
struct Neighbour {
    mac: [u8; 6],
    seen: Instant,
}

/// A packet held until its next hop's MAC is known: the packet, or the
/// fragments the crate cut it into, which are held and sent together, so
/// that a held packet is never sent in part.
#[derive(Debug)]
struct Held {
    next_hop: IpAddr,
    since: Instant,
    packets: Vec<Vec<u8>>,
}

/// The system's side of an emulated Ethernet link.
#[derive(Debug)]
pub(crate) struct Emulator {
    mac: [u8; 6],
    addresses: Vec<Prefix>,
    routes: Vec<Route>,
    neighbours: HashMap<IpAddr, Neighbour>,
    asked: HashMap<IpAddr, Instant>,
    held: VecDeque<Held>,
    /// Frames for the program to read: answers, requests and packets
    /// whose next hop became known, each with the number of its group: the
    /// frames of one packet's fragments share one, and go together.
    out: VecDeque<(u64, Vec<u8>)>,
    /// The number of the next group of frames.
    group: u64,
}

/// Returns the multicast MAC of an IPv4 or IPv6 multicast address.
fn multicast_mac(address: IpAddr) -> [u8; 6] {
    match address {
        IpAddr::V4(a) => {
            let o = a.octets();
            [0x01, 0x00, 0x5e, o[1] & 0x7f, o[2], o[3]]
        }
        IpAddr::V6(a) => {
            let o = a.octets();
            [0x33, 0x33, o[12], o[13], o[14], o[15]]
        }
    }
}

/// Returns the solicited-node multicast address of `target`.
fn solicited_node(target: Ipv6Addr) -> Ipv6Addr {
    let t = target.octets();
    let mut a = [0u8; 16];
    a[0] = 0xff;
    a[1] = 0x02;
    a[11] = 0x01;
    a[12] = 0xff;
    a[13..].copy_from_slice(&t[13..]);
    Ipv6Addr::from(a)
}

/// Returns the link-local address made from `mac` (RFC 4291, appendix A).
fn link_local(mac: [u8; 6]) -> Ipv6Addr {
    let mut a = [0u8; 16];
    a[0] = 0xfe;
    a[1] = 0x80;
    a[8] = mac[0] ^ 0x02;
    a[9] = mac[1];
    a[10] = mac[2];
    a[11] = 0xff;
    a[12] = 0xfe;
    a[13] = mac[3];
    a[14] = mac[4];
    a[15] = mac[5];
    Ipv6Addr::from(a)
}

/// Returns whether `address` is in the network of `prefix`.
fn contains(prefix: Prefix, address: IpAddr) -> bool {
    prefix.contains(address)
}

/// Returns the Internet checksum of `data` folded into `sum`.
fn checksum(mut sum: u32, data: &[u8]) -> u16 {
    for chunk in data.chunks(2) {
        let word = u16::from_be_bytes([chunk[0], chunk.get(1).copied().unwrap_or(0)]);
        sum = sum.wrapping_add(u32::from(word));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(0xffff)
}

/// Returns the ICMPv6 checksum of `message` from `src` to `dst`.
fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, message: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&u32::try_from(message.len()).unwrap_or(0).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, ICMPV6]);
    let mut sum = 0u32;
    for chunk in pseudo.chunks(2) {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([chunk[0], chunk[1]])));
    }
    checksum(sum, message)
}

/// Returns an IPv6 packet of ICMPv6 `message` from `src` to `dst`, with the
/// hop limit of neighbour discovery and the checksum filled in.
fn icmpv6_packet(src: Ipv6Addr, dst: Ipv6Addr, mut message: Vec<u8>) -> Vec<u8> {
    message[2] = 0;
    message[3] = 0;
    let sum = icmpv6_checksum(src, dst, &message);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&u16::try_from(message.len()).unwrap_or(0).to_be_bytes());
    p.extend_from_slice(&[ICMPV6, ND_HOP_LIMIT]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(&message);
    p
}

/// Returns an Ethernet frame from `src` to `dst` of `ethertype` around
/// `payload`.
fn frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(ETH_HEADER + payload.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Returns the destination of an IP packet, where it is one.
fn destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let d: [u8; 4] = packet[16..20].try_into().ok()?;
            Some(IpAddr::from(d))
        }
        6 if packet.len() >= 40 => {
            let d: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpAddr::from(d))
        }
        _ => None,
    }
}

/// Returns the source of an IP packet, where it is one.
fn source(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let s: [u8; 4] = packet[12..16].try_into().ok()?;
            Some(IpAddr::from(s))
        }
        6 if packet.len() >= 40 => {
            let s: [u8; 16] = packet[8..24].try_into().ok()?;
            Some(IpAddr::from(s))
        }
        _ => None,
    }
}

impl Emulator {
    /// Returns the system's side of a link with `mac`, the system's
    /// `addresses`, and the interface's `routes`.
    pub(crate) fn new(mac: [u8; 6], addresses: &[Prefix], routes: &[Route]) -> Emulator {
        Emulator {
            mac,
            addresses: addresses.to_vec(),
            routes: routes.to_vec(),
            neighbours: HashMap::new(),
            asked: HashMap::new(),
            held: VecDeque::new(),
            out: VecDeque::new(),
            group: 0,
        }
    }

    /// Takes a new MAC, addresses and routes for the system's side.
    pub(crate) fn set(&mut self, mac: [u8; 6], addresses: &[Prefix], routes: &[Route]) {
        let changed = self.mac != mac
            || (self.addresses != addresses
                && self.addresses.iter().any(|a| !addresses.contains(a)));
        let rerouted = self.routes != routes || self.addresses != addresses;
        self.mac = mac;
        self.addresses = addresses.to_vec();
        self.routes = routes.to_vec();
        if changed {
            // Frames and requests made with the old identity no longer
            // belong on this link. Let the next packet ask at once.
            self.out.clear();
            self.asked.clear();
            self.held.clear();
        } else if rerouted {
            // A late answer from the old gateway must not release
            // packets through it once their route has changed.
            let mut held = std::mem::take(&mut self.held);
            held.retain(|h| {
                h.packets
                    .first()
                    .and_then(|p| destination(p))
                    .is_some_and(|dst| self.next_hop(dst) == h.next_hop)
            });
            self.held = held;
        }
    }

    /// Returns the system's MAC.
    pub(crate) fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Returns the routes the emulator takes its next hops from.
    #[cfg(test)]
    pub(crate) fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// Returns the system's addresses the emulator answers for.
    pub(crate) fn addresses(&self) -> &[Prefix] {
        &self.addresses
    }

    /// Returns the next frame for the program, where one is waiting.
    pub(crate) fn next_frame(&mut self) -> Option<Vec<u8>> {
        self.out.pop_front().map(|(_, f)| f)
    }

    /// Returns whether a frame is waiting for the program.
    pub(crate) fn has_frame(&self) -> bool {
        !self.out.is_empty()
    }

    fn push(&mut self, frame: Vec<u8>) {
        self.push_group(vec![frame]);
    }

    /// Queues `frames`, the frames of one packet's fragments, for the
    /// program together: where the queue has no room, the oldest groups go
    /// whole, so that no packet reaches the program in part; a group longer
    /// than the queue goes itself.
    fn push_group(&mut self, frames: Vec<Vec<u8>>) {
        if frames.len() > MAX_OUT {
            return;
        }
        while self.out.len() + frames.len() > MAX_OUT {
            let Some((gone, _)) = self.out.pop_front() else {
                break;
            };
            while self.out.front().is_some_and(|(g, _)| *g == gone) {
                self.out.pop_front();
            }
        }
        let group = self.group;
        self.group = self.group.wrapping_add(1);
        self.out.extend(frames.into_iter().map(|f| (group, f)));
    }

    /// Returns whether `address` is one of the system's own.
    fn own(&self, address: IpAddr) -> bool {
        self.addresses.iter().any(|a| a.address() == address)
    }

    /// Returns the next hop of a packet to `dst`: the gateway of the most
    /// specific route that holds it, the preferred one first and one in
    /// reserve last among those as specific, where it has one; or `dst`
    /// itself, on the link. Each address's network is a route on the link,
    /// as the system holds it, so a neighbour there is reached directly
    /// whatever wider route has a gateway.
    fn next_hop(&self, dst: IpAddr) -> IpAddr {
        let networks = self
            .addresses
            .iter()
            .filter(|a| contains(a.network(), dst))
            .map(|a| (a.prefix_len(), 1, None));
        let routes = self
            .routes
            .iter()
            .filter(|r| contains(r.destination(), dst))
            .map(|r| {
                let rank = match r.preference() {
                    Some(crate::Preference::Preferred) => 2,
                    None => 1,
                    Some(crate::Preference::Reserve) => 0,
                };
                (r.destination().prefix_len(), rank, r.gateway())
            });
        networks
            .chain(routes)
            .max_by_key(|(len, rank, _)| (*len, *rank))
            .and_then(|(_, _, gateway)| gateway)
            .unwrap_or(dst)
    }

    /// Returns the MAC a packet to `dst` goes to where it is known without
    /// asking: a broadcast or multicast address's.
    fn group_mac(&self, dst: IpAddr) -> Option<[u8; 6]> {
        match dst {
            IpAddr::V4(a) if a.is_broadcast() => Some(BROADCAST),
            IpAddr::V4(a) if a.is_multicast() => Some(multicast_mac(dst)),
            IpAddr::V4(a) => {
                // The broadcast address of one of the system's networks.
                let directed = self.addresses.iter().any(|p| {
                    p.address().is_ipv4() && p.prefix_len() < 31 && contains(*p, dst) && {
                        let host = u32::MAX >> p.prefix_len();
                        u32::from(a) & host == host
                    }
                });
                directed.then_some(BROADCAST)
            }
            IpAddr::V6(a) if a.is_multicast() => Some(multicast_mac(dst)),
            IpAddr::V6(_) => None,
        }
    }

    /// Takes a packet the system sent, and turns it into the frames for the
    /// program: the packet itself where its next hop's MAC is known, and
    /// otherwise a request for that MAC, holding the packet.
    pub(crate) fn system_sent(&mut self, packet: &[u8], now: Instant) {
        self.system_sent_all(&[packet], now);
    }

    /// Takes the fragments the crate cut one packet the system sent into,
    /// as [`Emulator::system_sent`] takes a packet: they go to one next
    /// hop, and are held, sent or dropped together.
    pub(crate) fn system_sent_all<P: AsRef<[u8]>>(&mut self, packets: &[P], now: Instant) {
        self.expire(now);
        let Some(first) = packets.first().map(AsRef::as_ref) else {
            return;
        };
        let (Some(dst), Some(ethertype)) = (destination(first), ethertype_of(first)) else {
            return;
        };
        let send = |e: &mut Emulator, mac: [u8; 6]| {
            let frames = packets
                .iter()
                .map(|p| frame(mac, e.mac, ethertype, p.as_ref()))
                .collect();
            e.push_group(frames);
        };
        if let Some(mac) = self.group_mac(dst) {
            send(self, mac);
            return;
        }
        let hop = self.next_hop(dst);
        if let Some(n) = self.neighbours.get(&hop) {
            let mac = n.mac;
            send(self, mac);
            return;
        }
        if self.held.len() >= MAX_HELD {
            self.held.pop_front();
        }
        self.held.push_back(Held {
            next_hop: hop,
            since: now,
            packets: packets.iter().map(|p| p.as_ref().to_vec()).collect(),
        });
        let due = self
            .asked
            .get(&hop)
            .is_none_or(|at| now.duration_since(*at) >= ASK_EVERY);
        if due {
            // A request only holds off the next for a moment, so the table
            // keeps those of that moment, and at most as many as the
            // neighbours.
            if self.asked.len() >= MAX_NEIGHBOURS
                && let Some(oldest) = self
                    .asked
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(a, _)| *a)
            {
                self.asked.remove(&oldest);
            }
            self.asked.insert(hop, now);
            let request = self.request(hop, source(first));
            self.push(request);
        }
    }

    /// Returns the frame that asks for the MAC of `hop`: an ARP request, or
    /// a neighbour solicitation, from the system's address on the hop's
    /// network, or else from `fallback`, the held packet's source.
    fn request(&self, hop: IpAddr, fallback: Option<IpAddr>) -> Vec<u8> {
        let from = self
            .addresses
            .iter()
            .find(|p| contains(**p, hop))
            .map(Prefix::address)
            .or(fallback)
            .or_else(|| {
                self.addresses
                    .iter()
                    .map(Prefix::address)
                    .find(|a| a.is_ipv4() == hop.is_ipv4())
            });
        match hop {
            IpAddr::V4(target) => {
                let spa = match from {
                    Some(IpAddr::V4(a)) => a,
                    _ => Ipv4Addr::UNSPECIFIED,
                };
                let mut arp = vec![0, 1, 0x08, 0x00, 6, 4];
                arp.extend_from_slice(&ARP_REQUEST.to_be_bytes());
                arp.extend_from_slice(&self.mac);
                arp.extend_from_slice(&spa.octets());
                arp.extend_from_slice(&[0; 6]);
                arp.extend_from_slice(&target.octets());
                frame(BROADCAST, self.mac, ETHERTYPE_ARP, &arp)
            }
            IpAddr::V6(target) => {
                let src = match from {
                    Some(IpAddr::V6(a)) if !target.is_unicast_link_local() => a,
                    _ => link_local(self.mac),
                };
                let dst = solicited_node(target);
                let mut m = vec![NEIGHBOR_SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
                m.extend_from_slice(&target.octets());
                // The option of the source's link-layer address.
                m.extend_from_slice(&[1, 1]);
                m.extend_from_slice(&self.mac);
                let packet = icmpv6_packet(src, dst, m);
                frame(
                    multicast_mac(IpAddr::V6(dst)),
                    self.mac,
                    ETHERTYPE_IPV6,
                    &packet,
                )
            }
        }
    }

    /// Returns whether an answer for `address` is one the emulator takes:
    /// it asked for the address, holds a packet for it, or knows it
    /// already. An answer nobody asked for teaches it nothing, so that a
    /// peer cannot fill its table or name a next hop before the system
    /// sends to it.
    fn expects(&self, address: IpAddr) -> bool {
        self.asked.contains_key(&address)
            || self.neighbours.contains_key(&address)
            || self.held.iter().any(|h| h.next_hop == address)
    }

    /// Remembers that `address` is at `mac`, and sends the packets held
    /// for it.
    fn learn(&mut self, address: IpAddr, mac: [u8; 6], now: Instant) {
        if mac[0] & 1 != 0 || address.is_unspecified() || self.own(address) {
            return;
        }
        if !self.neighbours.contains_key(&address) && self.neighbours.len() >= MAX_NEIGHBOURS {
            let oldest = self
                .neighbours
                .iter()
                .min_by_key(|(_, n)| n.seen)
                .map(|(a, _)| *a);
            if let Some(oldest) = oldest {
                self.neighbours.remove(&oldest);
            }
        }
        self.neighbours
            .insert(address, Neighbour { mac, seen: now });
        self.asked.remove(&address);
        // A packet held past its time was dropped, whenever the answer
        // comes.
        self.held.retain(|h| now.duration_since(h.since) < HOLD);
        let (ready, waiting): (Vec<Held>, Vec<Held>) =
            self.held.drain(..).partition(|h| h.next_hop == address);
        self.held = waiting.into();
        for h in ready {
            let frames = h
                .packets
                .iter()
                .filter_map(|p| ethertype_of(p).map(|t| frame(mac, self.mac, t, p)))
                .collect();
            self.push_group(frames);
        }
    }

    /// Forgets neighbours not heard from for long, and drops held packets
    /// whose next hop never answered.
    fn expire(&mut self, now: Instant) {
        self.neighbours
            .retain(|_, n| now.duration_since(n.seen) < NEIGHBOUR_LIFE);
        self.held.retain(|h| now.duration_since(h.since) < HOLD);
        self.asked
            .retain(|_, at| now.duration_since(*at) < ASK_EVERY);
    }

    /// Takes a frame the program wrote, and returns what reaches the
    /// system. Answers it sends back are read with [`Emulator::next_frame`].
    pub(crate) fn program_wrote<'a>(&mut self, f: &'a [u8], now: Instant) -> ToSystem<'a> {
        if f.len() < ETH_HEADER {
            return ToSystem::Nothing;
        }
        let dst: [u8; 6] = f[0..6].try_into().unwrap_or([0; 6]);
        let src: [u8; 6] = f[6..12].try_into().unwrap_or([0; 6]);
        let ethertype = u16::from_be_bytes([f[12], f[13]]);
        let payload = &f[ETH_HEADER..];
        let for_us = dst == self.mac || dst[0] & 1 != 0;
        if !for_us {
            return ToSystem::Nothing;
        }
        match ethertype {
            ETHERTYPE_ARP => {
                self.arp(src, payload, now);
                ToSystem::Nothing
            }
            ETHERTYPE_IPV4 if payload.first().is_some_and(|b| b >> 4 == 4) => {
                let len = ipv4_len(payload);
                if let Some(s) = source(payload) {
                    self.refresh(s, src, now);
                }
                ToSystem::Packet(&payload[..len])
            }
            ETHERTYPE_IPV6 if payload.first().is_some_and(|b| b >> 4 == 6) => {
                if self.neighbour_discovery(src, payload, now) {
                    return ToSystem::Nothing;
                }
                let len = ipv6_len(payload);
                if let Some(s) = source(payload) {
                    self.refresh(s, src, now);
                }
                ToSystem::Packet(&payload[..len])
            }
            _ => ToSystem::Nothing,
        }
    }

    /// Keeps a neighbour the system already knows fresh, as traffic from it
    /// arrives.
    fn refresh(&mut self, address: IpAddr, mac: [u8; 6], now: Instant) {
        if let Some(n) = self.neighbours.get_mut(&address)
            && n.mac == mac
        {
            n.seen = now;
        }
    }

    /// Reads an ARP message: learns its sender, and answers a request for
    /// one of the system's addresses.
    fn arp(&mut self, src: [u8; 6], arp: &[u8], now: Instant) {
        if arp.len() < ARP_LEN || arp[0..6] != [0, 1, 0x08, 0x00, 6, 4] {
            return;
        }
        let op = u16::from_be_bytes([arp[6], arp[7]]);
        let sha: [u8; 6] = arp[8..14].try_into().unwrap_or([0; 6]);
        let spa: [u8; 4] = arp[14..18].try_into().unwrap_or([0; 4]);
        let tpa: [u8; 4] = arp[24..28].try_into().unwrap_or([0; 4]);
        let sender = IpAddr::from(spa);
        if (op == ARP_REPLY && self.expects(sender))
            || (op == ARP_REQUEST && self.own(IpAddr::from(tpa)))
        {
            self.learn(sender, sha, now);
        }
        if op == ARP_REQUEST && self.own(IpAddr::from(tpa)) {
            let mut reply = vec![0, 1, 0x08, 0x00, 6, 4];
            reply.extend_from_slice(&ARP_REPLY.to_be_bytes());
            reply.extend_from_slice(&self.mac);
            reply.extend_from_slice(&tpa);
            reply.extend_from_slice(&sha);
            reply.extend_from_slice(&spa);
            self.push(frame(src, self.mac, ETHERTYPE_ARP, &reply));
        }
    }

    /// Reads a neighbour solicitation or advertisement, learns from it and
    /// answers a solicitation for one of the system's addresses. Returns
    /// whether the packet was neighbour discovery, which stays here.
    fn neighbour_discovery(&mut self, src_mac: [u8; 6], p: &[u8], now: Instant) -> bool {
        // The message may come behind extension headers (RFC 8200,
        // section 4).
        let Some((at, plain)) = crate::advert::icmpv6(p) else {
            return false;
        };
        let kind = p[at];
        if kind != NEIGHBOR_SOLICITATION && kind != NEIGHBOR_ADVERTISEMENT {
            return false;
        }
        // A message a receiver would drop changes nothing (RFC 4861,
        // sections 7.1.1 and 7.1.2), and neither does one in a fragment
        // (RFC 6980, section 5) or behind a Routing header.
        if !plain {
            return true;
        }
        let Some((src, target, mac)) = valid_neighbour_discovery(p, at, src_mac) else {
            return true;
        };
        if kind == NEIGHBOR_ADVERTISEMENT {
            // An advertisement for an address the emulator has no entry
            // for is dropped (RFC 4861, section 7.2.5).
            if self.expects(IpAddr::V6(target)) {
                self.learn(IpAddr::V6(target), mac, now);
            }
            return true;
        }
        // A solicitation teaches its sender only where it asks for one of
        // the system's addresses, as an ARP request does.
        if !self.own(IpAddr::V6(target)) {
            return true;
        }
        if !src.is_unspecified() {
            self.learn(IpAddr::V6(src), mac, now);
        }
        let (dst, flags) = if src.is_unspecified() {
            // An answer to duplicate address detection goes to every
            // node, and is not solicited.
            (
                Ipv6Addr::from([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                0x20,
            )
        } else {
            (src, 0x60)
        };
        let mut m = vec![NEIGHBOR_ADVERTISEMENT, 0, 0, 0, flags, 0, 0, 0];
        m.extend_from_slice(&target.octets());
        m.extend_from_slice(&[2, 1]);
        m.extend_from_slice(&self.mac);
        let packet = icmpv6_packet(target, dst, m);
        let to = if dst.is_multicast() {
            multicast_mac(IpAddr::V6(dst))
        } else {
            mac
        };
        self.push(frame(to, self.mac, ETHERTYPE_IPV6, &packet));
        true
    }
}

/// Checks a neighbour solicitation or advertisement at `at` in the IPv6
/// packet `p` as a receiver does (RFC 4861, sections 7.1.1 and 7.1.2),
/// within the payload its header declares, and returns its source, its
/// target and the link-layer address it gives, else the frame's own source
/// `src_mac`.
fn valid_neighbour_discovery(
    p: &[u8],
    at: usize,
    src_mac: [u8; 6],
) -> Option<(Ipv6Addr, Ipv6Addr, [u8; 6])> {
    let end = 40 + usize::from(u16::from_be_bytes([*p.get(4)?, *p.get(5)?]));
    let m = p.get(at..end)?;
    if m.len() < 24 || p[7] != ND_HOP_LIMIT || m[1] != 0 {
        return None;
    }
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&p[8..24]).ok()?);
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).ok()?);
    if icmpv6_checksum(src, dst, m) != 0 {
        return None;
    }
    let target = Ipv6Addr::from(<[u8; 16]>::try_from(&m[8..24]).ok()?);
    if target.is_multicast() {
        return None;
    }
    let solicitation = m[0] == NEIGHBOR_SOLICITATION;
    // An answer to a solicitation is never sent to a group.
    if !solicitation && dst.is_multicast() && m[4] & 0x40 != 0 {
        return None;
    }
    // A solicitation gives the source's link-layer address, an
    // advertisement the target's; each option ends within the message.
    let wanted = if solicitation { 1 } else { 2 };
    let mut mac = None;
    let mut at = 24;
    while at < m.len() {
        let len = usize::from(*m.get(at + 1)?) * 8;
        let option = m.get(at..at.checked_add(len)?)?;
        if len == 0 {
            return None;
        }
        if option[0] == wanted && len == 8 {
            mac = Some(<[u8; 6]>::try_from(&option[2..8]).ok()?);
        }
        at += len;
    }
    // Duplicate address detection, from no address, names no link-layer
    // address of its own.
    if solicitation && src.is_unspecified() && mac.is_some() {
        return None;
    }
    Some((src, target, mac.unwrap_or(src_mac)))
}

/// Returns the EtherType of an IP packet.
fn ethertype_of(packet: &[u8]) -> Option<u16> {
    match packet.first()? >> 4 {
        4 => Some(ETHERTYPE_IPV4),
        6 => Some(ETHERTYPE_IPV6),
        _ => None,
    }
}

/// Returns the length of the IPv4 packet at the start of `p`, without the
/// padding a short Ethernet frame carries.
fn ipv4_len(p: &[u8]) -> usize {
    p.get(2..4)
        .map(|l| usize::from(u16::from_be_bytes([l[0], l[1]])))
        .filter(|l| *l >= 20 && *l <= p.len())
        .unwrap_or(p.len())
}

/// Returns the length of the IPv6 packet at the start of `p`.
fn ipv6_len(p: &[u8]) -> usize {
    p.get(4..6)
        .map(|l| 40 + usize::from(u16::from_be_bytes([l[0], l[1]])))
        .filter(|l| *l <= p.len())
        .unwrap_or(p.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYS: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
    const PEER: [u8; 6] = [0x02, 0, 0, 0, 0, 2];

    fn emulator() -> Emulator {
        Emulator::new(
            SYS,
            &[
                "10.7.0.5/24".parse().unwrap(),
                "fd00::5/64".parse().unwrap(),
            ],
            &[
                Route::new("10.8.0.0/16".parse().unwrap())
                    .with_gateway("10.7.0.1".parse().unwrap()),
            ],
        )
    }

    fn ipv4(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p
    }

    fn ipv6(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0, 0, 0, 17, 64];
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        p
    }

    fn arp(op: u16, sha: [u8; 6], spa: [u8; 4], tpa: [u8; 4]) -> Vec<u8> {
        let mut a = vec![0, 1, 0x08, 0x00, 6, 4];
        a.extend_from_slice(&op.to_be_bytes());
        a.extend_from_slice(&sha);
        a.extend_from_slice(&spa);
        a.extend_from_slice(&[0; 6]);
        a.extend_from_slice(&tpa);
        frame(BROADCAST, sha, ETHERTYPE_ARP, &a)
    }

    #[test]
    fn an_answer_nobody_asked_for_teaches_nothing() {
        let now = Instant::now();
        let mut e = emulator();
        // An ARP reply for an address the emulator never asked for, nor
        // holds a packet for: the next packet there still asks.
        let reply = arp(ARP_REPLY, PEER, [10, 7, 0, 9], [10, 7, 0, 5]);
        assert_eq!(e.program_wrote(&reply, now), ToSystem::Nothing);
        e.system_sent(&ipv4([10, 7, 0, 5], [10, 7, 0, 9]), now);
        assert_eq!(e.next_frame().unwrap()[..6], BROADCAST);
        // Once asked, the same reply is taken, and a later one for the
        // known neighbour moves it.
        assert_eq!(e.program_wrote(&reply, now), ToSystem::Nothing);
        assert_eq!(e.next_frame().unwrap()[..6], PEER);
        let moved = [0x02, 0, 0, 0, 0, 3];
        let again = arp(ARP_REPLY, moved, [10, 7, 0, 9], [10, 7, 0, 5]);
        assert_eq!(e.program_wrote(&again, now), ToSystem::Nothing);
        e.system_sent(&ipv4([10, 7, 0, 5], [10, 7, 0, 9]), now);
        assert_eq!(e.next_frame().unwrap()[..6], moved);
        // A table full of unasked answers holds none of them.
        for i in 0..2000u16 {
            let [a, b] = i.to_be_bytes();
            let r = arp(ARP_REPLY, PEER, [10, 7, a, b], [10, 7, 0, 5]);
            let _ = e.program_wrote(&r, now);
        }
        assert_eq!(e.neighbours.len(), 1);
    }

    #[test]
    fn a_new_mac_can_ask_again_at_once() {
        let now = Instant::now();
        let mut e = emulator();
        let packet = ipv4([10, 7, 0, 5], [10, 7, 0, 9]);
        let addresses = e.addresses.clone();
        let routes = e.routes.clone();
        e.system_sent(&packet, now);
        e.set(SYS, &addresses, &routes);
        assert!(e.has_frame());
        e.set(SYS, &[addresses[1], addresses[0]], &routes);
        assert!(e.has_frame());
        let next = [2, 0, 0, 0, 0, 7];
        e.set(next, &addresses, &routes);
        assert!(!e.has_frame());
        e.system_sent(&packet, now);
        assert_eq!(e.next_frame().unwrap()[6..12], next);
        assert_eq!(e.held.len(), 1);
    }

    #[test]
    fn an_answer_from_a_former_gateway_releases_no_packet() {
        let now = Instant::now();
        let mut e = emulator();
        e.system_sent(&ipv4([10, 7, 0, 5], [10, 8, 3, 4]), now);
        let _ = e.next_frame().unwrap();
        e.set(SYS, &e.addresses.clone(), &[]);
        let reply = arp(ARP_REPLY, PEER, [10, 7, 0, 1], [10, 7, 0, 5]);
        assert_eq!(e.program_wrote(&reply, now), ToSystem::Nothing);
        assert!(!e.has_frame());
    }

    #[test]
    fn a_packet_waits_for_its_next_hops_mac() {
        let now = Instant::now();
        let mut e = emulator();
        let packet = ipv4([10, 7, 0, 5], [10, 7, 0, 9]);
        e.system_sent(&packet, now);
        // An ARP request for the destination, on the link, from the
        // system's address.
        let request = e.next_frame().unwrap();
        assert_eq!(request[..6], BROADCAST);
        assert_eq!(request[12..14], ETHERTYPE_ARP.to_be_bytes());
        assert_eq!(request[ETH_HEADER + 14..ETH_HEADER + 18], [10, 7, 0, 5]);
        assert_eq!(request[ETH_HEADER + 24..ETH_HEADER + 28], [10, 7, 0, 9]);
        assert!(e.next_frame().is_none());
        // A second packet does not ask again within a second.
        e.system_sent(&packet, now);
        assert!(e.next_frame().is_none());
        // The answer sends both.
        let reply = arp(ARP_REPLY, PEER, [10, 7, 0, 9], [10, 7, 0, 5]);
        assert_eq!(e.program_wrote(&reply, now), ToSystem::Nothing);
        for _ in 0..2 {
            let f = e.next_frame().unwrap();
            assert_eq!((&f[..6], &f[6..12]), (&PEER[..], &SYS[..]));
            assert_eq!(&f[ETH_HEADER..], &packet[..]);
        }
        // Then a packet goes at once.
        e.system_sent(&packet, now);
        assert_eq!(e.next_frame().unwrap()[..6], PEER);
    }

    #[test]
    fn the_fragments_of_one_packet_are_held_and_sent_together() {
        let now = Instant::now();
        let mut e = emulator();
        // More fragments of one packet than packets are held: all of them
        // wait for the one answer, and none is lost.
        let fragments: Vec<Vec<u8>> = (0..MAX_HELD + 9)
            .map(|_| ipv4([10, 7, 0, 5], [10, 7, 0, 9]))
            .collect();
        e.system_sent_all(&fragments, now);
        assert_eq!(e.next_frame().unwrap()[12..14], ETHERTYPE_ARP.to_be_bytes());
        assert!(e.next_frame().is_none());
        let reply = arp(ARP_REPLY, PEER, [10, 7, 0, 9], [10, 7, 0, 5]);
        assert_eq!(e.program_wrote(&reply, now), ToSystem::Nothing);
        let mut sent = 0;
        while let Some(f) = e.next_frame() {
            assert_eq!(f[..6], PEER);
            sent += 1;
        }
        assert_eq!(sent, fragments.len());
        // A neighbour already known takes them all at once.
        e.system_sent_all(&fragments, now);
        assert_eq!(
            std::iter::from_fn(|| e.next_frame()).count(),
            fragments.len()
        );
    }

    #[test]
    fn a_full_queue_lets_the_oldest_packets_go_whole() {
        let now = Instant::now();
        let mut e = emulator();
        let reply = arp(ARP_REPLY, PEER, [10, 7, 0, 9], [10, 7, 0, 5]);
        e.system_sent(&ipv4([10, 7, 0, 5], [10, 7, 0, 9]), now);
        let _ = e.next_frame();
        let _ = e.program_wrote(&reply, now);
        let _ = e.next_frame();
        // Groups of 100 fragments of one packet each: the queue holds two,
        // and a third takes the place of the oldest whole.
        for n in 0..3u8 {
            let mut p = ipv4([10, 7, 0, 5], [10, 7, 0, 9]);
            p[4] = n;
            e.system_sent_all(&vec![p; 100], now);
        }
        let ids: Vec<u8> = std::iter::from_fn(|| e.next_frame())
            .map(|f| f[ETH_HEADER + 4])
            .collect();
        assert_eq!(ids.len(), 200);
        assert!(ids[..100].iter().all(|i| *i == 1));
        assert!(ids[100..].iter().all(|i| *i == 2));
    }

    #[test]
    fn a_routes_gateway_is_the_next_hop() {
        let now = Instant::now();
        let mut e = emulator();
        e.system_sent(&ipv4([10, 7, 0, 5], [10, 8, 3, 4]), now);
        let request = e.next_frame().unwrap();
        assert_eq!(request[ETH_HEADER + 24..ETH_HEADER + 28], [10, 7, 0, 1]);
        // A neighbour on the address's network is asked for itself, even
        // under a wider route through a gateway.
        e.set(
            SYS,
            &["10.7.0.5/24".parse().unwrap()],
            &[Route::new("0.0.0.0/0".parse().unwrap()).with_gateway([10, 7, 0, 1].into())],
        );
        e.system_sent(&ipv4([10, 7, 0, 5], [10, 7, 0, 77]), now);
        let request = e.next_frame().unwrap();
        assert_eq!(request[ETH_HEADER + 24..ETH_HEADER + 28], [10, 7, 0, 77]);
    }

    #[test]
    fn requests_for_the_systems_addresses_are_answered() {
        let now = Instant::now();
        let mut e = emulator();
        let request = arp(ARP_REQUEST, PEER, [10, 7, 0, 9], [10, 7, 0, 5]);
        assert_eq!(e.program_wrote(&request, now), ToSystem::Nothing);
        let reply = e.next_frame().unwrap();
        assert_eq!((&reply[..6], &reply[6..12]), (&PEER[..], &SYS[..]));
        let a = &reply[ETH_HEADER..];
        assert_eq!(u16::from_be_bytes([a[6], a[7]]), ARP_REPLY);
        assert_eq!((&a[8..14], &a[14..18]), (&SYS[..], &[10, 7, 0, 5][..]));
        // The asker is learnt from its request.
        e.system_sent(&ipv4([10, 7, 0, 5], [10, 7, 0, 9]), now);
        assert_eq!(e.next_frame().unwrap()[..6], PEER);
        // A request for another address is not answered.
        let other = arp(ARP_REQUEST, PEER, [10, 7, 0, 9], [10, 7, 0, 77]);
        e.program_wrote(&other, now);
        assert!(e.next_frame().is_none());
    }

    #[test]
    fn ip_frames_reach_the_system_and_others_do_not() {
        let now = Instant::now();
        let mut e = emulator();
        let packet = ipv4([10, 7, 0, 9], [10, 7, 0, 5]);
        let mut f = frame(SYS, PEER, ETHERTYPE_IPV4, &packet);
        // The padding of a short frame is not part of the packet.
        f.extend_from_slice(&[0; 26]);
        assert_eq!(e.program_wrote(&f, now), ToSystem::Packet(&packet[..]));
        let to_other = frame([0x02, 9, 9, 9, 9, 9], PEER, ETHERTYPE_IPV4, &packet);
        assert_eq!(e.program_wrote(&to_other, now), ToSystem::Nothing);
        let broadcast = frame(BROADCAST, PEER, ETHERTYPE_IPV4, &packet);
        assert_eq!(
            e.program_wrote(&broadcast, now),
            ToSystem::Packet(&packet[..])
        );
        let other_type = frame(SYS, PEER, 0x88cc, &[0; 46]);
        assert_eq!(e.program_wrote(&other_type, now), ToSystem::Nothing);
        assert_eq!(e.program_wrote(&[0; 5], now), ToSystem::Nothing);
    }

    #[test]
    fn groups_go_to_their_macs() {
        let now = Instant::now();
        let mut e = emulator();
        e.system_sent(&ipv4([10, 7, 0, 5], [10, 7, 0, 255]), now);
        assert_eq!(e.next_frame().unwrap()[..6], BROADCAST);
        e.system_sent(&ipv4([10, 7, 0, 5], [224, 0, 0, 251]), now);
        assert_eq!(e.next_frame().unwrap()[..6], [0x01, 0x00, 0x5e, 0, 0, 251]);
        let all = Ipv6Addr::from([0xff02, 0, 0, 0, 0, 0, 0, 1]);
        e.system_sent(&ipv6("fd00::5".parse().unwrap(), all), now);
        assert_eq!(e.next_frame().unwrap()[..6], [0x33, 0x33, 0, 0, 0, 1]);
    }

    fn checksum_holds(p: &[u8]) -> bool {
        let src = Ipv6Addr::from(<[u8; 16]>::try_from(&p[8..24]).unwrap());
        let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).unwrap());
        icmpv6_checksum(src, dst, &p[40..]) == 0
    }

    #[test]
    fn neighbour_discovery_is_asked_and_answered() {
        let now = Instant::now();
        let mut e = emulator();
        let peer: Ipv6Addr = "fd00::9".parse().unwrap();
        e.system_sent(&ipv6("fd00::5".parse().unwrap(), peer), now);
        let ns = e.next_frame().unwrap();
        assert_eq!(ns[..6], [0x33, 0x33, 0xff, 0, 0, 9]);
        let p = &ns[ETH_HEADER..];
        assert_eq!((p[6], p[7], p[40]), (ICMPV6, 255, NEIGHBOR_SOLICITATION));
        assert_eq!(p[48..64], peer.octets());
        assert!(checksum_holds(p));
        // An advertisement from the peer, with its MAC as an option.
        let mut na = vec![NEIGHBOR_ADVERTISEMENT, 0, 0, 0, 0x60, 0, 0, 0];
        na.extend_from_slice(&peer.octets());
        na.extend_from_slice(&[2, 1]);
        na.extend_from_slice(&PEER);
        let na = icmpv6_packet(peer, "fd00::5".parse().unwrap(), na);
        let f = frame(SYS, PEER, ETHERTYPE_IPV6, &na);
        assert_eq!(e.program_wrote(&f, now), ToSystem::Nothing);
        let held = e.next_frame().unwrap();
        assert_eq!(held[..6], PEER);
        // A solicitation for the system's address is answered.
        let own: Ipv6Addr = "fd00::5".parse().unwrap();
        let mut ns = vec![NEIGHBOR_SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
        ns.extend_from_slice(&own.octets());
        ns.extend_from_slice(&[1, 1]);
        ns.extend_from_slice(&PEER);
        let ns = icmpv6_packet(peer, solicited_node(own), ns);
        let f = frame([0x33, 0x33, 0xff, 0, 0, 5], PEER, ETHERTYPE_IPV6, &ns);
        assert_eq!(e.program_wrote(&f, now), ToSystem::Nothing);
        let answer = e.next_frame().unwrap();
        assert_eq!(answer[..6], PEER);
        let p = &answer[ETH_HEADER..];
        assert_eq!((p[40], p[44]), (NEIGHBOR_ADVERTISEMENT, 0x60));
        assert_eq!(p[48..64], own.octets());
        assert_eq!(p[66..72], SYS);
        assert!(checksum_holds(p));
    }

    /// Returns `frame`, a frame of an IPv6 packet, with an extension header
    /// of `kind` and 8 bytes before its message: padding Destination
    /// Options, or a Fragment header of a first fragment.
    fn behind(frame: &[u8], kind: u8) -> Vec<u8> {
        let p = &frame[ETH_HEADER..];
        let mut out = frame[..ETH_HEADER].to_vec();
        out.extend_from_slice(&p[..4]);
        let len = u16::from_be_bytes([p[4], p[5]]) + 8;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&[kind, p[7]]);
        out.extend_from_slice(&p[8..40]);
        // The next header, ICMPv6; then a PadN option of four bytes, or the
        // rest of a Fragment header at offset zero with more to come.
        out.push(ICMPV6);
        if kind == 60 {
            out.extend_from_slice(&[0, 1, 4, 0, 0, 0, 0]);
        } else {
            out.extend_from_slice(&[0, 0, 1, 0, 0, 0, 1]);
        }
        out.extend_from_slice(&p[40..]);
        out
    }

    #[test]
    fn an_advertisement_behind_options_is_taken_and_a_fragment_never() {
        let now = Instant::now();
        let peer: Ipv6Addr = "fd00::9".parse().unwrap();
        for (kind, taken) in [(60, true), (44, false)] {
            let mut e = emulator();
            e.system_sent(&ipv6("fd00::5".parse().unwrap(), peer), now);
            assert!(e.next_frame().is_some());
            let na = behind(&advertisement(), kind);
            // It stays with the emulator either way.
            assert_eq!(e.program_wrote(&na, now), ToSystem::Nothing);
            let held = e.next_frame();
            assert_eq!(held.is_some(), taken, "{kind}");
            if let Some(held) = held {
                assert_eq!(held[..6], PEER);
            }
        }
    }

    #[test]
    fn a_late_answer_sends_no_expired_packet() {
        let now = Instant::now();
        let mut e = emulator();
        e.system_sent(&ipv4([10, 7, 0, 5], [10, 7, 0, 9]), now);
        assert!(e.next_frame().is_some());
        // The answer comes after the hold, with nothing sent in between.
        let reply = arp(ARP_REPLY, PEER, [10, 7, 0, 9], [10, 7, 0, 5]);
        e.program_wrote(&reply, now + HOLD + Duration::from_secs(10));
        assert!(e.next_frame().is_none());
    }

    /// Returns a neighbour advertisement from `fd00::9` at `PEER` for
    /// itself, to the system, as an IPv6 packet in a frame.
    fn advertisement() -> Vec<u8> {
        let peer: Ipv6Addr = "fd00::9".parse().unwrap();
        let mut m = vec![NEIGHBOR_ADVERTISEMENT, 0, 0, 0, 0x60, 0, 0, 0];
        m.extend_from_slice(&peer.octets());
        m.extend_from_slice(&[2, 1]);
        m.extend_from_slice(&PEER);
        let packet = icmpv6_packet(peer, "fd00::5".parse().unwrap(), m);
        frame(SYS, PEER, ETHERTYPE_IPV6, &packet)
    }

    #[test]
    fn an_invalid_advertisement_releases_nothing() {
        let now = Instant::now();
        let peer: Ipv6Addr = "fd00::9".parse().unwrap();
        let valid = advertisement();
        let p = ETH_HEADER;
        let mut cases: Vec<Vec<u8>> = Vec::new();
        // A payload that declares less than the message.
        let mut short = valid.clone();
        short[p + 4..p + 6].copy_from_slice(&8u16.to_be_bytes());
        cases.push(short);
        // A payload that declares more than there is.
        let mut long = valid.clone();
        long[p + 4..p + 6].copy_from_slice(&200u16.to_be_bytes());
        cases.push(long);
        // A code that is not zero.
        let mut code = valid.clone();
        code[p + 41] = 1;
        cases.push(code);
        // A wrong checksum.
        let mut sum = valid.clone();
        sum[p + 42] ^= 0xff;
        cases.push(sum);
        // An option that runs past the message.
        let mut option = valid.clone();
        option[p + 40 + 25] = 2;
        cases.push(option);
        for (i, frame) in cases.iter().enumerate() {
            let mut e = emulator();
            e.system_sent(&ipv6("fd00::5".parse().unwrap(), peer), now);
            assert!(e.next_frame().is_some());
            assert_eq!(e.program_wrote(frame, now), ToSystem::Nothing, "case {i}");
            assert!(e.next_frame().is_none(), "case {i}");
            assert!(e.neighbours.is_empty(), "case {i}");
        }
        // The valid one releases the packet.
        let mut e = emulator();
        e.system_sent(&ipv6("fd00::5".parse().unwrap(), peer), now);
        assert!(e.next_frame().is_some());
        assert_eq!(e.program_wrote(&valid, now), ToSystem::Nothing);
        assert_eq!(e.next_frame().unwrap()[..6], PEER);
    }

    #[test]
    fn held_packets_and_neighbours_expire() {
        let now = Instant::now();
        let mut e = emulator();
        e.system_sent(&ipv4([10, 7, 0, 5], [10, 7, 0, 9]), now);
        e.next_frame();
        let later = now + HOLD + Duration::from_millis(1);
        e.system_sent(&ipv4([10, 7, 0, 5], [10, 7, 0, 10]), later);
        e.next_frame();
        let reply = arp(ARP_REPLY, PEER, [10, 7, 0, 9], [10, 7, 0, 5]);
        e.program_wrote(&reply, later);
        // The packet held for 10.7.0.9 was dropped by then.
        assert!(e.next_frame().is_none());
        let much_later = later + NEIGHBOUR_LIFE;
        e.system_sent(&ipv4([10, 7, 0, 5], [10, 7, 0, 9]), much_later);
        // Forgotten, so asked for again.
        assert_eq!(e.next_frame().unwrap()[..6], BROADCAST);
    }

    #[test]
    fn mangled_frames_never_panic_and_bounds_hold() {
        let now = Instant::now();
        let mut e = emulator();
        let own: Ipv6Addr = "fd00::5".parse().unwrap();
        let mut ns = vec![NEIGHBOR_SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
        ns.extend_from_slice(&own.octets());
        ns.extend_from_slice(&[1, 1]);
        ns.extend_from_slice(&PEER);
        let ns = icmpv6_packet("fd00::9".parse().unwrap(), solicited_node(own), ns);
        let samples = [
            frame(SYS, PEER, ETHERTYPE_IPV6, &ns),
            arp(ARP_REQUEST, PEER, [10, 7, 0, 9], [10, 7, 0, 5]),
            frame(
                SYS,
                PEER,
                ETHERTYPE_IPV4,
                &ipv4([10, 7, 0, 9], [10, 7, 0, 5]),
            ),
        ];
        for s in &samples {
            for n in 0..s.len() {
                let _ = e.program_wrote(&s[..n], now);
            }
            for i in 0..s.len() {
                for x in [0x01, 0x80, 0xff] {
                    let mut c = s.clone();
                    c[i] ^= x;
                    let _ = e.program_wrote(&c, now);
                    e.system_sent(&c[ETH_HEADER.min(c.len())..], now);
                }
            }
        }
        for i in 0..10_000u32 {
            let [_, _, a, b] = i.to_be_bytes();
            e.system_sent(&ipv4([10, 7, 0, 5], [10, 7, a, b]), now);
        }
        assert!(e.held.len() <= MAX_HELD);
        assert!(e.out.len() <= MAX_OUT);
        assert!(e.neighbours.len() <= MAX_NEIGHBOURS);
    }

    /// Gives the interface other settings, as a change amid its traffic
    /// does: a new MAC at times, more addresses or fewer, other routes.
    fn change_settings(e: &mut Emulator, rng: &mut crate::fuzz::Rng) {
        let macs = [SYS, [0x02, 0, 0, 0, 0, 7]];
        let addresses = [
            "10.7.0.5/24",
            "fd00::5/64",
            "10.7.0.9/24",
            "10.8.0.1/16",
            "fd00::9/64",
        ]
        .map(|a| a.parse::<Prefix>().unwrap());
        let route =
            |to: &str, by: &str| Route::new(to.parse().unwrap()).with_gateway(by.parse().unwrap());
        let routes = [
            route("10.8.0.0/16", "10.7.0.1"),
            route("10.8.0.0/16", "10.7.0.9").preferred(),
            route("0.0.0.0/0", "10.7.0.2").reserve(),
            route("fd00::/64", "fd00::1"),
            route("::/0", "fe80::1"),
        ];
        let mac = if rng.below(8) == 0 {
            macs[rng.below(macs.len())]
        } else {
            e.mac()
        };
        let some = rng.next();
        let of = |n: usize| some >> n & 1 == 1;
        let addresses: Vec<Prefix> = (0..addresses.len())
            .filter(|n| *n < 2 || of(*n))
            .map(|n| addresses[n])
            .collect();
        let routes: Vec<Route> = (0..routes.len())
            .filter(|n| of(8 + n))
            .map(|n| routes[n])
            .collect();
        e.set(mac, &addresses, &routes);
    }

    #[test]
    fn random_frames_and_packets_keep_every_bound() {
        use crate::fuzz::{Rng, mutate, rounds};
        let mut rng = Rng::new(0xe7);
        let mut e = emulator();
        let own: Ipv6Addr = "fd00::5".parse().unwrap();
        let mut ns = vec![NEIGHBOR_SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
        ns.extend_from_slice(&own.octets());
        ns.extend_from_slice(&[1, 1]);
        ns.extend_from_slice(&PEER);
        let ns = icmpv6_packet("fd00::9".parse().unwrap(), solicited_node(own), ns);
        let mut na = vec![NEIGHBOR_ADVERTISEMENT, 0, 0, 0, 0x60, 0, 0, 0];
        na.extend_from_slice(&"fd00::9".parse::<Ipv6Addr>().unwrap().octets());
        na.extend_from_slice(&[2, 1]);
        na.extend_from_slice(&PEER);
        let na = icmpv6_packet("fd00::9".parse().unwrap(), own, na);
        let frames = [
            frame(SYS, PEER, ETHERTYPE_IPV6, &ns),
            frame(SYS, PEER, ETHERTYPE_IPV6, &na),
            arp(ARP_REQUEST, PEER, [10, 7, 0, 9], [10, 7, 0, 5]),
            arp(ARP_REPLY, PEER, [10, 7, 0, 9], [10, 7, 0, 5]),
            frame(
                SYS,
                PEER,
                ETHERTYPE_IPV4,
                &ipv4([10, 7, 0, 9], [10, 7, 0, 5]),
            ),
        ];
        let packets = [
            ipv4([10, 7, 0, 5], [10, 7, 0, 9]),
            ipv4([10, 7, 0, 5], [10, 8, 1, 1]),
            ipv6(own, "fd00::9".parse().unwrap()),
            ipv6(own, "ff02::1".parse().unwrap()),
        ];
        let mut now = Instant::now();
        for _ in 0..rounds() {
            now += Duration::from_millis(u64::try_from(rng.below(50)).unwrap());
            if rng.below(16) == 0 {
                change_settings(&mut e, &mut rng);
            } else if rng.below(2) == 0 {
                let mut f = {
                    let i = rng.below(frames.len());
                    mutate(&mut rng, &frames[i])
                };
                // To the MAC the interface has, most of the time.
                if rng.below(4) != 0 && f.len() >= 6 {
                    f[..6].copy_from_slice(&e.mac());
                }
                if let ToSystem::Packet(p) = e.program_wrote(&f, now) {
                    assert!(p.len() <= f.len());
                }
            } else {
                let p = {
                    let i = rng.below(packets.len());
                    mutate(&mut rng, &packets[i])
                };
                e.system_sent(&p, now);
            }
            // Every frame comes from the MAC the interface has now, and
            // every packet held waits for the hop its route has now.
            assert!(e.out.iter().all(|(_, f)| f[6..12] == e.mac));
            for h in &e.held {
                let dst = destination(&h.packets[0]).unwrap();
                assert_eq!(e.next_hop(dst), h.next_hop);
            }
            if rng.below(4) == 0 {
                while e.next_frame().is_some() {}
            }
            assert!(e.held.len() <= MAX_HELD);
            assert!(e.out.len() <= MAX_OUT);
            assert!(e.neighbours.len() <= MAX_NEIGHBOURS);
            assert!(e.asked.len() <= MAX_NEIGHBOURS);
        }
    }

    #[test]
    fn requests_for_many_next_hops_are_bounded() {
        let now = Instant::now();
        let mut e = Emulator::new(SYS, &["10.0.0.5/8".parse().unwrap()], &[]);
        for n in 0..5_000u32 {
            let b = n.to_be_bytes();
            e.system_sent(&ipv4([10, 0, 0, 5], [10, b[1], b[2], b[3]]), now);
            while e.next_frame().is_some() {}
        }
        assert!(e.asked.len() <= MAX_NEIGHBOURS);
    }
}
