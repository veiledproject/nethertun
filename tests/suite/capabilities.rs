//! One scenario for each capability, named after it: where `supported`
//! says yes, it does the one thing the capability names and looks for its
//! effect in the system, and where it says no, it checks that the crate
//! refuses with `Unsupported`, or does what the capability's documentation
//! says instead. Each runs on every system, in the phones' apps too. What
//! happens where capabilities meet, and at their edges, is for the other
//! scenarios.

#[cfg_attr(
    not(test),
    expect(
        clippy::wildcard_imports,
        reason = "the scenarios' own module, whose helpers these tests share"
    )
)]
use super::*;

/// Runs the test of `capability`: `works` where the system supports it,
/// and otherwise `refused`, whose call must fail with `Unsupported`.
fn check<T: std::fmt::Debug>(
    capability: Capability,
    works: impl FnOnce(),
    refused: impl FnOnce() -> nethertun::Result<T>,
) {
    if !may_change() {
        return;
    }
    if supported(capability) {
        works();
    } else {
        told(capability, refused());
    }
}

/// Returns the description of the test's own interface on its network `n`,
/// with an address of each version.
fn own(n: u8) -> Config {
    config(&format!("nt-c{n}"))
        .with_address(prefix(n, 5))
        .with_address(prefix6(n, 5))
}

fn route_to(destination: &str) -> Route {
    Route::new(destination.parse().unwrap())
}

/// A destination no route of the machine leads to but its default one: an
/// address for documentation (RFC 5737).
const FAR: &str = "198.51.100.7";
/// The network of [`FAR`].
const FAR_NET: &str = "198.51.100.0/24";
/// The same of IPv6 (RFC 3849).
const FAR6: &str = "2001:db8:80::7";
const FAR6_NET: &str = "2001:db8:80::/48";

/// Sends `payload` to `to` from a socket bound to no interface, another
/// app's where this process's own stay out of its tunnel, and returns
/// whether it comes out of `tun`.
fn enters(tun: &Tun, to: &str, payload: &str) -> bool {
    if !another_app(&format!("SEND {to} 5000 {payload}")) {
        // Where no route leads there, the system says so.
        let _ = socket_like(to).send_to(payload.as_bytes(), (to, 5000));
    }
    ends_in(tun, payload)
}

/// Sends `payload` to `to` from a socket bound to interface `index`.
fn send_bound(index: u32, to: &str, payload: &str) -> std::io::Result<usize> {
    let socket = socket_like(to);
    system::bind(&socket, index).unwrap();
    socket.send_to(payload.as_bytes(), (to, 5000))
}

/// Returns the route to `destination` through interface `index`, as the
/// system holds it.
fn held(index: u32, destination: &str) -> Option<Route> {
    let d: nethertun::Prefix = destination.parse().unwrap();
    route::list()
        .unwrap()
        .into_iter()
        .find(|r| r.index == index && r.route.destination() == d)
        .map(|r| r.route)
}

fn interface(index: u32) -> system::SystemInterface {
    let all = system::interfaces().unwrap();
    all.iter()
        .find(|i| i.index == index)
        .cloned()
        .unwrap_or_else(|| panic!("no interface {index}: {all:?}"))
}

fn loopback() -> u32 {
    system::interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.kind == system::InterfaceKind::Loopback)
        .unwrap()
        .index
}

/// Asks the system behind `tap` for the MAC address of `at(n, 5)`, and
/// returns the one it answers with.
fn mac_answered(tap: &Tap, n: u8) -> [u8; 6] {
    let peer = [0x02, 0x56, 0x54, 0x00, 0x00, 0x09];
    tap.write(&arp([0xff; 6], 1, peer, at(n, 9), at(n, 5)))
        .unwrap();
    let reply = until(
        |t| tap.readable(t),
        |b| tap.read(b),
        "ARP reply",
        |f| f.len() >= 42 && f[12..14] == [0x08, 0x06] && f[20..22] == [0, 2] && f[..6] == peer,
    );
    reply[6..12].try_into().unwrap()
}

/// Sends a datagram from the interface's own address on network `n` to a
/// neighbour behind its device, which `read` finds there and `write`
/// answers.
fn both_ways(
    index: u32,
    n: u8,
    readable: impl Fn(Duration) -> nethertun::Result<bool>,
    read: impl Fn(&mut [u8]) -> nethertun::Result<usize>,
    write: impl Fn(&[u8]) -> nethertun::Result<()>,
) {
    let socket = bound((ip(at(n, 5)), 4000).into());
    into_tunnel(&socket, index);
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.send_to(b"out", (ip(at(n, 9)), 5000)).unwrap();
    until(readable, read, "packet", |p| {
        p.len() >= 28 && p[9] == 17 && p[16..20] == at(n, 9) && &p[28..] == b"out"
    });
    write(&udp(at(n, 9), 5000, at(n, 5), 4000, b"back")).unwrap();
    let mut got = [0; 16];
    let (len, _) = socket.recv_from(&mut got).unwrap();
    assert_eq!(&got[..len], b"back");
}

pub(crate) fn create_tun() {
    check(
        Capability::CreateTun,
        || {
            let tun = Tun::create(&own(101)).unwrap();
            assert_eq!(tun.device().kind(), Kind::Tun);
            both_ways(
                tun.index(),
                101,
                |t| tun.readable(t),
                |b| tun.read(b),
                |p| tun.write(p),
            );
        },
        || Tun::create(&own(101)),
    );
}

pub(crate) fn create_emulated_tap() {
    let emulated = own(102).with_tap_mode(TapMode::Emulated);
    check(
        Capability::CreateEmulatedTap,
        || {
            let tap = Tap::create(&emulated).unwrap();
            assert_eq!(
                (tap.device().kind(), tap.mode()),
                (Kind::Tap, TapMode::Emulated)
            );
            assert_eq!(mac_answered(&tap, 102), tap.mac().unwrap());
        },
        || Tap::create(&emulated),
    );
}

/// Runs a command of the system's, and returns what it says where it
/// succeeds.
fn ran(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        eprintln!(
            "{program} {args:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// A bridge of the system's, which goes when dropped.
struct Bridge(String);

impl Bridge {
    /// Puts the interfaces `ports` in a new bridge, as a user of the system
    /// does.
    fn of(ports: [&str; 2]) -> Option<Bridge> {
        if cfg!(target_os = "macos") {
            let bridge = Bridge(ran("/sbin/ifconfig", &["bridge", "create"])?);
            for port in ports {
                ran("/sbin/ifconfig", &[&bridge.0, "addm", port])?;
            }
            ran("/sbin/ifconfig", &[&bridge.0, "up"])?;
            Some(bridge)
        } else if cfg!(windows) {
            ran("netsh", &["bridge", "create", ports[0], ports[1]])?;
            let list = ran("netsh", &["bridge", "list"])?;
            let guid = list.split_whitespace().find(|w| w.starts_with('{'))?;
            Some(Bridge(guid.to_string()))
        } else {
            let name = "nt-br103";
            // Without the delay in which a bridge learns before it forwards.
            let kind = ["type", "bridge", "forward_delay", "0"];
            ran("ip", &[&["link", "add", name], &kind[..]].concat())?;
            let bridge = Bridge(name.to_string());
            for port in ports {
                ran("ip", &["link", "set", port, "master", name])?;
            }
            ran("ip", &["link", "set", name, "up"])?;
            Some(bridge)
        }
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = if cfg!(target_os = "macos") {
            ran("/sbin/ifconfig", &[&self.0, "destroy"])
        } else if cfg!(windows) {
            ran("netsh", &["bridge", "destroy", &self.0])
        } else {
            ran("ip", &["link", "del", &self.0])
        };
    }
}

pub(crate) fn create_native_tap() {
    let native = own(103).with_tap_mode(TapMode::Native);
    check(
        Capability::CreateNativeTap,
        || {
            let tap = Tap::create(&native).unwrap();
            assert_eq!(tap.mode(), TapMode::Native);
            assert_eq!(
                interface(tap.index()).kind,
                system::InterfaceKind::Ethernet,
                "the system shows no Ethernet interface"
            );
            assert_eq!(mac_answered(&tap, 103), tap.mac().unwrap());
            // In a bridge of the system's beside another, a frame of an
            // EtherType for experiments (IEEE 802), which no emulated
            // interface carries, crosses from one to the other.
            let other = config("nt-c145").with_tap_mode(TapMode::Native);
            let other = Tap::create(&other).unwrap();
            let _bridge = Bridge::of([&tap.name(), &other.name()]).expect("no bridge was made");
            let mut frame = vec![0xff; 6];
            frame.extend_from_slice(&[0x02, 0x56, 0x54, 0, 0, 9, 0x88, 0xb5]);
            frame.resize(60, 0x5a);
            // Windows restarts an adapter that joins, and a bridge may
            // learn for a while before it forwards.
            let end = Instant::now() + RESTART;
            let mut buf = vec![0; 2000];
            let mut crossed = false;
            while !crossed && Instant::now() < end {
                let sent = tap.write(&frame);
                assert!(sent.is_ok() || cfg!(windows), "{sent:?}");
                while !crossed && other.readable(Duration::from_millis(100)).unwrap_or(false) {
                    let n = other.read(&mut buf).unwrap_or(0);
                    crossed = buf[..n].starts_with(&frame);
                }
            }
            assert!(crossed, "no frame crossed the bridge");
        },
        || Tap::create(&native),
    );
}

pub(crate) fn choose_name() {
    if !may_change() {
        return;
    }
    let tun = Tun::create(&own(104)).unwrap();
    if supported(Capability::ChooseName) {
        assert_eq!(tun.name(), "nt-c104");
    } else {
        // Asking is no error: the interface tells the name it got.
        assert_ne!(tun.name(), "nt-c104");
    }
    assert_eq!(interface(tun.index()).name, tun.name());
}

pub(crate) fn set_addresses() {
    check(
        Capability::SetAddresses,
        || {
            let tun = Tun::create(&own(105)).unwrap();
            assert!(has_address(tun.index(), prefix(105, 5)));
            assert!(has_address(tun.index(), prefix6(105, 5)));
            tun.apply(&config("nt-c105").with_address(prefix(105, 6)))
                .unwrap();
            assert!(has_address(tun.index(), prefix(105, 6)));
            assert!(!has_address(tun.index(), prefix(105, 5)));
            assert!(!has_address(tun.index(), prefix6(105, 5)));
        },
        || Tun::create(&own(105)),
    );
}

pub(crate) fn set_mtu() {
    check(
        Capability::SetMtu,
        || {
            let tun = Tun::create(&own(106).with_mtu(1400)).unwrap();
            assert_eq!(interface(tun.index()).mtu, 1400);
            tun.apply(&own(106).with_mtu(1300)).unwrap();
            assert_eq!(interface(tun.index()).mtu, 1300);
        },
        || Tun::create(&own(106).with_mtu(1400)),
    );
}

pub(crate) fn set_mac() {
    let mac = [0x02, 0x56, 0x54, 0, 1, 107];
    let described = own(107).with_mac(mac);
    check(
        Capability::SetMac,
        || {
            let tap = Tap::create(&described).unwrap();
            assert_eq!(tap.mac().unwrap(), mac);
            assert_eq!(mac_answered(&tap, 107), mac);
        },
        || Tap::create(&described),
    );
}

pub(crate) fn hand_over_device() {
    check(
        Capability::HandOverDevice,
        || {
            let tun = Tun::create(&own(108)).unwrap();
            let handover = Handover::listen("suite-c108", &account()).unwrap();
            std::thread::scope(|scope| {
                let helper = scope.spawn(|| handover.send(tun.device(), WAIT));
                let device = Handover::receive("suite-c108", WAIT).unwrap();
                both_ways(
                    tun.index(),
                    108,
                    |t| device.readable(t),
                    |b| device.read(b),
                    |p| device.write(p),
                );
                drop(device);
                // A packet from the system brings a relay to its end.
                let socket = bound((ip(at(108, 5)), 0).into());
                into_tunnel(&socket, tun.index());
                let _ = socket.send_to(b"x", (ip(at(108, 9)), 5000));
                helper.join().unwrap().unwrap();
            });
        },
        || Handover::listen("suite-c108", &account()).map(|_| ()),
    );
}

pub(crate) fn clean_up_after_crash() {
    let left = own(109)
        .with_tag(Tag::new(109).unwrap())
        .with_route(route_to("10.109.0.0/16"));
    if in_killed_run() {
        std::mem::forget(Tun::create(&left).unwrap());
        leave();
    }
    check(
        Capability::CleanUpAfterCrash,
        || {
            // An app's tunnel goes with the process that held it, so there
            // the next run finds nothing left.
            let _ = killed_run("capability_clean_up_after_crash");
            // A killed run's interface may stay, with its route. The next
            // run with the tag has its own interface, and alone.
            let next = Tun::create(&left).unwrap();
            assert!(holds(next.index(), "10.109.0.0/16"));
            let with = |address: nethertun::Prefix| {
                system::addresses()
                    .unwrap()
                    .iter()
                    .filter(|a| a.address == address)
                    .count()
            };
            assert_eq!(with(prefix(109, 5)), 1, "the killed run's address stayed");
            let through = route::list()
                .unwrap()
                .iter()
                .filter(|r| {
                    !r.route.is_scoped() && r.route.destination().to_string() == "10.109.0.0/16"
                })
                .count();
            assert_eq!(through, 1, "the killed run's route stayed");
        },
        || Tun::create(&left),
    );
}

pub(crate) fn undo_run() {
    let tag = Tag::new(166).unwrap();
    let mut described = own(166).with_tag(tag).with_route(route_to("10.166.0.0/16"));
    if supported(Capability::SetDomainResolvers) {
        described = described
            .with_resolvers(Resolvers::new([ip(at(166, 53))]).with_domain("c166.nethertun.test"));
    }
    check(
        Capability::UndoRun,
        || {
            let forwarded =
                supported(Capability::ReadForwarding).then(|| system::forwarding().unwrap());
            let tun = Tun::create(&described).unwrap();
            let index = tun.index();
            // An interface without the tag, which stays, and what the program
            // adds to it with the tag. An app holds one tunnel.
            let other = (!handed()).then(|| Tun::create(&own(167)).unwrap());
            let beside = other.as_ref().map(|o| {
                let at_it = o.index();
                add_with_tag(at_it, tag);
                at_it
            });
            std::thread::scope(|s| {
                let read = s.spawn(|| {
                    let mut buf = vec![0; 65_549];
                    loop {
                        if let Err(e) = tun.read(&mut buf) {
                            return e.kind();
                        }
                    }
                });
                // One that goes on adding until it is told to stop.
                let adds = beside.map(|at_it| {
                    s.spawn(move || {
                        let route = route_to("10.167.9.0/24");
                        loop {
                            let changed = route::add(at_it, &route, Some(tag))
                                .and_then(|()| route::remove(at_it, &route, Some(tag)));
                            if let Err(e) = changed {
                                return e.kind();
                            }
                        }
                    })
                });
                std::thread::sleep(Duration::from_millis(300));
                tag.undo().unwrap();
                assert_eq!(read.join().unwrap(), ErrorKind::Stopped);
                if let Some(adds) = adds {
                    assert_eq!(adds.join().unwrap(), ErrorKind::Stopped);
                }
            });
            if !tunnel_stays() {
                assert!(
                    system::interfaces()
                        .unwrap()
                        .iter()
                        .all(|i| i.index != index),
                    "interface {index} is still there"
                );
            }
            assert!(route::list().unwrap().iter().all(|r| {
                let to = r.route.destination().to_string();
                to != "10.166.0.0/16" && !(to.starts_with("10.167.") && to.ends_with("/24"))
            }));
            if let Some(forwarded) = forwarded {
                assert_eq!(system::forwarding().unwrap(), forwarded);
            }
            if let Some(other) = &other {
                nothing_with_tag(other.index());
                assert!(has_address(other.index(), prefix(167, 5)));
                assert!(holds(other.index(), "100.80.167.0/24"));
            }
            // The tag has ended, and there is nothing more to undo.
            let ended = |r: nethertun::Result<()>| {
                assert_eq!(r.map_err(|e| e.kind()), Err(ErrorKind::Stopped));
            };
            ended(Tun::create(&described).map(drop));
            ended(tag.clean_up());
            tag.undo().unwrap();
            tun.close().unwrap();
            drop(tun);
            // Another tag has not, nor a program without one.
            Tag::new(167).unwrap().undo().unwrap();
            drop(other);
            drop(Tun::create(&own(166)).unwrap());
        },
        || Tun::create(&described),
    );
}

/// Adds to interface `index` with `tag` everything a program can add to one
/// it did not describe, and has the system forward.
fn add_with_tag(index: u32, tag: Tag) {
    let tag = Some(tag);
    if supported(Capability::ChangeRoutes) {
        route::add(index, &route_to("10.167.7.0/24"), tag).unwrap();
        route::add(index, &route_to("10.167.8.0/24").preferred(), tag).unwrap();
    }
    if supported(Capability::ChangeAddresses) {
        system::add_address(index, "100.80.168.5/32".parse().unwrap(), tag).unwrap();
        assert!(has_address(index, "100.80.168.5/32".parse().unwrap()));
    }
    if supported(Capability::ChangeDomainResolvers) {
        let names = Resolvers::new([ip(at(167, 53))]).with_domain("c167.nethertun.test");
        resolver::set(index, &names, tag).unwrap();
        assert!(asks(at(167, 53)));
    }
    if supported(Capability::UseRoutingRules) {
        rule::add(&rule::Rule::new(28_166, 166), tag).unwrap();
    }
    if supported(Capability::ChangeForwarding) {
        system::set_forwarding(Forwarding::new(true, true), tag).unwrap();
    }
}

/// Checks that nothing [`add_with_tag`] added is left.
fn nothing_with_tag(index: u32) {
    assert!(!has_address(index, "100.80.168.5/32".parse().unwrap()));
    assert!(!asks(at(166, 53)) && !asks(at(167, 53)));
    if supported(Capability::UseRoutingRules) {
        let rules = rule::list().unwrap();
        assert!(rules.iter().all(|r| r.priority() != 28_166), "{rules:?}");
    }
}

pub(crate) fn set_interface_forwarding() {
    let on = Forwarding::new(true, true);
    let described = own(110).with_forwarding(on);
    check(
        Capability::SetInterfaceForwarding,
        || {
            let before = system::forwarding().unwrap();
            let tun = Tun::create(&described).unwrap();
            assert_eq!(tun.forwarding().unwrap(), forwarding_held(&tun.name(), on));
            drop(tun);
            assert!(settles(|| system::forwarding().unwrap() == before));
        },
        || Tun::create(&described),
    );
}

pub(crate) fn set_routes() {
    let described = own(111)
        .with_route(route_to(FAR_NET))
        .with_route(route_to(FAR6_NET));
    check(
        Capability::SetRoutes,
        || {
            let tun = Tun::create(&described).unwrap();
            assert!(holds(tun.index(), FAR_NET) && holds(tun.index(), FAR6_NET));
            assert!(enters(&tun, FAR, "by-the-route"), "IPv4 stayed out");
            assert!(enters(&tun, FAR6, "by-the-route-6"), "IPv6 stayed out");
            tun.apply(&own(111)).unwrap();
            assert!(!enters(&tun, FAR, "after-the-route"), "the route stayed");
        },
        || Tun::create(&described),
    );
}

pub(crate) fn route_all_traffic() {
    let all = own(141)
        .with_route(route_to("0.0.0.0/0").preferred())
        .with_route(route_to("::/0").preferred());
    check(
        Capability::RouteAllTraffic,
        || {
            let before = default_interfaces();
            let tun = Tun::create(&all).unwrap();
            assert!(enters(&tun, FAR, "all-4"), "IPv4 stayed out");
            assert!(enters(&tun, FAR6, "all-6"), "IPv6 stayed out");
            drop(tun);
            assert!(
                settles(|| default_interfaces() == before),
                "the system's default routes did not come back"
            );
        },
        || Tun::create(&all),
    );
}

pub(crate) fn update_while_running() {
    let servers =
        |h: u8| supported(Capability::SetResolvers).then(|| Resolvers::new([ip(at(142, h))]));
    let described = |h: u8, net: &str, mtu: u32| {
        let all = config("nt-c142")
            .with_mtu(mtu)
            .with_address(prefix(142, h))
            .with_route(route_to(net));
        match servers(h + 50) {
            Some(set) => all.with_resolvers(set),
            None => all,
        }
    };
    let (first, second) = (
        described(5, "10.142.0.0/16", 1400),
        described(6, "10.143.0.0/16", 1300),
    );
    check(
        Capability::UpdateWhileRunning,
        || {
            let tun = Tun::create(&first).unwrap();
            tun.apply(&second).unwrap();
            let index = tun.index();
            assert!(has_address(index, prefix(142, 6)) && !has_address(index, prefix(142, 5)));
            assert!(holds(index, "10.143.0.0/16") && !holds(index, "10.142.0.0/16"));
            assert_eq!(interface(index).mtu, 1300);
            if servers(0).is_some() {
                assert!(asks(at(142, 56)) && !asks(at(142, 55)));
            }
            // The device the program holds goes on.
            assert!(enters(&tun, "10.143.0.7", "changed"));
            // A thread that reads packets meanwhile sees no change of it.
            let done = std::sync::atomic::AtomicBool::new(false);
            let read = std::thread::scope(|s| {
                let reader = s.spawn(|| -> nethertun::Result<()> {
                    let mut packet = vec![0; 65_535];
                    while !done.load(std::sync::atomic::Ordering::Relaxed) {
                        if tun.readable(Duration::from_millis(100))? {
                            tun.read(&mut packet)?;
                        }
                    }
                    Ok(())
                });
                let applied = [&first, &second, &first, &second].map(|c| tun.apply(c));
                done.store(true, std::sync::atomic::Ordering::Relaxed);
                // A read that waits for a packet gets one.
                let _ = send_bound(tun.index(), "10.143.0.7", "last");
                (applied, reader.join().unwrap())
            });
            for applied in read.0 {
                applied.unwrap();
            }
            read.1.unwrap();
        },
        || Tun::create(&first)?.apply(&second),
    );
}

pub(crate) fn prefer_routes() {
    let all = own(112).with_route(route_to("0.0.0.0/0").preferred());
    check(
        Capability::PreferRoutes,
        || {
            // The system's default route, or one of the test's own where
            // the machine has none and the test may make one.
            let beside = uplink(113);
            if beside.index.is_none() {
                skip_part("a default route of the system's to prefer to: the device has none");
            }
            let tun = Tun::create(&all).unwrap();
            assert!(enters(&tun, FAR, "preferred"), "the route was not taken");
        },
        || Tun::create(&all),
    );
}

pub(crate) fn reserve_routes() {
    let default = route_to("0.0.0.0/0").reserve();
    let alone = own(114).with_route(route_to(FAR_NET).reserve());
    check(
        Capability::ReserveRoutes,
        || {
            // Under a default route of another interface, it waits.
            let beside = uplink(115);
            if beside.index.is_some() {
                let tun = Tun::create(&own(114).with_route(default)).unwrap();
                assert!(!enters(&tun, FAR, "waits"), "the reserve did not wait");
            } else {
                skip_part("a reserve under the system's default route: the device has none");
            }
            drop(beside);
            // With no other route to its destination, it is taken: one to
            // a network of its own, since a machine may have a default
            // route the test must leave alone.
            let tun = Tun::create(&own(114).with_route(route_to("10.114.0.0/16").reserve()));
            let tun = tun.unwrap();
            assert!(
                enters(&tun, "10.114.0.7", "alone"),
                "the reserve alone was not taken"
            );
        },
        || Tun::create(&alone),
    );
}

pub(crate) fn prefer_networks() {
    let alone = own(159).with_network_preference(Preference::Reserve);
    check(
        Capability::PreferNetworks,
        || {
            // An address in a network the machine is in already: its own
            // where it has one, and the test's where it has none.
            let theirs = system::addresses().unwrap().into_iter().find(|a| {
                let ip = a.address.address();
                ip.is_ipv4() && !ip.is_loopback() && a.address.prefix_len() < 31
            });
            let beside = (theirs.is_none() && !handed())
                .then(|| Tun::create(&config("nt-c160").with_address(prefix(160, 5))).unwrap());
            let theirs = theirs
                .map(|a| a.address)
                .or(beside.is_some().then(|| prefix(160, 5)));
            if let Some(a) = theirs {
                let net = a.network();
                let v4 = match a.address() {
                    IpAddr::V4(v4) => v4,
                    IpAddr::V6(_) => panic!("an IPv4 address was asked for: {a}"),
                };
                // Another host of it, whichever the machine is.
                let near = std::net::Ipv4Addr::from(u32::from(v4) ^ 1);
                let near = nethertun::Prefix::new(near.into(), a.prefix_len()).unwrap();
                let tun = Tun::create(
                    &config("nt-c159")
                        .with_address(near)
                        .with_network_preference(Preference::Reserve),
                )
                .unwrap();
                assert!(
                    route::list().unwrap().iter().any(|r| r.index != tun.index()
                        && !r.route.is_scoped()
                        && r.route.destination() == net),
                    "the machine's route to {net} went: {:?}",
                    route::list().unwrap()
                );
                if handed() {
                    assert!(
                        !holds(tun.index(), &net.to_string()),
                        "the tunnel took the machine's network {net}"
                    );
                } else {
                    let far = std::net::Ipv4Addr::from(u32::from(v4) ^ 2);
                    assert!(
                        leaves_from(far.into(), a.address()),
                        "the machine's network is reached from {:?}",
                        source_to(far.into())
                    );
                }
            } else {
                skip_part("the machine's own network: the device has none");
            }
            drop(beside);
            // Where nothing else leads there, the interface's is taken.
            let tun = Tun::create(&alone).unwrap();
            assert!(
                enters(&tun, &ip(at(159, 9)).to_string(), "alone"),
                "the network alone was not taken"
            );
            assert_eq!(tun.config(), alone);
        },
        || Tun::create(&alone),
    );
}

pub(crate) fn scope_routes() {
    let scoped = own(116).with_route(route_to(FAR_NET).with_scope());
    check(
        Capability::ScopeRoutes,
        || {
            // The route every other socket keeps: the system's default
            // one, or the test's own.
            let beside = uplink(117);
            let tun = Tun::create(&scoped).unwrap();
            send_bound(tun.index(), FAR, "bound").unwrap();
            assert!(ends_in(&tun, "bound"), "the bound socket stayed out");
            if beside.index.is_some() {
                assert!(!enters(&tun, FAR, "unbound"), "another socket went in");
            } else {
                skip_part("another socket's route: the device has no network");
            }
        },
        || Tun::create(&scoped),
    );
}

pub(crate) fn set_route_mtus() {
    let described = own(118)
        .with_mtu(1500)
        .with_route(route_to(FAR_NET).with_mtu(1000));
    check(
        Capability::SetRouteMtus,
        || {
            let tun = Tun::create(&described).unwrap();
            let route = held(tun.index(), FAR_NET).unwrap();
            assert_eq!(route.mtu(), Some(1000));
            let socket = UdpSocket::bind((ip(at(118, 5)), 0)).unwrap();
            into_tunnel(&socket, tun.index());
            let packets = sent_to(&tun, FAR.parse().unwrap(), &|| {
                let _ = socket.send_to(&[7; 1400], (FAR, 5000));
            });
            assert!(!packets.is_empty(), "nothing came by the route");
            assert!(
                packets.iter().all(|p| p.len() <= 1000),
                "a packet is longer than the route's MTU"
            );
        },
        || Tun::create(&described),
    );
}

/// The prefix the advertisements of the tests name a route to.
const ADVERTISED: &str = "2001:db8:119::/48";

/// Returns an advertisement of a default router, a route to [`ADVERTISED`]
/// and a prefix to make addresses of, `2001:db8:120::/64`.
fn advertised() -> Vec<u8> {
    let mut options = route_option("2001:db8:119::", 48, 1800);
    options.extend_from_slice(&[
        3, 4, 64, 0xc0, 0, 0, 0x07, 0x08, 0, 0, 0x07, 0x08, 0, 0, 0, 0,
    ]);
    options.extend_from_slice(&"2001:db8:120::".parse::<Ipv6Addr>().unwrap().octets());
    advertisement(1800, &options)
}

/// Checks that the system took neither an address nor a default route
/// through interface `index` from [`advertised`].
fn nothing_else_taken(index: u32) {
    let addresses = system::addresses().unwrap();
    assert!(
        !addresses
            .iter()
            .any(|a| a.index == index
                && a.address.address().to_string().starts_with("2001:db8:120:")),
        "an address was taken: {addresses:?}"
    );
    let router = |r: &Route| r.gateway().is_some_and(|g| g.to_string() == "fe80::1");
    let routes = route::list().unwrap();
    assert!(
        !routes
            .iter()
            .any(|r| r.index == index && r.route.destination().is_default() && router(&r.route)),
        "a default route was taken: {routes:?}"
    );
}

pub(crate) fn ignore_advertisements() {
    let described = own(119).with_router_advertisements(RouterAdvertisements::Ignore);
    check(
        Capability::IgnoreAdvertisements,
        || {
            let tun = Tun::create(&described).unwrap();
            tun.write(&advertised()).unwrap();
            // The system would take it within a moment.
            std::thread::sleep(Duration::from_secs(1));
            assert!(held(tun.index(), ADVERTISED).is_none(), "a route was taken");
            nothing_else_taken(tun.index());
        },
        || Tun::create(&described),
    );
}

pub(crate) fn use_advertised_routes() {
    let described =
        own(120).with_router_advertisements(RouterAdvertisements::RoutesOnly { shortest: 48 });
    check(
        Capability::UseAdvertisedRoutes,
        || {
            let tun = Tun::create(&described).unwrap();
            tun.write(&advertised()).unwrap();
            assert!(
                settles(|| holds(tun.index(), ADVERTISED)),
                "the route was not taken"
            );
            nothing_else_taken(tun.index());
        },
        || Tun::create(&described),
    );
}

pub(crate) fn set_resolvers() {
    let described = own(121).with_resolvers(Resolvers::new([ip(at(121, 53))]));
    check(
        Capability::SetResolvers,
        || {
            let tun = Tun::create(&described).unwrap();
            a_query_comes(&tun, at(121, 53), "every.nethertun.test");
        },
        || Tun::create(&described),
    );
}

pub(crate) fn set_domain_resolvers() {
    let some = Resolvers::new([ip(at(122, 53))]).with_domain("c122.nethertun.test");
    let described = own(122).with_resolvers(some);
    check(
        Capability::SetDomainResolvers,
        || {
            let tun = Tun::create(&described).unwrap();
            // A name outside the domain first: no query of it comes with
            // the one inside.
            look_up("outside.nethertun.example");
            look_up("a.c122.nethertun.test");
            let end = Instant::now() + WAIT;
            let (mut inside, mut buf) = (false, vec![0; 2000]);
            while Instant::now() < end && !inside {
                if tun.readable(Duration::from_millis(200)).unwrap() {
                    let n = tun.read(&mut buf).unwrap();
                    let has = |label: &[u8]| buf[..n].windows(label.len()).any(|w| w == label);
                    if n >= 28 && buf[0] >> 4 == 4 && buf[16..20] == at(122, 53) {
                        assert!(!has(b"\x07outside"), "a name outside the domain came");
                        inside = has(b"\x04c122");
                    }
                }
            }
            assert!(inside, "no query for a name of the domain came");
        },
        || Tun::create(&described),
    );
}

pub(crate) fn prefer_resolvers() {
    let preferred = Resolvers::new([ip(at(123, 53))]).preferred();
    let described = own(123).with_resolvers(preferred);
    check(
        Capability::PreferResolvers,
        || {
            // Another interface's, for the same names, where the program
            // may have one.
            let other = (!handed()).then(|| {
                let set = Resolvers::new([ip(at(124, 53))]);
                Tun::create(&own(124).with_resolvers(set)).unwrap()
            });
            if other.is_none() {
                skip_part("the resolvers of another interface of the program's");
            }
            let tun = Tun::create(&described).unwrap();
            a_query_comes(&tun, at(123, 53), "preferred.c123.nethertun.test");
            assert!(!asks(at(124, 53)), "the other's are asked beside them");
        },
        || Tun::create(&described),
    );
}

/// Where a socket bound to the interface goes for a destination no route
/// of the interface leads to.
#[derive(Debug, PartialEq)]
enum NoRoute {
    /// The system refuses to send.
    Refused,
    /// The datagram enters the interface.
    Enters,
}

pub(crate) fn bind_socket() {
    check(
        Capability::BindSocket,
        || {
            let beside = uplink(126);
            let tun = Tun::create(
                &own(125)
                    .with_route(route_to("10.125.0.0/16"))
                    .with_route(route_to("fd00:125::/32")),
            )
            .unwrap();
            for (to, what) in [("10.125.0.7", "bound-4"), ("fd00:125::7", "bound-6")] {
                send_bound(tun.index(), to, what).unwrap();
                assert!(ends_in(&tun, what), "{to}: the bound socket stayed out");
            }
            // Bound to another interface, a socket leaves by that one,
            // whatever the routes say: here the uplink, if there is one.
            if let Some(up) = beside.index {
                let _ = send_bound(up, "10.125.0.7", "elsewhere");
                assert!(!ends_in(&tun, "elsewhere"), "the routes won");
            } else {
                skip_part("a socket bound to the uplink: the device has no network");
            }
            // After a change of the settings, which on Android makes another
            // interface beneath the device, a new socket bound to the index
            // it has then enters it.
            tun.apply(&tun.config().with_mtu(1380)).unwrap();
            for (to, what) in [("10.125.0.7", "changed-4"), ("fd00:125::7", "changed-6")] {
                send_bound(tun.index(), to, what).unwrap();
                assert!(ends_in(&tun, what), "{to}: the socket stayed out");
            }
            // With no route through the interface, the socket leaves by no
            // other: it enters the interface or fails, as the system has it.
            for (to, what) in [(FAR, "no-route-4"), (FAR6, "no-route-6")] {
                if cfg!(target_os = "android")
                    && !to.contains(':')
                    && kernel().is_some_and(|k| k < (5, 7))
                {
                    skip_part("no route: before Linux 5.7 the socket leaves beneath the tunnel");
                    continue;
                }
                let sent = send_bound(tun.index(), to, what);
                let found = if ends_in(&tun, what) {
                    NoRoute::Enters
                } else {
                    if let Some(up) = &beside.own {
                        assert!(!ends_in(up, what), "{to}: it left by the uplink");
                    }
                    assert!(sent.is_err(), "{to}: it left by another interface");
                    NoRoute::Refused
                };
                let expected = if cfg!(any(
                    target_os = "ios",
                    target_os = "tvos",
                    target_os = "visionos"
                )) || (cfg!(target_os = "macos") && handed())
                    || (cfg!(any(target_os = "linux", target_os = "android")) && !to.contains(':'))
                {
                    NoRoute::Enters
                } else {
                    NoRoute::Refused
                };
                assert_eq!(found, expected, "{to}: {sent:?}");
            }
        },
        || system::bind(&socket_like(FAR), loopback()),
    );
}

pub(crate) fn close_interface() {
    let mut described = own(163).with_route(route_to("10.163.0.0/16"));
    if supported(Capability::SetDomainResolvers) {
        described = described
            .with_resolvers(Resolvers::new([ip(at(163, 53))]).with_domain("c163.nethertun.test"));
    }
    check(
        Capability::CloseInterface,
        || {
            closes(
                || Tun::create(&described).unwrap(),
                Tun::device,
                Tun::close,
                |t| t.apply(&described),
                Tun::index,
            );
            for mode in [TapMode::Emulated, TapMode::Native] {
                let config = own(164).with_tap_mode(mode);
                if mode == TapMode::Native && !supported(Capability::CreateNativeTap) {
                    continue;
                }
                closes(
                    || Tap::create(&config).unwrap(),
                    Tap::device,
                    Tap::close,
                    |t| t.apply(&config),
                    Tap::index,
                );
            }
        },
        || Tun::create(&described),
    );
}

/// A waker that counts how often it is woken.
#[derive(Default)]
struct Woken(std::sync::atomic::AtomicUsize);

impl std::task::Wake for Woken {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Checks that an interface closes beneath a read, a wait and a task, that
/// it is gone from the system then, and that another of its name takes its
/// place unharmed by the first.
fn closes<T: Sync>(
    make: impl Fn() -> T,
    device: impl Fn(&T) -> &nethertun::Device + Sync,
    close: impl Fn(&T) -> nethertun::Result<()>,
    apply: impl Fn(&T) -> nethertun::Result<()>,
    index: impl Fn(&T) -> u32,
) {
    use std::sync::atomic::Ordering;
    use std::time::Instant;
    let stopped = |r: nethertun::Result<()>| {
        assert_eq!(r.map_err(|e| e.kind()), Err(ErrorKind::Stopped));
    };
    let first = make();
    let was = index(&first);
    let woken = std::sync::Arc::new(Woken::default());
    let waker = std::task::Waker::from(std::sync::Arc::clone(&woken));
    let mut cx = std::task::Context::from_waker(&waker);
    std::thread::scope(|s| {
        // Until the interface closes, each takes what the system sends.
        let read = s.spawn(|| {
            let mut buf = vec![0; 65_549];
            loop {
                if let Err(e) = device(&first).read(&mut buf) {
                    return e.kind();
                }
            }
        });
        let waits = s.spawn(|| {
            let mut buf = vec![0; 65_549];
            loop {
                match device(&first).readable(Duration::from_secs(60)) {
                    Ok(there) => assert!(there, "nothing came, and nothing closed"),
                    Err(e) => return e.kind(),
                }
                if let Err(e) = device(&first).read(&mut buf) {
                    return e.kind();
                }
            }
        });
        std::thread::sleep(Duration::from_millis(300));
        // The last look finds nothing, and waits.
        let mut before = 0;
        let pending = settles(|| {
            before = woken.0.load(Ordering::SeqCst);
            device(&first).poll_readable(&mut cx).is_pending()
        });
        assert!(pending, "the device never ran dry");
        let began = Instant::now();
        close(&first).unwrap();
        // A provider's tunnel stays the provider's.
        if !tunnel_stays() {
            assert!(
                system::interfaces().unwrap().iter().all(|i| i.index != was),
                "interface {was} is still there"
            );
        }
        assert_eq!(read.join().unwrap(), ErrorKind::Stopped);
        assert_eq!(waits.join().unwrap(), ErrorKind::Stopped);
        assert!(
            began.elapsed() < Duration::from_secs(20),
            "it took {:?}",
            began.elapsed()
        );
        assert!(
            settles(|| woken.0.load(Ordering::SeqCst) > before),
            "the task sleeps on"
        );
    });
    match device(&first).poll_readable(&mut cx) {
        std::task::Poll::Ready(r) => stopped(r),
        std::task::Poll::Pending => panic!("a task waits on a closed interface"),
    }
    stopped(device(&first).readable(Duration::from_secs(60)).map(drop));
    stopped(device(&first).read(&mut [0; 100]).map(drop));
    // Even what an open device refuses.
    stopped(device(&first).read(&mut []).map(drop));
    stopped(device(&first).write(&[]));
    let mut packet = vec![0; 60];
    (packet[0], packet[12], packet[13]) = (0x45, 8, 0);
    stopped(device(&first).write(&packet));
    stopped(apply(&first));
    close(&first).unwrap();
    // Its name, addresses and routes are free, and dropping it touches
    // nothing of the one that has them now.
    let second = make();
    drop(first);
    let now = index(&second);
    assert!(route::list().unwrap().iter().any(|r| r.index == now));
    assert!(system::interfaces().unwrap().iter().any(|i| i.index == now));
    apply(&second).unwrap();
    let write = device(&second).write(&packet);
    assert!(write.is_ok(), "{write:?}");
}

/// Whether the interface is a provider's, which it keeps when it closes.
fn tunnel_stays() -> bool {
    handed() && !cfg!(target_os = "android")
}

pub(crate) fn protect_socket() {
    let described = own(127).with_route(route_to(FAR_NET));
    check(
        Capability::ProtectSocket,
        || {
            let beside = uplink(128);
            let tun = Tun::create(&described).unwrap();
            if stand_in() {
                skip_part("a socket kept out: the system keeps it out, not the stand-in");
                return;
            }
            if beside.index.is_none() {
                skip_part("a socket kept out: the device has no IPv4 network beside its tunnel");
                return;
            }
            let kept = socket_like(FAR);
            tun.protect(&kept).unwrap();
            kept.send_to(b"kept-out", (FAR, 5000)).unwrap();
            assert!(!ends_in(&tun, "kept-out"), "the socket used the interface");
            if let Some(up) = &beside.own {
                kept.send_to(b"kept-out", (FAR, 5000)).unwrap();
                assert!(ends_in(up, "kept-out"), "the socket did not leave");
            }
        },
        || Tun::create(&described)?.protect(&socket_like(FAR)),
    );
}

pub(crate) fn read_interfaces() {
    check(
        Capability::ReadInterfaces,
        || {
            loopback();
            let tun = Tun::create(&own(129).with_mtu(1400)).unwrap();
            let read = interface(tun.index());
            assert_eq!((read.name, read.mtu, read.up), (tun.name(), 1400, true));
        },
        system::interfaces,
    );
}

pub(crate) fn read_addresses() {
    check(
        Capability::ReadAddresses,
        || {
            let tun = Tun::create(&own(130)).unwrap();
            let all = system::addresses().unwrap();
            for (index, address) in [
                (tun.index(), prefix(130, 5)),
                (tun.index(), prefix6(130, 5)),
                (loopback(), "127.0.0.1/8".parse().unwrap()),
            ] {
                assert!(
                    all.iter().any(|a| a.index == index && a.address == address),
                    "{address}: {all:?}"
                );
            }
        },
        system::addresses,
    );
}

pub(crate) fn read_routes() {
    check(
        Capability::ReadRoutes,
        || {
            let described = own(131)
                .with_route(route_to("10.131.0.0/16"))
                .with_route(route_to("0.0.0.0/0").preferred());
            let tun = Tun::create(&described).unwrap();
            assert!(holds(tun.index(), "10.131.0.0/16"));
            let defaults = route::defaults().unwrap();
            assert!(
                defaults.iter().any(|d| !d.ipv6 && d.index == tun.index()),
                "{defaults:?}"
            );
        },
        route::list,
    );
}

pub(crate) fn watch_changes() {
    check(
        Capability::WatchChanges,
        || {
            let watch = route::Watch::new().unwrap();
            quiet(&watch);
            let tun = Tun::create(&own(132)).unwrap();
            assert!(watch.changed(WAIT).unwrap(), "a new interface was missed");
            quiet(&watch);
            tun.apply(&own(132).with_route(route_to("10.132.0.0/16")))
                .unwrap();
            assert!(watch.changed(WAIT).unwrap(), "a new route was missed");
        },
        || route::Watch::new().map(|_| ()),
    );
}

pub(crate) fn read_resolvers() {
    check(
        Capability::ReadResolvers,
        || {
            let set = Resolvers::new([ip(at(133, 53))]);
            let tun = Tun::create(&own(133).with_resolvers(set)).unwrap();
            let read = resolver::list().unwrap();
            assert!(
                read.iter().any(|r| r.index == tun.index()
                    && r.servers == [ip(at(133, 53))]
                    && r.domains.is_empty()
                    && r.own),
                "{read:?}"
            );
            // The machine's own are not the program's.
            let others = read.iter().filter(|r| r.servers != [ip(at(133, 53))]);
            assert!(others.into_iter().all(|r| !r.own), "{read:?}");
        },
        resolver::list,
    );
}

pub(crate) fn read_domain_resolvers() {
    if !may_change() {
        return;
    }
    // Where the list cannot tell of them it is no error: it leaves them
    // out, those the interface itself has included.
    let some = Resolvers::new([ip(at(134, 53))]).with_domain("c134.nethertun.test");
    let _tun = if supported(Capability::SetDomainResolvers) {
        Some(Tun::create(&own(134).with_resolvers(some)).unwrap())
    } else {
        assert!(!supported(Capability::ReadDomainResolvers));
        None
    };
    if supported(Capability::ReadDomainResolvers) {
        assert!(asks_for(at(134, 53), "c134.nethertun.test"));
        let read = resolver::list().unwrap();
        assert!(
            read.iter()
                .all(|r| r.own == (r.servers == [ip(at(134, 53))])),
            "{read:?}"
        );
    } else {
        let read = resolver::list().unwrap();
        assert!(read.iter().all(|r| r.domains.is_empty()), "{read:?}");
        assert!(!asks(at(134, 53)), "they are told as for every name");
    }
}

/// Returns the first packet of LLMNR or Multicast DNS that the system sends
/// into `tun` within `wait`, while names of the local network are looked up:
/// one to their groups, or from their ports.
fn local_name_packet(tun: &Tun, wait: Duration) -> Option<Vec<u8>> {
    const PORTS: [u16; 2] = [5355, 5353];
    let end = Instant::now() + wait;
    let mut buf = vec![0; 2000];
    let mut next = Instant::now();
    while Instant::now() < end {
        if Instant::now() >= next {
            // A name of one label is asked for over LLMNR, and one under
            // `.local` over Multicast DNS.
            look_up("nt-nobody");
            look_up("nt-nobody.local");
            next = Instant::now() + Duration::from_secs(2);
        }
        if !tun.readable(Duration::from_millis(200)).unwrap() {
            continue;
        }
        let n = tun.read(&mut buf).unwrap();
        let packet = &buf[..n];
        let udp = match packet.first().map(|b| b >> 4) {
            Some(4) if n > 28 && packet[9] == 17 => usize::from(packet[0] & 0xf) * 4,
            Some(6) if n > 48 && packet[6] == 17 => 40,
            _ => continue,
        };
        let port = |at| u16::from_be_bytes([packet[at], packet[at + 1]]);
        if n >= udp + 4 && (PORTS.contains(&port(udp)) || PORTS.contains(&port(udp + 2))) {
            return Some(packet.to_vec());
        }
    }
    None
}

pub(crate) fn disable_local_names() {
    let described = own(166).without_local_names();
    check(
        Capability::DisableLocalNames,
        || {
            // Without the option the system asks, so that its silence with it
            // says something.
            let tun = Tun::create(&own(166)).unwrap();
            assert!(
                local_name_packet(&tun, WAIT).is_some(),
                "the system asks for no local name here"
            );
            tun.apply(&described).unwrap();
            assert_eq!(tun.config(), described);
            // What was on its way already goes first.
            let end = Instant::now() + Duration::from_secs(2);
            let mut buf = vec![0; 2000];
            while Instant::now() < end {
                if tun.readable(Duration::from_millis(100)).unwrap() {
                    tun.read(&mut buf).unwrap();
                }
            }
            let quiet = Duration::from_secs(5);
            assert_eq!(local_name_packet(&tun, quiet), None, "after a change");
            tun.apply(&own(166)).unwrap();
            assert!(
                local_name_packet(&tun, WAIT).is_some(),
                "the system's own setting did not come back"
            );
            drop(tun);
            // From the start, and with resolvers set and taken back.
            let tun = Tun::create(&described).unwrap();
            assert_eq!(local_name_packet(&tun, quiet), None, "from the start");
            if supported(Capability::SetDomainResolvers) {
                let some = Resolvers::new([ip(at(166, 53))]).with_domain("c166.nethertun.test");
                tun.apply(&described.clone().with_resolvers(some)).unwrap();
                assert_eq!(local_name_packet(&tun, quiet), None, "with resolvers");
                tun.apply(&described).unwrap();
                assert_eq!(local_name_packet(&tun, quiet), None, "after resolvers");
            }
            drop(tun);
            // An interface of the same name has the system's setting again.
            let tun = Tun::create(&own(166)).unwrap();
            assert!(
                local_name_packet(&tun, WAIT).is_some(),
                "a later interface kept the setting"
            );
        },
        || Tun::create(&described),
    );
}

pub(crate) fn read_forwarding() {
    check(
        Capability::ReadForwarding,
        || {
            let _ = system::forwarding().unwrap();
            let tun = Tun::create(&own(135)).unwrap();
            let _ = tun.forwarding().unwrap();
        },
        || {
            let tun = Tun::create(&own(135)).unwrap();
            told(Capability::ReadForwarding, tun.forwarding());
            system::forwarding()
        },
    );
}

pub(crate) fn change_routes() {
    let to = route_to("10.136.0.0/16");
    check(
        Capability::ChangeRoutes,
        || {
            // Through the interface by its index alone, as through any.
            let tun = Tun::create(&own(136)).unwrap();
            route::add(tun.index(), &to, None).unwrap();
            assert!(enters(&tun, "10.136.0.7", "added"), "it was not added");
            let via = to.with_gateway(ip(at(136, 1)));
            route::replace(tun.index(), &via, None).unwrap();
            let now = held(tun.index(), "10.136.0.0/16").unwrap();
            assert_eq!(now.gateway(), via.gateway(), "it was not replaced");
            route::remove(tun.index(), &via, None).unwrap();
            assert!(!holds(tun.index(), "10.136.0.0/16"), "it stayed");
        },
        || {
            for r in [route::replace(1, &to, None), route::remove(1, &to, None)] {
                told(Capability::ChangeRoutes, r);
            }
            route::add(1, &to, None)
        },
    );
}

pub(crate) fn change_route_mtus() {
    let small = route_to("10.137.0.0/24").with_mtu(900);
    check(
        Capability::ChangeRouteMtus,
        || {
            // The loopback interface, which the crate did not make. The
            // route goes whatever fails from its addition on.
            let lo = loopback();
            let _gone = Finally(|| {
                let _ = route::remove(lo, &small, None);
            });
            route::add(lo, &small, None).unwrap();
            assert_eq!(held(lo, "10.137.0.0/24").unwrap().mtu(), Some(900));
        },
        || route::add(loopback(), &small, None),
    );
}

pub(crate) fn change_addresses() {
    let more = prefix(138, 6);
    check(
        Capability::ChangeAddresses,
        || {
            let tun = Tun::create(&own(138)).unwrap();
            system::add_address(tun.index(), more, None).unwrap();
            assert!(has_address(tun.index(), more));
            system::remove_address(tun.index(), more, None).unwrap();
            assert!(!has_address(tun.index(), more));
        },
        || {
            told(
                Capability::ChangeAddresses,
                system::remove_address(1, more, None),
            );
            system::add_address(1, more, None)
        },
    );
}

/// Gives an interface `set` by its index alone, as any interface, looks
/// with `asked` whether the system holds it, and takes it back.
fn resolvers_change(n: u8, set: &Resolvers, asked: impl Fn() -> bool) {
    let tun = Tun::create(&own(n)).unwrap();
    if handed() {
        // On macOS, where a tunnel's provider may change other interfaces:
        // the tunnel's own resolvers are its description's.
        let e = resolver::set(tun.index(), set, None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        skip_part("resolvers of another interface: an app holds one tunnel");
        return;
    }
    resolver::set(tun.index(), set, None).unwrap();
    assert!(asked(), "they were not set");
    resolver::remove(tun.index(), None).unwrap();
    assert!(!asked(), "they stayed");
}

pub(crate) fn change_resolvers() {
    let set = Resolvers::new([ip(at(139, 53))]);
    check(
        Capability::ChangeResolvers,
        || resolvers_change(139, &set, || asks(at(139, 53))),
        || {
            told(Capability::ChangeResolvers, resolver::remove(1, None));
            resolver::set(1, &set, None)
        },
    );
}

pub(crate) fn change_domain_resolvers() {
    let domain = "c140.nethertun.test";
    let set = Resolvers::new([ip(at(140, 53))]).with_domain(domain);
    check(
        Capability::ChangeDomainResolvers,
        || resolvers_change(140, &set, || asks_for(at(140, 53), domain)),
        || resolver::set(1, &set, None),
    );
}

/// A killed run changes the system's forwarding, and the next run with its
/// tag puts it back. The child starts before this process opens an adapter
/// of its own: under x64 emulation, Wintun can still be cleaning up a closed
/// one when the child inherits the parent's handles.
pub(crate) fn change_forwarding() {
    const TEST: &str = "capability_change_forwarding";
    if !may_change() {
        return;
    }
    let on = Forwarding::new(true, true);
    if handed() {
        told(
            Capability::ChangeForwarding,
            system::set_forwarding(on, None),
        );
        return;
    }
    let tag = Tag::new(143).unwrap();
    let mine = config("nt-c143").with_tag(tag);
    if in_killed_run() {
        std::mem::forget(Tun::create(&mine).unwrap());
        system::set_forwarding(on, Some(tag)).unwrap();
        leave();
    }
    let before = match system::forwarding() {
        Ok(f) => f,
        Err(e) => {
            assert!(!supported(Capability::ReadForwarding));
            assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
            told(
                Capability::ChangeForwarding,
                system::set_forwarding(on, None),
            );
            return;
        }
    };
    // Whatever fails below, the guard puts back what the killed run
    // changed as the next run with its tag does, from what the killed run
    // recorded of each interface. It never sets the system's forwarding
    // itself: on Windows that is each interface's, and `before` says only
    // whether every interface forwarded, so setting it would lose which
    // ones did.
    let recovered = std::cell::Cell::new(false);
    let _put_back = Finally(|| {
        if recovered.get() {
            return;
        }
        for _ in 0..3 {
            if Tun::create(&mine).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        eprintln!(
            "the system's forwarding was {before:?} before the killed run, and the next run with tag {} could not put it back",
            tag.get()
        );
    });
    if !killed_run(TEST) {
        return;
    }
    assert_eq!(system::forwarding().unwrap(), on);
    let _next = Tun::create(&mine).unwrap();
    recovered.set(true);
    assert_eq!(system::forwarding().unwrap(), before);
}

pub(crate) fn use_routing_rules() {
    if !may_change() {
        return;
    }
    let r = rule::Rule::new(31_032, 1032).with_suppressed_prefix(0);
    let tag = Some(Tag::new(232).unwrap());
    // Whatever fails, from the addition on, the rule goes.
    let _gone = Finally(|| {
        let _ = rule::remove(&r, tag);
    });
    // A route in a table of the program's own.
    let table = own(144).with_route(route_to("10.144.0.0/16").with_table(1044));
    let _tun = told(Capability::UseRoutingRules, Tun::create(&table));
    if told(Capability::UseRoutingRules, rule::add(&r, tag)).is_some() {
        rule::add(&r, tag).unwrap();
        assert!(
            rule::list().unwrap().contains(&r),
            "the rule is not read back"
        );
        rule::remove(&r, tag).unwrap();
        rule::remove(&r, tag).unwrap();
        assert!(!rule::list().unwrap().contains(&r), "the rule stayed");
    } else {
        let e = rule::list().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
    }
}
