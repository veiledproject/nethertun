//! Real TUN and TAP interfaces on Linux. They change the machine, so they
//! run only where `NETHERTUN_CONTAINER` is set: in the container of
//! `cargo xtask linux`, which may make interfaces and has no network.

#![cfg(target_os = "linux")]

use std::net::{IpAddr, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

use nethertun::route::{self, Watch};
use nethertun::rule::{self, Rule};
use nethertun::{
    Config, ErrorKind, Forwarding, Kind, Resolvers, Route, Tag, Tap, TapMode, Tun, system,
};

/// Returns whether the test may change the machine, and says so where it
/// may not.
fn in_container() -> bool {
    let ok = std::env::var_os("NETHERTUN_CONTAINER").is_some();
    if !ok {
        eprintln!("skipped: runs only in the container of `cargo xtask linux`");
    }
    ok
}

/// Returns what `ip` says for `args`.
fn ip(args: &[&str]) -> String {
    let out = Command::new("ip").args(args).output().unwrap();
    assert!(out.status.success(), "ip {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Returns the IPv4 and UDP headers and `payload`, from `src` to `dst`,
/// with the IPv4 checksum and no UDP checksum, which IPv4 allows.
fn udp_packet(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = u16::try_from(28 + payload.len()).unwrap();
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    let mut sum: u32 = p
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let sum = !u16::try_from(sum).unwrap();
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    p
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_running_interface_takes_a_new_description() {
    if !in_container() {
        return;
    }
    let first = Config::new("nt-apply0")
        .with_address("100.93.0.5/24".parse().unwrap())
        .with_route("10.93.0.0/16".parse().unwrap());
    let tun = Tun::create(&first).unwrap();
    let second = Config::new("nt-apply0")
        .with_mtu(1300)
        .with_address("100.93.1.5/24".parse().unwrap())
        .with_route("0.0.0.0/0".parse().unwrap())
        .with_route("::/0".parse().unwrap())
        .with_route(
            Route::new("10.93.2.0/24".parse().unwrap())
                .with_gateway("100.93.1.1".parse().unwrap())
                .reserve(),
        )
        .with_route(Route::new("10.93.3.0/24".parse().unwrap()).with_table(1000));
    tun.apply(&second).unwrap();
    assert_eq!(tun.config(), second);
    let addresses = ip(&["address", "show", "dev", "nt-apply0"]);
    assert!(addresses.contains("100.93.1.5/24"), "{addresses}");
    assert!(!addresses.contains("100.93.0.5"), "{addresses}");
    let routes = ip(&["route", "show", "dev", "nt-apply0"]);
    assert!(!routes.contains("10.93.0.0/16"), "{routes}");
    // Each route is set as it was described, and nothing else is: a
    // default route stays one, in the table of the routes of its length
    // without a preference, which the rules take over the main table's.
    let plain = ip(&["route", "show", "table", "1448542208"]);
    assert!(
        plain.contains("default dev nt-apply0 proto static"),
        "{plain}"
    );
    assert!(!routes.contains("0.0.0.0/1"), "{routes}");
    let rules = ip(&["rule", "show"]);
    assert!(rules.contains("lookup 1448542208"), "{rules}");
    assert!(
        routes.contains("10.93.2.0/24 via 100.93.1.1 proto static metric 2147483647"),
        "{routes}"
    );
    let table = ip(&["route", "show", "table", "1000"]);
    assert!(table.contains("10.93.3.0/24 dev nt-apply0"), "{table}");
    let routes6 = ip(&["-6", "route", "show", "table", "1448542208"]);
    assert!(
        routes6.contains("default dev nt-apply0 proto static"),
        "{routes6}"
    );
    // Applying the same description again changes nothing and succeeds.
    tun.apply(&second).unwrap();
    // A running interface keeps its name.
    let e = tun.apply(&Config::new("nt-other")).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn default_routes_are_read_and_watched() {
    if !in_container() {
        return;
    }
    let _tun =
        Tun::create(&Config::new("nt-uplink0").with_address("100.96.0.5/24".parse().unwrap()))
            .unwrap();
    let watch = Watch::new().unwrap();
    // Changes so far count once.
    let _ = watch.changed(Duration::ZERO).unwrap();
    ip(&[
        "route",
        "add",
        "default",
        "via",
        "100.96.0.1",
        "dev",
        "nt-uplink0",
        "metric",
        "777",
    ]);
    assert!(watch.changed(Duration::from_secs(5)).unwrap());
    let defaults = route::defaults().unwrap();
    let ours = defaults
        .iter()
        .find(|r| r.interface == "nt-uplink0")
        .unwrap();
    assert_eq!(ours.gateway, Some(IpAddr::from([100, 96, 0, 1])));
    let table = route::list().unwrap();
    let held = table
        .iter()
        .find(|r| r.interface == "nt-uplink0" && r.route.destination().is_default())
        .unwrap();
    assert_eq!(held.metric, Some(777));
    assert_eq!(held.route.gateway(), Some(IpAddr::from([100, 96, 0, 1])));
    let addresses = system::addresses().unwrap();
    assert!(
        addresses
            .iter()
            .any(|a| a.interface == "nt-uplink0" && a.address == "100.96.0.5/24".parse().unwrap())
    );
    assert_eq!(ours.metric, 777);
    assert!(!ours.ipv6);
    ip(&[
        "route",
        "del",
        "default",
        "dev",
        "nt-uplink0",
        "metric",
        "777",
    ]);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn rules_are_added_and_removed() {
    if !in_container() {
        return;
    }
    let r = Rule::new(31_000, 31_000).with_users(1000..=1000);
    rule::add(&r, None).unwrap();
    rule::add(&r, None).unwrap();
    let rules = ip(&["rule", "show"]);
    assert!(rules.contains("31000:"), "{rules}");
    assert!(rules.contains("uidrange 1000-1000"), "{rules}");
    rule::remove(&r, None).unwrap();
    rule::remove(&r, None).unwrap();
    assert!(!ip(&["rule", "show"]).contains("31000:"));
    // The kernel takes a rule's inverted form for the rule: added beside
    // it, the inverted one is refused, never taken as there.
    let tag = Some(Tag::new(247).unwrap());
    let plain = Rule::new(31_001, 31_001).with_users(1000..=1999);
    let inverted = plain.inverted();
    rule::add(&plain, tag).unwrap();
    let added = rule::add(&inverted, tag);
    let rules = ip(&["rule", "show"]);
    rule::remove(&plain, tag).unwrap();
    let _ = rule::remove(&inverted, tag);
    match added {
        Ok(()) => assert!(rules.contains("not uidrange"), "{rules}"),
        Err(e) => assert_eq!(e.kind(), ErrorKind::Refused, "{e}"),
    }
}

/// Returns an ARP message of `op` from `sha` at `spa` for `tpa`, in a frame
/// to `dst`.
fn arp(dst: [u8; 6], op: u16, sha: [u8; 6], spa: [u8; 4], tpa: [u8; 4]) -> Vec<u8> {
    let mut f = dst.to_vec();
    f.extend_from_slice(&sha);
    f.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4]);
    f.extend_from_slice(&op.to_be_bytes());
    f.extend_from_slice(&sha);
    f.extend_from_slice(&spa);
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&tpa);
    f
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_device_is_handed_to_another_process() {
    use std::os::unix::fs::DirBuilderExt;

    use nethertun::Handover;
    if !in_container() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-hand0").with_address("100.95.0.5/24".parse().unwrap()))
        .unwrap();
    // A folder that only root may write, unlike the temporary one.
    let folder = std::env::temp_dir().join("nethertun-handover-test");
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(&folder)
        .unwrap();
    let path = folder.join("nt.sock");
    // The test runs as root, so root is the account the engine runs as.
    let handover = Handover::listen_at(&path, "root").unwrap();
    std::thread::scope(|scope| {
        // The helper's send returns once the engine closes its device.
        let helper = scope.spawn(|| handover.send(tun.device(), Duration::from_secs(5)));
        let device = Handover::receive_at(&path, Duration::from_secs(5)).unwrap();
        assert_eq!(device.kind(), Kind::Tun);
        // Either holder may change the mode of the open file. If the
        // engine waits despite the mode, a packet ends that wait.
        tun.device().set_nonblocking(true).unwrap();
        let read = scope.spawn(move || {
            let mut packet = [0; 2048];
            // The kernel may send IPv6 packets as the link comes up.
            // Drain them, but stop on the packet sent to end a blocked read.
            for _ in 0..128 {
                match device.read(&mut packet) {
                    Ok(n) if !packet[..n].ends_with(b"wake") => {}
                    result => return (device, result),
                }
            }
            panic!("the interface never went quiet")
        });
        let until = Instant::now() + Duration::from_secs(1);
        while !read.is_finished() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        if !read.is_finished() {
            UdpSocket::bind("100.95.0.5:0")
                .unwrap()
                .send_to(b"wake", "100.95.0.6:9")
                .unwrap();
        }
        let (device, result) = read.join().unwrap();
        assert_eq!(result.unwrap_err().kind(), ErrorKind::WouldBlock);
        device.set_nonblocking(false).unwrap();
        // The engine's device writes into the same interface.
        let socket = UdpSocket::bind("100.95.0.5:4000").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        device
            .write(&udp_packet(
                [100, 95, 0, 9],
                5000,
                [100, 95, 0, 5],
                4000,
                b"from the engine",
            ))
            .unwrap();
        let mut got = [0; 64];
        let (n, _) = socket.recv_from(&mut got).unwrap();
        assert_eq!(&got[..n], b"from the engine");
        assert!(
            !helper.is_finished(),
            "the helper returned while the engine held its device"
        );
        drop(device);
        helper.join().unwrap().unwrap();
    });
    // A helper that is stopped returns while the engine still holds its
    // device, which on Linux keeps working.
    std::thread::scope(|scope| {
        let helper = scope.spawn(|| handover.send(tun.device(), Duration::from_secs(5)));
        let device = Handover::receive_at(&path, Duration::from_secs(5)).unwrap();
        handover.stop();
        helper.join().unwrap().unwrap();
        assert_eq!(device.kind(), Kind::Tun);
    });
    // No other helper listens at the path while one does.
    assert_eq!(
        Handover::listen_at(&path, "nobody").unwrap_err().kind(),
        ErrorKind::NameInUse
    );
    drop(handover);
    // A listener for another account sends nothing to this one.
    let other = Handover::listen_at(&path, "nobody").unwrap();
    let engine = {
        let path = path.clone();
        std::thread::spawn(move || Handover::receive_at(&path, Duration::from_secs(2)))
    };
    assert!(other.send(tun.device(), Duration::from_secs(1)).is_err());
    assert!(engine.join().unwrap().is_err());
    drop(other);
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn router_advertisements_are_set_as_described() {
    use nethertun::RouterAdvertisements;
    const SETTINGS: [&str; 5] = [
        "accept_ra",
        "accept_ra_defrtr",
        "accept_ra_pinfo",
        "autoconf",
        "accept_redirects",
    ];
    if !in_container() {
        return;
    }
    let read = |s: &str| {
        std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/nt-ra0/{s}"))
            .unwrap()
            .trim()
            .to_string()
    };
    let tap = Tap::create(&Config::new("nt-ra0")).unwrap();
    // What the system does by itself, which the crate leaves alone.
    let system = SETTINGS.map(read);
    assert_ne!(read("accept_ra"), "0");
    let routes = tap
        .config()
        .clone()
        .with_router_advertisements(RouterAdvertisements::RoutesOnly { shortest: 48 });
    tap.apply(&routes).unwrap();
    // The crate takes the routes of the advertisements written to it, so
    // the kernel takes none.
    assert_eq!(read("accept_ra"), "0");
    assert_eq!(read("accept_ra_defrtr"), "0");
    assert_eq!(read("autoconf"), "0");
    assert_eq!(read("accept_redirects"), "0");
    let ignore = tap
        .config()
        .clone()
        .with_router_advertisements(RouterAdvertisements::Ignore);
    tap.apply(&ignore).unwrap();
    assert_eq!(read("accept_ra"), "0");
    // Back to the system's own handling, the settings are what they were.
    let back = tap
        .config()
        .clone()
        .with_router_advertisements(RouterAdvertisements::System);
    tap.apply(&back).unwrap();
    assert_eq!(SETTINGS.map(read), system);
    // Forwarding is what the kernel does: IPv4 by the interface's own
    // setting, IPv6 for all interfaces or by the interface's
    // `force_forwarding`, where the kernel has it.
    let on = |p: &str| std::fs::read_to_string(p).is_ok_and(|s| s.trim() != "0");
    let v6 = || {
        on("/proc/sys/net/ipv6/conf/all/forwarding")
            || on("/proc/sys/net/ipv6/conf/nt-ra0/force_forwarding")
    };
    let forwarding = tap.forwarding().unwrap();
    assert_eq!(
        forwarding.ipv4,
        on("/proc/sys/net/ipv4/conf/nt-ra0/forwarding")
    );
    assert_eq!(forwarding.ipv6, v6());
    // The interface's own IPv6 `forwarding` is never written: a write of
    // one there removes every interface's default routes learned from
    // router advertisements.
    let own6 = || std::fs::read_to_string("/proc/sys/net/ipv6/conf/nt-ra0/forwarding").ok();
    let own6_before = own6();
    let both = Forwarding::new(true, true);
    tap.apply(&tap.config().clone().with_forwarding(both))
        .unwrap();
    let forwarding = tap.forwarding().unwrap();
    assert!(forwarding.ipv4 && on("/proc/sys/net/ipv4/conf/nt-ra0/forwarding"));
    assert_eq!(forwarding.ipv6, v6());
    assert_eq!(own6(), own6_before);
    let _ = tap.accepts_redirects().unwrap();
}

/// The tables of the routes without a preference whose prefixes are 16
/// and 64 bits long.
const PLAIN_16: &str = "1448542224";
const PLAIN_64: &str = "1448542272";

/// Set in the second program of
/// `two_programs_share_the_rules_and_keep_their_order`, which is this test
/// run again in a process of its own.
const SECOND_PROGRAM: &str = "NETHERTUN_SECOND_PROGRAM";

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn two_programs_share_the_rules_and_keep_their_order() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    const TEST: &str = "two_programs_share_the_rules_and_keep_their_order";
    if !in_container() {
        return;
    }
    let program = |name: &str, tag: u8, net: u8| {
        Tun::create(
            &Config::new(name)
                .with_tag(Tag::new(tag).unwrap())
                .with_address(format!("100.88.{net}.5/24").parse().unwrap())
                .with_address(format!("fd88:0:0:{net}::5/64").parse().unwrap())
                .with_route("10.88.0.0/16".parse().unwrap())
                .with_route(
                    Route::new("fd88:1::/64".parse().unwrap())
                        .with_gateway(format!("fd88:0:0:{net}::1").parse().unwrap()),
                ),
        )
        .unwrap()
    };
    if std::env::var_os(SECOND_PROGRAM).is_some() {
        // The second program: its routes to the same destinations, held
        // until the first closes its input.
        let second = program("nt-two1", 202, 1);
        second.apply(&second.config()).unwrap();
        println!("ready");
        let _ = std::io::stdin().lines().next();
        return;
    }
    let first = program("nt-two0", 201, 0);
    let mut second = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--include-ignored", "--nocapture"])
        .env(SECOND_PROGRAM, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The lines end when the second program does, so the wait is bounded
    // by its own.
    let mut said = BufReader::new(second.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok);
    let ready = said.any(|l| l.trim() == "ready");
    assert!(ready, "the second program made no routes");
    // The kernel would join two IPv6 routes of one metric through
    // gateways into one that shares the packets between the programs;
    // each has a metric of its own, the first to come first.
    let v6 = ip(&["-6", "route", "show", "table", PLAIN_64]);
    assert!(!v6.contains("nexthop"), "{v6}");
    assert!(
        v6.contains("fd88:1::/64 via fd88::1 dev nt-two0 proto 201 metric 1024"),
        "{v6}"
    );
    assert!(
        v6.contains("fd88:1::/64 via fd88:0:0:1::1 dev nt-two1 proto 202 metric 1025"),
        "{v6}"
    );
    // The first still reads its own routes back.
    first.apply(&first.config()).unwrap();
    let lookups = |table: &str| {
        let wanted = format!("lookup {table}");
        (
            ip(&["rule", "show"]).contains(&wanted),
            ip(&["-6", "rule", "show"]).contains(&wanted),
        )
    };
    assert_eq!(lookups(PLAIN_16), (true, false));
    assert_eq!(lookups(PLAIN_64), (false, true));
    // The rules are no program's own: they stay while the other program's
    // routes need them, and go with the last route.
    drop(first);
    assert_eq!(lookups(PLAIN_16), (true, false));
    assert_eq!(lookups(PLAIN_64), (false, true));
    let v4 = ip(&["route", "show", "table", PLAIN_16]);
    assert!(v4.contains("10.88.0.0/16 dev nt-two1"), "{v4}");
    drop(second.stdin.take());
    // Read to its end, so that it can say how its test went.
    said.for_each(drop);
    assert!(second.wait().unwrap().success());
    assert_eq!(lookups(PLAIN_16), (false, false));
    assert_eq!(lookups(PLAIN_64), (false, false));
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_reserve_in_place_of_the_last_plain_route_leaves_no_rule() {
    if !in_container() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-res9").with_address("100.99.0.5/24".parse().unwrap()))
        .unwrap();
    let tag = Some(Tag::new(248).unwrap());
    let plain = Route::new("10.99.0.0/16".parse().unwrap());
    let lookup = format!("lookup {PLAIN_16}");
    route::add(tun.index(), &plain, tag).unwrap();
    let with_plain = ip(&["rule", "show"]);
    route::replace(tun.index(), &plain.reserve(), tag).unwrap();
    let with_reserve = ip(&["rule", "show"]);
    route::remove(tun.index(), &plain.reserve(), tag).unwrap();
    drop(tun);
    assert!(with_plain.contains(&lookup), "{with_plain}");
    assert!(!with_reserve.contains(&lookup), "{with_reserve}");
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn what_a_tag_left_goes_and_another_programs_rules_stay() {
    if !in_container() {
        return;
    }
    let other = Tun::create(
        &Config::new("nt-left0")
            .with_tag(Tag::new(203).unwrap())
            .with_address("100.87.0.5/24".parse().unwrap())
            .with_address("fd87::5/64".parse().unwrap())
            .with_route("10.87.0.0/16".parse().unwrap())
            .with_route(
                Route::new("fd87:1::/64".parse().unwrap()).with_gateway("fd87::1".parse().unwrap()),
            ),
    )
    .unwrap();
    // What a killed run with the tag 204 left: routes beside the other
    // program's, one of them joined to its IPv6 route as a second next
    // hop, and routes whose rules serve nothing else.
    ip(&["link", "add", "nt-left1", "type", "dummy"]);
    ip(&["link", "set", "nt-left1", "up"]);
    ip(&["address", "add", "100.87.1.5/24", "dev", "nt-left1"]);
    ip(&[
        "-6",
        "address",
        "add",
        "fd87:0:0:1::5/64",
        "dev",
        "nt-left1",
        "nodad",
    ]);
    let left = |args: &[&str]| {
        let mut all = vec!["route", "append"];
        all.extend_from_slice(args);
        all.extend_from_slice(&["dev", "nt-left1", "proto", "204"]);
        ip(&all);
    };
    left(&["10.87.0.0/16", "table", PLAIN_16]);
    left(&["10.86.0.0/24", "table", "1448542232"]);
    ip(&[
        "-6",
        "route",
        "append",
        "fd87:1::/64",
        "via",
        "fd87:0:0:1::1",
        "dev",
        "nt-left1",
        "proto",
        "204",
        "table",
        PLAIN_64,
        "metric",
        "1024",
    ]);
    for (table, priority) in [
        ("main", "29312"),
        ("1448411160", "29313"),
        ("1448542232", "29314"),
    ] {
        let mut rule = vec![
            "rule", "add", "priority", priority, "table", table, "protocol", "255",
        ];
        if table == "main" {
            rule.extend_from_slice(&["suppress_prefixlength", "24"]);
        }
        ip(&rule);
    }
    let joined = ip(&["-6", "route", "show", "table", PLAIN_64]);
    assert!(joined.contains("nexthop via fd87:0:0:1::1"), "{joined}");
    // The next run with the tag removes what it left, and nothing of the
    // other program's.
    let next = Tun::create(&Config::new("nt-left2").with_tag(Tag::new(204).unwrap())).unwrap();
    let v4 = ip(&["route", "show", "table", PLAIN_16]);
    assert!(
        v4.contains("dev nt-left0") && !v4.contains("nt-left1"),
        "{v4}"
    );
    let v6 = ip(&["-6", "route", "show", "table", PLAIN_64]);
    assert!(
        v6.contains("via fd87::1 dev nt-left0") && !v6.contains("nt-left1"),
        "{v6}"
    );
    let rules = ip(&["rule", "show"]);
    assert!(rules.contains(&format!("lookup {PLAIN_16}")), "{rules}");
    assert!(!rules.contains("lookup 1448542232"), "{rules}");
    assert!(!rules.contains("29312:"), "{rules}");
    assert!(ip(&["-6", "rule", "show"]).contains(&format!("lookup {PLAIN_64}")));
    other.apply(&other.config()).unwrap();
    drop(next);
    drop(other);
    ip(&["link", "del", "nt-left1"]);
    assert!(!ip(&["rule", "show"]).contains(&format!("lookup {PLAIN_16}")));
}

/// Returns whether `fd` is readable within `ms`, as an async runtime
/// would wait on it.
fn poll_readable(fd: std::os::fd::RawFd, ms: i32) -> bool {
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    unsafe extern "C" {
        fn poll(fds: *mut PollFd, count: u64, timeout: i32) -> i32;
    }
    let mut p = PollFd {
        fd,
        events: 1,
        revents: 0,
    };
    // SAFETY: `poll` reads and writes one `struct pollfd`, `p`, live for the
    // call.
    unsafe { poll(&raw mut p, 1, ms) > 0 && p.revents != 0 }
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_emulated_taps_descriptor_wakes_for_the_emulators_answers() {
    use std::os::fd::AsRawFd;
    if !in_container() {
        return;
    }
    let sys = [0x02, 0x56, 0x54, 0x00, 0x00, 0x15];
    let peer = [0x02, 0x56, 0x54, 0x00, 0x00, 0x19];
    let tap = Tap::create(
        &Config::new("nt-wake0")
            .with_tap_mode(TapMode::Emulated)
            .with_mac(sys)
            .with_address("100.89.0.5/24".parse().unwrap()),
    )
    .unwrap();
    tap.device().set_nonblocking(true).unwrap();
    let fd = tap.device().as_raw_fd();
    // Drain what the system sent when the interface came up.
    let mut buf = vec![0; 2000];
    ran_dry(&tap, &mut buf);
    assert!(!poll_readable(fd, 0), "readable with nothing to read");
    // The program's ARP request makes an answer, and the descriptor says so
    // at once, though the TUN device has nothing.
    tap.write(&arp([0xff; 6], 1, peer, [100, 89, 0, 9], [100, 89, 0, 5]))
        .unwrap();
    assert!(poll_readable(fd, 0), "not woken for the answer");
    let n = tap.read(&mut buf).unwrap();
    assert_eq!(buf[12..14], [0x08, 0x06]);
    assert_eq!(buf[20..22], [0, 2]);
    assert!(n >= 42);
    // Read, the answer leaves the descriptor quiet again at once.
    assert!(!poll_readable(fd, 0), "still readable once drained");
    assert!(!tap.device().readable(Duration::ZERO).unwrap());
    assert_eq!(
        tap.read(&mut buf).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_waker_that_polls_at_once_does_not_hold_up_an_emulated_taps_writer() {
    use std::sync::{Arc, mpsc};
    use std::task::{Context, Wake};
    /// Looks at the device again on the thread that wakes it.
    struct Again(Arc<Tap>, mpsc::Sender<bool>);
    impl Wake for Again {
        fn wake(self: Arc<Self>) {
            let _ = self
                .1
                .send(self.0.device().readable(Duration::ZERO).unwrap());
        }
    }
    if !in_container() {
        return;
    }
    let peer = [0x02, 0x56, 0x54, 0x00, 0x00, 0x29];
    let tap = Arc::new(
        Tap::create(
            &Config::new("nt-again0")
                .with_tap_mode(TapMode::Emulated)
                .with_address("100.96.0.5/24".parse().unwrap()),
        )
        .unwrap(),
    );
    tap.device().set_nonblocking(true).unwrap();
    let mut buf = vec![0; 2000];
    ran_dry(&tap, &mut buf);
    let (tx, rx) = mpsc::channel();
    let waker = Arc::new(Again(Arc::clone(&tap), tx)).into();
    assert!(
        tap.device()
            .poll_readable(&mut Context::from_waker(&waker))
            .is_pending()
    );
    // The answer to the request wakes the task while the write runs.
    let writer = Arc::clone(&tap);
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        writer
            .write(&arp([0xff; 6], 1, peer, [100, 96, 0, 9], [100, 96, 0, 5]))
            .unwrap();
        let _ = done.send(());
    });
    finished
        .recv_timeout(Duration::from_secs(5))
        .expect("the write is held up by the waker it woke");
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_emulated_tap_asks_for_the_gateway_of_a_route_added_beside() {
    use std::os::fd::AsRawFd;
    if !in_container() {
        return;
    }
    let tap = Tap::create(
        &Config::new("nt-beside0")
            .with_tap_mode(TapMode::Emulated)
            .with_address("100.94.0.5/24".parse().unwrap()),
    )
    .unwrap();
    tap.device().set_nonblocking(true).unwrap();
    let fd = tap.device().as_raw_fd();
    let mut buf = vec![0; 2000];
    ran_dry(&tap, &mut buf);
    let route =
        Route::new("100.95.0.0/16".parse().unwrap()).with_gateway("100.94.0.1".parse().unwrap());
    route::add(tap.index(), &route, None).unwrap();
    let socket = UdpSocket::bind("100.94.0.5:0").unwrap();
    socket.send_to(b"beside", "100.95.0.9:9").unwrap();
    // The packet waits for the gateway's MAC, not for the destination's.
    let mut asked = None;
    while asked.is_none() && poll_readable(fd, 2000) {
        let Ok(n) = tap.read(&mut buf) else { continue };
        if n >= 42 && buf[12..14] == [0x08, 0x06] {
            asked = Some(<[u8; 4]>::try_from(&buf[38..42]).unwrap());
        }
    }
    assert_eq!(asked, Some([100, 94, 0, 1]));
    route::remove(tap.index(), &route, None).unwrap();
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn two_readers_of_a_watch_keep_to_their_time() {
    use std::sync::Arc;
    use std::time::Instant;
    if !in_container() {
        return;
    }
    ip(&["link", "add", "nt-watch2", "type", "dummy"]);
    let watch = Arc::new(Watch::new().unwrap());
    while watch.changed(Duration::ZERO).unwrap() {}
    let readers: Vec<_> = (0..2)
        .map(|_| {
            let watch = Arc::clone(&watch);
            std::thread::spawn(move || {
                let start = Instant::now();
                let _ = watch.changed(Duration::from_millis(500)).unwrap();
                start.elapsed()
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(100));
    ip(&["link", "set", "nt-watch2", "up"]);
    for r in readers {
        // One of them may find the messages gone, and waits out its time
        // alone, not for a change that never comes.
        assert!(r.join().unwrap() < Duration::from_secs(3));
    }
    ip(&["link", "del", "nt-watch2"]);
}

/// Returns the folder of the crate's records of this network namespace,
/// which a call with a tag makes.
fn records() -> std::path::PathBuf {
    let tag = Tag::new(253).unwrap();
    drop(Tun::create(&Config::new("nt-rec0").with_tag(tag)).unwrap());
    records_there()
}

/// Returns the folder [`records`] does, once a call has made it.
fn records_there() -> std::path::PathBuf {
    let link = std::fs::read_link("/proc/self/ns/net").unwrap();
    let number = link
        .to_str()
        .unwrap()
        .replace("net:[", "net-")
        .replace(']', ".");
    let all: Vec<_> = std::fs::read_dir("/run/nethertun")
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with(&number)
        })
        .collect();
    assert_eq!(all.len(), 1, "{all:?}");
    all[0].clone()
}

/// Set in the run of a test that is killed: the test run again in a
/// process of its own, which ends without taking back what it made.
const KILLED_RUN: &str = "NETHERTUN_KILLED_RUN";

/// Runs `test` again in a process of its own with [`KILLED_RUN`] set, and
/// waits for it.
fn killed_run(test: &str) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--include-ignored", "--nocapture"])
        .env(KILLED_RUN, "1")
        .status()
        .unwrap();
    assert!(status.success(), "the killed run of {test} failed");
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_address_the_interface_held_stays_after_a_killed_run() {
    const TEST: &str = "an_address_the_interface_held_stays_after_a_killed_run";
    if !in_container() {
        return;
    }
    let tag = Tag::new(205).unwrap();
    let held = "100.92.0.5/24";
    let added = "100.92.1.5/24";
    let index = |name: &str| {
        system::interfaces()
            .unwrap()
            .into_iter()
            .find(|i| i.name == name)
            .unwrap()
            .index
    };
    if std::env::var_os(KILLED_RUN).is_some() {
        // The address the interface holds already is given again, which
        // adds nothing, and one it does not hold is added.
        let up = index("nt-held0");
        system::add_address(up, held.parse().unwrap(), Some(tag)).unwrap();
        system::add_address(up, added.parse().unwrap(), Some(tag)).unwrap();
        std::process::exit(0);
    }
    // An interface of the system's own, with an address of its own.
    ip(&["link", "add", "nt-held0", "type", "dummy"]);
    ip(&["link", "set", "nt-held0", "up"]);
    ip(&["address", "add", held, "dev", "nt-held0"]);
    killed_run(TEST);
    let addresses = ip(&["address", "show", "dev", "nt-held0"]);
    assert!(
        addresses.contains(held) && addresses.contains(added),
        "{addresses}"
    );
    // The next run with the tag takes back the address the killed run
    // added, and leaves the one the interface held before.
    let next = Tun::create(&Config::new("nt-held1").with_tag(tag)).unwrap();
    let addresses = ip(&["address", "show", "dev", "nt-held0"]);
    assert!(addresses.contains(held), "{addresses}");
    assert!(!addresses.contains(added), "{addresses}");
    drop(next);
    ip(&["link", "del", "nt-held0"]);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn removing_an_address_the_interface_held_leaves_it() {
    if !in_container() {
        return;
    }
    let held = "100.93.0.5/24";
    let added = "100.93.1.5/24";
    ip(&["link", "add", "nt-held2", "type", "dummy"]);
    ip(&["link", "set", "nt-held2", "up"]);
    ip(&["address", "add", held, "dev", "nt-held2"]);
    let index = system::interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.name == "nt-held2")
        .unwrap()
        .index;
    for tag in [None, Some(Tag::new(206).unwrap())] {
        // Given and taken back as a pair, the address the interface held
        // stays, and the one the program added goes.
        system::add_address(index, held.parse().unwrap(), tag).unwrap();
        system::add_address(index, added.parse().unwrap(), tag).unwrap();
        system::remove_address(index, held.parse().unwrap(), tag).unwrap();
        system::remove_address(index, added.parse().unwrap(), tag).unwrap();
        let addresses = ip(&["address", "show", "dev", "nt-held2"]);
        assert!(addresses.contains(held), "{addresses}");
        assert!(!addresses.contains(added), "{addresses}");
    }
    ip(&["link", "del", "nt-held2"]);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_killed_runs_resolvers_leave_resolv_conf_with_the_next_change() {
    const TEST: &str = "a_killed_runs_resolvers_leave_resolv_conf_with_the_next_change";
    const RESOLV_CONF: &str = "/etc/resolv.conf";
    if !in_container() {
        return;
    }
    if std::path::Path::new("/run/systemd/resolve").is_dir() {
        eprintln!("skipped: systemd-resolved holds the resolvers here");
        return;
    }
    let with = |name: &str, net: u8| {
        Config::new(name)
            .with_address(format!("100.94.{net}.5/24").parse().unwrap())
            .with_resolvers(Resolvers::new([IpAddr::from([100, 94, net, 53])]))
    };
    if std::env::var_os(KILLED_RUN).is_some() {
        // No tag: nothing but the interface's going tells the next run.
        std::mem::forget(Tun::create(&with("nt-dead0", 0)).unwrap());
        std::process::exit(0);
    }
    let read = || std::fs::read_to_string(RESOLV_CONF).unwrap_or_default();
    let before = read();
    killed_run(TEST);
    assert!(read().contains("100.94.0.53"), "{}", read());
    // Another program's interface, with resolvers of its own: the file
    // names its servers, and when it goes, what the file held before the
    // killed run, never that run's servers again.
    let tun = Tun::create(&with("nt-dead1", 1)).unwrap();
    let held = read();
    assert!(
        held.contains("100.94.1.53") && !held.contains("100.94.0.53"),
        "{held}"
    );
    drop(tun);
    assert_eq!(read(), before);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_route_removed_with_another_tag_stays_and_says_so() {
    if !in_container() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-tag0").with_address("100.91.0.5/24".parse().unwrap()))
        .unwrap();
    let tag = Some(Tag::new(206).unwrap());
    let r = Route::new("10.91.0.0/16".parse().unwrap()).with_table(1001);
    route::add(tun.index(), &r, tag).unwrap();
    let held = || ip(&["route", "show", "table", "1001"]).contains("10.91.0.0/16");
    assert!(held());
    // Removed without its tag, the kernel matches nothing: the route
    // stays, and the call says so.
    let e = route::remove(tun.index(), &r, None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(held());
    route::remove(tun.index(), &r, tag).unwrap();
    assert!(!held());
    // One already gone is no failure.
    route::remove(tun.index(), &r, tag).unwrap();
}

/// Returns a router advertisement from `fe80::1` to every node, with the
/// ICMPv6 checksum and one Route Information Option, for `prefix` of
/// `bits` bits and `lifetime` seconds.
fn advertisement(prefix: &str, bits: u8, lifetime: u32) -> Vec<u8> {
    use std::net::Ipv6Addr;
    let src: Ipv6Addr = "fe80::1".parse().unwrap();
    let dst: Ipv6Addr = "ff02::1".parse().unwrap();
    let mut icmp = vec![134, 0, 0, 0, 64, 0, 0x07, 0x08];
    icmp.extend_from_slice(&[0; 8]);
    icmp.extend_from_slice(&[24, 3, bits, 0]);
    icmp.extend_from_slice(&lifetime.to_be_bytes());
    icmp.extend_from_slice(&prefix.parse::<Ipv6Addr>().unwrap().octets());
    let len = u32::try_from(icmp.len()).unwrap();
    let mut sum: u32 = len + 58;
    for w in src.octets().chunks(2).chain(dst.octets().chunks(2)) {
        sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    for w in icmp.chunks(2) {
        sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    icmp[2..4].copy_from_slice(&(!u16::try_from(sum).unwrap()).to_be_bytes());
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&u16::try_from(icmp.len()).unwrap().to_be_bytes());
    p.extend_from_slice(&[58, 255]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(&icmp);
    p
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_described_route_takes_the_place_of_an_advertised_one() {
    use nethertun::RouterAdvertisements;
    if !in_container() {
        return;
    }
    let config = Config::new("nt-adv0")
        .with_address("100.90.0.5/24".parse().unwrap())
        .with_address("fd90::5/64".parse().unwrap())
        .with_router_advertisements(RouterAdvertisements::RoutesOnly { shortest: 48 });
    let tun = Tun::create(&config).unwrap();
    let routes = || ip(&["-6", "route", "show", "table", "all", "dev", "nt-adv0"]);
    tun.write(&advertisement("2001:db8:90::", 48, 1800))
        .unwrap();
    let taken = routes();
    assert!(taken.contains("2001:db8:90::/48 via fe80::1"), "{taken}");
    // The program's own route to the destination is no rival of the
    // advertised one: it comes in its place.
    let own = config
        .clone()
        .with_route(Route::new("2001:db8:90::/48".parse().unwrap()));
    tun.apply(&own).unwrap();
    let held = routes();
    assert!(held.contains("2001:db8:90::/48"), "{held}");
    assert!(!held.contains("2001:db8:90::/48 via fe80::1"), "{held}");
    // While the program describes the destination, none is taken to it.
    tun.write(&advertisement("2001:db8:90::", 48, 1800))
        .unwrap();
    assert!(!routes().contains("via fe80::1"), "{}", routes());
    tun.apply(&own).unwrap();
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_tagged_interface_takes_a_change_beside_a_route_added_with_its_tag() {
    if !in_container() {
        return;
    }
    let tag = Tag::new(207).unwrap();
    let config = Config::new("nt-beside0")
        .with_tag(tag)
        .with_address("100.97.0.5/24".parse().unwrap())
        .with_route("10.97.0.0/16".parse().unwrap());
    let tun = Tun::create(&config).unwrap();
    // A route through the interface that the description does not hold,
    // added with the interface's tag.
    let beside = Route::new("10.98.0.0/16".parse().unwrap());
    route::add(tun.index(), &beside, Some(tag)).unwrap();
    tun.apply(&config.clone().with_mtu(1300)).unwrap();
    tun.apply(&tun.config()).unwrap();
    let held = ip(&["route", "show", "table", "all", "dev", "nt-beside0"]);
    assert!(
        held.contains("10.98.0.0/16") && held.contains("10.97.0.0/16"),
        "{held}"
    );
    assert!(ip(&["link", "show", "nt-beside0"]).contains("mtu 1300"));
    // A route with the tag that the program did not add is still told.
    ip(&[
        "route",
        "add",
        "10.99.0.0/16",
        "dev",
        "nt-beside0",
        "proto",
        "207",
    ]);
    let e = tun.apply(&tun.config()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Mismatch, "{e}");
    ip(&["route", "del", "10.99.0.0/16", "dev", "nt-beside0"]);
    route::remove(tun.index(), &beside, Some(tag)).unwrap();
    tun.apply(&tun.config()).unwrap();
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_tag_is_refused_where_its_folder_is_another_accounts() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if !in_container() {
        return;
    }
    // A service of another account than the one that made the folder, as
    // root, cannot hold a tag against it, so it may not clean the tag's
    // routes, which the other may hold.
    let folder = std::path::Path::new("/run/nethertun");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)
        .unwrap();
    std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    let tag = Tag::new(213).unwrap();
    ip(&["route", "add", "10.213.0.0/16", "dev", "lo", "proto", "213"]);
    std::os::unix::fs::chown(folder, Some(65_534), None).unwrap();
    let e = rule::add(&Rule::new(31_213, 213), Some(tag)).unwrap_err();
    std::os::unix::fs::chown(folder, Some(0), None).unwrap();
    assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
    // What the tag marks stays.
    assert!(ip(&["route", "show", "proto", "213"]).contains("10.213.0.0/16"));
    ip(&["route", "del", "10.213.0.0/16", "dev", "lo", "proto", "213"]);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_tag_is_held_by_one_process_at_a_time() {
    if !in_container() {
        return;
    }
    let tag = Tag::new(211).unwrap();
    let _tun = Tun::create(
        &Config::new("nt-held0")
            .with_tag(tag)
            .with_address("100.95.11.5/24".parse().unwrap()),
    )
    .unwrap();
    // The lock the crate holds for the tag refuses a second holder, as it
    // would refuse another process that runs with the tag.
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(records().join("tag-211.lock"))
        .unwrap();
    assert!(matches!(
        lock.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_ledger_longer_than_the_crate_writes_is_moved_aside() {
    if !in_container() {
        return;
    }
    let tag = Some(Tag::new(229).unwrap());
    let address = "100.96.5.5/24".parse().unwrap();
    ip(&["link", "add", "nt-long0", "type", "dummy"]);
    let index = index_of("nt-long0");
    // A call with the tag makes the folder of the ledgers.
    system::add_address(index, address, tag).unwrap();
    system::remove_address(index, address, tag).unwrap();
    let ledger = records().join("tag-229");
    let aside = records().join("tag-229.long");
    std::fs::write(&ledger, "x\n".repeat(600_000)).unwrap();
    // The first call says so, and the next starts with no ledger.
    let first = system::add_address(index, address, tag);
    let moved = aside.exists() && !ledger.exists();
    let next = system::add_address(index, address, tag)
        .and_then(|()| system::remove_address(index, address, tag));
    let _ = std::fs::remove_file(aside);
    ip(&["link", "del", "nt-long0"]);
    assert!(first.is_err());
    assert!(moved);
    next.unwrap();
}

/// Reads what a non-blocking `tap` holds until the first failure, within
/// a deadline, and checks that the failure says it ran dry.
fn ran_dry(tap: &Tap, buf: &mut [u8]) {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < end, "the device never ran dry");
        if let Err(e) = tap.read(buf) {
            assert_eq!(e.kind(), ErrorKind::WouldBlock, "{e}");
            return;
        }
    }
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_interface_made_persistent_by_a_holder_goes_with_the_helpers() {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn ioctl(fd: i32, request: u64, ...) -> i32;
    }
    /// `TUNSETPERSIST`.
    const TUNSETPERSIST: u64 = 0x4004_54cb;
    if !in_container() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-pers0")).unwrap();
    // What an engine given the descriptor may do without a capability.
    // SAFETY: `ioctl` takes the device's open descriptor, the request and
    // an integer, and touches no memory of ours.
    let set = unsafe { ioctl(tun.device().as_raw_fd(), TUNSETPERSIST, 1_i32) };
    assert_eq!(set, 0);
    drop(tun);
    let left = std::path::Path::new("/sys/class/net/nt-pers0").exists();
    if left {
        ip(&["tuntap", "del", "dev", "nt-pers0", "mode", "tun"]);
    }
    assert!(!left);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_holder_cannot_keep_an_interface_after_the_helpers_goes() {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn ioctl(fd: i32, request: u64, ...) -> i32;
    }
    /// `TUNSETPERSIST`.
    const TUNSETPERSIST: u64 = 0x4004_54cb;
    if !in_container() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-pers1")).unwrap();
    // An engine's copy of the descriptor, which outlives the helper's
    // interface.
    let held = std::fs::File::from(
        std::os::fd::AsFd::as_fd(tun.device())
            .try_clone_to_owned()
            .unwrap(),
    );
    drop(tun);
    let left = std::path::Path::new("/sys/class/net/nt-pers1").exists();
    // SAFETY: `ioctl` takes the copy's open descriptor, the request and an
    // integer, and touches no memory of ours.
    let set = unsafe { ioctl(held.as_raw_fd(), TUNSETPERSIST, 1_i32) };
    drop(held);
    let kept = std::path::Path::new("/sys/class/net/nt-pers1").exists();
    if kept {
        ip(&["tuntap", "del", "dev", "nt-pers1", "mode", "tun"]);
    }
    assert!(
        !left,
        "the interface stayed while a copy of its descriptor was held"
    );
    assert_ne!(
        set, 0,
        "a copy of the descriptor made the interface persistent"
    );
    assert!(!kept);
}

/// Returns what `resolvectl` says for `args`.
fn resolvectl(args: &[&str]) -> String {
    let out = Command::new("resolvectl").args(args).output().unwrap();
    assert!(out.status.success(), "resolvectl {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn resolvers_taken_back_leave_a_links_other_settings() {
    if !in_container() {
        return;
    }
    if std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        eprintln!(
            "skipped: needs systemd-resolved, in the second container of `cargo xtask linux`"
        );
        return;
    }
    // A link that stays, with no servers or domains, and a setting of its
    // own that the crate never sets.
    ip(&["link", "add", "nt-keep0", "type", "dummy"]);
    ip(&["link", "set", "nt-keep0", "up"]);
    let index = system::interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.name == "nt-keep0")
        .unwrap()
        .index;
    resolvectl(&["llmnr", "nt-keep0", "no"]);
    let resolvers = Resolvers::new(["10.97.0.53".parse().unwrap()]);
    nethertun::resolver::set(index, &resolvers, None).unwrap();
    assert!(resolvectl(&["dns", "nt-keep0"]).contains("10.97.0.53"));
    nethertun::resolver::remove(index, None).unwrap();
    let dns = resolvectl(&["dns", "nt-keep0"]);
    let llmnr = resolvectl(&["llmnr", "nt-keep0"]);
    ip(&["link", "del", "nt-keep0"]);
    assert!(!dns.contains("10.97.0.53"), "{dns}");
    assert!(llmnr.trim_end().ends_with("no"), "{llmnr}");
}

/// An interface whose resolvers the system lost gets them again with the same
/// description, and one another program gave others since keeps those.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn resolvers_the_system_lost_come_back_with_the_description() {
    if !in_container() {
        return;
    }
    if std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        eprintln!(
            "skipped: needs systemd-resolved, in the second container of `cargo xtask linux`"
        );
        return;
    }
    let held = |server: &str| resolvectl(&["dns", "nt-lost0"]).contains(server);
    let config = Config::new("nt-lost0")
        .with_address("10.96.0.5/24".parse().unwrap())
        .with_resolvers(
            Resolvers::new(["10.96.0.53".parse().unwrap()]).with_domain("lost.example"),
        );
    let tun = Tun::create(&config).unwrap();
    resolvectl(&["revert", "nt-lost0"]);
    assert!(!held("10.96.0.53"));
    tun.apply(&config).unwrap();
    assert!(held("10.96.0.53"));
    assert!(resolvectl(&["domain", "nt-lost0"]).contains("lost.example"));
    // Beside a change of something else too.
    resolvectl(&["revert", "nt-lost0"]);
    let config = config.with_mtu(1300);
    tun.apply(&config).unwrap();
    assert!(held("10.96.0.53"));
    // Another program's servers stay, and the call says nothing of them.
    resolvectl(&["dns", "nt-lost0", "10.96.0.9"]);
    tun.apply(&config).unwrap();
    assert!(held("10.96.0.9") && !held("10.96.0.53"));
    // So do domains it gave a link it left without servers.
    resolvectl(&["dns", "nt-lost0", ""]);
    resolvectl(&["domain", "nt-lost0", "other.example"]);
    tun.apply(&config).unwrap();
    assert!(!held("10.96.0.53"));
    assert!(resolvectl(&["domain", "nt-lost0"]).contains("other.example"));
    resolvectl(&["domain", "nt-lost0", "~lost.example"]);
    // Those the program removed itself stay away.
    resolvectl(&["dns", "nt-lost0", "10.96.0.53"]);
    nethertun::resolver::remove(tun.index(), None).unwrap();
    assert!(!held("10.96.0.53"));
    tun.apply(&config).unwrap();
    assert!(!held("10.96.0.53"));
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn resolvers_taken_back_leave_what_another_program_set_since() {
    if !in_container() {
        return;
    }
    if std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        eprintln!(
            "skipped: needs systemd-resolved, in the second container of `cargo xtask linux`"
        );
        return;
    }
    ip(&["link", "add", "nt-keep2", "type", "dummy"]);
    ip(&["link", "set", "nt-keep2", "up"]);
    let index = system::interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.name == "nt-keep2")
        .unwrap()
        .index;
    resolvectl(&["dns", "nt-keep2", "10.98.0.1"]);
    resolvectl(&["domain", "nt-keep2", "lan.example"]);
    let resolvers = Resolvers::new(["10.98.0.53".parse().unwrap()]).preferred();
    nethertun::resolver::set(index, &resolvers, None).unwrap();
    // A network manager gives the link other servers since, as a new
    // lease does, and leaves its domains as the crate set them.
    resolvectl(&["dns", "nt-keep2", "10.98.0.9"]);
    // A failed change must leave the lease in place too. The local
    // stub cannot serve as its own upstream.
    let stub = Resolvers::new(["127.0.0.53".parse().unwrap()]).with_domain("new.example");
    nethertun::resolver::set(index, &stub, None).unwrap_err();
    let after = resolvectl(&["dns", "nt-keep2"]);
    assert!(after.contains("10.98.0.9"), "{after}");
    // A failed promotion must not put our previous set back over
    // the lease either. Take the waiting set back first.
    ip(&["link", "add", "nt-keep3", "type", "dummy"]);
    ip(&["link", "set", "nt-keep3", "up"]);
    let other = system::interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.name == "nt-keep3")
        .unwrap()
        .index;
    let stub = Resolvers::new(["127.0.0.53".parse().unwrap()]);
    nethertun::resolver::set(other, &stub, None).unwrap();
    resolvectl(&["dns", "nt-keep2", "10.98.0.9"]);
    let e = nethertun::resolver::remove(index, None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    let after = resolvectl(&["dns", "nt-keep2"]);
    assert!(after.contains("10.98.0.9"), "{after}");
    nethertun::resolver::remove(other, None).unwrap();
    ip(&["link", "del", "nt-keep3"]);
    // A second set on the same link must not lose the new lease.
    let next = Resolvers::new(["10.98.0.54".parse().unwrap()]);
    nethertun::resolver::set(index, &next, None).unwrap();
    nethertun::resolver::remove(index, None).unwrap();
    assert!(resolvectl(&["dns", "nt-keep2"]).contains("10.98.0.9"));
    // Also leave an edit made after the last set.
    nethertun::resolver::set(index, &resolvers, None).unwrap();
    resolvectl(&["dns", "nt-keep2", "10.98.0.8"]);
    nethertun::resolver::remove(index, None).unwrap();
    let dns = resolvectl(&["dns", "nt-keep2"]);
    let domain = resolvectl(&["domain", "nt-keep2"]);
    ip(&["link", "del", "nt-keep2"]);
    // The manager's servers stay; the domains the crate set go back.
    let servers: Vec<&str> = dns.split_whitespace().collect();
    assert!(
        servers.contains(&"10.98.0.8") && !servers.contains(&"10.98.0.1"),
        "{dns}"
    );
    assert!(
        domain.contains("lan.example") && !domain.contains("~."),
        "{domain}"
    );
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn removing_the_first_address_of_a_network_leaves_the_others() {
    if !in_container() {
        return;
    }
    ip(&["link", "add", "nt-promo0", "type", "dummy"]);
    let setting = "/proc/sys/net/ipv4/conf/nt-promo0/promote_secondaries";
    std::fs::write(setting, "0").unwrap();
    let index = system::interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.name == "nt-promo0")
        .unwrap()
        .index;
    let first = "192.0.2.5/24".parse().unwrap();
    system::add_address(index, first, None).unwrap();
    // An administrator's second address in the same network.
    ip(&["address", "add", "192.0.2.6/24", "dev", "nt-promo0"]);
    system::remove_address(index, first, None).unwrap();
    let held = ip(&["-4", "address", "show", "dev", "nt-promo0"]);
    let promoted = std::fs::read_to_string(setting).unwrap();
    ip(&["link", "del", "nt-promo0"]);
    assert!(
        held.contains("192.0.2.6/24") && !held.contains("192.0.2.5/"),
        "{held}"
    );
    assert_eq!(promoted.trim(), "0");
}

/// Returns whether the test runs in an ordinary container, whose
/// `/proc/sys` is read-only, and says so where it does not.
fn in_ordinary_container() -> bool {
    let ok = std::env::var_os("NETHERTUN_READ_ONLY_SETTINGS").is_some();
    if !ok {
        eprintln!("skipped: runs only in the ordinary container of `cargo xtask linux`");
    }
    ok
}

/// A native TAP interface is made where the settings of ARP cannot be
/// written, and keeps the kernel's.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_ordinary_container_makes_a_native_tap() {
    if !in_ordinary_container() {
        return;
    }
    let tap = Tap::create(
        &Config::new("nt-plain1")
            .with_tap_mode(TapMode::Native)
            .with_address("10.77.8.5/24".parse().unwrap()),
    )
    .unwrap();
    assert_eq!(tap.mode(), TapMode::Native);
    let ignore = std::fs::read_to_string("/proc/sys/net/ipv4/conf/nt-plain1/arp_ignore").unwrap();
    assert_eq!(ignore.trim(), "0");
    assert!(!tap.answers_only_for_itself().unwrap());
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_ordinary_container_gives_a_lone_address_back() {
    if !in_ordinary_container() {
        return;
    }
    let first: nethertun::Prefix = "10.77.0.1/24".parse().unwrap();
    let bare = Config::new("nt-plain0");
    let tun = Tun::create(&bare.clone().with_address(first)).unwrap();
    tun.apply(&bare).unwrap();
    assert!(!ip(&["-4", "address", "show", "dev", "nt-plain0"]).contains("10.77.0.1"));
    // One that others would go with stays, and the description with it.
    let second = "10.77.0.2/24".parse().unwrap();
    let both = bare.clone().with_address(first).with_address(second);
    tun.apply(&both).unwrap();
    tun.apply(&bare.clone().with_address(second)).unwrap_err();
    let held = ip(&["-4", "address", "show", "dev", "nt-plain0"]);
    assert!(
        held.contains("10.77.0.1/24") && held.contains("10.77.0.2/24"),
        "{held}"
    );
    assert_eq!(tun.config(), both);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn routes_through_next_hop_objects_name_their_interface() {
    if !in_container() {
        return;
    }
    let mode = "/proc/sys/net/ipv4/nexthop_compat_mode";
    ip(&["link", "add", "nt-hop0", "type", "dummy"]);
    ip(&["address", "add", "10.77.0.2/24", "dev", "nt-hop0"]);
    ip(&["link", "set", "nt-hop0", "up"]);
    for id in ["7", "8"] {
        let via = format!("10.77.0.{id}");
        ip(&["nexthop", "add", "id", id, "via", &via, "dev", "nt-hop0"]);
    }
    ip(&["nexthop", "add", "id", "9", "group", "7/8"]);
    ip(&["route", "add", "10.90.0.0/16", "nhid", "7"]);
    ip(&["route", "add", "10.91.0.0/16", "nhid", "9"]);
    let before = setting(mode);
    let read = |compat: &str| {
        std::fs::write(mode, compat).unwrap();
        let mut all: Vec<_> = route::list()
            .unwrap()
            .into_iter()
            .filter(|r| {
                let to = r.route.destination().to_string();
                to == "10.90.0.0/16" || to == "10.91.0.0/16"
            })
            .map(|r| {
                (
                    r.route.destination(),
                    r.interface,
                    r.index,
                    r.route.gateway(),
                )
            })
            .collect();
        all.sort();
        all
    };
    let (whole, alone) = (read("1"), read("0"));
    std::fs::write(mode, before).unwrap();
    let index = index_of("nt-hop0");
    ip(&["link", "del", "nt-hop0"]);
    assert_eq!(whole.len(), 3, "{whole:?}");
    assert!(
        whole
            .iter()
            .all(|(_, name, i, gateway)| name == "nt-hop0" && *i == index && gateway.is_some()),
        "{whole:?}"
    );
    assert_eq!(whole, alone);
}

/// Returns the index of interface `name`.
fn index_of(name: &str) -> u32 {
    system::interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.name == name)
        .unwrap()
        .index
}

/// Reads a setting of the kernel's in `/proc/sys`.
fn setting(path: &str) -> String {
    std::fs::read_to_string(path).unwrap().trim().to_string()
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_setting_a_killed_removal_left_on_is_put_back() {
    if !in_container() {
        return;
    }
    ip(&["link", "add", "nt-promo1", "type", "dummy"]);
    let path = "/proc/sys/net/ipv4/conf/nt-promo1/promote_secondaries";
    // A process killed while it removed an address left the setting on,
    // and its record of what it held.
    std::fs::write(path, "1").unwrap();
    let index = index_of("nt-promo1");
    std::fs::write(records().join("promote"), format!("{index} nt-promo1 0\n")).unwrap();
    let address = "192.0.2.15/24".parse().unwrap();
    system::add_address(index, address, None).unwrap();
    system::remove_address(index, address, None).unwrap();
    let after = setting(path);
    let left = records().join("promote").exists();
    ip(&["link", "del", "nt-promo1"]);
    assert_eq!(after, "0");
    assert!(!left);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_address_made_with_one_tag_stays_through_anothers_removal() {
    if !in_container() {
        return;
    }
    ip(&["link", "add", "nt-held4", "type", "dummy"]);
    let index = index_of("nt-held4");
    let address = "100.96.0.5/24".parse().unwrap();
    let (a, b) = (Tag::new(212).unwrap(), Tag::new(213).unwrap());
    system::add_address(index, address, Some(a)).unwrap();
    // Another component gives the same address under its own tag, and
    // takes it back: the first's stays.
    system::add_address(index, address, Some(b)).unwrap();
    system::remove_address(index, address, Some(b)).unwrap();
    let held = ip(&["address", "show", "dev", "nt-held4"]);
    system::remove_address(index, address, Some(a)).unwrap();
    let after = ip(&["address", "show", "dev", "nt-held4"]);
    ip(&["link", "del", "nt-held4"]);
    assert!(held.contains("100.96.0.5/24"), "{held}");
    assert!(!after.contains("100.96.0.5/24"), "{after}");
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_address_a_killed_run_was_adding_goes_only_with_its_mark() {
    const TEST: &str = "an_address_a_killed_run_was_adding_goes_only_with_its_mark";
    if !in_container() {
        return;
    }
    let tag = Tag::new(214).unwrap();
    let marked = "100.96.1.5/24";
    let unmarked = "100.96.2.5/24";
    if std::env::var_os(KILLED_RUN).is_some() {
        let index = index_of("nt-held5");
        system::add_address(index, marked.parse().unwrap(), Some(tag)).unwrap();
        std::process::exit(0);
    }
    ip(&["link", "add", "nt-held5", "type", "dummy"]);
    let index = index_of("nt-held5");
    killed_run(TEST);
    // As if each run had been killed between the kernel's adding the
    // address and its line naming it as made: the one the run added
    // carries the tag's mark, and one an administrator added carries none.
    ip(&["address", "add", unmarked, "dev", "nt-held5"]);
    let ledger = records().join("tag-214");
    std::fs::write(
        ledger,
        format!("address-new {index} nt-held5 {marked}\naddress-new {index} nt-held5 {unmarked}\n"),
    )
    .unwrap();
    let next = Tun::create(&Config::new("nt-held6").with_tag(tag)).unwrap();
    let addresses = ip(&["address", "show", "dev", "nt-held5"]);
    drop(next);
    ip(&["link", "del", "nt-held5"]);
    assert!(!addresses.contains(marked), "{addresses}");
    assert!(addresses.contains(unmarked), "{addresses}");
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_address_given_twice_with_one_tag_goes_after_a_killed_run() {
    const TEST: &str = "an_address_given_twice_with_one_tag_goes_after_a_killed_run";
    if !in_container() {
        return;
    }
    let tag = Tag::new(228).unwrap();
    let address = "100.96.4.5/24";
    if std::env::var_os(KILLED_RUN).is_some() {
        // A program that applies its settings again gives the address a
        // second time, which adds nothing.
        let index = index_of("nt-twice0");
        system::add_address(index, address.parse().unwrap(), Some(tag)).unwrap();
        system::add_address(index, address.parse().unwrap(), Some(tag)).unwrap();
        std::process::exit(0);
    }
    ip(&["link", "add", "nt-twice0", "type", "dummy"]);
    let index = index_of("nt-twice0");
    killed_run(TEST);
    assert!(ip(&["address", "show", "dev", "nt-twice0"]).contains(address));
    // The record of the first call stays, and the next run takes the
    // address back.
    let next = Tun::create(&Config::new("nt-twice1").with_tag(tag)).unwrap();
    let addresses = ip(&["address", "show", "dev", "nt-twice0"]);
    drop(next);
    // In one process too: the second call leaves the record, and the
    // removal takes the address away.
    system::add_address(index, address.parse().unwrap(), Some(tag)).unwrap();
    system::add_address(index, address.parse().unwrap(), Some(tag)).unwrap();
    system::remove_address(index, address.parse().unwrap(), Some(tag)).unwrap();
    let after = ip(&["address", "show", "dev", "nt-twice0"]);
    ip(&["link", "del", "nt-twice0"]);
    assert!(!addresses.contains(address), "{addresses}");
    assert!(!after.contains(address), "{after}");
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_address_an_administrator_gave_a_running_interface_stays() {
    if !in_container() {
        return;
    }
    let config = Config::new("nt-adm0").with_address("100.96.3.1/24".parse().unwrap());
    let tun = Tun::create(&config).unwrap();
    ip(&["address", "add", "192.0.2.25/24", "dev", "nt-adm0"]);
    // The description takes the address the interface holds already, and
    // drops it again: it stays the administrator's.
    tun.apply(
        &config
            .clone()
            .with_address("192.0.2.25/24".parse().unwrap()),
    )
    .unwrap();
    tun.apply(&config).unwrap();
    let held = ip(&["address", "show", "dev", "nt-adm0"]);
    assert!(held.contains("192.0.2.25/24"), "{held}");
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_second_process_with_a_live_tag_removes_nothing_of_it() {
    const TEST: &str = "a_second_process_with_a_live_tag_removes_nothing_of_it";
    if !in_container() {
        return;
    }
    let tag = Tag::new(215).unwrap();
    let route = Route::new("100.97.0.0/16".parse().unwrap());
    let rule = Rule::new(1215, 215);
    if std::env::var_os(KILLED_RUN).is_some() {
        // A second process, whose first calls are removals with the tag.
        let index = index_of("nt-live0");
        let e = route::remove(index, &route, Some(tag)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        let e = rule::remove(&rule, Some(tag)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        std::process::exit(0);
    }
    ip(&["link", "add", "nt-live0", "type", "dummy"]);
    ip(&["link", "set", "nt-live0", "up"]);
    let index = index_of("nt-live0");
    route::add(index, &route, Some(tag)).unwrap();
    rule::add(&rule, Some(tag)).unwrap();
    killed_run(TEST);
    let routes = ip(&["route", "show", "table", "all", "100.97.0.0/16"]);
    let rules = ip(&["rule", "show"]);
    route::remove(index, &route, Some(tag)).unwrap();
    rule::remove(&rule, Some(tag)).unwrap();
    ip(&["link", "del", "nt-live0"]);
    assert!(routes.contains("nt-live0"), "{routes}");
    assert!(rules.contains("1215:"), "{rules}");
}

#[test]
#[ignore = "changes the machine"]
fn a_device_whose_interface_went_says_so() {
    if !in_container() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-went0")).unwrap();
    ip(&["link", "del", "nt-went0"]);
    // The reader is told at once, and does not wait for a packet.
    let began = Instant::now();
    let e = loop {
        match tun.read(&mut [0; 2000]) {
            // What the system had sent before.
            Ok(_) => assert!(began.elapsed() < Duration::from_secs(5)),
            Err(e) => break e,
        }
    };
    assert_eq!(e.kind(), ErrorKind::Gone, "{e}");
    let e = tun.write(&[0x45; 20]).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Gone, "{e}");
}

#[test]
fn a_route_or_rule_in_the_crates_tables_is_refused_first() {
    for table in [0x5654_0000, 0x5655_0010, 0x5657_ffff] {
        let r = Route::new("100.98.0.0/16".parse().unwrap()).with_table(table);
        // Refused before the system is asked, even of an interface that is
        // not there.
        let e = route::add(u32::MAX - 1, &r, None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{table:#x}: {e}");
        let e = Tun::create(&Config::new("nt-none0").with_route(r)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{table:#x}: {e}");
        let e = rule::add(&Rule::new(1000, table), None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{table:#x}: {e}");
    }
    // The tables beside them are the program's.
    for table in [0x5653_ffff, 0x5658_0000] {
        let r = Route::new("100.98.0.0/16".parse().unwrap()).with_table(table);
        let e = route::add(u32::MAX - 1, &r, None).unwrap_err();
        assert_ne!(e.kind(), ErrorKind::InvalidInput, "{table:#x}: {e}");
    }
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn putting_forwarding_back_puts_back_what_it_wrote_beside() {
    const TEST: &str = "putting_forwarding_back_puts_back_what_it_wrote_beside";
    if !in_container() {
        return;
    }
    let tag = Tag::new(216).unwrap();
    let before = system::forwarding().unwrap();
    let flipped = Forwarding::new(!before.ipv4, !before.ipv6);
    if std::env::var_os(KILLED_RUN).is_some() {
        system::set_forwarding(flipped, Some(tag)).unwrap();
        std::process::exit(0);
    }
    ip(&["link", "add", "nt-fwd0", "type", "dummy"]);
    let v4 = "/proc/sys/net/ipv4/conf/nt-fwd0/forwarding";
    let v6 = "/proc/sys/net/ipv6/conf/nt-fwd0/forwarding";
    let redirects = "/proc/sys/net/ipv4/conf/all/accept_redirects";
    // Each the opposite of what the global change writes.
    let link4 = if before.ipv4 { "0" } else { "1" };
    let link6 = if before.ipv6 { "0" } else { "1" };
    let own = (link4, link6, if before.ipv4 { "1" } else { "0" });
    let set = || {
        std::fs::write(v4, own.0).unwrap();
        std::fs::write(v6, own.1).unwrap();
        std::fs::write(redirects, own.2).unwrap();
    };
    let held = || (setting(v4), setting(v6), setting(redirects));
    let want = (own.0.to_string(), own.1.to_string(), own.2.to_string());
    // Set and put back by the program, under a tag of its own: this
    // process holds it from then on.
    set();
    let own_tag = Some(Tag::new(217).unwrap());
    system::set_forwarding(flipped, own_tag).unwrap();
    system::set_forwarding(before, own_tag).unwrap();
    let by_program = held();
    // Set by a run that was killed, and put back by the next run.
    set();
    killed_run(TEST);
    let next = Tun::create(&Config::new("nt-fwd1").with_tag(tag)).unwrap();
    drop(next);
    let by_next_run = held();
    let globals = system::forwarding().unwrap();
    ip(&["link", "del", "nt-fwd0"]);
    assert_eq!(by_program, want);
    assert_eq!(by_next_run, want);
    assert_eq!(globals, before);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn resolvers_of_one_interface_are_one_running_processs() {
    const TEST: &str = "resolvers_of_one_interface_are_one_running_processs";
    if !in_container() {
        return;
    }
    let theirs = Resolvers::new(["10.98.0.53".parse().unwrap()]);
    let mine = Resolvers::new(["10.98.1.53".parse().unwrap()]);
    if std::env::var_os(KILLED_RUN).is_some() {
        // The other process sets its resolvers, says so, and waits to be
        // killed, for 30 seconds at most.
        nethertun::resolver::set(index_of("nt-rsv0"), &theirs, None).unwrap();
        println!("set");
        std::thread::sleep(Duration::from_secs(30));
        std::process::exit(0);
    }
    ip(&["link", "add", "nt-rsv0", "type", "dummy"]);
    ip(&["link", "set", "nt-rsv0", "up"]);
    let index = index_of("nt-rsv0");
    let mut other = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--include-ignored", "--nocapture"])
        .env(KILLED_RUN, "1")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(other.stdout.take().unwrap());
    let mut line = String::new();
    while !line.contains("set") {
        line.clear();
        assert!(
            std::io::BufRead::read_line(&mut out, &mut line).unwrap() > 0,
            "the other process ended before it set its resolvers"
        );
    }
    // While the other runs, its resolvers are its own: this process may
    // neither set others over them nor take them back.
    let refused = nethertun::resolver::set(index, &mine, None);
    nethertun::resolver::remove(index, None).unwrap();
    let kept = nethertun::resolver::list().unwrap();
    other.kill().unwrap();
    other.wait().unwrap();
    // Once it has gone, this process sets its own.
    nethertun::resolver::set(index, &mine, None).unwrap();
    let after = nethertun::resolver::list().unwrap();
    nethertun::resolver::remove(index, None).unwrap();
    ip(&["link", "del", "nt-rsv0"]);
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::Refused);
    let servers = |all: &[nethertun::resolver::SystemResolvers]| -> Vec<IpAddr> {
        all.iter().flat_map(|r| r.servers.clone()).collect()
    };
    assert!(servers(&kept).contains(&"10.98.0.53".parse().unwrap()));
    assert!(servers(&after).contains(&"10.98.1.53".parse().unwrap()));
}

/// The global forwarding settings and an interface's own, as they are, to
/// be put back after a test that changes them.
fn forwarding_settings(link: &str) -> Vec<(String, String)> {
    [
        "/proc/sys/net/ipv4/ip_forward".to_string(),
        "/proc/sys/net/ipv6/conf/all/forwarding".to_string(),
        "/proc/sys/net/ipv4/conf/all/accept_redirects".to_string(),
        format!("/proc/sys/net/ipv4/conf/{link}/forwarding"),
        format!("/proc/sys/net/ipv6/conf/{link}/forwarding"),
    ]
    .into_iter()
    .map(|p| {
        let v = setting(&p);
        (p, v)
    })
    .collect()
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_change_of_one_version_of_forwarding_leaves_the_other() {
    if !in_container() || !std::path::Path::new("/proc/sys/net/ipv6").exists() {
        return;
    }
    ip(&["link", "add", "nt-fwd2", "type", "dummy"]);
    let kept = forwarding_settings("nt-fwd2");
    let all6 = "/proc/sys/net/ipv6/conf/all/forwarding";
    let own6 = "/proc/sys/net/ipv6/conf/nt-fwd2/forwarding";
    // IPv6 forwarding off for the system and on for one interface, which
    // a write of the global setting, even of the value it holds, clears.
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "0").unwrap();
    std::fs::write(all6, "0").unwrap();
    std::fs::write(own6, "1").unwrap();
    let mut seen = Vec::new();
    for (forwarding, tag) in [
        (Forwarding::new(false, false), None),
        (Forwarding::new(true, false), None),
        (Forwarding::new(false, false), None),
        (Forwarding::new(true, false), Some(Tag::new(240).unwrap())),
        (Forwarding::new(false, false), Some(Tag::new(240).unwrap())),
    ] {
        system::set_forwarding(forwarding, tag).unwrap();
        seen.push(setting(own6));
    }
    for (path, value) in &kept {
        std::fs::write(path, value).unwrap();
    }
    ip(&["link", "del", "nt-fwd2"]);
    assert!(seen.iter().all(|s| s == "1"), "{seen:?}");
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_interface_no_record_can_name_does_not_keep_forwarding_on() {
    use std::os::unix::ffi::OsStrExt;
    if !in_container() {
        return;
    }
    let ipv4 = "/proc/sys/net/ipv4/ip_forward";
    let before = setting(ipv4);
    std::fs::write(ipv4, "0").unwrap();
    // IPv6 forwarding stays as it is.
    let ipv6 = system::forwarding().unwrap().ipv6;
    system::set_forwarding(Forwarding::new(true, ipv6), None).unwrap();
    // An interface whose name is not UTF-8, which no record keeps, comes
    // after the change: the program still turns it back.
    let name = std::ffi::OsStr::from_bytes(b"nt-\xff7");
    let added = Command::new("ip")
        .args(["link", "add"])
        .arg(name)
        .args(["type", "dummy"])
        .status()
        .unwrap();
    assert!(added.success());
    let back = system::set_forwarding(Forwarding::new(false, ipv6), None);
    let now = setting(ipv4);
    let _ = Command::new("ip").args(["link", "del"]).arg(name).status();
    std::fs::write(ipv4, before).unwrap();
    back.unwrap();
    assert_eq!(now, "0");
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_tag_puts_back_only_the_version_of_forwarding_it_changed() {
    const TEST: &str = "a_tag_puts_back_only_the_version_of_forwarding_it_changed";
    if !in_container() || !std::path::Path::new("/proc/sys/net/ipv6").exists() {
        return;
    }
    let first = Tag::new(241).unwrap();
    let second = Some(Tag::new(242).unwrap());
    if std::env::var_os(KILLED_RUN).is_some() {
        system::set_forwarding(Forwarding::new(true, false), Some(first)).unwrap();
        std::process::exit(0);
    }
    ip(&["link", "add", "nt-fwd3", "type", "dummy"]);
    let kept = forwarding_settings("nt-fwd3");
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "0").unwrap();
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "0").unwrap();
    // A run with the first tag turns IPv4 on and is killed; another
    // program keeps IPv4 on and turns IPv6 on.
    killed_run(TEST);
    system::set_forwarding(Forwarding::new(true, true), second).unwrap();
    // The next run with the first tag puts back IPv4 alone.
    drop(Tun::create(&Config::new("nt-fwd4").with_tag(first)).unwrap());
    let after_next = system::forwarding().unwrap();
    // The other program putting IPv6 back leaves IPv4 as the first left it.
    system::set_forwarding(Forwarding::new(false, false), second).unwrap();
    let after_other = system::forwarding().unwrap();
    for (path, value) in &kept {
        std::fs::write(path, value).unwrap();
    }
    ip(&["link", "del", "nt-fwd3"]);
    assert_eq!(after_next, Forwarding::new(false, true));
    assert_eq!(after_other, Forwarding::new(false, false));
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_putting_back_of_forwarding_cut_short_is_finished_by_the_next_run() {
    if !in_container() {
        return;
    }
    let tag = Tag::new(243).unwrap();
    ip(&["link", "add", "nt-fwd5", "type", "dummy"]);
    let kept = forwarding_settings("nt-fwd5");
    let own4 = "/proc/sys/net/ipv4/conf/nt-fwd5/forwarding";
    let redirects = "/proc/sys/net/ipv4/conf/all/accept_redirects";
    // Before a run's change, IPv4 forwarding was off for the system and on
    // for the interface, and redirects were off. The run was killed as it
    // put that back, after the global setting, which turned the interface's
    // off and the redirects on, and before the rest.
    let index = index_of("nt-fwd5");
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "0").unwrap();
    let default4 = setting("/proc/sys/net/ipv4/conf/default/forwarding");
    std::fs::write(
        records().join("tag-243"),
        format!("forwarding ipv4 0 r=0 d={default4} {index}:nt-fwd5=1\n"),
    )
    .unwrap();
    let before = (setting(own4), setting(redirects));
    drop(Tun::create(&Config::new("nt-fwd6").with_tag(tag)).unwrap());
    let after = (setting(own4), setting(redirects));
    let left = records().join("tag-243").exists();
    for (path, value) in &kept {
        std::fs::write(path, value).unwrap();
    }
    ip(&["link", "del", "nt-fwd5"]);
    assert_eq!(before, ("0".to_string(), "1".to_string()));
    assert_eq!(after, ("1".to_string(), "0".to_string()));
    assert!(!left);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_address_given_again_by_another_tag_stays_through_the_first_removal() {
    if !in_container() {
        return;
    }
    ip(&["link", "add", "nt-held7", "type", "dummy"]);
    let index = index_of("nt-held7");
    let address = "100.96.4.5/24".parse().unwrap();
    let (a, b) = (Tag::new(244).unwrap(), Tag::new(245).unwrap());
    system::add_address(index, address, Some(a)).unwrap();
    // The system takes the first's address away, and another component
    // gives it again under its own tag: the first's late removal leaves it.
    ip(&["address", "del", "100.96.4.5/24", "dev", "nt-held7"]);
    system::add_address(index, address, Some(b)).unwrap();
    system::remove_address(index, address, Some(a)).unwrap();
    let held = ip(&["address", "show", "dev", "nt-held7"]);
    system::remove_address(index, address, Some(b)).unwrap();
    let after = ip(&["address", "show", "dev", "nt-held7"]);
    ip(&["link", "del", "nt-held7"]);
    assert!(held.contains("100.96.4.5/24"), "{held}");
    assert!(!after.contains("100.96.4.5/24"), "{after}");
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_address_put_in_place_of_a_marked_one_without_a_mark_stays() {
    if !in_container() {
        return;
    }
    ip(&["link", "add", "nt-held8", "type", "dummy"]);
    let index = index_of("nt-held8");
    let address = "100.96.5.5/24".parse().unwrap();
    let tag = Tag::new(254).unwrap();
    system::add_address(index, address, Some(tag)).unwrap();
    // A kernel that keeps an address's protocol shows the tag's.
    let marked = ip(&["-d", "address", "show", "dev", "nt-held8"]).contains("proto 246");
    // An administrator puts the same address in its place, without a mark.
    ip(&["address", "del", "100.96.5.5/24", "dev", "nt-held8"]);
    ip(&["address", "add", "100.96.5.5/24", "dev", "nt-held8"]);
    system::remove_address(index, address, Some(tag)).unwrap();
    let held = ip(&["address", "show", "dev", "nt-held8"]);
    ip(&["link", "del", "nt-held8"]);
    if marked {
        assert!(held.contains("100.96.5.5/24"), "{held}");
    } else {
        eprintln!("the kernel keeps no mark of an address: nothing tells the two apart");
    }
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_setting_a_killed_removal_left_stays_on_another_interface_of_the_name() {
    if !in_container() {
        return;
    }
    // A process killed while it removed an address of an interface that
    // has gone since; another interface has the name, with the setting on
    // of its own.
    ip(&["link", "add", "nt-promo2", "type", "dummy"]);
    let gone = index_of("nt-promo2");
    ip(&["link", "del", "nt-promo2"]);
    ip(&["link", "add", "nt-promo2", "type", "dummy"]);
    let path = "/proc/sys/net/ipv4/conf/nt-promo2/promote_secondaries";
    std::fs::write(path, "1").unwrap();
    std::fs::write(records().join("promote"), format!("{gone} nt-promo2 0\n")).unwrap();
    let index = index_of("nt-promo2");
    let address = "192.0.2.16/24".parse().unwrap();
    system::add_address(index, address, None).unwrap();
    system::remove_address(index, address, None).unwrap();
    let after = setting(path);
    let left = records().join("promote").exists();
    ip(&["link", "del", "nt-promo2"]);
    assert_ne!(gone, index);
    assert_eq!(after, "1");
    assert!(!left);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn resolvers_a_killed_run_left_are_taken_on_by_the_next_process() {
    const TEST: &str = "resolvers_a_killed_run_left_are_taken_on_by_the_next_process";
    if !in_container() {
        return;
    }
    if std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        eprintln!(
            "skipped: needs systemd-resolved, in the second container of `cargo xtask linux`"
        );
        return;
    }
    let killed = Tag::new(246).unwrap();
    let next = Some(Tag::new(247).unwrap());
    if std::env::var_os(KILLED_RUN).is_some() {
        let theirs = Resolvers::new(["10.97.1.53".parse().unwrap()]);
        nethertun::resolver::set(index_of("nt-keep1"), &theirs, Some(killed)).unwrap();
        std::process::exit(0);
    }
    // A link that stays, with a server of the system's own.
    ip(&["link", "add", "nt-keep1", "type", "dummy"]);
    ip(&["link", "set", "nt-keep1", "up"]);
    resolvectl(&["dns", "nt-keep1", "10.97.0.53"]);
    let index = index_of("nt-keep1");
    // A run with one tag sets its resolvers and is killed; another process
    // sets its own, and takes on what the link held before the first.
    killed_run(TEST);
    let mine = Resolvers::new(["10.97.2.53".parse().unwrap()]);
    nethertun::resolver::set(index, &mine, next).unwrap();
    // The next run with the killed run's tag leaves the other's resolvers.
    drop(Tun::create(&Config::new("nt-keep2").with_tag(killed)).unwrap());
    let while_held = resolvectl(&["dns", "nt-keep1"]);
    // Taken back, the link holds what it held before either.
    nethertun::resolver::remove(index, next).unwrap();
    let after = resolvectl(&["dns", "nt-keep1"]);
    ip(&["link", "del", "nt-keep1"]);
    assert!(while_held.contains("10.97.2.53"), "{while_held}");
    assert!(after.contains("10.97.0.53"), "{after}");
    assert!(!after.contains("10.97.1.53"), "{after}");
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn resolvers_a_killed_run_left_are_not_taken_on_over_anothers_since() {
    const TEST: &str = "resolvers_a_killed_run_left_are_not_taken_on_over_anothers_since";
    if !in_container() {
        return;
    }
    if std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        eprintln!(
            "skipped: needs systemd-resolved, in the second container of `cargo xtask linux`"
        );
        return;
    }
    if std::env::var_os(KILLED_RUN).is_some() {
        let theirs = Resolvers::new(["10.97.4.53".parse().unwrap()]);
        nethertun::resolver::set(index_of("nt-keep3"), &theirs, None).unwrap();
        std::process::exit(0);
    }
    // A link with a server of the system's own; a run without a tag sets
    // its resolvers and is killed.
    ip(&["link", "add", "nt-keep3", "type", "dummy"]);
    ip(&["link", "set", "nt-keep3", "up"]);
    resolvectl(&["dns", "nt-keep3", "10.97.3.53"]);
    let index = index_of("nt-keep3");
    killed_run(TEST);
    // The network changes, and its manager gives the link other servers.
    resolvectl(&["dns", "nt-keep3", "10.97.5.53"]);
    // Another process sets and takes back its own: the link gets back the
    // manager's servers, not those the killed run found.
    let mine = Resolvers::new(["10.97.6.53".parse().unwrap()]);
    nethertun::resolver::set(index, &mine, None).unwrap();
    nethertun::resolver::remove(index, None).unwrap();
    let after = resolvectl(&["dns", "nt-keep3"]);
    ip(&["link", "del", "nt-keep3"]);
    assert!(after.contains("10.97.5.53"), "{after}");
    assert!(!after.contains("10.97.3.53"), "{after}");
}

#[test]
#[ignore = "changes the machine: run by cargo xtask linux"]
fn a_route_addition_waits_once_and_leaves_no_claim() {
    if !in_container() {
        return;
    }
    let a = Tun::create(&Config::new("nt-turn0")).unwrap();
    let b = Tun::create(&Config::new("nt-turn1")).unwrap();
    let r = Route::new("100.99.17.0/24".parse().unwrap());
    route::add(a.index(), &r, None).unwrap();
    route::remove(a.index(), &r, None).unwrap();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(records().join(".routes"))
        .unwrap();
    file.lock().unwrap();
    let start = Instant::now();
    let error = route::add(a.index(), &r, None).unwrap_err();
    file.unlock().unwrap();
    assert_eq!(error.kind(), ErrorKind::TimedOut, "{error}");
    assert!(
        start.elapsed() < Duration::from_secs(8),
        "{:?}",
        start.elapsed()
    );
    route::add(b.index(), &r, None).unwrap();
    route::remove(b.index(), &r, None).unwrap();
}

#[test]
#[ignore = "changes the machine: run by cargo xtask linux"]
fn a_new_links_forwarding_survives_restoring_the_global_setting() {
    if !in_container()
        || !std::path::Path::new("/proc/sys/net/ipv6/conf/lo/force_forwarding").exists()
    {
        return;
    }
    let before = system::forwarding().unwrap();
    if before.ipv6 {
        return;
    }
    system::set_forwarding(Forwarding::new(before.ipv4, true), None).unwrap();
    let tun = Tun::create(&Config::new("nt-newfwd").with_forwarding(Forwarding::new(false, true)))
        .unwrap();
    system::set_forwarding(before, None).unwrap();
    assert!(tun.forwarding().unwrap().ipv6);
}

#[test]
#[ignore = "changes the machine: run it in a container"]
fn lowering_the_mtu_leaves_ipv6_addresses_and_routes_in_place() {
    if !in_container() {
        return;
    }
    let base = Config::new("nt-ipv6").with_address("100.87.10.2/24".parse().unwrap());
    let tun = Tun::create(&base).unwrap();
    let address = "fd77::2/64".parse().unwrap();
    let route = Route::new("fd88::/64".parse().unwrap());
    system::add_address(tun.index(), address, None).unwrap();
    route::add(tun.index(), &route, None).unwrap();
    let small = base.clone().with_mtu(1000);
    let e = tun.apply(&small).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert_eq!(tun.config(), base);
    assert!(
        system::addresses()
            .unwrap()
            .iter()
            .any(|a| a.index == tun.index() && a.address == address)
    );
    system::remove_address(tun.index(), address, None).unwrap();
    let e = tun.apply(&small).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(
        route::list()
            .unwrap()
            .iter()
            .any(|r| r.index == tun.index() && r.route.destination() == route.destination())
    );
    // A new IPv4-only interface may start below 1280.
    drop(tun);
    Tun::create(&small).unwrap();
}

#[test]
#[ignore = "changes the machine: run it in a container"]
fn a_killed_runs_tag_leaves_a_live_sets_resolver_file() {
    if !in_container() || std::env::var_os("NETHERTUN_RESOLVED").is_some() {
        return;
    }
    let old = Tag::new(250).unwrap();
    let next = Some(Tag::new(251).unwrap());
    let index = || index_of("nt-lease2");
    if std::env::var_os(KILLED_RUN).is_some() {
        let r = Resolvers::new(["10.97.1.53".parse().unwrap()]);
        nethertun::resolver::set(index(), &r, Some(old)).unwrap();
        std::process::exit(0);
    }
    let file = || std::fs::read_to_string("/etc/resolv.conf").unwrap();
    let before = file();
    ip(&["link", "add", "nt-lease2", "type", "dummy"]);
    killed_run("a_killed_runs_tag_leaves_a_live_sets_resolver_file");
    let r = Resolvers::new(["10.97.2.53".parse().unwrap()]);
    nethertun::resolver::set(index(), &r, next).unwrap();
    // An older version kept a tag line without the process's identity.
    std::fs::write(
        records().join("tag-250"),
        format!("resolvers {} nt-lease2\n", index()),
    )
    .unwrap();
    drop(Tun::create(&Config::new("nt-lease3").with_tag(old)).unwrap());
    let during = file();
    nethertun::resolver::remove(index(), next).unwrap();
    ip(&["link", "del", "nt-lease2"]);
    assert!(during.contains("10.97.2.53"), "{during}");
    assert_eq!(file(), before);
}

#[test]
#[ignore = "changes an interface in the systemd container"]
fn resolvers_taken_back_on_a_link_whose_route_is_gone() {
    if !in_container() || std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        return;
    }
    let path = Route::new("10.98.3.0/24".parse().unwrap());
    let config = Config::new("nt-keep4")
        .with_address("10.98.4.5/24".parse().unwrap())
        .with_route(path)
        .with_resolvers(Resolvers::new(["10.98.4.53".parse().unwrap()]));
    let tun = Tun::create(&config).unwrap();
    route::remove(tun.index(), &path, None).unwrap();
    resolvectl(&["dns", "nt-keep4", "10.98.4.9"]);
    let e = tun.apply(&config.without_resolvers()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    nethertun::resolver::remove(tun.index(), None).unwrap();
    let after = resolvectl(&["dns", "nt-keep4"]);
    assert!(after.contains("10.98.4.9"), "{after}");
}

#[test]
#[ignore = "changes an interface in the container"]
fn an_address_replaced_beside_the_description_stays() {
    if !in_container() {
        return;
    }
    let addr = "100.93.7.5/24".parse().unwrap();
    let bare = Config::new("nt-a9");
    let tun = Tun::create(&bare.clone().with_address(addr)).unwrap();
    ip(&["address", "del", "100.93.7.5/24", "dev", "nt-a9"]);
    let tag = Some(Tag::new(220).unwrap());
    system::add_address(tun.index(), addr, tag).unwrap();
    tun.apply(&bare).unwrap();
    let after = ip(&["address", "show", "dev", "nt-a9"]);
    system::remove_address(tun.index(), addr, tag).unwrap();
    assert!(after.contains("100.93.7.5/24"), "{after}");
    // The other way round, a separately added address left no claim
    // on one the description made in its place.
    system::add_address(tun.index(), addr, None).unwrap();
    ip(&["address", "del", "100.93.7.5/24", "dev", "nt-a9"]);
    tun.apply(&bare.clone().with_address(addr)).unwrap();
    system::remove_address(tun.index(), addr, None).unwrap();
    assert!(ip(&["address", "show", "dev", "nt-a9"]).contains("100.93.7.5/24"));
    tun.apply(&bare).unwrap();
    assert!(!ip(&["address", "show", "dev", "nt-a9"]).contains("100.93.7.5/24"));
    // Linux permits a fresh addition after external deletion. A late
    // removal under the old tag leaves the untagged address alone.
    system::add_address(tun.index(), addr, tag).unwrap();
    ip(&["address", "del", "100.93.7.5/24", "dev", "nt-a9"]);
    system::add_address(tun.index(), addr, None).unwrap();
    system::remove_address(tun.index(), addr, tag).unwrap();
    assert!(ip(&["address", "show", "dev", "nt-a9"]).contains("100.93.7.5/24"));
    system::remove_address(tun.index(), addr, None).unwrap();
}

#[test]
#[ignore = "changes routes in the container"]
fn adding_the_same_route_with_other_settings_cannot_leave_two_copies() {
    if !in_container() {
        return;
    }
    for dst in ["100.93.8.0/24", "fd12:abcd::/64"] {
        let tun = Tun::create(&Config::new("nt-r9").with_address("fd12:1::1/64".parse().unwrap()))
            .unwrap();
        let route = Route::new(dst.parse().unwrap());
        let a = Some(Tag::new(221).unwrap());
        let b = Some(Tag::new(222).unwrap());
        let index = tun.index();
        route::add(index, &route, a).unwrap();
        route::add(index, &route, a).unwrap();
        for (next, tag) in [(route, b), (route.with_mtu(1300), a)] {
            let e = route::add(index, &next, tag).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
            let e = tun
                .apply(&tun.config().with_tag(tag.unwrap()).with_route(next))
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        }
        let count = || {
            route::list()
                .unwrap()
                .iter()
                .filter(|r| r.index == index && r.route.destination() == route.destination())
                .count()
        };
        assert_eq!(count(), 1);
        route::remove(index, &route, a).unwrap();
        assert_eq!(count(), 0);
    }
}

#[test]
#[ignore = "changes interfaces in the container"]
fn a_failed_change_does_not_restore_routes_the_caller_removed() {
    if !in_container() {
        return;
    }
    let a = Route::new("10.97.1.0/24".parse().unwrap());
    let b = Route::new("10.97.2.0/24".parse().unwrap());
    let config = Config::new("nt-undo9")
        .with_tag(Tag::new(208).unwrap())
        .with_route(a)
        .with_route(b);
    let tun = Tun::create(&config).unwrap();
    for r in [a, b] {
        route::remove(tun.index(), &r, config.tag()).unwrap();
    }
    add_unasked("nt-undo9", "208");
    let e = tun.apply(&config.clone().without_route(a)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Mismatch, "{e}");
    let routes = route::list().unwrap();
    assert!(
        !routes.iter().any(|r| r.index == tun.index()
            && [a.destination(), b.destination()].contains(&r.route.destination())),
        "{routes:?}"
    );
    // What the program let go of, another interface may take.
    let other = Tun::create(&Config::new("nt-undo10")).unwrap();
    route::add(other.index(), &b, None).unwrap();
    drop(other);
    // A change that succeeds gives the interface what it describes.
    ip(&["route", "del", "10.99.0.0/16", "dev", "nt-undo9"]);
    tun.apply(&config).unwrap();
    let routes = route::list().unwrap();
    for r in [a, b] {
        assert!(
            routes
                .iter()
                .any(|h| h.index == tun.index() && h.route.destination() == r.destination()),
            "{routes:?}"
        );
    }
}

/// Adds a route through interface `name` with the tag `tag` that no
/// description asked for, so that the next change is found to differ once
/// all its steps are taken, and is undone.
fn add_unasked(name: &str, tag: &str) {
    ip(&["route", "add", "10.99.0.0/16", "dev", name, "proto", tag]);
}

#[test]
#[ignore = "changes routes in the container"]
fn a_description_can_change_a_routes_mtu_and_tag_together() {
    if !in_container() {
        return;
    }
    let path = Route::new("10.97.9.0/24".parse().unwrap());
    let config = Config::new("nt-mtu9");
    let tun = Tun::create(
        &config
            .clone()
            .with_tag(Tag::new(223).unwrap())
            .with_route(path.with_mtu(1400)),
    )
    .unwrap();
    tun.apply(
        &config
            .with_tag(Tag::new(224).unwrap())
            .with_route(path.with_mtu(1300)),
    )
    .unwrap();
}

#[test]
#[ignore = "changes routes in the container"]
fn a_reserve_route_does_not_stand_in_for_a_missing_plain_route() {
    if !in_container() {
        return;
    }
    let plain = Route::new("10.77.0.0/16".parse().unwrap());
    let reserve = plain.with_gateway("10.86.0.1".parse().unwrap()).reserve();
    for (first, last) in [(plain, reserve), (reserve, plain)] {
        let config = Config::new("nt-two9")
            .with_address("10.86.0.5/24".parse().unwrap())
            .with_route(first)
            .with_route(last);
        let tun = Tun::create(&config).unwrap();
        route::remove(tun.index(), &plain, None).unwrap();
        let there = || {
            let routes = ip(&["route", "show", "table", "all", "dev", "nt-two9"]);
            routes
                .lines()
                .any(|l| l.contains("10.77.0.0/16") && !l.contains("via"))
        };
        assert!(!there());
        // The change sees it missing, and gives it again.
        tun.apply(&config).unwrap();
        assert!(there());
    }
}

#[test]
#[ignore = "changes routes in the container"]
fn a_gateway_may_follow_the_route_through_it() {
    if !in_container() {
        return;
    }
    let direct = Route::new("10.77.0.1/32".parse().unwrap()).with_table(333);
    let far = Route::new("192.0.2.0/24".parse().unwrap())
        .with_gateway("10.77.0.1".parse().unwrap())
        .with_table(333);
    for (first, last) in [(direct, far), (far, direct)] {
        let config = Config::new("nt-gw9")
            .with_address("10.77.0.2/32".parse().unwrap())
            .with_route(first)
            .with_route(last);
        let _tun = Tun::create(&config).unwrap();
    }
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_failed_change_leaves_addresses_and_routes_removed_outside_the_crate_absent() {
    if !in_container() {
        return;
    }
    let a = Route::new("10.97.1.0/24".parse().unwrap()).with_table(333);
    let b = Route::new("10.97.2.0/24".parse().unwrap());
    let addr = "10.97.3.5/24".parse().unwrap();
    let config = Config::new("nt-undo8")
        .with_tag(Tag::new(209).unwrap())
        .with_address(addr)
        .with_route(a)
        .with_route(b);
    let tun = Tun::create(&config).unwrap();
    ip(&[
        "route",
        "del",
        "10.97.1.0/24",
        "dev",
        "nt-undo8",
        "table",
        "333",
    ]);
    ip(&["address", "del", "10.97.3.5/24", "dev", "nt-undo8"]);
    route::remove(tun.index(), &b, config.tag()).unwrap();
    add_unasked("nt-undo8", "209");
    let e = tun
        .apply(&config.without_route(a).without_address(addr))
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Mismatch, "{e}");
    let routes = ip(&["route", "show", "dev", "nt-undo8", "table", "all"]);
    let addresses = ip(&["address", "show", "dev", "nt-undo8"]);
    assert!(
        !routes.contains("10.97.1.0/24") && !addresses.contains("10.97.3.5/24"),
        "{routes} {addresses}"
    );
}

/// A network namespace of a test, which goes when it drops.
struct Namespace(&'static str);

impl Namespace {
    fn new(name: &'static str) -> Namespace {
        ip(&["netns", "add", name]);
        Namespace(name)
    }

    /// Runs `program` with `args` in the namespace, and returns whether it
    /// succeeded. The files it sees are the machine's.
    fn run(&self, program: &str, args: &[&str]) -> bool {
        Command::new("ip")
            .args(["netns", "exec", self.0, program])
            .args(args)
            .env(KILLED_RUN, self.0)
            .status()
            .unwrap()
            .success()
    }

    /// Runs `test` again in the namespace, as [`killed_run`] does here.
    fn killed_run(&self, test: &str) {
        let exe = std::env::current_exe().unwrap();
        let args = ["--exact", test, "--include-ignored", "--nocapture"];
        assert!(
            self.run(exe.to_str().unwrap(), &args),
            "the run of {test} in {} failed",
            self.0
        );
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["netns", "del", self.0]).status();
    }
}

/// Returns whether the test may make network namespaces, as in the
/// container that runs systemd, and says so where it may not.
fn makes_namespaces() -> bool {
    if !in_container() {
        return false;
    }
    if std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        eprintln!("skipped: makes network namespaces, in the second container alone");
        return false;
    }
    true
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn resolvers_set_in_another_network_namespace_leave_the_machines() {
    use nethertun::{Capability, resolver, supported};
    const TEST: &str = "resolvers_set_in_another_network_namespace_leave_the_machines";
    const INDEX: &str = "4321";
    if !makes_namespaces() {
        return;
    }
    let index: u32 = INDEX.parse().unwrap();
    if std::env::var_os(KILLED_RUN).is_some_and(|run| run == "given") {
        // The folder of the machine's systemd-resolved is not its links'.
        let r = Resolvers::new(["10.97.66.53".parse().unwrap()]).with_domain("corp.example");
        let e = resolver::set(index, &r, None).unwrap_err();
        assert!(!supported(Capability::SetDomainResolvers));
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        return;
    }
    if std::env::var_os(KILLED_RUN).is_some() {
        // In the other namespace the machine's resolvers are not this
        // program's to set, for every name or for some, and are not listed
        // as those of its links.
        let r = Resolvers::new(["10.97.66.53".parse().unwrap()]);
        let e = resolver::set(index, &r, None).unwrap_err();
        assert!(!supported(Capability::SetResolvers));
        assert!(!supported(Capability::SetDomainResolvers));
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        let e = Tun::create(&Config::new("nt-other1").with_resolvers(r)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        // A run with a tag cleans what is its own alone.
        drop(Tun::create(&Config::new("nt-other2").with_tag(Tag::new(252).unwrap())).unwrap());
        assert!(resolver::list().unwrap().iter().all(|l| l.index == 0));
        return;
    }
    // A link of the machine's, with a server of its own, and one with the
    // same index in the other namespace.
    let other = Namespace::new("nt-other");
    let args = ["link", "add", "nt-same0", "index", INDEX, "type", "dummy"];
    ip(&args);
    assert!(other.run("ip", &args));
    resolvectl(&["dns", "nt-same0", "10.97.7.53"]);
    let holds = || {
        ["dns", "domain", "default-route"]
            .map(|what| resolvectl(&[what, "nt-same0"]))
            .join("")
            + &std::fs::read_to_string("/etc/resolv.conf").unwrap()
    };
    let before = holds();
    let exe = std::env::current_exe().unwrap();
    let args = ["--exact", TEST, "--include-ignored", "--nocapture"];
    let apart = other.run(exe.to_str().unwrap(), &args);
    // So for a container's first process, given the machine's `/run`.
    let inner = ["--net", "--pid", "--fork", "--mount-proc"];
    let contained = Command::new("unshare")
        .args(inner)
        .args([
            "sh",
            "-c",
            "ip link add nt-same0 index 4321 type dummy && \"$@\"",
            "sh",
        ])
        .arg(&exe)
        .args(args)
        .env(KILLED_RUN, "contained")
        .status()
        .unwrap();
    // And for one given the folder of the machine's systemd-resolved
    // alone, with the way to ask it, and nothing of the system's manager.
    let given = Command::new("unshare")
        .args(inner)
        .args([
            "--mount",
            "sh",
            "-ec",
            "ip link add nt-same0 index 4321 type dummy
            mkdir -p /run/nt-resolve
            mount --bind /run/systemd/resolve /run/nt-resolve
            mount -t tmpfs none /run/systemd
            mkdir /run/systemd/resolve
            mount --bind /run/nt-resolve /run/systemd/resolve
            exec \"$@\"",
            "sh",
        ])
        .arg(exe)
        .args(args)
        .env(KILLED_RUN, "given")
        .status()
        .unwrap();
    std::fs::remove_dir("/run/nt-resolve").unwrap();
    let after = holds();
    ip(&["link", "del", "nt-same0"]);
    assert_eq!(after, before);
    assert!(apart && contained.success() && given.success());
    assert!(before.contains("10.97.7.53"), "{before}");
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn resolvers_are_supported_for_a_service_that_may_not_read_the_first_process() {
    use nethertun::{Capability, supported};
    const TEST: &str = "resolvers_are_supported_for_a_service_that_may_not_read_the_first_process";
    if !makes_namespaces() {
        return;
    }
    if let Some(run) = std::env::var_os(KILLED_RUN) {
        let first = std::fs::read_link("/proc/1/ns/net").unwrap_or_default();
        assert!(!first.to_string_lossy().contains("net:["), "{first:?}");
        let here = run == "here";
        assert_eq!(supported(Capability::SetDomainResolvers), here);
        assert_eq!(supported(Capability::SetResolvers), here);
        return;
    }
    // An account of a service's own, with `CAP_NET_ADMIN` alone, in the
    // machine's namespace and in another. Its copy of the test is where
    // such an account may run it.
    let exe = "/usr/local/bin/nt-service-test";
    std::fs::copy(std::env::current_exe().unwrap(), exe).unwrap();
    let service = [
        "setpriv",
        "--reuid=1234",
        "--regid=1234",
        "--clear-groups",
        "--inh-caps=+net_admin",
        "--ambient-caps=+net_admin",
        exe,
        "--exact",
        TEST,
        "--include-ignored",
        "--nocapture",
    ];
    let here = Command::new(service[0])
        .args(&service[1..])
        .env(KILLED_RUN, "here")
        .status()
        .unwrap();
    let other = Namespace::new("nt-service");
    let there = other.run(service[0], &service[1..]);
    std::fs::remove_file(exe).unwrap();
    assert!(here.success());
    assert!(there);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_tag_cleans_nothing_of_another_network_namespace() {
    const TEST: &str = "a_tag_cleans_nothing_of_another_network_namespace";
    const FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
    if !makes_namespaces() {
        return;
    }
    let tag = Tag::new(251).unwrap();
    if let Some(name) = std::env::var_os(KILLED_RUN) {
        let forwards = || setting(FORWARD) == "1";
        if name == "nt-first" {
            if forwards() {
                // The next run here puts back what the first turned on.
                drop(Tun::create(&Config::new("nt-ns0").with_tag(tag)).unwrap());
                assert!(!forwards());
            } else {
                system::set_forwarding(Forwarding::new(true, false), Some(tag)).unwrap();
                assert!(forwards());
            }
        } else {
            // An administrator turned it on here, and it stays.
            std::fs::write(FORWARD, "1").unwrap();
            drop(Tun::create(&Config::new("nt-ns0").with_tag(tag)).unwrap());
            assert!(forwards());
        }
        std::process::exit(0);
    }
    let first = Namespace::new("nt-first");
    let second = Namespace::new("nt-second");
    // Some systems give a new namespace what the first one holds.
    assert!(first.run("sh", &["-c", &format!("echo 0 > {FORWARD}")]));
    first.killed_run(TEST);
    second.killed_run(TEST);
    first.killed_run(TEST);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_renamed_interfaces_settings_are_its_own() {
    if !in_container() {
        return;
    }
    let of = |name: &str, what: &str| format!("/proc/sys/net/ipv4/conf/{name}/{what}");
    let config = Config::new("nt-ren0");
    let tun = Tun::create(&config).unwrap();
    // An administrator renames it, and gives another its name.
    ip(&["link", "set", "nt-ren0", "down"]);
    ip(&["link", "set", "nt-ren0", "name", "nt-ren1"]);
    ip(&["link", "add", "nt-ren0", "type", "dummy"]);
    std::fs::write(of("nt-ren0", "forwarding"), "0").unwrap();
    std::fs::write(of("nt-ren1", "forwarding"), "0").unwrap();
    let applied = tun.apply(&config.with_forwarding(Forwarding::new(true, false)));
    let read = tun.forwarding();
    let (theirs, ours) = (
        setting(&of("nt-ren0", "forwarding")),
        setting(&of("nt-ren1", "forwarding")),
    );
    ip(&["link", "del", "nt-ren0"]);
    applied.unwrap();
    assert!(read.unwrap().ipv4);
    assert_eq!((theirs.as_str(), ours.as_str()), ("0", "1"));
}

/// Moves the calling thread into the network namespace `file` names, as a
/// file of `/run/netns` or `/proc/thread-self/ns/net`.
fn enter(file: &std::fs::File) {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn setns(fd: std::ffi::c_int, kind: std::ffi::c_int) -> std::ffi::c_int;
    }
    const CLONE_NEWNET: std::ffi::c_int = 0x4000_0000;
    // SAFETY: `setns` takes two integers and touches no memory of ours; the
    // descriptor is open while `file` lives.
    let r = unsafe { setns(file.as_raw_fd(), CLONE_NEWNET) };
    assert_eq!(r, 0, "setns: {}", std::io::Error::last_os_error());
}

/// Runs `f` on a thread in the network namespace `name` of `ip netns`, and
/// returns what it gives.
fn in_namespace<T: Send>(name: &str, f: impl FnOnce() -> T + Send) -> T {
    let file = std::fs::File::open(format!("/run/netns/{name}")).unwrap();
    std::thread::scope(|s| {
        s.spawn(|| {
            enter(&file);
            f()
        })
        .join()
        .unwrap()
    })
}

/// Runs `f` with systemd-resolved stopped, and starts it again.
fn while_stopped(f: impl FnOnce()) {
    let systemctl = |what: &str| {
        let done = Command::new("systemctl")
            .args([what, "systemd-resolved"])
            .status();
        assert!(done.unwrap().success(), "{what}");
    };
    systemctl("stop");
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    // systemd refuses to start a service again and again in a short time,
    // as several tests in a row do, until its count is reset.
    systemctl("reset-failed");
    systemctl("start");
    if let Err(p) = ran {
        std::panic::resume_unwind(p);
    }
}

/// Runs `f` with systemd-resolved stopped and its folder out of the way,
/// so that `/etc/resolv.conf` holds the resolvers, and starts it again.
fn without_resolved(f: impl FnOnce()) {
    const RUNS: &str = "/run/systemd/resolve";
    const ASIDE: &str = "/run/systemd/resolve-aside";
    while_stopped(|| {
        std::fs::rename(RUNS, ASIDE).unwrap();
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        std::fs::rename(ASIDE, RUNS).unwrap();
        if let Err(p) = ran {
            std::panic::resume_unwind(p);
        }
    });
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_change_from_another_network_namespace_than_the_interfaces_is_refused() {
    const TEST: &str = "a_change_from_another_network_namespace_than_the_interfaces_is_refused";
    if !makes_namespaces() {
        return;
    }
    if std::env::var_os(KILLED_RUN).is_none() {
        let _far = Namespace::new("nt-far");
        killed_run(TEST);
        return;
    }
    // Made on a thread in another namespace, and changed from the
    // machine's, where another link has its index and its name.
    let config = Config::new("nt-far0")
        .with_address("10.97.73.5/24".parse().unwrap())
        .with_route(Route::new("10.97.74.0/24".parse().unwrap()).preferred());
    let rules = || rule::list().unwrap();
    let (tun, plain) = in_namespace("nt-far", || {
        let plain = rules();
        let tun = Tun::create(&config).unwrap();
        assert!(rules().len() > plain.len());
        (tun, plain)
    });
    let index = tun.index().to_string();
    ip(&["link", "add", "nt-far0", "index", &index, "type", "dummy"]);
    let forwarding = "/proc/sys/net/ipv4/conf/nt-far0/forwarding";
    std::fs::write(forwarding, "0").unwrap();
    resolvectl(&["dns", "nt-far0", "10.97.7.53"]);
    let holds = || {
        ["dns", "domain", "default-route"]
            .map(|what| resolvectl(&[what, "nt-far0"]))
            .join("")
            + &setting(forwarding)
            + &ip(&["route", "show", "table", "all", "dev", "nt-far0"])
            + &ip(&["rule", "show"])
    };
    let before = holds();
    let resolvers = Resolvers::new(["10.97.66.53".parse().unwrap()]);
    let route = Route::new("10.97.70.0/24".parse().unwrap()).with_table(1002);
    let tag = Some(Tag::new(230).unwrap());
    let refused = [
        tun.apply(&config.clone().with_resolvers(resolvers.clone())),
        tun.apply(&config.clone().with_forwarding(Forwarding::new(true, false))),
        tun.forwarding().map(drop),
        tun.protect(&UdpSocket::bind("127.0.0.1:0").unwrap()),
        route::add(tun.index(), &route, None),
        rule::add(&Rule::new(1000, 100), tag),
        nethertun::resolver::set(tun.index(), &resolvers, None),
        system::set_forwarding(Forwarding::new(true, false), tag),
    ];
    let after = holds();
    // Dropped here, the interface goes, and the other stays.
    drop(tun);
    let (left, ruled) = in_namespace("nt-far", || (system::interfaces().unwrap(), rules()));
    let stays = index_of("nt-far0").to_string() == index;
    ip(&["link", "del", "nt-far0"]);
    assert_eq!(after, before);
    for r in refused {
        let e = r.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    }
    assert!(left.iter().all(|i| i.name != "nt-far0"), "{left:?}");
    assert!(stays);
    assert_eq!(ruled, plain);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn resolvers_are_not_said_to_be_taken_back_from_another_network_namespace() {
    const TEST: &str = "resolvers_are_not_said_to_be_taken_back_from_another_network_namespace";
    if !makes_namespaces() {
        return;
    }
    if let Some(run) = std::env::var_os(KILLED_RUN) {
        let config = Config::new("nt-back1").with_address("10.97.71.5/24".parse().unwrap());
        let with = config
            .clone()
            .with_resolvers(Resolvers::new(["10.97.66.53".parse().unwrap()]));
        let tun = Tun::create(&with).unwrap();
        let held = || {
            if run == "file" {
                std::fs::read_to_string("/etc/resolv.conf").unwrap()
            } else {
                resolvectl(&["dns"])
            }
        };
        assert!(held().contains("10.97.66.53"));
        let e = in_namespace("nt-far", || tun.apply(&config)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        assert!(held().contains("10.97.66.53"));
        // The crate still holds them, and takes them back from here.
        tun.apply(&config).unwrap();
        assert!(!held().contains("10.97.66.53"), "{}", held());
        // Dropped in the other namespace, the interface takes its
        // resolvers with it, and leaves no claim.
        tun.apply(&with).unwrap();
        in_namespace("nt-far", || drop(tun));
        assert!(!held().contains("10.97.66.53"), "{}", held());
        let claims = records_there().join("resolved.links");
        let left = std::fs::read_to_string(claims).unwrap_or_default();
        assert!(!left.contains("nt-back1"), "{left}");
        return;
    }
    let _far = Namespace::new("nt-far");
    let again = |how: &str| {
        let done = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--include-ignored", "--nocapture"])
            .env(KILLED_RUN, how)
            .status();
        done.unwrap().success()
    };
    let resolved = again("resolved");
    let before = std::fs::read_to_string("/etc/resolv.conf").unwrap();
    let mut file = false;
    without_resolved(|| file = again("file"));
    let after = std::fs::read_to_string("/etc/resolv.conf").unwrap();
    std::fs::write("/etc/resolv.conf", &before).unwrap();
    assert!(resolved, "through systemd-resolved");
    assert!(file, "through the file");
    assert_eq!(after, before);
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn resolvers_a_restarted_container_left_are_put_back() {
    const TEST: &str = "resolvers_a_restarted_container_left_are_put_back";
    let tag = Tag::new(231).unwrap();
    if !makes_namespaces() {
        return;
    }
    if let Some(run) = std::env::var_os(KILLED_RUN) {
        let r = Resolvers::new(["10.97.66.53".parse().unwrap()]);
        if run == "next" {
            drop(Tun::create(&Config::new("nt-cont1").with_tag(tag)).unwrap());
        } else {
            // On a link that stays, with the tag, and without one on a
            // link that goes, where a set may be for some domains alone.
            nethertun::resolver::set(index_of("nt-cont0"), &r, Some(tag)).unwrap();
            if run == "first" {
                let other = r.with_domain("corp.example");
                nethertun::resolver::set(index_of("nt-cont2"), &other, None).unwrap();
            }
        }
        std::process::exit(0);
    }
    // Each run is the first process of a process namespace of its own, in
    // the machine's network namespace, as a container that shares it.
    let contained_in = |namespace: &str, run: &str| {
        let done = Command::new("unshare")
            .args([namespace, "--fork", "--mount-proc"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--include-ignored", "--nocapture"])
            .env(KILLED_RUN, run)
            .status();
        assert!(done.unwrap().success(), "{run}");
    };
    let contained = |run: &str| contained_in("--pid", run);
    let round = |held: &dyn Fn() -> String, first: &str, record: &str| {
        for name in ["nt-cont0", "nt-cont2"] {
            ip(&["link", "add", name, "type", "dummy"]);
            ip(&["link", "set", name, "up"]);
        }
        let before = held();
        contained(first);
        let set = held();
        ip(&["link", "del", "nt-cont2"]);
        contained("next");
        let after = held();
        ip(&["link", "del", "nt-cont0"]);
        let left = std::fs::read_to_string(records().join(record)).unwrap_or_default();
        (before, set, after, left)
    };
    let resolved = round(
        &|| resolvectl(&["dns", "nt-cont0"]) + &resolvectl(&["domain", "nt-cont0"]),
        "first",
        "resolved.links",
    );
    // A link given the index of one that went, and that holds what the run
    // set on that one, is another's. The first run's process namespace is
    // kept, as the kernel would give the next run its number, which tells
    // that the first has ended.
    std::fs::write("/run/nt-pids", "").unwrap();
    ip(&["link", "add", "nt-cont0", "type", "dummy"]);
    let index = index_of("nt-cont0").to_string();
    contained_in("--pid=/run/nt-pids", "alone");
    ip(&["link", "del", "nt-cont0"]);
    ip(&["link", "add", "nt-cont3", "index", &index, "type", "dummy"]);
    // systemd-resolved drops what it is told of the new link until it has
    // heard that the old one went.
    let mut set = false;
    for _ in 0..50 {
        resolvectl(&["dns", "nt-cont3", "10.97.66.53"]);
        std::thread::sleep(Duration::from_millis(100));
        set = resolvectl(&["dns", "nt-cont3"]).contains("10.97.66.53");
        if set {
            break;
        }
        eprintln!("nt-cont3: not held yet");
    }
    assert!(set);
    contained("next");
    let others = resolvectl(&["dns", "nt-cont3"]);
    ip(&["link", "del", "nt-cont3"]);
    let unmounted = Command::new("umount").arg("/run/nt-pids").status();
    std::fs::remove_file("/run/nt-pids").unwrap();
    assert!(unmounted.unwrap().success());
    assert!(others.contains("10.97.66.53"), "{others}");
    let mut file = resolved.clone();
    let read = || std::fs::read_to_string("/etc/resolv.conf").unwrap();
    let original = read();
    without_resolved(|| file = round(&read, "file", "resolv.links"));
    std::fs::write("/etc/resolv.conf", original).unwrap();
    for (before, set, after, left) in [resolved, file] {
        assert!(set.contains("10.97.66.53"), "{set}");
        assert_eq!(after, before);
        assert_eq!(left, "");
    }
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_tag_used_in_another_network_namespace_than_its_first_is_refused() {
    const TEST: &str = "a_tag_used_in_another_network_namespace_than_its_first_is_refused";
    if !makes_namespaces() {
        return;
    }
    let tag = Some(Tag::new(232).unwrap());
    let rule = Rule::new(1000, 100);
    if std::env::var_os(KILLED_RUN).is_none() {
        let _far = Namespace::new("nt-far");
        killed_run(TEST);
        return;
    }
    rule::add(&rule, tag).unwrap();
    let there = in_namespace("nt-far", || rule::add(&rule, tag));
    rule::remove(&rule, tag).unwrap();
    let e = there.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(
        std::error::Error::source(&e).is_some_and(|s| s.to_string().contains("network namespace"))
    );
}

#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_service_that_may_open_netlink_sockets_alone_changes_routes() {
    const TEST: &str = "a_service_that_may_open_netlink_sockets_alone_changes_routes";
    if !makes_namespaces() {
        return;
    }
    if std::env::var_os(KILLED_RUN).is_some() {
        assert!(std::os::unix::net::UnixDatagram::unbound().is_err());
        let tun = Tun::create(&Config::new("nt-unit0").with_tag(Tag::new(233).unwrap())).unwrap();
        let route = Route::new("10.97.72.0/24".parse().unwrap()).with_table(1003);
        route::add(tun.index(), &route, None).unwrap();
        route::remove(tun.index(), &route, None).unwrap();
        return;
    }
    let done = Command::new("systemd-run")
        .args(["--wait", "--pipe", "--quiet"])
        .args(["-p", "RestrictAddressFamilies=AF_NETLINK"])
        .args(["-E", "NETHERTUN_CONTAINER=1", "-E", "NETHERTUN_RESOLVED=1"])
        .args(["-E", &format!("{KILLED_RUN}=1")])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--include-ignored", "--nocapture"])
        .status();
    assert!(done.unwrap().success());
}

/// A native TAP interface answers ARP for its own address and for no other
/// of the machine's, and asks from its own.
#[test]
#[ignore = "changes the machine"]
fn a_native_tap_tells_of_its_own_addresses_alone() {
    if !in_container() {
        return;
    }
    let config = |name: &str, address: &str| {
        Config::new(name)
            .with_tap_mode(TapMode::Native)
            .with_address(address.parse().unwrap())
    };
    let _other = Tap::create(&config("nt-arp1", "10.77.1.5/24")).unwrap();
    let tap = Tap::create(&config("nt-arp0", "10.77.0.5/24")).unwrap();
    let setting =
        |s: &str| std::fs::read_to_string(format!("/proc/sys/net/ipv4/conf/nt-arp0/{s}")).unwrap();
    assert_eq!(setting("arp_ignore").trim(), "1");
    assert_eq!(setting("arp_announce").trim(), "2");
    let asked = |target: [u8; 4]| {
        let peer = [2, 0, 0, 0, 0, 9];
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&peer);
        f.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        f.extend_from_slice(&peer);
        f.extend_from_slice(&[10, 77, 0, 9]);
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&target);
        tap.write(&f).unwrap();
        let mut buf = [0; 2000];
        let end = Instant::now() + Duration::from_secs(1);
        while Instant::now() < end {
            if tap.readable(Duration::from_millis(100)).unwrap() {
                let n = tap.read(&mut buf).unwrap();
                if n >= 42 && buf[12..14] == [8, 6] && buf[20..22] == [0, 2] {
                    assert_eq!(buf[28..32], target);
                    return true;
                }
            }
        }
        false
    };
    assert!(
        asked([10, 77, 0, 5]),
        "it did not answer for its own address"
    );
    assert!(
        !asked([10, 77, 1, 5]),
        "it answered for another interface's"
    );
}

/// Gives up every capability of this thread, as a program does that needs
/// none once its interface is made.
fn give_up_capabilities() {
    unsafe extern "C" {
        fn capset(header: *const u32, data: *const u32) -> i32;
    }
    /// `_LINUX_CAPABILITY_VERSION_3`.
    const VERSION: u32 = 0x2008_0522;
    let (header, none) = ([VERSION, 0], [0u32; 6]);
    // SAFETY: reads a header of two words, for this thread, and the two
    // sets of three words that version 3 has, both live for the call.
    assert_eq!(unsafe { capset(header.as_ptr(), none.as_ptr()) }, 0);
}

/// A process that may no longer remove its interface still closes it, once
/// nobody else holds the device.
#[test]
#[ignore = "changes the machine"]
fn an_interface_closes_after_the_process_gave_up_its_rights() {
    use std::os::fd::AsFd;
    if !in_container() {
        return;
    }
    let there = |tun: &Tun| {
        let index = tun.index();
        system::interfaces()
            .unwrap()
            .iter()
            .any(|i| i.index == index)
    };
    let config = |n: u8| {
        Config::new(&format!("nt-cl{n}")).with_address(format!("10.78.{n}.5/24").parse().unwrap())
    };
    let (alone, held) = (
        Tun::create(&config(1)).unwrap(),
        Tun::create(&config(2)).unwrap(),
    );
    std::thread::spawn(move || {
        give_up_capabilities();
        assert_eq!(
            Tun::create(&config(3)).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        alone.close().unwrap();
        assert!(!there(&alone));
        // Another holder of the device keeps the interface.
        let other = held.device().as_fd().try_clone_to_owned().unwrap();
        assert_eq!(held.close().unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(there(&held));
        assert_eq!(
            held.read(&mut [0; 100]).unwrap_err().kind(),
            ErrorKind::Stopped
        );
        drop(other);
        held.close().unwrap();
        assert!(!there(&held));
    })
    .join()
    .unwrap();
}

/// What closing could not put back is reported, and the next call puts it
/// back, though the interface has gone.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_close_that_leaves_the_resolvers_says_so_and_goes_on() {
    use std::os::unix::fs::PermissionsExt;
    const FILE: &str = "/etc/resolv.conf";
    if !in_container() || std::env::var_os("NETHERTUN_RESOLVED").is_some() {
        return;
    }
    let read = || std::fs::read_to_string(FILE).unwrap();
    let before = read();
    let mode = std::fs::metadata(FILE).unwrap().permissions();
    let tun = Tun::create(
        &Config::new("nt-cl5")
            .with_address("10.78.5.5/24".parse().unwrap())
            .with_resolvers(Resolvers::new(["10.78.5.1".parse().unwrap()])),
    )
    .unwrap();
    assert_ne!(read(), before);
    std::fs::set_permissions(FILE, std::fs::Permissions::from_mode(0o444)).unwrap();
    let refused = std::thread::scope(|s| {
        s.spawn(|| {
            give_up_capabilities();
            tun.close()
        })
        .join()
        .unwrap()
    });
    std::fs::set_permissions(FILE, mode).unwrap();
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::PermissionDenied);
    assert_eq!(
        tun.read(&mut [0; 100]).unwrap_err().kind(),
        ErrorKind::Stopped
    );
    assert_ne!(read(), before);
    tun.close().unwrap();
    assert_eq!(read(), before);
}

/// Closing from a thread in another network namespace waits for the
/// interface in its own.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn closing_in_another_namespace_looks_in_the_interfaces_own() {
    unsafe extern "C" {
        fn unshare(flags: i32) -> i32;
    }
    /// `CLONE_NEWNET`.
    const NEW_NETWORK: i32 = 0x4000_0000;
    use std::os::fd::AsFd;
    if !in_container() {
        return;
    }
    let there = || {
        system::interfaces()
            .unwrap()
            .iter()
            .any(|i| i.name == "nt-cl6")
    };
    let tun = Tun::create(&Config::new("nt-cl6")).unwrap();
    let held = tun.device().as_fd().try_clone_to_owned().unwrap();
    let elsewhere = std::thread::scope(|s| {
        s.spawn(|| {
            // SAFETY: gives this thread a network namespace of its own, and
            // touches no memory.
            if unsafe { unshare(NEW_NETWORK) } != 0 {
                return None;
            }
            give_up_capabilities();
            Some(tun.close())
        })
        .join()
        .unwrap()
    });
    let Some(elsewhere) = elsewhere else {
        eprintln!("skipped: the container may make no network namespace");
        return;
    };
    // Without rights, while another holds the device, it stays.
    assert_eq!(elsewhere.unwrap_err().kind(), ErrorKind::TimedOut);
    assert!(there());
    drop(held);
    tun.close().unwrap();
    assert!(!there());
}

/// Closing takes the interface from another holder of its device, too.
#[test]
#[ignore = "changes the machine"]
fn a_closed_interface_goes_from_every_holder_of_its_device() {
    use std::io::Read;
    use std::os::fd::AsFd;
    if !in_container() {
        return;
    }
    let config = Config::new("nt-cl4").with_address("10.78.4.5/24".parse().unwrap());
    let tun = Tun::create(&config).unwrap();
    let mut other = std::fs::File::from(tun.device().as_fd().try_clone_to_owned().unwrap());
    tun.close().unwrap();
    assert!(
        system::interfaces()
            .unwrap()
            .iter()
            .all(|i| i.name != "nt-cl4")
    );
    assert!(other.read(&mut [0; 100]).is_err());
    Tun::create(&config).unwrap();
}

/// Takes away every routing rule but the kernel's own, as a network
/// manager does that starts and removes those it did not make.
fn flush_rules() {
    for v in ["-4", "-6"] {
        ip(&[v, "rule", "flush"]);
        ip(&[v, "rule", "add", "pref", "32766", "table", "main"]);
    }
    ip(&["-4", "rule", "add", "pref", "32767", "table", "default"]);
}

/// The rules that order the routes are part of what `apply` puts right.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_routing_rule_another_program_removed_comes_back() {
    if !in_container() {
        return;
    }
    let config = |name: &str, n: u8| {
        Config::new(name)
            .with_address(format!("10.70.{n}.5/24").parse().unwrap())
            .with_address(format!("fd00:70:{n}::5/64").parse().unwrap())
            .with_route(Route::new(format!("10.{}.0.0/16", 70 + n).parse().unwrap()))
    };
    let first = config("nt-rule0", 1)
        .with_route(Route::new("0.0.0.0/0".parse().unwrap()).preferred())
        .with_route(Route::new("::/0".parse().unwrap()).preferred())
        .with_route(Route::new("10.99.0.0/16".parse().unwrap()).with_scope())
        .with_route(Route::new("10.98.0.0/16".parse().unwrap()).reserve());
    // And a length no route of the first interface has.
    let second = config("nt-rule1", 2).with_route(Route::new("10.96.32.0/19".parse().unwrap()));
    let (a, b) = (Tun::create(&first).unwrap(), Tun::create(&second).unwrap());
    // One added beside the description, of a length of its own.
    let beside = Route::new("10.97.4.0/22".parse().unwrap());
    route::add(a.index(), &beside, None).unwrap();
    let rules = || (ip(&["-4", "rule", "show"]), ip(&["-6", "rule", "show"]));
    let through = |to: &str, name: &str| ip(&["route", "get", to]).contains(&format!("dev {name}"));
    let whole = || {
        for (to, name) in [
            ("10.71.0.9", "nt-rule0"),
            ("192.0.2.9", "nt-rule0"),
            ("2001:db8::9", "nt-rule0"),
            ("10.97.4.9", "nt-rule0"),
            ("10.72.0.9", "nt-rule1"),
            ("10.96.33.9", "nt-rule1"),
        ] {
            assert!(through(to, name), "{to} leaves elsewhere: {:?}", rules());
        }
    };
    let before = rules();
    whole();
    flush_rules();
    assert_ne!(rules(), before);
    // One interface's change brings back the rules of the whole process.
    a.apply(&first).unwrap();
    assert_eq!(rules(), before);
    whole();
    b.apply(&second).unwrap();
    assert_eq!(rules(), before);
    // The routes of one interface go too, while those of the other stay in
    // the tables the rules would bring into use.
    flush_rules();
    ip(&["link", "set", "nt-rule0", "down"]);
    ip(&["link", "set", "nt-rule0", "up"]);
    a.apply(&first).unwrap();
    b.apply(&second).unwrap();
    assert!(through("10.71.0.9", "nt-rule0") && through("10.72.0.9", "nt-rule1"));
    // They go with the last route that needs them.
    drop(a);
    drop(b);
    assert!(!rules().0.contains("from all lookup 1448"), "{:?}", rules());
}

/// A rule put back for a route of the crate's brings no route of another
/// program's into use, which lies in a table beside the route's.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_routing_rule_put_back_leaves_anothers_table_unused() {
    if !in_container() {
        return;
    }
    let config = Config::new("nt-rule2")
        .with_address("10.70.3.5/24".parse().unwrap())
        .with_route(Route::new("10.95.0.0/21".parse().unwrap()));
    let tun = Tun::create(&config).unwrap();
    flush_rules();
    // The table of preferred routes of 21 bits.
    let preferred = (0x5655_0000_u32 + 21).to_string();
    ip(&[
        "route",
        "add",
        "10.94.0.0/21",
        "dev",
        "nt-rule2",
        "proto",
        "static",
        "table",
        &preferred,
    ]);
    let applied = tun.apply(&config);
    let rules = ip(&["-4", "rule", "show"]);
    let through = ip(&["route", "get", "10.95.0.9"]);
    ip(&["route", "flush", "table", &preferred]);
    applied.unwrap();
    assert!(!rules.contains(&preferred), "{rules}");
    assert!(through.contains("nt-rule2"), "{through}");
}

/// The route to an address's network comes back though another table holds
/// one to it, which no packet takes.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_networks_route_comes_back_beside_one_in_another_table() {
    if !in_container() {
        return;
    }
    let config = Config::new("nt-conn0").with_address("10.70.4.5/24".parse().unwrap());
    let tun = Tun::create(&config).unwrap();
    let apart = Route::new("10.70.4.0/24".parse().unwrap()).with_table(333);
    route::add(tun.index(), &apart, None).unwrap();
    ip(&[
        "route",
        "del",
        "10.70.4.0/24",
        "dev",
        "nt-conn0",
        "table",
        "main",
    ]);
    tun.apply(&config).unwrap();
    let main = ip(&["route", "show", "dev", "nt-conn0", "table", "main"]);
    assert!(main.contains("10.70.4.0/24"), "{main}");
}

/// A change that puts a low MTU back takes no IPv6 with it.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_low_mtu_put_back_leaves_ipv6_in_place() {
    if !in_container() {
        return;
    }
    let small = Config::new("nt-ipv7")
        .with_address("100.87.11.2/24".parse().unwrap())
        .with_mtu(1000);
    let tun = Tun::create(&small).unwrap();
    ip(&["link", "set", "nt-ipv7", "mtu", "1500"]);
    ip(&["-6", "address", "add", "fd77:7::2/64", "dev", "nt-ipv7"]);
    let e = tun.apply(&small).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    let held = ip(&["-6", "address", "show", "dev", "nt-ipv7"]);
    assert!(held.contains("fd77:7::2/64"), "{held}");
}

/// An interface that went leaves the next one of its index alone.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_change_of_an_interface_that_went_leaves_the_next_alone() {
    if !in_container() {
        return;
    }
    let config = Config::new("nt-went0");
    let tun = Tun::create(&config).unwrap();
    let index = tun.index().to_string();
    ip(&["link", "del", "nt-went0"]);
    ip(&["link", "add", "nt-went1", "index", &index, "type", "dummy"]);
    let e = tun
        .apply(&config.with_address("10.70.5.5/24".parse().unwrap()))
        .unwrap_err();
    let held = ip(&["address", "show", "dev", "nt-went1"]);
    ip(&["link", "del", "nt-went1"]);
    assert_eq!(e.kind(), ErrorKind::Gone, "{e}");
    assert!(!held.contains("10.70.5.5"), "{held}");
}

/// A route the program added itself stays its own when the advertised one
/// beside it would take its preference.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_advertised_route_never_takes_the_programs_own_with_it() {
    use nethertun::{Preference, RouterAdvertisements};
    if !in_container() {
        return;
    }
    let config = Config::new("nt-adv9")
        .with_address("fd91::5/64".parse().unwrap())
        .with_router_advertisements(RouterAdvertisements::RoutesOnly { shortest: 48 });
    let tun = Tun::create(&config).unwrap();
    tun.write(&advertisement("2001:db8:91::", 48, 1800))
        .unwrap();
    let own = Route::new("2001:db8:91::/48".parse().unwrap())
        .with_gateway("fe80::1".parse().unwrap())
        .preferred();
    route::add(tun.index(), &own, None).unwrap();
    tun.apply(&config.with_advertised_preference(Preference::Preferred))
        .unwrap();
    tun.write(&advertisement("2001:db8:91::", 48, 0)).unwrap();
    let left: Vec<Route> = route::list()
        .unwrap()
        .into_iter()
        .filter(|r| r.index == tun.index() && r.route.destination() == own.destination())
        .map(|r| r.route)
        .collect();
    assert_eq!(left, [own]);
}

/// Returns the answer to an LLMNR query for this machine's own name that a
/// neighbour sends into `tap`, or `None` where none comes within `wait`.
fn llmnr_answer(tap: &Tap, wait: Duration) -> Option<Vec<u8>> {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    let host = host.trim().split('.').next().unwrap().to_string();
    let mut dns = vec![0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    dns.push(u8::try_from(host.len()).unwrap());
    dns.extend(host.as_bytes());
    dns.extend([0, 0, 1, 0, 1]);
    let (from, to) = ([10, 73, 0, 9], [224, 0, 0, 252]);
    let mac = [2, 0, 0, 0, 0, 9];
    let udp_len = u16::try_from(8 + dns.len()).unwrap();
    let mut ip = vec![0x45, 0];
    ip.extend((20 + udp_len).to_be_bytes());
    ip.extend([0, 0, 0, 0, 1, 17, 0, 0]);
    ip.extend(from);
    ip.extend(to);
    let sum: u32 = ip
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
        .sum();
    let sum = !u16::try_from((sum & 0xffff) + (sum >> 16)).unwrap();
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut frame = vec![0x01, 0x00, 0x5e, 0, 0, 252];
    frame.extend(mac);
    frame.extend([8, 0]);
    frame.extend(ip);
    frame.extend(5355u16.to_be_bytes());
    frame.extend(5355u16.to_be_bytes());
    frame.extend(udp_len.to_be_bytes());
    // No checksum, which IPv4 allows.
    frame.extend([0, 0]);
    frame.extend(dns);
    let end = Instant::now() + wait;
    let mut next = Instant::now();
    let mut buf = vec![0; 2000];
    while Instant::now() < end {
        if Instant::now() >= next {
            tap.write(&frame).unwrap();
            next = Instant::now() + Duration::from_millis(500);
        }
        if !tap.readable(Duration::from_millis(100)).unwrap() {
            continue;
        }
        let n = tap.read(&mut buf).unwrap();
        let f = &buf[..n];
        if n >= 42 && f[12..14] == [8, 6] && f[20..22] == [0, 1] && f[38..42] == from {
            // The machine looks for the neighbour to answer it.
            let mut reply = f[6..12].to_vec();
            reply.extend(mac);
            reply.extend([8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
            reply.extend(mac);
            reply.extend(from);
            reply.extend(&f[22..32]);
            tap.write(&reply).unwrap();
        } else if n > 44 && f[12..14] == [8, 0] && f[42..44] == [0x12, 0x34] && f[44] & 0x80 != 0 {
            // An answer to the query's ID, not a query of the machine's own.
            return Some(f.to_vec());
        }
    }
    None
}

/// Returns whether the machine asks through `tap` for a name over
/// `protocol`, `llmnr` or `mdns`, within `wait`.
fn asks_over(tap: &Tap, protocol: &str, wait: Duration) -> bool {
    let (name, port) = match protocol {
        "llmnr" => ("nt-nobody", 5355u16),
        _ => ("nt-nobody.local", 5353),
    };
    let mut buf = vec![0; 2000];
    while tap.readable(Duration::ZERO).unwrap() {
        tap.read(&mut buf).unwrap();
    }
    let end = Instant::now() + wait;
    let mut asked = Command::new("resolvectl")
        .args(["query", "--cache=no", "-p", protocol, name])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut found = false;
    while !found && Instant::now() < end {
        if tap.readable(Duration::from_millis(100)).unwrap() {
            let n = tap.read(&mut buf).unwrap();
            let f = &buf[..n];
            // UDP over IPv4 or IPv6, with no options of either.
            found =
                (n > 38 && f[12..14] == [8, 0] && f[23] == 17 && f[36..38] == port.to_be_bytes())
                    || (n > 58
                        && f[12..14] == [0x86, 0xdd]
                        && f[20] == 17
                        && f[56..58] == port.to_be_bytes());
        }
    }
    let _ = asked.kill();
    asked.wait().unwrap();
    found
}

/// Multicast DNS of the whole system, on until it drops.
struct MulticastDns;

impl MulticastDns {
    const FOLDER: &str = "/run/systemd/resolved.conf.d";

    fn on() -> MulticastDns {
        std::fs::create_dir_all(Self::FOLDER).unwrap();
        std::fs::write(
            format!("{}/nt.conf", Self::FOLDER),
            "[Resolve]\nLLMNR=yes\nMulticastDNS=yes\n",
        )
        .unwrap();
        Self::restart();
        MulticastDns
    }

    fn restart() {
        let done = Command::new("systemctl")
            .args(["restart", "systemd-resolved"])
            .status()
            .unwrap();
        assert!(done.success());
    }
}

impl Drop for MulticastDns {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(format!("{}/nt.conf", Self::FOLDER));
        Self::restart();
    }
}

/// The machine tells its name to nobody on an interface without lookups of
/// local names, with resolvers and without.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn an_interface_without_local_names_answers_for_none() {
    if !in_container() {
        return;
    }
    if std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        eprintln!(
            "skipped: needs systemd-resolved, in the second container of `cargo xtask linux`"
        );
        return;
    }
    let plain = Config::new("nt-names0")
        .with_tap_mode(TapMode::Native)
        .with_address("10.73.0.5/24".parse().unwrap());
    let quiet = plain.clone().without_local_names();
    let wait = Duration::from_secs(10);
    let tap = Tap::create(&plain).unwrap();
    assert!(llmnr_answer(&tap, wait).is_some(), "no answer without it");
    drop(tap);
    let tap = Tap::create(&quiet).unwrap();
    let short = Duration::from_secs(3);
    assert_eq!(llmnr_answer(&tap, short), None);
    let some = Resolvers::new(["10.73.0.53".parse().unwrap()]).with_domain("corp.example");
    tap.apply(&quiet.clone().with_resolvers(some)).unwrap();
    assert_eq!(llmnr_answer(&tap, short), None, "with resolvers");
    // Another program turns it on, and `apply` puts it right.
    let link = tap.index().to_string();
    let said = |what: &str| resolvectl(&[what, &link]);
    resolvectl(&["llmnr", &link, "yes"]);
    assert!(said("llmnr").contains("yes"));
    tap.apply(&quiet).unwrap();
    assert!(said("llmnr").ends_with(": no\n") && said("mdns").ends_with(": no\n"));
    assert_eq!(llmnr_answer(&tap, short), None, "after a repair");
    // Each way goes back alone: one another program turned on stays as that
    // has it.
    drop(tap);
    // A link looks names up over Multicast DNS only where the system does.
    let _restarted = MulticastDns::on();
    let tap = Tap::create(&plain).unwrap();
    let link = tap.index().to_string();
    let said = |what: &str| resolvectl(&[what, &link]);
    for what in ["llmnr", "mdns"] {
        resolvectl(&[what, &link, "yes"]);
        assert!(said(what).ends_with(": yes\n"), "{}", said(what));
        assert!(asks_over(&tap, what, wait), "no {what} without it");
    }
    tap.apply(&quiet).unwrap();
    for what in ["llmnr", "mdns"] {
        assert!(!asks_over(&tap, what, short), "{what} with it");
    }
    // A change that fails leaves each way as it found it.
    resolvectl(&["llmnr", &link, "resolve"]);
    let unreachable =
        Route::new("10.73.64.0/24".parse().unwrap()).with_gateway("10.74.0.1".parse().unwrap());
    tap.apply(&quiet.clone().with_route(unreachable))
        .unwrap_err();
    assert!(said("llmnr").ends_with(": resolve\n"), "{}", said("llmnr"));
    assert!(said("mdns").ends_with(": no\n"), "{}", said("mdns"));
    tap.apply(&plain).unwrap();
    assert!(said("llmnr").ends_with(": resolve\n"), "{}", said("llmnr"));
    assert!(said("mdns").ends_with(": yes\n"), "{}", said("mdns"));
    for what in ["llmnr", "mdns"] {
        assert!(asks_over(&tap, what, wait), "no {what} once put back");
    }
}

/// The servers a link asks for every name are told so, whatever domains it
/// has beside.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_links_search_domain_hides_none_of_its_servers() {
    if !in_container() || std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-names1")).unwrap();
    let link = tun.index().to_string();
    resolvectl(&["dns", &link, "10.73.1.53"]);
    let domains = |route: &str| -> Vec<Vec<String>> {
        resolvectl(&["default-route", &link, route]);
        nethertun::resolver::list()
            .unwrap()
            .into_iter()
            .filter(|r| r.index == tun.index())
            .map(|r| r.domains)
            .collect()
    };
    resolvectl(&["domain", &link, "lan.example"]);
    let lan = vec!["lan.example".to_string()];
    assert_eq!(domains("yes"), [vec![], lan.clone()]);
    assert_eq!(domains("no"), [lan]);
}

/// The servers of a plain `/etc/resolv.conf` are listed beside those of
/// systemd-resolved, from the moment the file is written.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn the_resolvers_of_a_plain_file_are_listed_beside_the_links() {
    if !in_container() || std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        return;
    }
    let before = std::fs::read("/etc/resolv.conf").unwrap();
    let servers = || -> Vec<IpAddr> {
        nethertun::resolver::list()
            .unwrap()
            .into_iter()
            .flat_map(|r| r.servers)
            .collect()
    };
    let mine: IpAddr = "192.168.5.53".parse().unwrap();
    std::fs::write(
        "/etc/resolv.conf",
        "nameserver 192.168.5.53\nnameserver 127.0.0.53\n",
    )
    .unwrap();
    let at_once = servers();
    std::fs::write("/etc/resolv.conf", "nameserver 10.1\n").unwrap();
    let unread = nethertun::resolver::list();
    std::fs::write("/etc/resolv.conf", before).unwrap();
    assert_eq!(
        at_once.iter().filter(|s| **s == mine).count(),
        1,
        "{at_once:?}"
    );
    assert!(
        !at_once.contains(&"127.0.0.53".parse().unwrap()),
        "{at_once:?}"
    );
    assert_eq!(unread.unwrap_err().kind(), ErrorKind::Other);
}

/// A MAC that another program, as udev does with a new link, writes once
/// over the one just set does not make the creation fail.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_mac_written_over_while_the_interface_is_made_is_set_again() {
    if !in_container() {
        return;
    }
    for i in 0..5u8 {
        let name = format!("nt-udev{i}");
        let mac = [2, 0, 0, 0, 1, i];
        let link = format!("/sys/class/net/{name}");
        let other = std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(5);
            // The crate has set its MAC once the link says one was set.
            while Instant::now() < until {
                if std::fs::read_to_string(format!("{link}/addr_assign_type"))
                    .is_ok_and(|t| t.trim() == "3")
                {
                    ip(&["link", "set", &name, "address", "02:00:00:00:02:01"]);
                    return;
                }
            }
            panic!("the link never got a MAC");
        });
        // The addresses give the other program the time to write.
        let config = (1..=200)
            .map(|n| format!("10.73.1.{n}/24").parse().unwrap())
            .fold(Config::new(&format!("nt-udev{i}")), Config::with_address)
            .with_tap_mode(TapMode::Native)
            .with_mac(mac);
        let tap = Tap::create(&config).unwrap();
        other.join().unwrap();
        // One written after the creation is put right by `apply`.
        tap.apply(&config).unwrap();
        let held = ip(&["link", "show", &format!("nt-udev{i}")]);
        assert!(held.contains(&format!("02:00:00:00:01:{i:02x}")), "{held}");
    }
}

/// A systemd-resolved that was stopped leaves its folder, and is not one
/// that runs.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn a_stopped_systemd_resolved_is_not_supported() {
    use nethertun::{Capability, supported};
    if !in_container() || std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        return;
    }
    assert!(supported(Capability::DisableLocalNames));
    while_stopped(|| {
        assert!(std::path::Path::new("/run/systemd/resolve").is_dir());
        assert!(!supported(Capability::DisableLocalNames));
        let made = Tun::create(&Config::new("nt-stop0").without_local_names()).map(drop);
        assert_eq!(made.unwrap_err().kind(), ErrorKind::Unsupported);
        nethertun::resolver::list().unwrap();
    });
    assert!(supported(Capability::DisableLocalNames));
}

/// While systemd-resolved is stopped, `apply` changes what does not need it
/// and refuses what does before it changes anything. The interface has its
/// settings again once it starts.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn apply_changes_the_rest_while_systemd_resolved_is_stopped() {
    if !in_container() || std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        return;
    }
    let servers = |last: u8| {
        Resolvers::new([std::net::Ipv4Addr::new(10, 76, 0, last).into()])
            .with_domain("corp.example")
    };
    let plain = Config::new("nt-stop1").with_address("10.76.0.1/24".parse().unwrap());
    let named = plain.clone().with_resolvers(servers(53));
    let held = named.clone().without_local_names();
    let more = held
        .clone()
        .with_address("10.76.1.1/24".parse().unwrap())
        .with_route(Route::new("10.76.2.0/24".parse().unwrap()));
    let tun = Tun::create(&held).unwrap();
    let link = tun.index().to_string();
    let has = |a: &str| {
        system::addresses()
            .unwrap()
            .iter()
            .any(|x| x.index == tun.index() && x.address.to_string() == a)
    };
    while_stopped(|| {
        tun.apply(&held).unwrap();
        tun.apply(&more).unwrap();
        assert!(has("10.76.1.1/24"));
        // Local names back on, other servers, and another tag for them.
        for refused in [
            named.clone(),
            held.clone().with_resolvers(servers(54)),
            held.clone().with_tag(Tag::new(245).unwrap()),
        ] {
            let e = tun.apply(&refused).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
            assert!(has("10.76.1.1/24"), "changed before it failed: {e}");
            assert_eq!(tun.config(), more);
        }
    });
    let said = |what: &str| resolvectl(&[what, &link]);
    for what in ["llmnr", "mdns"] {
        assert!(said(what).ends_with(": no\n"), "{}", said(what));
    }
    assert!(said("dns").contains("10.76.0.53"), "{}", said("dns"));
    // What was refused goes through now.
    tun.apply(&plain).unwrap();
    assert!(!said("llmnr").ends_with(": no\n"), "{}", said("llmnr"));
    assert!(!said("dns").contains("10.76.0.53"), "{}", said("dns"));
}

/// An interface whose systemd-resolved is gone with its settings has none to
/// put back.
#[test]
#[ignore = "changes the machine: run by `cargo xtask linux`"]
fn local_names_need_no_putting_back_once_systemd_resolved_is_gone() {
    if !in_container() || std::env::var_os("NETHERTUN_RESOLVED").is_none() {
        return;
    }
    let plain = Config::new("nt-stop2").with_address("10.76.4.1/24".parse().unwrap());
    let tun = Tun::create(&plain.clone().without_local_names()).unwrap();
    without_resolved(|| {
        // A change that fails leaves the description as it was.
        let unreachable =
            Route::new("10.76.5.0/24".parse().unwrap()).with_gateway("10.77.0.1".parse().unwrap());
        let e = tun
            .apply(&plain.clone().with_route(unreachable))
            .unwrap_err();
        assert!(!e.to_string().contains("resolvectl"), "{e}");
        assert!(tun.config().is_without_local_names());
        tun.apply(&plain).unwrap();
    });
    assert!(!tun.config().is_without_local_names());
}
