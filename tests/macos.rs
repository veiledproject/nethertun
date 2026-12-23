//! macOS. Reading the routing table changes nothing and runs anywhere; the
//! tests that make interfaces need root, so they run only where
//! `NETHERTUN_ROOT` is set: in a virtual machine kept for them, never on a
//! development machine.

#![cfg(target_os = "macos")]

use std::time::Duration;

use nethertun::route::{self, Watch};
use nethertun::{Capability, Config, ErrorKind, Tun, supported, system};

#[test]
fn the_routing_table_is_read() {
    // A machine without a network has no default route; the read itself
    // must succeed either way.
    let defaults = route::defaults().unwrap();
    for d in &defaults {
        assert_ne!(d.interface, "");
        assert!(d.index > 0);
    }
    let watch = Watch::new().unwrap();
    let _ = watch.changed(Duration::from_millis(10)).unwrap();
    assert!(supported(Capability::CreateNativeTap));
    assert!(!supported(Capability::UseRoutingRules));
}

#[test]
fn making_an_interface_without_root_is_refused() {
    if std::env::var_os("NETHERTUN_ROOT").is_some() {
        return;
    }
    let e = Tun::create(&Config::new("utun")).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
}

use std::net::{IpAddr, UdpSocket};
use std::process::Command;

use nethertun::{Kind, Resolvers, Route, Tag, Tap, TapMode, resolver};

/// Returns whether the test may make interfaces, and says so where it may
/// not.
fn as_root() -> bool {
    let ok = std::env::var_os("NETHERTUN_ROOT").is_some();
    if !ok {
        eprintln!("skipped: runs only as root, in a virtual machine kept for it");
    }
    ok
}

/// Returns the folder of the crate's records of this start of the machine.
fn records() -> std::path::PathBuf {
    let boot = says("/usr/sbin/sysctl", &["-n", "kern.bootsessionuuid"]);
    std::path::Path::new("/var/db/nethertun").join(boot.trim())
}

/// Returns what one of the system's programs says.
fn says(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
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
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn routes_are_set_as_described_and_cleaned_up_after_a_crash() {
    if !as_root() {
        return;
    }
    // What a killed run left goes with the next process that uses its
    // tag. The killed run is this test in a process of its own, under a
    // tag that this process has not used yet.
    let left = Tag::new(203).unwrap();
    let relay = "203.0.113.7";
    if let Some(index) = std::env::var_os("NETHERTUN_LEAVE") {
        let index = index.to_str().unwrap().parse().unwrap();
        let route = Route::new(format!("{relay}/32").parse().unwrap())
            .with_gateway("100.93.1.1".parse().unwrap());
        route::add(index, &route, Some(left)).unwrap();
        // A gateway outside the interface's networks brings a host route
        // to it, which goes with the run's routes too.
        let far = Route::new("10.96.0.0/16".parse().unwrap())
            .with_gateway("172.31.254.1".parse().unwrap())
            .with_onlink();
        route::add(index, &far, Some(left)).unwrap();
        std::mem::forget(
            Tap::create(
                &Config::new("tap")
                    .with_tag(left)
                    .with_tap_mode(TapMode::Native),
            )
            .unwrap(),
        );
        std::process::exit(0);
    }
    let tag = Tag::new(201).unwrap();
    let base = Config::new("utun")
        .with_tag(tag)
        .with_address("100.93.1.5/24".parse().unwrap());
    let tun = Tun::create(&base).unwrap();
    let described = base
        .clone()
        .with_route(
            Route::new("10.93.2.0/24".parse().unwrap()).with_gateway("100.93.1.1".parse().unwrap()),
        )
        .with_route(
            Route::new("10.98.0.0/16".parse().unwrap())
                .with_gateway("172.31.255.1".parse().unwrap())
                .with_onlink(),
        );
    tun.apply(&described).unwrap();
    let got = says("/sbin/route", &["-n", "get", "10.98.1.1"]);
    assert!(got.contains(&tun.name()), "{got}");
    // A table is Linux's alone.
    let e = tun
        .apply(
            &described
                .clone()
                .with_route(Route::new("10.97.0.0/16".parse().unwrap()).with_table(9)),
        )
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
    assert_eq!(tun.config(), described);
    // Two routes through one gateway on the link share its host route,
    // which stays while either needs it.
    let second = Route::new("10.99.0.0/16".parse().unwrap())
        .with_gateway("172.31.255.1".parse().unwrap())
        .with_onlink();
    tun.apply(&described.clone().with_route(second)).unwrap();
    tun.apply(&base.clone().with_route(second)).unwrap();
    let got = says("/sbin/route", &["-n", "get", "10.99.1.1"]);
    assert!(got.contains(&tun.name()), "{got}");
    assert!(says("/usr/sbin/netstat", &["-rn", "-f", "inet"]).contains("172.31.255.1"));
    tun.apply(&described).unwrap();

    // A route through another interface, tagged, stays when the run is
    // killed, and the next run with the tag removes it, with a TAP
    // interface's feth pair. The uplink stays up until then: the system
    // would remove the route with it.
    let feths = || -> Vec<String> {
        says("/sbin/ifconfig", &["-l"])
            .split_whitespace()
            .filter(|n| n.starts_with("feth"))
            .map(str::to_owned)
            .collect()
    };
    let before = feths();
    let killed = Command::new(std::env::current_exe().unwrap())
        .args([
            "--include-ignored",
            "--exact",
            "routes_are_set_as_described_and_cleaned_up_after_a_crash",
            "--test-threads=1",
        ])
        .env("NETHERTUN_LEAVE", tun.index().to_string())
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&killed.stdout),
        String::from_utf8_lossy(&killed.stderr)
    );
    assert!(killed.status.success(), "the killed run failed: {said}");
    let left_behind: Vec<String> = feths()
        .into_iter()
        .filter(|n| !before.contains(n))
        .collect();
    assert!(
        !left_behind.is_empty(),
        "the killed run left no feth pair: {said}"
    );
    assert!(says("/usr/sbin/netstat", &["-rn", "-f", "inet"]).contains(relay));
    let _next = Tun::create(&Config::new("utun").with_tag(left)).unwrap();
    let still = feths();
    assert!(left_behind.iter().all(|n| !still.contains(n)), "{still:?}");
    let routes = says("/usr/sbin/netstat", &["-rn", "-f", "inet"]);
    assert!(!routes.contains(relay), "{routes}");
    assert!(!routes.contains("172.31.254.1"), "{routes}");
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_device_is_handed_to_another_process() {
    use std::os::unix::fs::DirBuilderExt;

    use nethertun::Handover;
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.95.0.5/24".parse().unwrap())).unwrap();
    // A folder that only root may write, unlike the temporary one.
    let folder = std::env::temp_dir().join("nethertun-handover-test");
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(&folder)
        .unwrap();
    let path = folder.join("nt.sock");
    // A handover on macOS relays the packets, so `send` returns only when
    // the engine closes its device: it runs on a thread of its own.
    let handover = Handover::listen_at(&path, "root").unwrap();
    std::thread::scope(|scope| {
        let helper = scope.spawn(|| handover.send(tun.device(), Duration::from_secs(5)));
        let device = Handover::receive_at(&path, Duration::from_secs(5)).unwrap();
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
        drop(device);
        helper.join().unwrap().unwrap();
    });
    // A native TAP interface's device goes the same way, without its pair,
    // through the next helper at the path once the first is done.
    drop(handover);
    let tap = Tap::create(&Config::new("tap").with_tap_mode(TapMode::Native)).unwrap();
    let handover = Handover::listen_at(&path, "root").unwrap();
    std::thread::scope(|scope| {
        let helper = scope.spawn(|| handover.send(tap.device(), Duration::from_secs(5)));
        let device = Handover::receive_at(&path, Duration::from_secs(5)).unwrap();
        assert_eq!(device.kind(), Kind::Tap);
        drop(device);
        helper.join().unwrap().unwrap();
    });
    drop(handover);
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn the_systems_addresses_and_routes_are_read() {
    let addresses = system::addresses().unwrap();
    assert!(
        addresses
            .iter()
            .any(|a| a.interface == "lo0" && a.address.address() == IpAddr::from([127, 0, 0, 1])),
        "{addresses:?}"
    );
    let table = route::list().unwrap();
    // The loopback network is routed on every Mac.
    assert!(table.iter().any(|r| r.interface == "lo0"), "{table:?}");
    for d in route::defaults().unwrap() {
        assert!(
            table
                .iter()
                .any(|r| r.index == d.index && r.route.destination().is_default())
        );
    }
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_route_the_system_holds_stays_when_the_programs_goes() {
    if !as_root() {
        return;
    }
    let tag = Tag::new(205).unwrap();
    let base = Config::new("utun")
        .with_tag(tag)
        .with_address("100.95.1.5/24".parse().unwrap());
    let tun = Tun::create(&base).unwrap();
    // The route to the address's network, which the address brought.
    let network = || {
        let table = route::list().unwrap();
        let there = table.iter().any(|r| {
            r.index == tun.index()
                && r.route.destination() == "100.95.1.0/24".parse().unwrap()
                && !r.route.is_scoped()
        });
        (there, table)
    };
    assert!(network().0, "{:?}", network().1);
    // The program asks for the same route, then for it no more: the
    // route is the system's, and stays.
    let described = base
        .clone()
        .with_route(Route::new("100.95.1.0/24".parse().unwrap()));
    tun.apply(&described).unwrap();
    assert!(network().0, "{:?}", network().1);
    tun.apply(&base).unwrap();
    assert!(network().0, "{:?}", network().1);
    // Of two addresses in the network, one goes: the route stays for the
    // other.
    let two = base.clone().with_address("100.95.1.6/24".parse().unwrap());
    tun.apply(&two).unwrap();
    tun.apply(&base).unwrap();
    assert!(network().0, "{:?}", network().1);
    let got = says("/sbin/route", &["-n", "get", "100.95.1.9"]);
    assert!(got.contains(&tun.name()), "{got}");
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_scoped_route_is_set_through_the_uplink() {
    if !as_root() {
        return;
    }
    let Some(up) = route::defaults()
        .unwrap()
        .into_iter()
        .find(|d| !d.ipv6 && d.gateway.is_some())
    else {
        eprintln!("skipped: no uplink with a gateway");
        return;
    };
    let tag = Some(Tag::new(204).unwrap());
    let scoped = Route::new("203.0.113.0/24".parse().unwrap())
        .with_gateway(up.gateway.unwrap())
        .with_scope();
    route::add(up.index, &scoped, tag).unwrap();
    // An unscoped route beside it comes and goes on its own.
    let plain = Route::new("198.51.100.0/24".parse().unwrap()).with_gateway(up.gateway.unwrap());
    route::add(up.index, &plain, None).unwrap();
    route::remove(up.index, &plain, None).unwrap();
    let held = route::list().unwrap();
    assert!(
        held.iter().any(|r| r.index == up.index
            && r.route.destination() == scoped.destination()
            && r.route.is_scoped()),
        "{held:?}"
    );
    // The system holds it scoped to the uplink. A lookup bound to no
    // interface is scoped to the primary one, which the uplink is here.
    let got = says(
        "/sbin/route",
        &["-n", "get", "-ifscope", &up.interface, "203.0.113.9"],
    );
    assert!(got.contains("IFSCOPE"), "{got}");
    // The row keeps the crate's mark through the lookup, `RTF_PROTO1`,
    // which `netstat` shows as `1`, so a later run that cleans the tag
    // finds it as this one does.
    let table = says("/usr/sbin/netstat", &["-rn", "-f", "inet"]);
    let row = table
        .lines()
        .find(|l| {
            l.split_whitespace()
                .next()
                .is_some_and(|d| d == "203.0.113" || d == "203.0.113/24")
                && l.contains(&up.interface)
        })
        .unwrap_or_default();
    assert!(
        row.split_whitespace()
            .nth(2)
            .is_some_and(|f| f.contains('1')),
        "{table}"
    );
    route::remove(up.index, &scoped, tag).unwrap();
    assert!(
        !route::list()
            .unwrap()
            .iter()
            .any(|r| r.route.destination() == scoped.destination())
    );
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_replacement_takes_the_place_of_a_route_of_the_systems() {
    if !as_root() {
        return;
    }
    let Some(up) = route::defaults()
        .unwrap()
        .into_iter()
        .find(|d| !d.ipv6 && d.gateway.is_some())
    else {
        eprintln!("skipped: no uplink with a gateway");
        return;
    };
    let gateway = up.gateway.unwrap().to_string();
    let net = ["-net", "198.51.100.0/24"];
    let command = |what: &str, by: &[&str]| {
        let args: Vec<&str> = ["-n", what].iter().chain(&net).chain(by).copied().collect();
        says("/sbin/route", &args)
    };
    let to = Route::new("198.51.100.0/24".parse().unwrap());
    let tag = Tag::new(208).unwrap();
    let tun = Tun::create(
        &Config::new("utun")
            .with_tag(tag)
            .with_address("100.94.8.5/24".parse().unwrap()),
    )
    .unwrap();
    let now = || {
        let mut all = route::list().unwrap();
        all.retain(|r| r.route.destination() == to.destination() && !r.route.is_scoped());
        assert_eq!(all.len(), 1, "{all:?}");
        (all[0].index, all[0].route.gateway())
    };
    // Another program's route through a gateway gives way to a direct one.
    command("add", &[&gateway]);
    assert_eq!(now(), (up.index, up.gateway));
    let direct = route::replace(tun.index(), &to, Some(tag));
    let then = now();
    let _ = route::remove(tun.index(), &to, Some(tag));
    // And a direct one to one through a gateway.
    command("add", &["-interface", &tun.name()]);
    let via = to.with_gateway(up.gateway.unwrap());
    let through = route::replace(up.index, &via, Some(tag));
    let last = now();
    let _ = route::remove(up.index, &via, Some(tag));
    let left = route::list()
        .unwrap()
        .iter()
        .any(|r| r.route.destination() == to.destination());
    if left {
        command("delete", &[]);
    }
    direct.unwrap();
    assert_eq!(then, (tun.index(), None));
    through.unwrap();
    assert_eq!(last, (up.index, up.gateway));
    assert!(!left, "a route stayed");
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_scoped_route_takes_the_place_of_its_own_interfaces_alone() {
    if !as_root() {
        return;
    }
    let Some(up) = route::defaults()
        .unwrap()
        .into_iter()
        .find(|d| !d.ipv6 && d.gateway.is_some())
    else {
        eprintln!("skipped: no uplink with a gateway");
        return;
    };
    // Another program's route to the destination, scoped to the uplink.
    let gateway = up.gateway.unwrap().to_string();
    says(
        "/sbin/route",
        &[
            "-n",
            "add",
            "-net",
            "198.51.100.0/24",
            &gateway,
            "-ifscope",
            &up.interface,
        ],
    );
    let tag = Tag::new(205).unwrap();
    let tun = Tun::create(
        &Config::new("utun")
            .with_tag(tag)
            .with_address("100.94.1.5/24".parse().unwrap()),
    )
    .unwrap();
    let scoped = Route::new("198.51.100.0/24".parse().unwrap()).with_scope();
    let replaced = route::replace(tun.index(), &scoped, Some(tag));
    let held = route::list().unwrap();
    let uplinks_stays = held.iter().any(|r| {
        r.index == up.index && r.route.destination() == scoped.destination() && r.route.is_scoped()
    });
    let _ = route::remove(tun.index(), &scoped, Some(tag));
    says(
        "/sbin/route",
        &[
            "-n",
            "delete",
            "-net",
            "198.51.100.0/24",
            &gateway,
            "-ifscope",
            &up.interface,
        ],
    );
    replaced.unwrap();
    assert!(uplinks_stays, "{held:?}");
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn resolvers_set_again_with_another_tag_leave_no_entry_behind() {
    if !as_root() {
        return;
    }
    let Some(up) = route::defaults().unwrap().into_iter().find(|d| !d.ipv6) else {
        eprintln!("skipped: no IPv4 uplink");
        return;
    };
    let first = Resolvers::new(["192.0.2.53".parse().unwrap()]).with_domain("first.example");
    let second = Resolvers::new(["192.0.2.54".parse().unwrap()]).with_domain("second.example");
    resolver::set(up.index, &first, Some(Tag::new(206).unwrap())).unwrap();
    resolver::set(up.index, &second, Some(Tag::new(207).unwrap())).unwrap();
    let between = listed("20[67]-.*");
    resolver::remove(up.index, Some(Tag::new(207).unwrap())).unwrap();
    let after = listed("20[67]-.*");
    // The listing sees the entry that holds, so it would see one left.
    assert!(between.contains("nethertun-207-"), "{between}");
    assert!(!between.contains("nethertun-206-"), "{between}");
    assert!(!after.contains("nethertun-20"), "{after}");
}

/// Two tags' routes through one gateway on the link share the host route to
/// it, which the first added: undoing the first leaves it to the second.
#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_gateway_another_tag_needs_stays_when_the_first_is_undone() {
    if !as_root() {
        return;
    }
    let (first, second) = (Tag::new(171).unwrap(), Tag::new(172).unwrap());
    let tun =
        Tun::create(&Config::new("utun").with_address("10.86.10.5/24".parse().unwrap())).unwrap();
    let through = |to: &str| {
        Route::new(to.parse().unwrap())
            .with_gateway("172.31.253.1".parse().unwrap())
            .with_onlink()
    };
    let says_routes = || says("/usr/sbin/netstat", &["-rn", "-f", "inet"]);
    let host = || {
        says_routes()
            .lines()
            .any(|l| l.split_whitespace().next() == Some("172.31.253.1"))
    };
    route::add(tun.index(), &through("10.187.0.0/16"), Some(first)).unwrap();
    route::add(tun.index(), &through("10.188.0.0/16"), Some(second)).unwrap();
    first.undo().unwrap();
    assert!(host(), "{}", says_routes());
    let got = says("/sbin/route", &["-n", "get", "10.188.1.1"]);
    assert!(got.contains(&tun.name()), "{got}");
    // It goes with the last that needs it.
    second.undo().unwrap();
    assert!(!host(), "{}", says_routes());
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn resolvers_the_system_lost_come_back_with_the_description() {
    if !as_root() {
        return;
    }
    let config = Config::new("utun")
        .with_address("10.86.9.5/24".parse().unwrap())
        .with_tag(Tag::new(209).unwrap())
        .with_resolvers(
            Resolvers::new(["192.0.2.57".parse().unwrap()]).with_domain("lost.example"),
        );
    let tun = Tun::create(&config).unwrap();
    let entry = format!("nethertun-209-{}/", tun.name());
    let held = || listed("209-.*").contains(&entry);
    assert!(held());
    let key = format!("State:/Network/Service/{entry}DNS");
    let mut scutil = Command::new("/usr/sbin/scutil")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::io::Write::write_all(
        scutil.stdin.as_mut().unwrap(),
        format!("remove {key}\nquit\n").as_bytes(),
    )
    .unwrap();
    scutil.wait().unwrap();
    assert!(!held());
    tun.apply(&config).unwrap();
    assert!(held());
    // Those the program removed itself stay away.
    resolver::remove(tun.index(), Some(Tag::new(209).unwrap())).unwrap();
    tun.apply(&config).unwrap();
    assert!(!held());
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_description_and_resolver_set_replace_each_others_entry() {
    if !as_root() {
        return;
    }
    let tag = Tag::new(208).unwrap();
    let a = Resolvers::new(["192.0.2.55".parse().unwrap()]).with_domain("a.example");
    let b = Resolvers::new(["192.0.2.56".parse().unwrap()]).with_domain("b.example");
    let config = Config::new("utun")
        .with_address("10.86.4.5/24".parse().unwrap())
        .with_tag(tag);
    let tun = Tun::create(&config.clone().with_resolvers(a)).unwrap();
    let name = tun.name();
    let tagged = format!("nethertun-208-{name}/");
    let entries = || {
        let all = listed(".*");
        let ours: Vec<String> = all
            .lines()
            .filter(|l| l.contains(&format!("-{name}/")))
            .map(str::to_string)
            .collect();
        ours
    };
    assert!(
        entries().iter().any(|l| l.contains(&tagged)),
        "{:?}",
        entries()
    );
    // `resolver::set` takes the place of the description's entry, and its
    // removal leaves none.
    resolver::set(tun.index(), &b, None).unwrap();
    let after_set = entries();
    assert_eq!(after_set.len(), 1, "{after_set:?}");
    assert!(!after_set[0].contains(&tagged), "{after_set:?}");
    resolver::remove(tun.index(), None).unwrap();
    assert_eq!(entries(), Vec::<String>::new());
    // The other way: a changed description takes the place of
    // `resolver::set`'s.
    resolver::set(tun.index(), &b, None).unwrap();
    let c = Resolvers::new(["192.0.2.57".parse().unwrap()]).with_domain("c.example");
    tun.apply(&config.clone().with_resolvers(c)).unwrap();
    let after_apply = entries();
    assert_eq!(after_apply.len(), 1, "{after_apply:?}");
    assert!(after_apply[0].contains(&tagged), "{after_apply:?}");
    drop(tun);
    assert_eq!(entries(), Vec::<String>::new());
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_description_leaves_an_address_added_separately() {
    if !as_root() {
        return;
    }
    let base = Config::new("utun");
    let tun = Tun::create(&base).unwrap();
    let address = "192.0.2.10/24".parse().unwrap();
    system::add_address(tun.index(), address, None).unwrap();
    for a in [address, "192.0.2.10/25".parse().unwrap()] {
        let result = tun.apply(&base.clone().with_address(a));
        if result.is_ok() {
            tun.apply(&base).unwrap();
        }
        assert!(
            system::addresses()
                .unwrap()
                .iter()
                .any(|a| a.index == tun.index() && a.address == address)
        );
    }
    system::remove_address(tun.index(), address, None).unwrap();
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn an_address_given_again_with_another_prefix_stays() {
    if !as_root() {
        return;
    }
    let tag = Some(Tag::new(209).unwrap());
    let tun = Tun::create(&Config::new("utun")).unwrap();
    let ours: nethertun::Prefix = "192.0.2.10/24".parse().unwrap();
    let again: nethertun::Prefix = "192.0.2.10/25".parse().unwrap();
    system::add_address(tun.index(), ours, tag).unwrap();
    // The system gives the address again with another prefix, as after a
    // change of network.
    let name = tun.name();
    let out = Command::new("/sbin/ifconfig")
        .args([
            name.as_str(),
            "inet",
            "192.0.2.10",
            "192.0.2.10",
            "netmask",
            "255.255.255.128",
            "alias",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let held = || -> Vec<nethertun::Prefix> {
        system::addresses()
            .unwrap()
            .into_iter()
            .filter(|a| a.index == tun.index())
            .map(|a| a.address)
            .collect()
    };
    assert!(held().contains(&again), "{:?}", held());
    // The program's removal leaves it, as the next run with the tag does,
    // which removes the address by the same call.
    system::remove_address(tun.index(), ours, tag).unwrap();
    assert!(held().contains(&again), "{:?}", held());
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_replaced_routes_gateway_loses_its_host_route() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.94.1.5/24".parse().unwrap())).unwrap();
    let dst: nethertun::Prefix = "10.94.0.0/16".parse().unwrap();
    let first = Route::new(dst)
        .with_gateway("172.31.250.1".parse().unwrap())
        .with_onlink();
    let second = Route::new(dst)
        .with_gateway("172.31.250.2".parse().unwrap())
        .with_onlink();
    route::add(tun.index(), &first, None).unwrap();
    route::replace(tun.index(), &second, None).unwrap();
    let routes = says("/usr/sbin/netstat", &["-rn", "-f", "inet"]);
    assert!(!routes.contains("172.31.250.1 "), "{routes}");
    assert!(routes.contains("172.31.250.2"), "{routes}");
    route::remove(tun.index(), &second, None).unwrap();
    let routes = says("/usr/sbin/netstat", &["-rn", "-f", "inet"]);
    assert!(!routes.contains("172.31.250."), "{routes}");
}

/// Returns the scopes of the routes to `dst` through interface `index`:
/// `true` for each scoped one, `false` for each other.
fn scopes(index: u32, dst: &str) -> Vec<bool> {
    let dst: nethertun::Prefix = dst.parse().unwrap();
    let mut all: Vec<bool> = route::list()
        .unwrap()
        .into_iter()
        .filter(|r| r.index == index && r.route.destination() == dst)
        .map(|r| r.route.is_scoped())
        .collect();
    all.sort_unstable();
    all
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_route_another_marked_stays_theirs() {
    if !as_root() {
        return;
    }
    let tag = Tag::new(210).unwrap();
    let tun =
        Tun::create(&Config::new("utun").with_address("100.95.1.5/24".parse().unwrap())).unwrap();
    let name = tun.name();
    let ledger = || std::fs::read_to_string(records().join("tag-210")).unwrap_or_default();
    for (dst, scoped) in [("10.97.0.0/16", true), ("10.98.0.0/16", false)] {
        // Another program's route, carrying the mark the crate uses, as
        // Apple's `route` sets it.
        let mut args = vec!["-n", "add", "-net", dst, "-interface", name.as_str()];
        if scoped {
            args.extend(["-ifscope", name.as_str()]);
        }
        args.push("-proto1");
        let out = Command::new("/sbin/route").args(&args).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let before = scopes(tun.index(), dst);
        let route = Route::new(dst.parse().unwrap());
        let route = if scoped { route.with_scope() } else { route };
        route::add(tun.index(), &route, Some(tag)).unwrap();
        // It stands on the other's row: the next run with the tag has
        // nothing of it to remove, and its removal leaves the row.
        assert_eq!(scopes(tun.index(), dst), before, "{dst}");
        assert!(!ledger().contains(dst), "{}", ledger());
        route::remove(tun.index(), &route, Some(tag)).unwrap();
        assert_eq!(scopes(tun.index(), dst), before, "{dst}");
        let mut args = vec!["-n", "delete", "-net", dst, "-interface", name.as_str()];
        if scoped {
            args.extend(["-ifscope", name.as_str()]);
        }
        let _ = Command::new("/sbin/route").args(&args).output();
    }
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_scoped_route_and_a_plain_one_stay_apart() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.96.1.5/24".parse().unwrap())).unwrap();
    let dst = "10.91.0.0/16";
    let plain = Route::new(dst.parse().unwrap());
    let scoped = plain.with_scope();
    // In either order, removing one leaves the other's row.
    for (first, second) in [(plain, scoped), (scoped, plain)] {
        route::add(tun.index(), &first, None).unwrap();
        route::add(tun.index(), &second, None).unwrap();
        assert_eq!(scopes(tun.index(), dst), [false, true]);
        route::remove(tun.index(), &plain, None).unwrap();
        assert_eq!(scopes(tun.index(), dst), [true]);
        route::add(tun.index(), &plain, None).unwrap();
        route::remove(tun.index(), &scoped, None).unwrap();
        assert_eq!(scopes(tun.index(), dst), [false]);
        route::remove(tun.index(), &plain, None).unwrap();
        assert_eq!(scopes(tun.index(), dst), []);
    }
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_scoped_row_another_program_holds_is_refused_and_one_left_is_stood_on() {
    use std::io::Write;
    if !as_root() {
        return;
    }
    let dst = "10.74.0.0/16";
    let route = Route::new(dst.parse().unwrap()).with_scope();
    // The other program: adds the scoped route, says so, and removes it
    // when told, or ends without removing it, as a killed run does.
    if let Some(index) = std::env::var_os("NETHERTUN_HOLD_SCOPED") {
        let index = index.to_str().unwrap().parse().unwrap();
        route::add(index, &route, None).unwrap();
        if std::env::var_os("NETHERTUN_LEAVE_SCOPED").is_some() {
            std::process::exit(0);
        }
        println!("held");
        std::io::stdout().flush().unwrap();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        route::remove(index, &route, None).unwrap();
        std::process::exit(0);
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.97.5.5/24".parse().unwrap())).unwrap();
    let other = |leave: bool| {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--include-ignored",
                "--exact",
                "a_scoped_row_another_program_holds_is_refused_and_one_left_is_stood_on",
                "--test-threads=1",
                "--nocapture",
            ])
            .env("NETHERTUN_HOLD_SCOPED", tun.index().to_string());
        if leave {
            command.env("NETHERTUN_LEAVE_SCOPED", "1");
        }
        command
    };
    // While the other runs, nothing would keep its row for this program
    // when it removes it: refused, with nothing changed.
    let holder = Other::spawn(other(false), Duration::from_secs(60));
    holder.wait_for("held");
    let e = route::add(tun.index(), &route, None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert_eq!(scopes(tun.index(), dst), [true]);
    holder.end();
    assert_eq!(scopes(tun.index(), dst), []);
    // A row a run without a tag left when it ended is no running
    // program's: this one stands on it, and leaves it at its removal.
    let left = other(true).output().unwrap();
    assert!(left.status.success(), "{left:?}");
    assert_eq!(scopes(tun.index(), dst), [true]);
    route::add(tun.index(), &route, None).unwrap();
    route::remove(tun.index(), &route, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), [true]);
    let name = tun.name();
    route_command(&[
        "-n",
        "delete",
        "-net",
        dst,
        "-interface",
        &name,
        "-ifscope",
        &name,
    ]);
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_row_another_deletes_comes_back_and_goes_with_the_route() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.97.6.5/24".parse().unwrap())).unwrap();
    let name = tun.name();
    let dst = "10.73.0.0/16";
    let route = Route::new(dst.parse().unwrap());
    route::add(tun.index(), &route, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), [false]);
    // Another takes the row away: the program still holds the route, so
    // the crate puts it back, as its own.
    route_command(&["-n", "delete", "-net", dst, "-interface", &name]);
    let end = std::time::Instant::now() + Duration::from_secs(5);
    while scopes(tun.index(), dst) != [false] && std::time::Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(scopes(tun.index(), dst), [false]);
    // The program's removal takes it away.
    route::remove(tun.index(), &route, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), []);
}

/// A folder in the place of a file, removed whether the checks pass.
struct Blocker(std::path::PathBuf);

impl Drop for Blocker {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn routes_others_publish_unread_refuse_before_any_change() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.97.7.5/24".parse().unwrap())).unwrap();
    let held = Route::new("10.72.0.0/16".parse().unwrap());
    let plain = Route::new("10.71.0.0/16".parse().unwrap());
    let scoped = Route::new("10.70.0.0/16".parse().unwrap()).with_scope();
    route::add(tun.index(), &held, None).unwrap();
    // A file of a running program, launchd's id, that cannot be read: the
    // routes other programs publish are not all known.
    let file = records().join("held/1");
    std::fs::create_dir(&file).unwrap();
    let blocker = Blocker(file);
    // An unscoped route is refused before anything changes.
    assert!(route::add(tun.index(), &plain, None).is_err());
    assert_eq!(scopes(tun.index(), "10.71.0.0/16"), []);
    // A scoped route, which no other program's route orders, comes and
    // goes.
    route::add(tun.index(), &scoped, None).unwrap();
    assert_eq!(scopes(tun.index(), "10.70.0.0/16"), [true]);
    route::remove(tun.index(), &scoped, None).unwrap();
    assert_eq!(scopes(tun.index(), "10.70.0.0/16"), []);
    // An unscoped route, which another may share, stays, and its removal
    // fails, to be tried again.
    assert!(route::remove(tun.index(), &held, None).is_err());
    assert_eq!(scopes(tun.index(), "10.72.0.0/16"), [false]);
    drop(blocker);
    route::remove(tun.index(), &held, None).unwrap();
    assert_eq!(scopes(tun.index(), "10.72.0.0/16"), []);
}

/// Returns the keys of the dynamic store that `pattern` matches under the
/// crate's resolver entries, failing where `scutil` does not answer.
fn listed(pattern: &str) -> String {
    let script = format!("list State:/Network/Service/nethertun-{pattern}\nquit\n");
    let mut child = Command::new("/usr/sbin/scutil")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), script.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    // `scutil` ends well where the listing failed, and says so in what it
    // writes: a listing is its keys, or that it found none, alone.
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let listing = lines == ["no keys."]
        || (!lines.is_empty() && lines.iter().all(|l| l.starts_with("subKey [")));
    assert!(
        out.status.success() && listing,
        "scutil failed: {:?}, {stdout}, {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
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
        fn poll(fds: *mut PollFd, count: u32, timeout: i32) -> i32;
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
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn an_emulated_taps_descriptor_wakes_for_the_emulators_answers() {
    use std::os::fd::AsRawFd;
    if !as_root() {
        return;
    }
    let sys = [0x02, 0x56, 0x54, 0x00, 0x00, 0x15];
    let peer = [0x02, 0x56, 0x54, 0x00, 0x00, 0x19];
    let tap = Tap::create(
        &Config::new("tap")
            .with_tap_mode(TapMode::Emulated)
            .with_mac(sys)
            .with_address("100.89.0.5/24".parse().unwrap()),
    )
    .unwrap();
    tap.device().set_nonblocking(true).unwrap();
    let fd = tap.device().as_raw_fd();
    let mut buf = vec![0; 2000];
    // Drained within a deadline, until the device says it has nothing.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let dry = loop {
        assert!(std::time::Instant::now() < deadline, "never ran dry");
        if let Err(e) = tap.read(&mut buf) {
            break e;
        }
    };
    assert_eq!(dry.kind(), ErrorKind::WouldBlock, "{dry}");
    assert!(!poll_readable(fd, 0), "readable with nothing to read");
    tap.write(&arp([0xff; 6], 1, peer, [100, 89, 0, 9], [100, 89, 0, 5]))
        .unwrap();
    assert!(poll_readable(fd, 0), "not woken for the answer");
    tap.read(&mut buf).unwrap();
    assert_eq!(buf[12..14], [0x08, 0x06]);
    assert_eq!(
        tap.read(&mut buf).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert!(!poll_readable(fd, 0), "still readable once drained");
}

/// Returns the gateways of the routes to `dst` through interface `index`
/// of the scope `scoped`.
fn gateways(index: u32, dst: &str, scoped: bool) -> Vec<Option<IpAddr>> {
    let dst: nethertun::Prefix = dst.parse().unwrap();
    route::list()
        .unwrap()
        .into_iter()
        .filter(|r| {
            r.index == index && r.route.destination() == dst && r.route.is_scoped() == scoped
        })
        .map(|r| r.route.gateway())
        .collect()
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_route_whose_addition_failed_is_not_installed() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.97.1.5/24".parse().unwrap())).unwrap();
    let dst = "10.71.0.0/16";
    let scoped = Route::new(dst.parse().unwrap())
        .with_gateway("100.97.1.1".parse().unwrap())
        .with_scope();
    let plain = Route::new(dst.parse().unwrap()).with_gateway("100.97.1.2".parse().unwrap());
    route::add(tun.index(), &scoped, None).unwrap();
    // The plain route waits scoped to the interface, where the scoped one
    // through the other gateway is: macOS refuses it, and the undo leaves
    // nothing of it, unscoped either.
    route::add(tun.index(), &plain, None).unwrap_err();
    assert_eq!(scopes(tun.index(), dst), [true]);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(scopes(tun.index(), dst), [true]);
    route::remove(tun.index(), &scoped, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), []);
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_replaced_routes_row_is_not_taken_for_it_again() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.98.1.5/24".parse().unwrap())).unwrap();
    let dst = "10.72.0.0/16";
    let first = Route::new(dst.parse().unwrap()).with_gateway("100.98.1.1".parse().unwrap());
    let second = Route::new(dst.parse().unwrap()).with_gateway("100.98.1.2".parse().unwrap());
    route::add(tun.index(), &first, None).unwrap();
    route::replace(tun.index(), &second, None).unwrap();
    route::remove(tun.index(), &second, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), []);
    // The system makes the first route anew, without the crate's mark: the
    // program's route stands on it, and its removal leaves it.
    let out = Command::new("/sbin/route")
        .args(["-n", "add", "-net", dst, "100.98.1.1"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    route::add(tun.index(), &first, None).unwrap();
    route::remove(tun.index(), &first, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), [false]);
    let _ = Command::new("/sbin/route")
        .args(["-n", "delete", "-net", dst])
        .output();
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn replacing_a_plain_route_leaves_the_scoped_one_asked_for() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.99.1.5/24".parse().unwrap())).unwrap();
    let dst = "10.73.0.0/16";
    let a: IpAddr = "100.99.1.1".parse().unwrap();
    let plain = Route::new(dst.parse().unwrap()).with_gateway(a);
    let scoped = plain.with_scope();
    let other = Route::new(dst.parse().unwrap()).with_gateway("100.99.1.2".parse().unwrap());
    route::add(tun.index(), &plain, None).unwrap();
    route::add(tun.index(), &scoped, None).unwrap();
    route::replace(tun.index(), &other, None).unwrap();
    assert_eq!(gateways(tun.index(), dst, false), [other.gateway()]);
    assert_eq!(gateways(tun.index(), dst, true), [Some(a)]);
    route::remove(tun.index(), &other, None).unwrap();
    route::remove(tun.index(), &scoped, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), []);
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_host_route_to_a_gateway_there_before_stays() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.97.2.5/24".parse().unwrap())).unwrap();
    let name = tun.name();
    let gateway = "172.31.249.1";
    // Another's host route to the gateway, carrying the mark the crate
    // gives the host routes it adds, as Apple's `route` sets it.
    let out = Command::new("/sbin/route")
        .args([
            "-n",
            "add",
            "-host",
            gateway,
            "-interface",
            &name,
            "-proto2",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let host = || says("/usr/sbin/netstat", &["-rn", "-f", "inet"]).contains(gateway);
    assert!(host());
    let route = Route::new("10.74.0.0/16".parse().unwrap())
        .with_gateway(gateway.parse().unwrap())
        .with_onlink();
    route::add(tun.index(), &route, None).unwrap();
    route::remove(tun.index(), &route, None).unwrap();
    assert!(
        host(),
        "{}",
        says("/usr/sbin/netstat", &["-rn", "-f", "inet"])
    );
    let _ = Command::new("/sbin/route")
        .args(["-n", "delete", "-host", gateway])
        .output();
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn many_long_domains_are_set_whole_and_none_is_searched() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("10.86.5.5/24".parse().unwrap())).unwrap();
    let server: IpAddr = "192.0.2.58".parse().unwrap();
    // More than one line of `scutil` holds: 64 domains of 41 bytes.
    let mut r = Resolvers::new([server]);
    for n in 0..64 {
        r = r.with_domain(&format!("d{n:02}{}.example", "x".repeat(30)));
    }
    resolver::set(tun.index(), &r, None).unwrap();
    let mut held: Vec<String> = resolver::list()
        .unwrap()
        .into_iter()
        .filter(|s| s.servers.contains(&server))
        .flat_map(|s| s.domains)
        .collect();
    held.sort();
    let mut want = r.domains().to_vec();
    want.sort();
    assert_eq!(held, want);
    // A domain the program gave for its names alone is no search domain.
    let dns = says("/usr/sbin/scutil", &["--dns"]);
    assert!(
        !dns.lines()
            .any(|l| l.contains("search domain") && l.contains("xxxxxxxxxx.example")),
        "{dns}"
    );
    resolver::remove(tun.index(), None).unwrap();
    let left = listed(".*");
    assert!(!left.contains(&format!("-{}", tun.name())), "{left}");
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn the_last_holder_of_a_shared_route_removes_it() {
    use std::io::Write;
    if !as_root() {
        return;
    }
    let dst = "10.75.0.0/16";
    let route = Route::new(dst.parse().unwrap()).with_gateway("100.97.3.1".parse().unwrap());
    // The other program: adds the route, or puts it in place of another
    // through the interface, says so, and removes it when told, then ends.
    if let Some(index) = std::env::var_os("NETHERTUN_HOLD") {
        let index = index.to_str().unwrap().parse().unwrap();
        if std::env::var_os("NETHERTUN_HOLD_REPLACED").is_some() {
            let first =
                Route::new(dst.parse().unwrap()).with_gateway("100.97.3.2".parse().unwrap());
            route::add(index, &first, None).unwrap();
            route::replace(index, &route, None).unwrap();
        } else {
            route::add(index, &route, None).unwrap();
        }
        println!("held");
        std::io::stdout().flush().unwrap();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        route::remove(index, &route, None).unwrap();
        std::process::exit(0);
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.97.3.5/24".parse().unwrap())).unwrap();
    // A row the other added, carrying the crate's mark, and one it put in
    // place of another, which carries none.
    for replaced in [false, true] {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--include-ignored",
                "--exact",
                "the_last_holder_of_a_shared_route_removes_it",
                "--test-threads=1",
                "--nocapture",
            ])
            .env("NETHERTUN_HOLD", tun.index().to_string());
        if replaced {
            command.env("NETHERTUN_HOLD_REPLACED", "1");
        }
        let other = Other::spawn(command, Duration::from_secs(60));
        other.wait_for("held");
        // This program stands on the other's row; the other lets go first.
        route::add(tun.index(), &route, None).unwrap();
        other.end();
        assert_eq!(scopes(tun.index(), dst), [false], "replaced: {replaced}");
        route::remove(tun.index(), &route, None).unwrap();
        assert_eq!(scopes(tun.index(), dst), [], "replaced: {replaced}");
    }
}

/// Another process of this test, with the lines it prints, held to one
/// deadline for all of its exchange: it is killed and reaped where it
/// passes the deadline or where a check fails before it ends.
struct Other {
    child: std::process::Child,
    input: Option<std::process::ChildStdin>,
    lines: std::sync::mpsc::Receiver<String>,
    end: std::time::Instant,
}

impl Other {
    /// Starts `command` with its input and output piped, to run for at
    /// most `limit`.
    fn spawn(mut command: Command, limit: Duration) -> Other {
        use std::io::BufRead;
        let mut child = command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let output = std::io::BufReader::new(child.stdout.take().unwrap());
        let (send, lines) = std::sync::mpsc::channel();
        // Ends when the child's output closes, as it does when the child
        // ends or is killed.
        std::thread::spawn(move || {
            for line in output.lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Other {
            child,
            input,
            lines,
            end: std::time::Instant::now() + limit,
        }
    }

    /// Waits for a line that holds `what`, and fails where the other
    /// program ends or the deadline passes first.
    fn wait_for(&self, what: &str) {
        loop {
            let left = self
                .end
                .saturating_duration_since(std::time::Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) if line.contains(what) => return,
                Ok(_) => {}
                Err(e) => panic!("the other program never said {what}: {e}"),
            }
        }
    }

    /// Closes the other program's input, which tells it to go on to its
    /// end, and checks that it ends, and passes, by the deadline.
    fn end(mut self) {
        drop(self.input.take());
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "the other program failed: {status}");
                return;
            }
            assert!(
                std::time::Instant::now() < self.end,
                "the other program did not end in time"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Kills the other program where it still runs, and reaps it.
impl Drop for Other {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_killed_runs_plain_route_leaves_a_scoped_row_it_stood_on() {
    if !as_root() {
        return;
    }
    let left = Tag::new(211).unwrap();
    let dst = "10.76.0.0/16";
    let route = Route::new(dst.parse().unwrap());
    // The killed run: adds the route and ends without removing it.
    if let Some(index) = std::env::var_os("NETHERTUN_LEAVE_PLAIN") {
        let index = index.to_str().unwrap().parse().unwrap();
        route::add(index, &route, Some(left)).unwrap();
        std::process::exit(0);
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.97.4.5/24".parse().unwrap())).unwrap();
    let name = tun.name();
    // Another's scoped row, carrying the crate's mark, as Apple's `route`
    // sets it.
    let out = Command::new("/sbin/route")
        .args([
            "-n",
            "add",
            "-net",
            dst,
            "-interface",
            &name,
            "-ifscope",
            &name,
            "-proto1",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let killed = Command::new(std::env::current_exe().unwrap())
        .args([
            "--include-ignored",
            "--exact",
            "a_killed_runs_plain_route_leaves_a_scoped_row_it_stood_on",
            "--test-threads=1",
        ])
        .env("NETHERTUN_LEAVE_PLAIN", tun.index().to_string())
        .output()
        .unwrap();
    assert!(killed.status.success(), "{killed:?}");
    assert_eq!(scopes(tun.index(), dst), [false, true]);
    // The next run with the tag removes the row the killed run put there,
    // and leaves the one it stood on.
    let _next = Tun::create(&Config::new("utun").with_tag(left)).unwrap();
    assert_eq!(scopes(tun.index(), dst), [true]);
    let _ = Command::new("/sbin/route")
        .args([
            "-n",
            "delete",
            "-net",
            dst,
            "-interface",
            &name,
            "-ifscope",
            &name,
        ])
        .output();
}

/// Runs Apple's `route` with `args`, and fails where it fails.
fn route_command(args: &[&str]) {
    let out = Command::new("/sbin/route").args(args).output().unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
}

/// Returns the MTUs of the routes to `dst` through interface `index`.
fn mtus(index: u32, dst: &str) -> Vec<Option<u32>> {
    let dst: nethertun::Prefix = dst.parse().unwrap();
    route::list()
        .unwrap()
        .into_iter()
        .filter(|r| r.index == index && r.route.destination() == dst)
        .map(|r| r.route.mtu())
        .collect()
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_route_refused_part_way_leaves_no_row() {
    if !as_root() {
        return;
    }
    let base = Config::new("utun").with_address("100.97.5.5/24".parse().unwrap());
    let tun = Tun::create(&base).unwrap();
    let dst = "10.77.0.0/16";
    // The system's route that drops its traffic, which a preferred route
    // would take the place of.
    route_command(&["-n", "add", "-net", dst, "127.0.0.1", "-blackhole"]);
    let preferred =
        Route::new(dst.parse().unwrap()).with_preference(Some(nethertun::Preference::Preferred));
    let e = tun.apply(&base.clone().with_route(preferred)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert_eq!(scopes(tun.index(), dst), []);
    assert_eq!(tun.config(), base);
    let e = route::add(tun.index(), &preferred, None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert_eq!(scopes(tun.index(), dst), []);
    // One in reserve comes after the system's, and takes nothing.
    let reserve = preferred.with_preference(Some(nethertun::Preference::Reserve));
    route::add(tun.index(), &reserve, None).unwrap();
    route::remove(tun.index(), &reserve, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), []);
    route_command(&["-n", "delete", "-net", dst]);
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn an_addresss_network_route_there_before_stays() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.97.6.5/24".parse().unwrap())).unwrap();
    let name = tun.name();
    let dst = "10.78.0.0/16";
    // Another's route to the network, carrying the mark the crate gives the
    // routes an address brings, as Apple's `route` sets it.
    route_command(&["-n", "add", "-net", dst, "-interface", &name, "-proto2"]);
    let address = "10.78.1.5/16".parse().unwrap();
    system::add_address(tun.index(), address, None).unwrap();
    system::remove_address(tun.index(), address, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), [false]);
    route_command(&["-n", "delete", "-net", dst]);
    // One the crate added goes with the address.
    system::add_address(tun.index(), address, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), [false]);
    system::remove_address(tun.index(), address, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), []);
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn an_address_leaves_the_route_a_preferred_one_displaced() {
    if !as_root() {
        return;
    }
    let make = |a: &str| Tun::create(&Config::new("utun").with_address(a.parse().unwrap()));
    let dst = "10.79.0.0/16";
    let preferred = Route::new(dst.parse().unwrap()).preferred();
    if let Ok(index) = std::env::var("NETHERTUN_PEER_INDEX") {
        let e = route::add(index.parse().unwrap(), &preferred, None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        return;
    }
    let (system_tun, preferred_tun, third) = (
        make("100.97.7.5/24").unwrap(),
        make("100.97.8.5/24").unwrap(),
        make("100.97.9.5/24").unwrap(),
    );
    route_command(&["-n", "add", "-net", dst, "-interface", &system_tun.name()]);
    route::add(preferred_tun.index(), &preferred, None).unwrap();
    // An address in the network on a third interface, while the preferred
    // route holds it: its route waits scoped, and goes with it.
    let address = "10.79.1.5/16".parse().unwrap();
    system::add_address(third.index(), address, None).unwrap();
    assert_eq!(scopes(third.index(), dst), [true]);
    system::remove_address(third.index(), address, None).unwrap();
    assert_eq!(scopes(third.index(), dst), []);
    // The system's route comes back as it was when the preferred one goes.
    route::remove(preferred_tun.index(), &preferred, None).unwrap();
    assert_eq!(scopes(system_tun.index(), dst), [false]);
    assert_eq!(scopes(preferred_tun.index(), dst), []);
    // An address's route that waited comes back unscoped where nothing
    // else holds the network.
    route_command(&["-n", "delete", "-net", dst]);
    route::add(preferred_tun.index(), &preferred, None).unwrap();
    system::add_address(third.index(), address, None).unwrap();
    assert_eq!(scopes(third.index(), dst), [true]);
    route::remove(preferred_tun.index(), &preferred, None).unwrap();
    assert_eq!(scopes(third.index(), dst), [false]);
    system::remove_address(third.index(), address, None).unwrap();
    assert_eq!(scopes(third.index(), dst), []);

    // In the other order the preferred route displaces the address's
    // route. Settling another destination while it waits must not forget
    // whose route it is. It goes with the address and stays gone.
    system::add_address(third.index(), address, None).unwrap();
    assert_eq!(scopes(third.index(), dst), [false]);
    // A second process cannot tell when the address goes. It must
    // leave the route in place.
    let refused = || {
        let peer = Command::new(std::env::current_exe().unwrap())
            .args([
                "--include-ignored",
                "--exact",
                "an_address_leaves_the_route_a_preferred_one_displaced",
                "--test-threads=1",
            ])
            .env("NETHERTUN_PEER_INDEX", preferred_tun.index().to_string())
            .output()
            .unwrap();
        assert!(peer.status.success(), "{peer:?}");
    };
    refused();
    assert_eq!(scopes(third.index(), dst), [false]);
    // Nor can the second process take over restoration of a route
    // displaced by this one.
    let plain = Route::new(dst.parse().unwrap());
    route::add(system_tun.index(), &plain, None).unwrap();
    refused();
    assert_eq!(scopes(system_tun.index(), dst), [false]);
    route::remove(system_tun.index(), &plain, None).unwrap();
    route::add(preferred_tun.index(), &preferred, None).unwrap();
    let scoped = Route::new(dst.parse().unwrap()).with_scope();
    for put in [route::add, route::replace] {
        let e = put(third.index(), &scoped, None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    }
    let other = Route::new("10.78.0.0/16".parse().unwrap());
    route::add(system_tun.index(), &other, None).unwrap();
    system::remove_address(third.index(), address, None).unwrap();
    route::remove(preferred_tun.index(), &preferred, None).unwrap();
    assert_eq!(scopes(third.index(), dst), []);
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_borrowed_rows_mtu_stays() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.97.10.5/24".parse().unwrap())).unwrap();
    let name = tun.name();
    for (dst, scoped) in [("10.80.0.0/16", true), ("10.83.0.0/16", false)] {
        // Another's row, carrying the crate's mark and an MTU of its own.
        let mut args = vec!["-n", "add", "-net", dst, "-interface", name.as_str()];
        if scoped {
            args.extend(["-ifscope", name.as_str()]);
        }
        args.extend(["-proto1", "-mtu", "1400"]);
        route_command(&args);
        let route = Route::new(dst.parse().unwrap()).with_mtu(1280);
        let route = if scoped { route.with_scope() } else { route };
        route::add(tun.index(), &route, None).unwrap_err();
        assert_eq!(mtus(tun.index(), dst), [Some(1400)], "{dst}");
        let mut args = vec!["-n", "delete", "-net", dst, "-interface", name.as_str()];
        if scoped {
            args.extend(["-ifscope", name.as_str()]);
        }
        route_command(&args);
    }
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_plain_route_added_twice_keeps_one_row() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.97.11.5/24".parse().unwrap())).unwrap();
    let dst = "10.81.0.0/16";
    let route = Route::new(dst.parse().unwrap());
    route::add(tun.index(), &route, None).unwrap();
    route::add(tun.index(), &route, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), [false]);
    // The interface's scoped row is free for a scoped route of its own.
    let scoped = Route::new(dst.parse().unwrap())
        .with_gateway("100.97.11.1".parse().unwrap())
        .with_scope();
    route::add(tun.index(), &scoped, None).unwrap();
    route::remove(tun.index(), &scoped, None).unwrap();
    route::remove(tun.index(), &route, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), []);
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_replacement_without_an_mtu_limits_nothing() {
    if !as_root() {
        return;
    }
    let tun =
        Tun::create(&Config::new("utun").with_address("100.97.12.5/24".parse().unwrap())).unwrap();
    let dst = "10.82.0.0/16";
    let gateway: IpAddr = "100.97.12.1".parse().unwrap();
    let limited = Route::new(dst.parse().unwrap())
        .with_gateway(gateway)
        .with_mtu(1280);
    let plain = Route::new(dst.parse().unwrap()).with_gateway(gateway);
    route::add(tun.index(), &limited, None).unwrap();
    assert_eq!(mtus(tun.index(), dst), [Some(1280)]);
    route::replace(tun.index(), &plain, None).unwrap();
    assert!(
        mtus(tun.index(), dst)
            .iter()
            .all(|m| m.is_none_or(|m| m >= 1500)),
        "{:?}",
        mtus(tun.index(), dst)
    );
    route::remove(tun.index(), &plain, None).unwrap();
    assert_eq!(scopes(tun.index(), dst), []);
}

/// Returns whether the account `daemon`, with its group, can move `folder`
/// to another name beside it, and moves it back where it can.
fn daemon_moves(folder: &std::path::Path) -> bool {
    let aside = folder.with_extension("moved");
    let out = Command::new("/usr/bin/sudo")
        .args(["-n", "-u", "daemon", "/bin/mv"])
        .args([folder, &aside])
        .output()
        .unwrap();
    let moved = aside.symlink_metadata().is_ok();
    assert_eq!(moved, out.status.success(), "{out:?}");
    if moved {
        std::fs::rename(&aside, folder).unwrap();
    }
    moved
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn no_other_account_can_move_the_records() {
    use std::os::unix::fs::{PermissionsExt, chown};
    if !as_root() {
        return;
    }
    // A folder of root's in one the group may write, as /var/run is, can
    // be moved: the check tells.
    let open = std::path::Path::new("/var/db").join(format!("nt-open-{}", std::process::id()));
    let inner = open.join("closed");
    std::fs::create_dir_all(&inner).unwrap();
    std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o775)).unwrap();
    chown(&open, Some(0), Some(1)).unwrap();
    let moved = daemon_moves(&inner);
    std::fs::remove_dir_all(&open).unwrap();
    assert!(moved);

    // Neither the crate's folder nor any above it can.
    let tag = Some(Tag::new(209).unwrap());
    let now = system::forwarding().unwrap();
    system::set_forwarding(now, tag).unwrap();
    let records = records();
    assert!(records.join("tag-209.lock").exists());
    for folder in records.canonicalize().unwrap().ancestors() {
        if folder.parent().is_some() {
            assert!(!daemon_moves(folder), "{}", folder.display());
        }
    }
    assert!(!daemon_moves(std::path::Path::new("/var")));
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn an_account_that_is_not_root_holds_no_tag() {
    if !as_root() {
        return;
    }
    // The folder is root's from here on.
    let now = system::forwarding().unwrap();
    system::set_forwarding(now, Some(Tag::new(208).unwrap())).unwrap();
    // The test beside this one, in a process of the account `nobody`: the
    // binary is copied where that account may run it.
    let copy =
        std::path::Path::new("/private/tmp").join(format!("nt-nobody-{}", std::process::id()));
    std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
    let out = Command::new("/usr/bin/sudo")
        .args(["-n", "-u", "nobody", "/usr/bin/env", "-u", "NETHERTUN_ROOT"])
        .arg(&copy)
        .args(["--exact", "a_tag_without_root_is_refused"])
        .output();
    std::fs::remove_file(&copy).unwrap();
    let out = out.unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
}

#[test]
fn a_tag_without_root_is_refused() {
    if std::env::var_os("NETHERTUN_ROOT").is_some() {
        return;
    }
    let now = system::forwarding().unwrap();
    let e = system::set_forwarding(now, Some(Tag::new(207).unwrap())).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn forwarding_put_back_by_hand_leaves_no_record() {
    if !as_root() {
        return;
    }
    let tag = Some(Tag::new(212).unwrap());
    let ledger = || std::fs::read_to_string(records().join("tag-212")).unwrap_or_default();
    let before = system::forwarding().unwrap();
    let changed = nethertun::Forwarding::new(!before.ipv4, before.ipv6);
    system::set_forwarding(changed, tag).unwrap();
    // The version that changed alone is recorded.
    assert!(ledger().contains("forwarding ipv4"), "{}", ledger());
    assert!(!ledger().contains("forwarding ipv6"), "{}", ledger());
    system::set_forwarding(before, tag).unwrap();
    assert!(!ledger().contains("forwarding"), "{}", ledger());
    assert_eq!(system::forwarding().unwrap(), before);
}

#[test]
#[ignore = "needs root: run it in a virtual machine kept for it"]
fn a_route_addition_waits_once_beside_another_to_its_destination() {
    if !as_root() {
        return;
    }
    let tun = |address: &str| {
        Tun::create(&Config::new("utun").with_address(address.parse().unwrap())).unwrap()
    };
    let a = tun("100.99.18.5/24");
    let b = tun("100.99.19.5/24");
    let c = tun("100.99.20.5/24");
    let path = Route::new("100.99.17.0/24".parse().unwrap());
    route::add(a.index(), &path, None).unwrap();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(records().join("held/.settling"))
        .unwrap();
    file.lock().unwrap();
    let start = std::time::Instant::now();
    let e = route::add(b.index(), &path.preferred(), None).unwrap_err();
    file.unlock().unwrap();
    assert_eq!(e.kind(), ErrorKind::TimedOut, "{e}");
    assert!(
        start.elapsed() < Duration::from_secs(8),
        "{:?}",
        start.elapsed()
    );
    // The failed addition left no preferred route to outrank this one.
    route::add(c.index(), &path.preferred(), None).unwrap();
    route::remove(c.index(), &path.preferred(), None).unwrap();
    route::remove(a.index(), &path, None).unwrap();
}

#[test]
#[ignore = "needs root in a virtual machine"]
fn a_route_through_a_gateway_cannot_stand_in_for_a_direct_one() {
    if !as_root() {
        return;
    }
    let plain = Route::new("10.77.0.0/16".parse().unwrap());
    let config = Config::new("utun")
        .with_address("100.97.1.5/24".parse().unwrap())
        .with_route(plain);
    let tun = Tun::create(&config).unwrap();
    route::remove(tun.index(), &plain, None).unwrap();
    let via = plain.with_gateway("100.97.1.1".parse().unwrap()).reserve();
    route::add(tun.index(), &via, None).unwrap();
    // macOS holds one route of the interface's own to a destination: the
    // change fails rather than take that one for the direct one.
    tun.apply(&config).unwrap_err();
    let direct = || {
        route::list().unwrap().iter().any(|r| {
            r.index == tun.index()
                && r.route.destination() == plain.destination()
                && r.route.gateway().is_none()
        })
    };
    assert!(!direct());
    route::remove(tun.index(), &via, None).unwrap();
    // The change sees the direct one missing, and gives it again.
    tun.apply(&config).unwrap();
    assert!(direct());
}
