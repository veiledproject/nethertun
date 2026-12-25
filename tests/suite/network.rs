//! What a phone's tunnel does while its networks change, while it sleeps,
//! and when the system takes it away. An app cannot bring any of it about.
//! On iOS each check says on the screen what the phone's user is to do, and
//! waits for it: `cargo xtask ios --network` runs them. On Android the
//! runner does it over `adb`, after the suite: `cargo xtask android`.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use nethertun::{Resolvers, Route, Tun, route, system};

use super::{
    WAIT, a_query_comes, another_app, at, comes_out, config, has_address, holds, prefix, settles,
    skip,
};

/// How long the user has for what a check asks.
const USER: Duration = Duration::from_secs(120);

/// How long the app, which asks for the records in turn, has asked nothing.
pub(crate) static SILENT: std::sync::OnceLock<fn() -> Duration> = std::sync::OnceLock::new();

/// Every check here, by its name.
pub(crate) const ALL: &[(&str, fn())] = &[
    (
        "a_reserve_takes_over_while_there_is_no_network",
        a_reserve_takes_over_while_there_is_no_network,
    ),
    (
        "a_full_tunnel_outlives_a_change_of_network",
        a_full_tunnel_outlives_a_change_of_network,
    ),
    ("a_tunnel_outlives_sleep", a_tunnel_outlives_sleep),
    (
        "a_tunnel_the_system_takes_away_is_told",
        a_tunnel_the_system_takes_away_is_told,
    ),
    (
        "a_tunnel_that_is_down_leaves_room_for_another",
        a_tunnel_that_is_down_leaves_room_for_another,
    ),
];

/// A change of the device: what its user is told to do, and the step the
/// runner on the computer takes instead.
struct Step {
    user: &'static str,
    runner: &'static str,
}

const ONLINE: Step = Step {
    user: "Turn airplane mode OFF, and Wi-Fi on",
    runner: "airplane off",
};
const OFFLINE: Step = Step {
    user: "Turn airplane mode ON, and Wi-Fi off",
    runner: "airplane on",
};
const NO_WIFI: Step = Step {
    user: "Turn Wi-Fi OFF in Settings, and leave mobile data on",
    runner: "wifi off",
};
const WIFI: Step = Step {
    user: "Turn Wi-Fi ON",
    runner: "wifi on",
};
const SLEEP: Step = Step {
    user: "Lock the phone for 30 seconds, then unlock it",
    runner: "sleep",
};

/// Has the runner take `step`, or the user, and waits until `done`.
fn change(step: &Step, done: impl Fn() -> bool) {
    let what = step.user;
    let how = if cfg!(target_os = "android") {
        format!("DO {}", step.runner)
    } else {
        format!("TELL {what}")
    };
    assert!(another_app(&how), "no app to ask in");
    let end = Instant::now() + USER;
    while !done() {
        assert!(
            Instant::now() < end,
            "not done in time: {what}: {:?}",
            route::defaults().unwrap()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    if !cfg!(target_os = "android") {
        another_app("TELL Thank you, checking");
    }
}

/// Returns the interfaces beside `tunnel` that an IPv4 default route of the
/// system's goes through.
fn uplinks(tunnel: u32) -> Vec<u32> {
    let mut all: Vec<u32> = route::defaults()
        .unwrap()
        .iter()
        .filter(|d| !d.ipv6 && d.index != tunnel)
        .map(|d| d.index)
        .collect();
    all.dedup();
    all
}

/// Returns the interfaces beside `tunnel` with a global IPv4 address, such
/// as Wi-Fi's and the mobile network's.
fn networks(tunnel: u32) -> Vec<String> {
    let mut all: Vec<String> = system::addresses()
        .unwrap()
        .into_iter()
        .filter(|a| a.index != tunnel)
        .filter(|a| match a.address.address() {
            IpAddr::V4(v) => !v.is_loopback() && !v.is_link_local(),
            IpAddr::V6(_) => false,
        })
        .map(|a| a.interface)
        .collect();
    all.sort();
    all.dedup();
    all
}

/// Returns whether another app's datagram to an address of the internet
/// comes out of `tun`, asking for a new one while it does not.
fn takes(tun: &Tun, what: &str) -> bool {
    (0..10).any(|_| {
        another_app(&format!("SEND 198.51.100.7 5000 {what}"));
        comes_out(tun, what.as_bytes())
    })
}

fn a_reserve_takes_over_while_there_is_no_network() {
    let tun = Tun::create(
        &config("nt-n1")
            .with_address(prefix(61, 5))
            .with_route(Route::new("0.0.0.0/0".parse().unwrap()).reserve()),
    )
    .unwrap();
    // Android moves a tunnel to another interface with each change of it.
    let inside = || holds(tun.index(), "0.0.0.0/0");
    let online = || !uplinks(tun.index()).is_empty();
    change(&ONLINE, online);
    assert!(settles(|| !inside()), "the reserve is in beside a network");
    let watch = route::Watch::new().unwrap();
    let _ = watch.changed(Duration::ZERO).unwrap();
    change(&OFFLINE, || !online());
    assert!(watch.changed(WAIT).unwrap(), "the watch saw no change");
    assert!(
        settles(inside),
        "the reserve stays out with no network: {:?}",
        route::defaults().unwrap()
    );
    assert!(takes(&tun, "reserve"), "the reserve carried nothing");
    change(&ONLINE, online);
    assert!(
        settles(|| !inside()),
        "the reserve stays in once the network is back: {:?}",
        route::defaults().unwrap()
    );
}

/// Checks that `tun` is as it was made, and carries another app's packets.
fn whole(tun: &Tun, was: (u32, &str), what: &str) {
    assert_eq!((tun.index(), tun.name().as_str()), was, "{what}");
    assert!(
        has_address(tun.index(), prefix(62, 5)),
        "{what}: its address went"
    );
    assert!(takes(tun, what), "{what}: it carries nothing");
}

fn a_full_tunnel_outlives_a_change_of_network() {
    let tun = Tun::create(
        &config("nt-n2")
            .with_address(prefix(62, 5))
            .with_route(Route::new("0.0.0.0/0".parse().unwrap())),
    )
    .unwrap();
    let (index, name) = (tun.index(), tun.name());
    let was = (index, name.as_str());
    whole(&tun, was, "before");
    let name = if cfg!(target_os = "android") {
        "wlan0"
    } else {
        "en0"
    };
    let wifi = || networks(index).iter().any(|n| n == name);
    change(&WIFI, wifi);
    change(&NO_WIFI, || !wifi());
    println!("the networks without Wi-Fi: {:?}", networks(index));
    whole(&tun, was, "without");
    change(&WIFI, wifi);
    whole(&tun, was, "again");
    // A new description still reaches it.
    tun.apply(&tun.config().with_route("10.98.0.0/16".parse().unwrap()))
        .unwrap();
    assert!(holds(tun.index(), "10.98.0.0/16"));
}

fn a_tunnel_outlives_sleep() {
    static LAST: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);
    let tun = Tun::create(
        &config("nt-n3")
            .with_address(prefix(62, 5))
            .with_route(Route::new("0.0.0.0/0".parse().unwrap())),
    )
    .unwrap();
    let (index, name) = (tun.index(), tun.name());
    whole(&tun, (index, name.as_str()), "awake");
    // The app hears nothing while the phone sleeps, and asks again after.
    let quiet = Instant::now();
    change(&SLEEP, || {
        // The runner answers once the device is awake again.
        if cfg!(target_os = "android") {
            return true;
        }
        let gap = SILENT.get().map_or(Duration::ZERO, |silent| silent());
        let mut last = LAST.lock().unwrap();
        if gap > Duration::from_secs(20) {
            *last = Some(Instant::now());
        }
        last.is_some_and(|l| l > quiet) && gap < Duration::from_secs(1)
    });
    whole(&tun, (index, name.as_str()), "woken");
}

/// The system takes an app's tunnel away when its user turns the VPN off or
/// starts another.
fn a_tunnel_the_system_takes_away_is_told() {
    let described = config("nt-n4")
        .with_address(prefix(62, 5))
        .with_route(Route::new("0.0.0.0/0".parse().unwrap()));
    let tun = Tun::create(&described).unwrap();
    let index = tun.index();
    let there = || {
        system::interfaces()
            .unwrap()
            .iter()
            .any(|i| i.index == index)
    };
    assert!(there() && takes(&tun, "held"));
    if !cfg!(target_os = "android") {
        return skip("only an Android emulator's shell takes a tunnel away");
    }
    another_app(&format!("DO take {}", tun.name()));
    if !settles(|| !there()) {
        return skip("the shell of this device takes no tunnel away");
    }
    // A reader is told at once, rather than left to wait for a packet.
    let began = Instant::now();
    let mut buf = [0; 2000];
    let e = loop {
        match tun.read(&mut buf) {
            Ok(_) => assert!(began.elapsed() < WAIT, "it still gives packets"),
            Err(e) => break e,
        }
    };
    assert_eq!(e.kind(), nethertun::ErrorKind::Gone, "{e}");
    assert!(began.elapsed() < WAIT, "the read waited");
    drop(tun);
    let next = Tun::create(&described).unwrap();
    assert!(takes(&next, "next"), "the next tunnel carries nothing");
}

/// Android switches the interface of a tunnel off when its user turns the
/// VPN off or starts another: the app then makes a new tunnel, though it
/// still holds the old one.
fn a_tunnel_that_is_down_leaves_room_for_another() {
    if !cfg!(target_os = "android") {
        return skip("only an Android emulator's shell takes a tunnel away");
    }
    let described = |n| {
        config("nt-n5")
            .with_address(prefix(n, 5))
            .with_route(Route::new(format!("10.{n}.0.0/16").parse().unwrap()))
    };
    let resolvers = |n| Resolvers::new([IpAddr::from(at(n, 53))]);
    let up = |tun: &Tun| {
        let all = system::interfaces().unwrap();
        all.iter().any(|i| i.index == tun.index() && i.up)
    };
    for (step, n) in [("down", 63), ("take", 65)] {
        let old = Tun::create(&described(n).with_resolvers(resolvers(n))).unwrap();
        assert!(up(&old));
        let e = Tun::create(&described(n + 1)).unwrap_err();
        assert_eq!(e.kind(), nethertun::ErrorKind::NameInUse, "{e}");
        another_app(&format!("DO {step} {}", old.name()));
        if !settles(|| !up(&old)) {
            return skip("the shell of this device takes no tunnel away");
        }
        let next = Tun::create(&described(n + 1)).unwrap();
        // The old one cannot come back over it.
        assert!(old.apply(&described(n + 2)).is_err(), "{step}");
        // It keeps its set of resolvers until it drops, and takes nothing of
        // the new one with it.
        let asked = described(n + 1).with_resolvers(resolvers(n + 1));
        let e = next.apply(&asked).unwrap_err();
        assert_eq!(e.kind(), nethertun::ErrorKind::Refused, "{e}");
        drop(old);
        assert!(up(&next), "{step}");
        assert!(has_address(next.index(), prefix(n + 1, 5)), "{step}");
        next.apply(&asked).unwrap();
        a_query_comes(&next, at(n + 1, 53), "next.nethertun.test");
    }
}
