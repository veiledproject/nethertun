//! Windows. The tests that make adapters need an administrator and
//! `wintun.dll` beside the test, so they run only where `NETHERTUN_ROOT`
//! is set: on a Windows machine kept for them. `NETHERTUN_TAP_INF` names
//! the `.inf` of `tap-windows6` to install, and `NETHERTUN_WINTUN` a
//! `wintun.dll` to hand over.

#![cfg(windows)]

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use nethertun::route;
use nethertun::{Capability, Config, ErrorKind, Setup, Tap, TapMode, Tun, supported};

/// Returns whether the test may make adapters, and says so where it may
/// not.
fn as_admin() -> bool {
    let ok = std::env::var_os("NETHERTUN_ROOT").is_some();
    if !ok {
        eprintln!("skipped: runs only on a Windows machine kept for it");
    }
    ok
}

/// Returns whether this process can make native TAP adapters. On a
/// native build, set `NETHERTUN_TAP_INF` to install the driver if absent.
fn native_tap() -> bool {
    if supported(Capability::CreateNativeTap) {
        return true;
    }
    let Some(inf) = std::env::var_os("NETHERTUN_TAP_INF") else {
        eprintln!(
            "skipped: native TAP is unavailable to this process and NETHERTUN_TAP_INF is unset"
        );
        return false;
    };
    nethertun::install_tap_driver(&inf).unwrap();
    assert!(supported(Capability::CreateNativeTap));
    true
}

#[test]
fn what_windows_offers_is_told() {
    assert!(supported(Capability::CreateTun));
    assert!(supported(Capability::CreateEmulatedTap));
    assert!(!supported(Capability::UseRoutingRules));
    let _ = route::defaults().unwrap();
}

#[test]
#[ignore = "needs an administrator, and NETHERTUN_TAP_INF naming the .inf of tap-windows6"]
fn the_tap_driver_is_installed_from_its_package() {
    if !as_admin() {
        return;
    }
    let Some(inf) = std::env::var_os("NETHERTUN_TAP_INF") else {
        eprintln!("skipped: NETHERTUN_TAP_INF names no driver package");
        return;
    };
    nethertun::install_tap_driver(&inf).unwrap();
    // Again, with the driver in place already.
    nethertun::install_tap_driver(&inf).unwrap();
    assert!(supported(Capability::CreateNativeTap));
}

#[test]
#[ignore = "needs an administrator and an adapter of tap-windows6"]
fn a_tap_adapter_windows_restarts_gets_its_settings_again() {
    if !as_admin() || !native_tap() {
        return;
    }
    let address: nethertun::Prefix = "100.92.4.5/24".parse().unwrap();
    let beside: nethertun::Prefix = "100.92.4.6/24".parse().unwrap();
    let to: nethertun::Prefix = "198.51.100.0/24".parse().unwrap();
    let also: nethertun::Prefix = "203.0.113.0/24".parse().unwrap();
    let tap = Tap::create(
        &Config::new("nt-tap4")
            .with_tap_mode(TapMode::Native)
            .with_mtu(1400)
            .with_address(address)
            .with_route(nethertun::Route::new(to)),
    )
    .unwrap();
    let index = tap.index();
    nethertun::system::add_address(index, beside, None).unwrap();
    route::add(index, &nethertun::Route::new(also), None).unwrap();
    let whole = || {
        let held: Vec<_> = nethertun::system::addresses()
            .unwrap()
            .into_iter()
            .filter(|a| a.index == index)
            .map(|a| a.address)
            .collect();
        let mtu = nethertun::system::interfaces()
            .unwrap()
            .into_iter()
            .find(|i| i.index == index)
            .map(|i| i.mtu);
        held.contains(&address)
            && held.contains(&beside)
            && mtu == Some(1400)
            && route_to(index, "198.51.100.0/24").is_some()
            && route_to(index, "203.0.113.0/24").is_some()
    };
    assert!(whole());
    let mut buf = vec![0; 2000];
    for _ in 0..2 {
        outside("Restart-NetAdapter -Name nt-tap4 -Confirm:$false");
        // The program goes on reading, which finds the device back.
        let end = Instant::now() + Duration::from_secs(40);
        loop {
            if tap.readable(Duration::from_millis(100)).unwrap() {
                tap.read(&mut buf).unwrap();
            }
            if whole() {
                break;
            }
            assert!(Instant::now() < end, "its settings never came back");
        }
    }
    // What it was given again is still its own to take back.
    tap.apply(&Config::new("nt-tap4").with_tap_mode(TapMode::Native))
        .unwrap();
    assert!(route_to(index, "198.51.100.0/24").is_none());
    assert!(
        !nethertun::system::addresses()
            .unwrap()
            .iter()
            .any(|a| a.index == index && a.address == address)
    );
}

#[test]
#[ignore = "needs an administrator and an adapter of tap-windows6"]
fn a_tap_windows6_adapter_carries_frames() {
    if !as_admin() || !native_tap() {
        return;
    }
    let tap = Tap::create(
        &Config::new("nt-tap2")
            .with_tap_mode(TapMode::Native)
            .with_address("100.92.0.5/24".parse().unwrap()),
    )
    .unwrap();
    assert_eq!(tap.mode(), TapMode::Native);
    assert_eq!(tap.name(), "nt-tap2");
    let socket = UdpSocket::bind("100.92.0.5:0").unwrap();
    socket.send_to(b"x", "100.92.0.9:5000").unwrap();
    let mut buf = vec![0; 2000];
    // One deadline for every frame: frames of other kinds may keep coming,
    // and none read after it counts.
    let end = Instant::now() + Duration::from_secs(10);
    let mut others = 0;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "no ARP request came in time, and {others} other frames"
        );
        assert!(
            tap.readable(left).unwrap(),
            "no ARP request came, and {others} other frames"
        );
        let n = tap.read(&mut buf).unwrap();
        assert!(
            Instant::now() <= end,
            "no ARP request came in time, and {others} other frames"
        );
        if n >= 42 && buf[12..14] == [0x08, 0x06] && buf[38..42] == [100, 92, 0, 9] {
            break;
        }
        others += 1;
    }
}

/// Reads what the device has until it stays quiet for a moment, within a
/// bound, and returns whether it did.
fn drained(device: &nethertun::Device) -> bool {
    let mut buf = vec![0; 65_536];
    let end = Instant::now() + Duration::from_secs(20);
    while Instant::now() < end {
        if !device.readable(Duration::from_millis(500)).unwrap() {
            return true;
        }
        device.read(&mut buf).unwrap();
    }
    false
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_drained_ring_is_not_readable() {
    if !as_admin() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-drain0").with_address("100.96.0.5/24".parse().unwrap()))
        .unwrap();
    // The system sends a few packets of its own to a new interface; once
    // they are read, nothing is there, and a look says so.
    assert!(drained(tun.device()), "the device never went quiet");
    let device = tun.device();
    device.set_nonblocking(true).unwrap();
    // A packet may arrive between the look and the read. Keep draining
    // until both see an empty ring. With no other reader, a look that
    // found a packet must always be followed by one.
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        let ready = device.readable(Duration::ZERO).unwrap();
        match device.read(&mut [0; 2000]) {
            Ok(n) => assert_ne!(n, 0),
            Err(e) => {
                assert_eq!(e.kind(), ErrorKind::WouldBlock, "{e}");
                assert!(!ready, "an empty ring was readable");
                return;
            }
        }
    }
    panic!("the ring never emptied");
}

/// The longest another process of a test runs before it counts as stuck.
/// It is no measure of speed: on a loaded machine PowerShell alone can take
/// over ten seconds to start, and some processes start it several times.
const STUCK: Duration = Duration::from_secs(240);

/// Runs the test `name` again in a process of its own with `case` in
/// `NETHERTUN_CASE`, and fails where it fails or runs longer than
/// `limit`, which it is killed at: a case that would never end fails
/// rather than hold the run.
fn supervised(name: &str, case: &str, limit: Duration) {
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--nocapture", name])
        .env("NETHERTUN_CASE", case)
        .spawn()
        .unwrap();
    let end = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "{case} failed");
            return;
        }
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{case} ran past {} s", limit.as_secs());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn an_idle_handover_ends_when_the_engine_closes_or_the_helper_stops() {
    use nethertun::Handover;
    const NAME: &str = "an_idle_handover_ends_when_the_engine_closes_or_the_helper_stops";
    if !as_admin() {
        return;
    }
    let Ok(case) = std::env::var("NETHERTUN_CASE") else {
        // Each case in a process of its own, which is killed where it
        // would never end.
        for case in ["closes", "stops", "waits"] {
            supervised(NAME, case, STUCK);
        }
        return;
    };
    let account = std::env::var("USERNAME").unwrap();
    let tun = Tun::create(&Config::new("nt-idle0").with_address("100.97.0.5/24".parse().unwrap()))
        .unwrap();
    assert!(drained(tun.device()), "the device never went quiet");
    let handover = Handover::listen("nt-idle0", &account).unwrap();
    match case.as_str() {
        // The engine closes its device without a packet on either side.
        "closes" => std::thread::scope(|s| {
            let sending = s.spawn(|| handover.send(tun.device(), Duration::from_secs(10)));
            let device = Handover::receive("nt-idle0", Duration::from_secs(10)).unwrap();
            std::thread::sleep(Duration::from_millis(500));
            drop(device);
            let start = Instant::now();
            sending.join().unwrap().unwrap();
            assert!(start.elapsed() < Duration::from_secs(5));
        }),
        // The helper stops while the engine holds its device.
        "stops" => std::thread::scope(|s| {
            let sending = s.spawn(|| handover.send(tun.device(), Duration::from_secs(10)));
            let device = Handover::receive("nt-idle0", Duration::from_secs(10)).unwrap();
            std::thread::sleep(Duration::from_millis(500));
            let start = Instant::now();
            handover.stop();
            sending.join().unwrap().unwrap();
            assert!(start.elapsed() < Duration::from_secs(5));
            // The engine's next read learns that the device is gone.
            let e = device.read(&mut [0; 2000]).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Gone, "{e} ({:?})", e.raw_os_error());
            drop(device);
        }),
        // A stop while no engine has come ends the wait for one.
        _ => std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(500));
                handover.stop();
            });
            let start = Instant::now();
            let e = handover
                .send(tun.device(), Duration::from_secs(30))
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Stopped, "{e}");
            assert!(start.elapsed() < Duration::from_secs(5));
        }),
    }
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_busy_helper_times_out_and_a_wait_holds_no_nonblocking_read() {
    use nethertun::Handover;
    if !as_admin() {
        return;
    }
    let account = std::env::var("USERNAME").unwrap();
    let tun = Tun::create(&Config::new("nt-busy0").with_address("100.108.0.5/24".parse().unwrap()))
        .unwrap();
    assert!(drained(tun.device()), "the device never went quiet");
    let handover = Handover::listen("nt-busy0", &account).unwrap();
    std::thread::scope(|s| {
        let sending = s.spawn(|| handover.send(tun.device(), Duration::from_secs(10)));
        let device = Handover::receive("nt-busy0", Duration::from_secs(10)).unwrap();
        // A second engine finds the helper's one pipe busy until its time
        // is up.
        let start = Instant::now();
        let e = Handover::receive("nt-busy0", Duration::from_secs(1)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut, "{e}");
        assert!(start.elapsed() < Duration::from_secs(5));
        // A long wait on one thread holds no non-blocking read of another.
        device.set_nonblocking(true).unwrap();
        std::thread::scope(|w| {
            w.spawn(|| device.readable(Duration::from_secs(3)));
            std::thread::sleep(Duration::from_millis(300));
            let start = Instant::now();
            match device.read(&mut [0; 2000]) {
                Ok(_) => {}
                Err(e) => assert_eq!(e.kind(), ErrorKind::WouldBlock, "{e}"),
            }
            assert!(
                start.elapsed() < Duration::from_secs(1),
                "a non-blocking read waited {:?}",
                start.elapsed()
            );
        });
        drop(device);
        sending.join().unwrap().unwrap();
    });
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_refused_route_leaves_the_systems_route() {
    use nethertun::Route;
    if !as_admin() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-lent1").with_address("100.98.0.5/24".parse().unwrap()))
        .unwrap();
    let network = || {
        route::list().unwrap().into_iter().find(|r| {
            r.index == tun.index() && r.route.destination() == "100.98.0.0/24".parse().unwrap()
        })
    };
    let end = Instant::now() + Duration::from_secs(10);
    while network().is_none() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    let before = network().expect("Windows added no route to the address's network");
    // Windows holds a scoped route and one in reserve by metrics the crate
    // does not set on a route of the system's: each is refused, and the
    // system's route stays as it was.
    let same = Route::new("100.98.0.0/24".parse().unwrap());
    for refused in [same.reserve(), same.with_scope()] {
        route::add(tun.index(), &refused, None).unwrap_err();
        let after = network().expect("the system's route went");
        assert_eq!(after.metric, before.metric);
    }
}

#[test]
#[ignore = "needs an administrator and the tap-windows6 driver in the driver store"]
fn the_crates_own_tap_adapter_is_made_and_removed() {
    use nethertun::Tag;
    if !as_admin() || !native_tap() {
        return;
    }
    let tag = Tag::new(203).unwrap();
    let config = Config::new("nt-tap3")
        .with_tag(tag)
        .with_tap_mode(TapMode::Native);
    if std::env::var_os("NETHERTUN_LEAVE").is_some() {
        // The run that is killed: it ends without dropping its adapter,
        // and the system closes the adapter's device.
        let left = Tap::create(&config).unwrap();
        std::mem::forget(left);
        std::process::exit(0);
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "the_crates_own_tap_adapter_is_made_and_removed",
        ])
        .env("NETHERTUN_LEAVE", "1")
        .status()
        .unwrap();
    assert!(status.success());
    // The next run with the tag removes what the killed one left before it
    // makes its own, under the same name.
    let next = Tap::create(&config).unwrap();
    assert_eq!(next.mode(), TapMode::Native);
    assert_eq!(next.name(), "nt-tap3");
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_route_the_system_holds_stays_when_the_programs_goes() {
    use nethertun::Route;
    if !as_admin() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-lent0").with_address("100.95.0.5/24".parse().unwrap()))
        .unwrap();
    // The route to the address's network, which Windows adds itself.
    let network = || {
        route::list().unwrap().into_iter().find(|r| {
            r.index == tun.index() && r.route.destination() == "100.95.0.0/24".parse().unwrap()
        })
    };
    let end = Instant::now() + Duration::from_secs(10);
    while network().is_none() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    let before = network().expect("Windows added no route to the address's network");
    // The program asks for the same route, then for it no more: the
    // route is the system's, and stays as it was.
    let same = Route::new("100.95.0.0/24".parse().unwrap());
    route::add(tun.index(), &same, None).unwrap();
    assert_eq!(network().and_then(|r| r.metric), before.metric);
    route::remove(tun.index(), &same, None).unwrap();
    assert_eq!(network().and_then(|r| r.metric), before.metric);
}

#[test]
fn a_handed_library_that_is_no_library_is_refused() {
    let e = nethertun::setup(&Setup::new().with_wintun(b"not a library")).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
}

#[test]
#[ignore = "needs an administrator, wintun.dll beside the test and NETHERTUN_WINTUN naming a DLL"]
fn a_handed_wintun_makes_the_adapter() {
    if !as_admin() {
        return;
    }
    let Some(path) = std::env::var_os("NETHERTUN_WINTUN") else {
        eprintln!("skipped: NETHERTUN_WINTUN names no wintun.dll");
        return;
    };
    let dll = std::fs::read(path).unwrap();
    // Give setup its own process, as a program would at startup.
    if std::env::var_os("NETHERTUN_CASE").is_none() {
        // Start the child immediately after close. Under x64 emulation
        // it can otherwise miss the overlap with Wintun's cleanup.
        drop(Tun::create(&Config::new("nt-beside0")).unwrap());
        supervised("a_handed_wintun_makes_the_adapter", "embedded", STUCK);
        // Once the program has used the DLL beside it, even after the
        // adapter closes, it cannot switch to a second copy.
        let e = nethertun::setup(&Setup::new().with_wintun(&dll)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        drop(Tun::create(&Config::new("nt-beside1")).unwrap());
        return;
    }
    nethertun::setup(&Setup::new().with_wintun(&dll)).unwrap();
    // Again, with the library in place already.
    nethertun::setup(&Setup::new().with_wintun(&dll)).unwrap();
    let tun = Tun::create(&Config::new("nt-embed0").with_address("100.94.0.5/24".parse().unwrap()))
        .unwrap();
    assert_eq!(tun.device().kind(), nethertun::Kind::Tun);
    nethertun::setup(&Setup::new().with_wintun(&dll)).unwrap();
    let e = nethertun::setup(&Setup::new().with_wintun(b"MZother")).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_route_two_programs_hold_stays_until_both_let_go() {
    use nethertun::Route;
    use std::io::BufRead;
    if !as_admin() {
        return;
    }
    let route =
        Route::new("100.99.1.0/24".parse().unwrap()).with_gateway("100.99.0.1".parse().unwrap());
    let listed = |index: u32| {
        route::list().unwrap().into_iter().any(|r| {
            r.index == index
                && r.route.destination() == route.destination()
                && r.route.gateway() == route.gateway()
        })
    };
    if let Some(index) = std::env::var_os("NETHERTUN_SHARE") {
        // The other program: it adds the route, and removes it when told.
        let index: u32 = index.to_str().unwrap().parse().unwrap();
        let mut told = std::io::stdin().lock().lines();
        route::add(index, &route, None).unwrap();
        println!("shared: added");
        told.next();
        route::remove(index, &route, None).unwrap();
        println!("shared: removed");
        told.next();
        return;
    }
    let tun = Tun::create(&Config::new("nt-share0").with_address("100.99.0.5/24".parse().unwrap()))
        .unwrap();
    // Each order of letting go: the other program, which made the route,
    // first, and then this one first, while the other runs on.
    for other_first in [true, false] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--ignored",
                "--exact",
                "--nocapture",
                "a_route_two_programs_hold_stays_until_both_let_go",
            ])
            .env("NETHERTUN_SHARE", tun.index().to_string());
        let mut other = Other::spawn(command, Duration::from_secs(120));
        other.wait_for("shared: added");
        route::add(tun.index(), &route, None).unwrap();
        if other_first {
            // The route stays while this program holds it, and goes when it
            // lets go.
            other.tell();
            other.wait_for("shared: removed");
            assert!(
                listed(tun.index()),
                "the route went while this program held it"
            );
            route::remove(tun.index(), &route, None).unwrap();
            assert!(!listed(tun.index()), "the route stayed after both let go");
        } else {
            // The route stays while the other holds it, and goes when the
            // other, the last to hold it, lets go.
            route::remove(tun.index(), &route, None).unwrap();
            assert!(
                listed(tun.index()),
                "the route went while the other program held it"
            );
            other.tell();
            other.wait_for("shared: removed");
            assert!(!listed(tun.index()), "the route stayed after both let go");
        }
        other.end();
    }
}

/// Another process of this test, with the lines it prints, held to one
/// deadline for all of its exchange: it is killed and reaped where it
/// passes the deadline or where a check fails before it ends.
struct Other {
    child: std::process::Child,
    input: Option<std::process::ChildStdin>,
    lines: std::sync::mpsc::Receiver<String>,
    end: Instant,
}

impl Other {
    /// Starts `command` with its input and output piped, to run for at
    /// most `limit`.
    fn spawn(mut command: std::process::Command, limit: Duration) -> Other {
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
            end: Instant::now() + limit,
        }
    }

    /// Waits for a line that holds `what`, and fails where the other
    /// program ends or the deadline passes first.
    fn wait_for(&self, what: &str) {
        self.line_with(what);
    }

    fn line_with(&self, what: &str) -> String {
        loop {
            let left = self.end.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) if line.contains(what) => return line,
                Ok(_) => {}
                Err(e) => panic!("the other program never said {what}: {e}"),
            }
        }
    }

    /// Writes a line to the other program, which tells it to go on.
    fn tell(&mut self) {
        use std::io::Write;
        writeln!(self.input.as_mut().unwrap()).unwrap();
    }

    /// Closes the other program's input, and checks that it ends, and
    /// passes, by the deadline.
    fn end(mut self) {
        drop(self.input.take());
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "the other program failed: {status}");
                return;
            }
            assert!(
                Instant::now() < self.end,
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

/// Returns the command of Windows PowerShell, without the module path that
/// PowerShell 7 leaves to what it starts: its modules are of another
/// edition, and `Get-Acl` then fails to load.
fn powershell() -> std::process::Command {
    let mut command = std::process::Command::new("powershell");
    command.env_remove("PSModulePath");
    command
}

/// Runs `command` in the system's PowerShell, as a change made outside the
/// crate, and fails where it fails.
fn outside(command: &str) {
    let status = powershell()
        .args(["-NoProfile", "-NonInteractive", "-Command", command])
        .status()
        .unwrap();
    assert!(status.success(), "{command}");
}

/// Returns the route to `destination` through interface `index` that the
/// system holds, with its metric.
fn route_to(index: u32, destination: &str) -> Option<route::SystemRoute> {
    let destination: nethertun::Prefix = destination.parse().unwrap();
    route::list()
        .unwrap()
        .into_iter()
        .find(|r| r.index == index && r.route.destination() == destination)
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_change_that_fails_leaves_the_routes_it_never_added() {
    use nethertun::Route;
    if !as_admin() {
        return;
    }
    let config = Config::new("nt-undo0").with_address("100.102.0.5/24".parse().unwrap());
    let tun = Tun::create(&config).unwrap();
    let index = tun.index();
    // Two routes of someone else's through the interface.
    for (dst, metric) in [("100.102.2.0/24", 7), ("100.102.3.0/24", 8)] {
        outside(&format!(
            "New-NetRoute -DestinationPrefix {dst} -InterfaceIndex {index} -NextHop 100.102.0.1 -RouteMetric {metric} -PolicyStore ActiveStore | Out-Null"
        ));
    }
    let before = [
        route_to(index, "100.102.2.0/24").expect("the first route was not made"),
        route_to(index, "100.102.3.0/24").expect("the second route was not made"),
    ];
    // A free route is added, the next is refused, as Windows keeps a route
    // in reserve by a metric the crate does not set on another's route, and
    // the last is never tried: the change is undone, and only the route it
    // added goes.
    let g = "100.102.0.1".parse().unwrap();
    let change = config
        .clone()
        .with_route(Route::new("100.102.1.0/24".parse().unwrap()).with_gateway(g))
        .with_route(
            Route::new("100.102.2.0/24".parse().unwrap())
                .with_gateway(g)
                .reserve(),
        )
        .with_route(Route::new("100.102.3.0/24".parse().unwrap()).with_gateway(g));
    tun.apply(&change).unwrap_err();
    assert!(route_to(index, "100.102.1.0/24").is_none());
    for b in &before {
        let after = route_to(index, &b.route.destination().to_string());
        assert_eq!(
            after.map(|a| a.metric),
            Some(b.metric),
            "{}",
            b.route.destination()
        );
    }
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_route_of_another_scope_leaves_the_first() {
    use nethertun::Route;
    if !as_admin() {
        return;
    }
    let tun =
        Tun::create(&Config::new("nt-scope0").with_address("100.103.0.5/24".parse().unwrap()))
            .unwrap();
    let plain = Route::new("100.103.9.9/32".parse().unwrap());
    route::add(tun.index(), &plain, None).unwrap();
    // Windows holds one route of the two: the second is refused, and the
    // first stays as it was.
    let e = route::add(tun.index(), &plain.with_scope(), None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    let held = route_to(tun.index(), "100.103.9.9/32").expect("the first route went");
    assert!(!held.route.is_scoped());
    let e = route::add(tun.index(), &plain.preferred(), None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(route_to(tun.index(), "100.103.9.9/32").is_some());
    route::remove(tun.index(), &plain, None).unwrap();
    assert!(route_to(tun.index(), "100.103.9.9/32").is_none());
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_scoped_replacement_leaves_another_interfaces_scoped_route() {
    use nethertun::Route;
    if !as_admin() {
        return;
    }
    let a = Tun::create(&Config::new("nt-scope1").with_address("100.104.0.5/24".parse().unwrap()))
        .unwrap();
    let b = Tun::create(&Config::new("nt-scope2").with_address("100.104.1.5/24".parse().unwrap()))
        .unwrap();
    let host = Route::new("100.104.9.9/32".parse().unwrap()).with_scope();
    route::add(a.index(), &host, None).unwrap();
    route::replace(b.index(), &host.preferred(), None).unwrap();
    let on_a = route_to(a.index(), "100.104.9.9/32").expect("a's scoped route went");
    assert!(on_a.route.is_scoped());
    assert!(route_to(b.index(), "100.104.9.9/32").is_some_and(|r| r.route.is_scoped()));
    route::remove(b.index(), &host.preferred(), None).unwrap();
    route::remove(a.index(), &host, None).unwrap();
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_preferred_route_with_an_mtu_is_held() {
    use nethertun::Route;
    if !as_admin() {
        return;
    }
    let tun = Tun::create(
        &Config::new("nt-mtu0")
            .with_mtu(1500)
            .with_address("100.106.0.5/24".parse().unwrap()),
    )
    .unwrap();
    let route = Route::new("100.107.0.0/16".parse().unwrap())
        .preferred()
        .with_mtu(1000);
    route::add(tun.index(), &route, None).unwrap();
    let held = route_to(tun.index(), "100.107.0.0/16").expect("the route is not there");
    assert_eq!(held.route.mtu(), Some(1000));
    assert_eq!(
        held.route.preference(),
        Some(nethertun::Preference::Preferred)
    );
    route::remove(tun.index(), &route, None).unwrap();
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn an_address_the_adapter_held_stays_when_the_description_lets_go() {
    use nethertun::system;
    if !as_admin() {
        return;
    }
    let config = Config::new("nt-addr0").with_address("100.105.0.5/24".parse().unwrap());
    let tun = Tun::create(&config).unwrap();
    let index = tun.index();
    outside(&format!(
        "New-NetIPAddress -InterfaceIndex {index} -IPAddress 100.105.0.7 -PrefixLength 24 -PolicyStore ActiveStore | Out-Null"
    ));
    let other: nethertun::Prefix = "100.105.0.7/24".parse().unwrap();
    let held = || {
        system::addresses()
            .unwrap()
            .iter()
            .any(|a| a.index == index && a.address == other)
    };
    assert!(held());
    // The description takes the address the adapter held, then lets go of
    // it: it stays someone else's.
    tun.apply(&config.clone().with_address(other)).unwrap();
    tun.apply(&config).unwrap();
    assert!(held(), "the address the adapter held went");
    // One the interface gave goes.
    let own: nethertun::Prefix = "100.105.0.8/24".parse().unwrap();
    tun.apply(&config.clone().with_address(own)).unwrap();
    tun.apply(&config).unwrap();
    assert!(
        !system::addresses()
            .unwrap()
            .iter()
            .any(|a| a.index == index && a.address == own)
    );
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_replaced_route_leaves_nothing_in_the_ledger() {
    use nethertun::{Route, Tag};
    if !as_admin() {
        return;
    }
    let tag = Tag::new(204).unwrap();
    let tun = Tun::create(&Config::new("nt-repl0").with_address("100.100.0.5/24".parse().unwrap()))
        .unwrap();
    let host: nethertun::Prefix = "100.100.9.9/32".parse().unwrap();
    let first = Route::new(host).with_gateway("100.100.0.1".parse().unwrap());
    let second = Route::new(host).with_gateway("100.100.0.2".parse().unwrap());
    // The ledger is read where the crate writes it, as it proves by holding
    // each route while it is there.
    let ledger = std::path::Path::new(&std::env::var_os("ProgramFiles").unwrap())
        .join("nethertun")
        .join("ledger")
        .join("tag-204");
    let read = || match std::fs::read_to_string(&ledger) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => panic!("the ledger could not be read: {e}"),
    };
    route::add(tun.index(), &first, Some(tag)).unwrap();
    let kept = read();
    assert!(
        kept.contains("100.100.9.9/32") && kept.contains("100.100.0.1"),
        "the ledger keeps {kept:?}"
    );
    route::replace(tun.index(), &second, Some(tag)).unwrap();
    let kept = read();
    assert!(
        kept.contains("100.100.0.2") && !kept.contains("100.100.0.1"),
        "the ledger keeps {kept:?}"
    );
    route::remove(tun.index(), &second, Some(tag)).unwrap();
    // Of these routes, nothing is left for a later run with the tag to
    // take back.
    let kept = read();
    assert!(
        !kept.contains("100.100.9.9/32"),
        "the ledger keeps {kept:?}"
    );
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn resolvers_set_again_under_another_tag_take_the_place_of_the_first() {
    use nethertun::{Resolvers, Tag, resolver};
    if !as_admin() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-dns0").with_address("100.101.0.5/24".parse().unwrap()))
        .unwrap();
    let held = |domain: &str| {
        resolver::list()
            .unwrap()
            .into_iter()
            .any(|r| r.domains.iter().any(|d| d == domain))
    };
    let first = Resolvers::new(["100.101.0.53".parse().unwrap()]).with_domain("first.example");
    let second = Resolvers::new(["100.101.0.54".parse().unwrap()]).with_domain("second.example");
    resolver::set(tun.index(), &first, Some(Tag::new(205).unwrap())).unwrap();
    assert!(held("first.example"));
    resolver::set(tun.index(), &second, None).unwrap();
    assert!(held("second.example"));
    assert!(!held("first.example"), "the first set stayed");
    resolver::set(tun.index(), &first, Some(Tag::new(206).unwrap())).unwrap();
    assert!(!held("second.example"), "the untagged set stayed");
    resolver::remove(tun.index(), Some(Tag::new(206).unwrap())).unwrap();
    assert!(!held("first.example") && !held("second.example"));
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn resolvers_of_a_description_and_given_apart_take_each_others_place() {
    use nethertun::{Resolvers, Tag, resolver};
    if !as_admin() {
        return;
    }
    let server = "100.109.0.53".parse().unwrap();
    let every = Resolvers::new([server]);
    let tun = Tun::create(
        &Config::new("nt-dns1")
            .with_address("100.109.0.5/24".parse().unwrap())
            .with_resolvers(every),
    )
    .unwrap();
    // The rule for every name, with the server, and one for a domain.
    let root = || {
        resolver::list()
            .unwrap()
            .into_iter()
            .any(|r| r.domains.is_empty() && r.servers == [server])
    };
    let domain = || {
        resolver::list()
            .unwrap()
            .into_iter()
            .any(|r| r.domains.iter().any(|d| d == "apart.example"))
    };
    assert!(root());
    let apart = Resolvers::new(["100.109.0.54".parse().unwrap()]).with_domain("apart.example");
    resolver::set(tun.index(), &apart, Some(Tag::new(207).unwrap())).unwrap();
    assert!(domain());
    assert!(!root(), "the description's rule stayed");
    resolver::remove(tun.index(), Some(Tag::new(207).unwrap())).unwrap();
    assert!(!domain() && !root());
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn the_longest_resolver_set_is_set() {
    use nethertun::{MAX_DOMAINS, Resolvers, resolver};
    if !as_admin() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-dns2").with_address("100.110.0.5/24".parse().unwrap()))
        .unwrap();
    name_server("127.0.0.55", 5);
    let label = |c: char, n: usize| std::iter::repeat_n(c, n).collect::<String>();
    // As many domains as a set holds, each as long as a name may be, and
    // each short enough for a name under it.
    for last in [61, 40] {
        let mut most = Resolvers::new(["127.0.0.55".parse().unwrap()]);
        for i in 0..MAX_DOMAINS {
            most = most.with_domain(&format!(
                "{i:02}{}.{}.{}.{}",
                label('a', 61),
                label('b', 63),
                label('c', 63),
                label('d', last)
            ));
        }
        resolver::set(tun.index(), &most, None).unwrap();
        // The system asks the server for every one of them.
        for d in most.domains() {
            assert_eq!(lookup(d).as_deref(), Some("100.64.7.5"), "{d}");
            if last == 40 {
                let under = format!("x.{d}");
                assert_eq!(lookup(&under).as_deref(), Some("100.64.7.5"), "{under}");
            }
        }
        let held = resolver::list()
            .unwrap()
            .into_iter()
            .find(|r| r.domains.iter().any(|d| d.ends_with(&label('d', last))))
            .expect("the rule is not there");
        assert_eq!(held.domains.len(), MAX_DOMAINS);
        resolver::remove(tun.index(), None).unwrap();
    }
}

#[test]
#[ignore = "needs an administrator"]
fn resolvers_are_refused_beside_an_empty_table_of_group_policy() {
    use nethertun::{Resolvers, resolver};
    const NAME: &str = "resolvers_are_refused_beside_an_empty_table_of_group_policy";
    const KEYS: [&str; 3] = [
        r"HKLM:\SOFTWARE\Policies\Microsoft\Windows NT",
        r"HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        r"HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
    ];
    if !as_admin() {
        return;
    }
    if std::env::var_os("NETHERTUN_CASE").is_some() {
        let all = nethertun::system::interfaces().unwrap();
        let (first, second) = (all[0].index, all[1].index);
        let set = |server: &str| {
            Resolvers::new([server.parse().unwrap()]).with_domain("nt-policy.example")
        };
        // The second's set waits behind the first's.
        resolver::set(first, &set("127.0.0.53").preferred(), None).unwrap();
        resolver::set(second, &set("127.0.0.54"), None).unwrap();
        outside(&format!("New-Item -Force '{}' | Out-Null", KEYS[2]));
        // A change is refused and leaves nothing half done.
        let e = resolver::set(first, &set("127.0.0.55").preferred(), None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused);
        assert!(!e.to_string().contains("putting"), "{e}");
        assert_eq!(policy_server(), "127.0.0.53");
        // A removal goes through, with the set that waited in its place.
        resolver::remove(first, None).unwrap();
        assert_eq!(policy_server(), "127.0.0.54");
        resolver::remove(second, None).unwrap();
        assert_eq!(policy_server(), "");
        return;
    }
    // The keys the machine has already are its own, and stay.
    let missing = outside_says(&format!(
        "'{}' | Where-Object {{ -not (Test-Path $_) }}",
        KEYS.join("', '")
    ));
    if !missing.contains(KEYS[2]) {
        eprintln!("not run: the machine's Group Policy has the table");
        return;
    }
    let _left = Back(|| {
        for key in missing.lines().rev() {
            outside(&format!(
                "if (Test-Path '{0}') {{ Remove-Item '{0}' }}",
                key.trim()
            ));
        }
        outside(
            "Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.nt-policy.example' } | Remove-DnsClientNrptRule -Force",
        );
    });
    supervised(NAME, "policy", STUCK);
}

/// Returns the servers of the system's local rule for `nt-policy.example`.
fn policy_server() -> String {
    outside_says(
        "(Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.nt-policy.example' }).NameServers -join ','",
    )
}

#[test]
#[ignore = "needs an administrator"]
fn two_programs_change_their_resolvers_at_once() {
    use nethertun::{Resolvers, resolver};
    const NAME: &str = "two_programs_change_their_resolvers_at_once";
    if !as_admin() {
        return;
    }
    if let Ok(domain) = std::env::var("NETHERTUN_CASE") {
        let index = nethertun::system::interfaces().unwrap()[0].index;
        let set = Resolvers::new(["127.0.0.53".parse().unwrap()]).with_domain(&domain);
        let held = || {
            let list = resolver::list().unwrap();
            list.iter().any(|r| r.domains == [domain.as_str()])
        };
        println!("ready");
        let _ = std::io::stdin().read_line(&mut String::new());
        for round in 0..500 {
            resolver::set(index, &set, None).unwrap_or_else(|e| panic!("set {round}: {e:?}"));
            assert!(held(), "round {round}: the rule is not there");
            resolver::remove(index, None).unwrap_or_else(|e| panic!("remove {round}: {e:?}"));
            assert!(!held(), "round {round}: the rule stayed");
        }
        return;
    }
    // A rule goes even where a program fails part way, once both have ended.
    let _rules = Back(|| {
        outside(
            "Get-DnsClientNrptRule | Where-Object { $_.Namespace -like '*.nt-both.example' } | Remove-DnsClientNrptRule -Force",
        );
    });
    let mut others = ["one.nt-both.example", "two.nt-both.example"].map(|domain| {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--ignored", "--exact", "--nocapture", NAME])
            .env("NETHERTUN_CASE", domain);
        Other::spawn(command, STUCK)
    });
    for o in &others {
        o.wait_for("ready");
    }
    for o in &mut others {
        o.tell();
    }
    for o in others {
        o.end();
    }
}

/// Returns the text of the ledger of `tag`, where the crate keeps it.
fn ledger_of(tag: u8) -> String {
    let path = std::path::Path::new(&std::env::var_os("ProgramFiles").unwrap())
        .join("nethertun")
        .join("ledger")
        .join(format!("tag-{tag}"));
    match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => panic!("the ledger could not be read: {e}"),
    }
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_route_asked_for_under_another_tag_leaves_the_first_tags_ledger() {
    use nethertun::{Route, Tag};
    if !as_admin() {
        return;
    }
    let (first, second) = (Tag::new(206).unwrap(), Tag::new(207).unwrap());
    let tun =
        Tun::create(&Config::new("nt-retag0").with_address("100.111.0.5/24".parse().unwrap()))
            .unwrap();
    let host =
        Route::new("100.111.9.9/32".parse().unwrap()).with_gateway("100.111.0.1".parse().unwrap());
    route::add(tun.index(), &host, Some(first)).unwrap();
    assert!(ledger_of(206).contains("100.111.9.9/32"));
    // The same route under another tag is held under that one alone: the
    // next run with the first must not take it for a dead run's.
    route::add(tun.index(), &host, Some(second)).unwrap();
    assert!(
        !ledger_of(206).contains("100.111.9.9/32"),
        "{}",
        ledger_of(206)
    );
    assert!(
        ledger_of(207).contains("100.111.9.9/32"),
        "{}",
        ledger_of(207)
    );
    // And without a tag, under none.
    route::add(tun.index(), &host, None).unwrap();
    assert!(
        !ledger_of(207).contains("100.111.9.9/32"),
        "{}",
        ledger_of(207)
    );
    // The route reads back as it was asked for, so that the value read
    // names it to its removal, and everything the crate holds for it goes.
    let listed = route_to(tun.index(), "100.111.9.9/32").unwrap().route;
    assert!(!listed.is_onlink(), "{listed:?}");
    route::remove(tun.index(), &listed, None).unwrap();
    assert!(route_to(tun.index(), "100.111.9.9/32").is_none());
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn the_crates_folder_is_open_to_administrators_and_the_system_alone() {
    use nethertun::{Route, Tag};
    if !as_admin() {
        return;
    }
    let tun = Tun::create(
        &Config::new("nt-acl0")
            .with_address("100.112.0.5/24".parse().unwrap())
            .with_tag(Tag::new(208).unwrap()),
    )
    .unwrap();
    let host =
        Route::new("100.112.9.9/32".parse().unwrap()).with_gateway("100.112.0.1".parse().unwrap());
    route::add(tun.index(), &host, Some(Tag::new(208).unwrap())).unwrap();
    // Reading a file is enough to lock it on Windows: no other account may
    // open the folder or what is in it, the locks and ledgers included.
    let folder = std::path::Path::new(&std::env::var_os("ProgramFiles").unwrap()).join("nethertun");
    for path in [
        folder.clone(),
        folder.join("ledger").join("tag-208.lock"),
        folder.join("ledger").join("tag-208"),
    ] {
        let out = powershell()
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "$a = Get-Acl -LiteralPath '{}'; ($a.Access | ForEach-Object {{ $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }}) -join ','",
                    path.display()
                ),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let said = String::from_utf8_lossy(&out.stdout);
        let sids = said.lines().last().unwrap_or_default().trim().to_string();
        assert!(!sids.is_empty(), "{}: {said}", path.display());
        for sid in sids.split(',') {
            assert!(
                matches!(sid, "S-1-5-18" | "S-1-5-32-544"),
                "{} is open to {sid}: {sids}",
                path.display()
            );
        }
    }
    route::remove(tun.index(), &host, Some(Tag::new(208).unwrap())).unwrap();
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_reserve_no_metric_puts_last_is_refused_and_gone() {
    use nethertun::Route;
    if !as_admin() {
        return;
    }
    let a = Tun::create(&Config::new("nt-rsv0").with_address("100.113.0.5/24".parse().unwrap()))
        .unwrap();
    let b = Tun::create(&Config::new("nt-rsv1").with_address("100.114.0.5/24".parse().unwrap()))
        .unwrap();
    // The system's route through an interface of the metric 25, at 9499:
    // 9524 compared, past the highest a route in reserve through an
    // interface of none can come after.
    outside(&format!(
        "Set-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -InterfaceMetric 25; New-NetRoute -DestinationPrefix 100.115.9.0/24 -InterfaceIndex {} -RouteMetric 9499 -PolicyStore ActiveStore | Out-Null",
        b.index(),
        b.index()
    ));
    let reserve = Route::new("100.115.9.0/24".parse().unwrap()).reserve();
    let e = route::add(a.index(), &reserve, None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    // The refused route is gone from the system, not left to win.
    assert!(
        route_to(a.index(), "100.115.9.0/24").is_none(),
        "the refused route stayed"
    );
    assert!(route_to(b.index(), "100.115.9.0/24").is_some());
    // The same through a description's change, and a replacement.
    let config = Config::new("nt-rsv0").with_address("100.113.0.5/24".parse().unwrap());
    let e = a.apply(&config.clone().with_route(reserve)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert_eq!(a.config(), config);
    assert!(
        route_to(a.index(), "100.115.9.0/24").is_none(),
        "the route of the refused change stayed"
    );
    route::replace(a.index(), &reserve, None).unwrap_err();
    assert!(
        route_to(a.index(), "100.115.9.0/24").is_none(),
        "the refused replacement stayed"
    );
    assert!(route_to(b.index(), "100.115.9.0/24").is_some());
    // A scoped route there would come first for every socket: refused too.
    let scoped = Route::new("100.115.9.0/24".parse().unwrap()).with_scope();
    let e = route::add(a.index(), &scoped, None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(
        route_to(a.index(), "100.115.9.0/24").is_none(),
        "the refused scoped route stayed"
    );
}

/// Returns what `command` writes in the system's PowerShell.
fn outside_says(command: &str) -> String {
    let out = powershell()
        .args(["-NoProfile", "-NonInteractive", "-Command", command])
        .output()
        .unwrap();
    assert!(out.status.success(), "{command}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_failed_change_gives_router_discovery_back() {
    use nethertun::{Route, RouterAdvertisements};
    if !as_admin() {
        return;
    }
    let config = Config::new("nt-disc0").with_address("100.116.0.5/24".parse().unwrap());
    let tun = Tun::create(&config).unwrap();
    let discovery = || {
        outside_says(&format!(
            "Get-NetIPInterface -InterfaceIndex {} | Sort-Object AddressFamily | ForEach-Object {{ \"$($_.AddressFamily) $($_.RouterDiscovery)\" }}",
            tun.index()
        ))
    };
    let before = discovery();
    // Ignore, then a reserve on the route of the interface's own network,
    // which the system holds and Windows keeps no reserve on: refused
    // after the discovery was turned off.
    let change = config
        .clone()
        .with_router_advertisements(RouterAdvertisements::Ignore)
        .with_route(Route::new("100.116.0.0/24".parse().unwrap()).reserve());
    let e = tun.apply(&change).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert_eq!(tun.config(), config);
    assert_eq!(discovery(), before);
    // Turned off, and asked back, it is as it was.
    let ignore = config
        .clone()
        .with_router_advertisements(RouterAdvertisements::Ignore);
    tun.apply(&ignore).unwrap();
    tun.apply(&config).unwrap();
    assert_eq!(discovery(), before);
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_route_change_behind_another_process_fails_in_its_time() {
    use nethertun::Route;
    if !as_admin() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-turn0").with_address("100.117.0.5/24".parse().unwrap()))
        .unwrap();
    let held = Route::new("100.117.1.0/24".parse().unwrap());
    route::add(tun.index(), &held, None).unwrap();
    // Another process's change of the routes, as the crate's lock of the
    // machine tells it.
    let lock = std::path::Path::new(&std::env::var("ProgramFiles").unwrap())
        .join(r"nethertun\held\.settling");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock)
        .unwrap();
    file.lock().unwrap();
    // A removal and an addition each fail once their wait is past, and
    // change nothing; the addition's undoing waits no longer.
    let start = Instant::now();
    let e = route::remove(tun.index(), &held, None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::TimedOut, "{e}");
    assert!(
        start.elapsed() < Duration::from_secs(8),
        "{:?}",
        start.elapsed()
    );
    assert!(route_to(tun.index(), "100.117.1.0/24").is_some());
    let start = Instant::now();
    let added = Route::new("100.117.2.0/24".parse().unwrap());
    let e = route::add(tun.index(), &added, None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::TimedOut, "{e}");
    assert!(
        start.elapsed() < Duration::from_secs(8),
        "{:?}",
        start.elapsed()
    );
    assert!(route_to(tun.index(), "100.117.2.0/24").is_none());
    file.unlock().unwrap();
    route::remove(tun.index(), &held, None).unwrap();
    assert!(route_to(tun.index(), "100.117.1.0/24").is_none());
}

/// Runs its function when it drops, as a test ends, passed or failed.
struct Back<F: Fn()>(F);

impl<F: Fn()> Drop for Back<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn no_program_on_the_path_runs_in_place_of_netsh() {
    const NAME: &str = "no_program_on_the_path_runs_in_place_of_netsh";
    if !as_admin() {
        return;
    }
    if std::env::var_os("NETHERTUN_CASE").is_some() {
        // The crate names a new adapter with `netsh`.
        let tun = Tun::create(&Config::new("nt-path0")).unwrap();
        assert_eq!(tun.name(), "nt-path0");
        return;
    }
    // Programs of that name, first on the child's own `PATH`: one leaves a
    // marker beside itself if run, and the other is no program at all.
    let folder = std::env::temp_dir().join(format!("nethertun-path-{}", std::process::id()));
    std::fs::create_dir(&folder).unwrap();
    let _folder = Back(|| {
        let _ = std::fs::remove_dir_all(&folder);
    });
    std::fs::write(folder.join("netsh.cmd"), "@echo ran> \"%~dpn0.ran\"\r\n").unwrap();
    std::fs::write(folder.join("netsh.exe"), "no program").unwrap();
    let path = std::env::join_paths(
        std::iter::once(folder.clone())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--nocapture", NAME])
        .env("NETHERTUN_CASE", "renames")
        .env("PATH", &path)
        .status()
        .unwrap();
    assert!(!folder.join("netsh.ran").exists(), "the planted one ran");
    assert!(status.success());
}

/// Has the system refuse this process any other process of its own from
/// here on, as a job of one process does.
fn start_no_process() {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(security: *mut c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            job: *mut c_void,
            class: i32,
            info: *const c_void,
            len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
    }
    /// `JOBOBJECT_BASIC_LIMIT_INFORMATION`.
    #[repr(C)]
    #[derive(Default)]
    struct Limits {
        times: [i64; 2],
        flags: u32,
        working_set: [usize; 2],
        active: u32,
        affinity: usize,
        priority: u32,
        scheduling: u32,
    }
    // `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`, of one process.
    let limits = Limits {
        flags: 0x8,
        active: 1,
        ..Limits::default()
    };
    // SAFETY: makes a job without a name, with default security.
    let job = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
    assert!(!job.is_null());
    let len = u32::try_from(size_of::<Limits>()).unwrap();
    // SAFETY: the function reads the limits, of class 2, live for the call.
    let set = unsafe { SetInformationJobObject(job, 2, (&raw const limits).cast(), len) };
    assert_ne!(set, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: returns a pseudo-handle, which needs no closing.
    let this = unsafe { GetCurrentProcess() };
    // SAFETY: both handles are open; the job's stays open until the process
    // ends.
    let put = unsafe { AssignProcessToJobObject(job, this) };
    assert_ne!(put, 0, "{}", std::io::Error::last_os_error());
}

/// Answers every query for an IPv4 address that comes to `at` with
/// 100.64.7.`last`, until the test ends.
fn name_server(at: &str, last: u8) {
    let socket = UdpSocket::bind((at, 53)).unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            // The header, the name's labels up to an empty one, and the
            // type and class.
            let mut end = 12;
            while end < n && buf[end] != 0 {
                end += 1 + usize::from(buf[end]);
            }
            let Some(kind) = buf[..n].get(end + 1..end + 5) else {
                continue;
            };
            let address = kind == [0, 1, 0, 1];
            let mut said = buf[..end + 5].to_vec();
            said[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(address), 0, 0, 0, 0]);
            if address {
                said.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 100, 64, 7, last]);
            }
            let _ = socket.send_to(&said, from);
        }
    });
}

/// Returns the address the system's DNS client finds for `name`.
fn lookup(name: &str) -> Option<String> {
    use std::net::ToSocketAddrs as _;
    let mut found = (name, 0).to_socket_addrs().ok()?;
    found.next().map(|a| a.ip().to_string())
}

#[test]
#[ignore = "needs an administrator"]
fn resolvers_take_effect_at_once_and_start_no_process() {
    use nethertun::{Resolvers, Tag, resolver};
    const NAME: &str = "resolvers_take_effect_at_once_and_start_no_process";
    if !as_admin() {
        return;
    }
    let tag = Some(Tag::new(210).unwrap());
    let set = |server: &str| {
        Resolvers::new([server.parse().unwrap()])
            .with_domain("nt-lookup.example")
            .with_domain("nt-lookup-single")
    };
    let index = || nethertun::system::interfaces().unwrap()[0].index;
    match std::env::var("NETHERTUN_CASE").as_deref() {
        // The run that is killed leaves its tagged rule behind.
        Ok("leaves") => {
            start_no_process();
            assert!(
                std::process::Command::new("cmd")
                    .args(["/c", "exit"])
                    .status()
                    .is_err(),
                "a process started"
            );
            name_server("127.0.0.53", 1);
            name_server("127.0.0.54", 2);
            assert_eq!(lookup("a.nt-lookup.example"), None);
            resolver::set(index(), &set("127.0.0.53"), tag).unwrap();
            // A name the system had not found is found.
            if lookup("a.nt-lookup.example").as_deref() != Some("100.64.7.1") {
                let begun = Instant::now();
                let found = loop {
                    let found = lookup("a.nt-lookup.example");
                    if found.is_some() || begun.elapsed() > Duration::from_secs(10) {
                        break found;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                };
                panic!("nothing at first, {found:?} after {:?}", begun.elapsed());
            }
            resolver::set(index(), &set("127.0.0.54"), tag).unwrap();
            assert_eq!(lookup("b.nt-lookup.example").unwrap(), "100.64.7.2");
            assert_eq!(lookup("nt-lookup.example").unwrap(), "100.64.7.2");
            // A domain of one label is asked for itself too.
            assert_eq!(lookup("nt-lookup-single").unwrap(), "100.64.7.2");
            assert_eq!(lookup("b.nt-lookup-single").unwrap(), "100.64.7.2");
            // A name that only ends in the same letters is another.
            assert_eq!(lookup("not-nt-lookup.example"), None);
            // The answer it had kept goes a moment later.
            let end = Instant::now() + Duration::from_secs(5);
            while lookup("a.nt-lookup.example").as_deref() != Some("100.64.7.2") {
                assert!(Instant::now() < end, "the old answer stayed");
                std::thread::sleep(Duration::from_millis(20));
            }
            resolver::remove(index(), tag).unwrap();
            assert_eq!(lookup("c.nt-lookup.example"), None);
            resolver::set(index(), &set("127.0.0.53"), tag).unwrap();
            assert!(
                resolver::list()
                    .unwrap()
                    .iter()
                    .any(|r| r.domains == ["nt-lookup.example", "nt-lookup-single"])
            );
            std::process::exit(0);
        }
        // The next run's first call with the tag removes it.
        Ok("cleans") => {
            start_no_process();
            resolver::remove(index(), tag).unwrap();
            std::process::exit(0);
        }
        _ => {}
    }
    // The rule goes even where the second case does not run.
    let _rule = Back(|| {
        outside(
            "Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.nt-lookup.example' } | Remove-DnsClientNrptRule -Force",
        );
    });
    for case in ["leaves", "cleans"] {
        supervised(NAME, case, STUCK);
        assert_eq!(nrpt_holds("nt-lookup.example"), case == "leaves", "{case}");
    }
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn resolvers_the_system_lost_come_back_with_the_description() {
    use nethertun::{Resolvers, Tag, resolver};
    if !as_admin() {
        return;
    }
    let tag = Tag::new(209).unwrap();
    let config = Config::new("nt-lost0")
        .with_address("100.118.0.5/24".parse().unwrap())
        .with_tag(tag)
        .with_resolvers(
            Resolvers::new(["192.0.2.57".parse().unwrap()]).with_domain("nt-lost.example"),
        );
    let tun = Tun::create(&config).unwrap();
    assert!(nrpt_holds("nt-lost.example"));
    outside(
        "Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.nt-lost.example' } | Remove-DnsClientNrptRule -Force",
    );
    assert!(!nrpt_holds("nt-lost.example"));
    tun.apply(&config).unwrap();
    assert!(nrpt_holds("nt-lost.example"));
    // Those the program removed itself stay away.
    resolver::remove(tun.index(), Some(tag)).unwrap();
    tun.apply(&config).unwrap();
    assert!(!nrpt_holds("nt-lost.example"));
}

/// Returns whether the system's policy table holds a rule for `namespace`.
fn nrpt_holds(namespace: &str) -> bool {
    outside_says(&format!(
        "@(Get-DnsClientNrptRule | Where-Object {{ $_.Namespace -contains '.{namespace}' }}).Count"
    )) != "0"
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn the_resolver_rule_of_an_interface_gone_is_removed() {
    use nethertun::{Resolvers, resolver};
    use std::io::Read as _;
    if !as_admin() {
        return;
    }
    if std::env::var_os("NETHERTUN_GONE_CHILD").is_some() {
        // The other process: its interface lives until its input closes.
        let tun =
            Tun::create(&Config::new("nt-gone0").with_address("100.117.0.5/24".parse().unwrap()))
                .unwrap();
        println!("index {}", tun.index());
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
        drop(tun);
        std::process::exit(0);
    }
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--ignored",
            "--exact",
            "--nocapture",
            "the_resolver_rule_of_an_interface_gone_is_removed",
        ])
        .env("NETHERTUN_GONE_CHILD", "1");
    let child = Other::spawn(command, STUCK);
    let line = child.line_with("index ");
    let index: u32 = line.split_once("index ").unwrap().1.trim().parse().unwrap();
    let set = Resolvers::new(["100.117.0.53".parse().unwrap()]).with_domain("gone.example");
    resolver::set(index, &set, None).unwrap();
    // The parent's rule outlives the child even if it times out.
    let cleanup = Back(|| {
        let _ = resolver::remove(index, None);
    });
    assert!(nrpt_holds("gone.example"));
    // The interface goes with the other process; the system keeps the rule.
    child.end();
    let end = Instant::now() + Duration::from_secs(10);
    while nethertun::system::interfaces()
        .unwrap()
        .iter()
        .any(|i| i.index == index)
    {
        assert!(Instant::now() < end, "the interface did not go");
        std::thread::sleep(Duration::from_millis(100));
    }
    resolver::remove(index, None).unwrap();
    std::mem::forget(cleanup);
    assert!(!nrpt_holds("gone.example"), "the rule stayed");
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_crate_folder_of_another_owner_is_refused() {
    use nethertun::Tag;
    if !as_admin() {
        return;
    }
    let tag = Tag::new(209).unwrap();
    if std::env::var_os("NETHERTUN_OWNER_CHILD").is_some() {
        // A process that has not yet looked at the folder looks at its
        // owner.
        let e = route::remove(
            1,
            &nethertun::Route::new("100.118.0.0/24".parse().unwrap()),
            Some(tag),
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
        std::process::exit(0);
    }
    // The folder is there, made by a tagged call.
    let tun = Tun::create(
        &Config::new("nt-own0")
            .with_address("100.118.0.5/24".parse().unwrap())
            .with_tag(tag),
    )
    .unwrap();
    drop(tun);
    let folder = std::path::Path::new(&std::env::var_os("ProgramFiles").unwrap()).join("nethertun");
    let set_owner = |owner: &str| {
        let status = std::process::Command::new("icacls")
            .arg(&folder)
            .args(["/setowner", owner])
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "icacls /setowner {owner}");
    };
    let user = outside_says("[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value");
    set_owner(&format!("*{user}"));
    let _back = Back(|| set_owner("*S-1-5-32-544"));
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "a_crate_folder_of_another_owner_is_refused",
        ])
        .env("NETHERTUN_OWNER_CHILD", "1")
        .status()
        .unwrap();
    assert!(status.success(), "the folder of another owner was taken");
}

#[test]
#[ignore = "needs an administrator and an adapter of tap-windows6"]
fn a_new_mac_leaves_a_separately_added_address_with_its_owner() {
    use nethertun::system;
    if !as_admin() || !native_tap() {
        return;
    }
    let address = "100.93.7.5/24".parse().unwrap();
    let first = Config::new("nt-mac9")
        .with_tap_mode(TapMode::Native)
        .with_mac([0x02, 0x56, 0x54, 0, 7, 1]);
    let second = first.clone().with_mac([0x02, 0x56, 0x54, 0, 7, 2]);
    for described in [false, true] {
        let tap = Tap::create(&if described {
            first.clone().with_address(address)
        } else {
            first.clone()
        })
        .unwrap();
        if described {
            tap.apply(&second).unwrap();
        }
        let index = tap.index();
        system::add_address(index, address, None).unwrap();
        tap.apply(&second.clone().with_address(address)).unwrap();
        tap.apply(&second).unwrap();
        let held = system::addresses().unwrap();
        system::remove_address(index, address, None).unwrap();
        assert!(
            held.iter()
                .any(|a| a.index == index && a.address == address),
            "originally described: {described}"
        );
    }
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_reserve_route_does_not_stand_in_for_a_missing_plain_route() {
    use nethertun::Route;
    if !as_admin() {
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
        let direct = || {
            route::list().unwrap().iter().any(|r| {
                r.index == tun.index()
                    && r.route.destination() == plain.destination()
                    && r.route.gateway().is_none()
            })
        };
        assert!(!direct());
        // The change sees it missing, and gives it again.
        tun.apply(&config).unwrap();
        assert!(direct());
    }
}

/// Windows says that a direct route is there where only one through a
/// gateway is.
#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn a_direct_route_is_added_after_one_through_a_gateway() {
    use nethertun::Route;
    if !as_admin() {
        return;
    }
    let tun =
        Tun::create(&Config::new("nt-dir9").with_address("10.86.0.5/24".parse().unwrap())).unwrap();
    let index = tun.index();
    let direct = Route::new("10.77.0.0/16".parse().unwrap());
    let via = direct.with_gateway("10.86.0.1".parse().unwrap()).reserve();
    let there = || {
        let mut all: Vec<_> = route::list()
            .unwrap()
            .into_iter()
            .filter(|r| r.index == index && r.route.destination() == direct.destination())
            .map(|r| (r.route.gateway(), r.route.preference()))
            .collect();
        all.sort_by_key(|(g, _)| *g);
        all
    };
    route::add(index, &via, None).unwrap();
    route::add(index, &direct, None).unwrap();
    assert_eq!(
        there(),
        [(None, None), (via.gateway(), via.preference())],
        "one of the two is missing"
    );
    route::remove(index, &direct, None).unwrap();
    route::remove(index, &via, None).unwrap();
    assert_eq!(there(), []);
    // Another program's route in the way stays, and the addition says so.
    outside(&format!(
        "New-NetRoute -DestinationPrefix 10.77.0.0/16 -InterfaceIndex {index} -NextHop 10.86.0.1 -RouteMetric 50 -PolicyStore ActiveStore | Out-Null"
    ));
    let e = route::add(index, &direct, None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    let left = there();
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0].0, via.gateway());
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn undo_keeps_a_separately_set_route_mtu() {
    use nethertun::Route;
    if !as_admin() {
        return;
    }
    let a = Route::new("10.77.0.0/16".parse().unwrap()).with_mtu(1400);
    let b = Route::new("10.78.0.0/16".parse().unwrap());
    let config = Config::new("nt-undo9")
        .with_mtu(1500)
        .with_address("10.86.0.5/24".parse().unwrap())
        .with_route(a)
        .with_route(b);
    let tun = Tun::create(&config).unwrap();
    let index = tun.index();
    route::add(index, &a.with_mtu(1280), None).unwrap();
    route::remove(index, &b, None).unwrap();
    let held = || route_to(index, "10.77.0.0/16").unwrap().route.mtu();
    assert_eq!(held(), Some(1280));
    // A route in reserve that no metric puts last fails the change after
    // it took the first one.
    let other = Tun::create(&Config::new("nt-undo7").with_address("10.87.0.5/24".parse().unwrap()))
        .unwrap();
    outside(&format!(
        "Set-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -InterfaceMetric 25; New-NetRoute -DestinationPrefix 10.79.0.0/16 -InterfaceIndex {} -RouteMetric 9499 -PolicyStore ActiveStore | Out-Null",
        other.index(),
        other.index()
    ));
    let refused = Route::new("10.79.0.0/16".parse().unwrap()).reserve();
    let err = tun
        .apply(&config.without_route(a).with_route(refused))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Refused, "{err}");
    assert_eq!(held(), Some(1280));
    // What was gone before the change is not the change's to bring back.
    assert!(route_to(index, "10.78.0.0/16").is_none());
}

#[test]
#[ignore = "needs an administrator and an adapter of tap-windows6"]
fn changing_a_mac_and_a_route_together_retires_the_old_mtu() {
    use nethertun::Route;
    if !as_admin() || !native_tap() {
        return;
    }
    let bare = Config::new("nt-mtu9")
        .with_tap_mode(TapMode::Native)
        .with_mtu(1500)
        .with_address("10.86.0.5/24".parse().unwrap());
    let r = Route::new("10.77.0.0/16".parse().unwrap());
    let tap = Tap::create(
        &bare
            .clone()
            .with_mac([0x02, 0x56, 0x54, 0, 9, 1])
            .with_route(r.with_mtu(1400)),
    )
    .unwrap();
    let index = tap.index();
    route::add(index, &r.with_mtu(1280), None).unwrap();
    let held = || route_to(index, "10.77.0.0/16").unwrap().route.mtu();
    assert_eq!(held(), Some(1280));
    tap.apply(
        &bare
            .with_mac([0x02, 0x56, 0x54, 0, 9, 2])
            .with_route(r.with_mtu(1300)),
    )
    .unwrap();
    assert_eq!(held(), Some(1300));
}

/// Windows keeps an MTU for each version, and `apply` looks at both.
#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn the_mtu_of_each_version_is_put_right_and_back() {
    use nethertun::Route;
    if !as_admin() {
        return;
    }
    let config = Config::new("nt-mtu9")
        .with_mtu(1400)
        .with_address("10.87.0.5/24".parse().unwrap())
        .with_address("fd00:87::5/64".parse().unwrap());
    let tun = Tun::create(&config).unwrap();
    let mtu = |family: &str| {
        outside_says(&format!(
            "(Get-NetIPInterface -InterfaceIndex {} -AddressFamily {family}).NlMtu",
            tun.index()
        ))
        .trim()
        .to_string()
    };
    let set = |family: &str, to: u32| {
        outside(&format!(
            "Set-NetIPInterface -InterfaceIndex {} -AddressFamily {family} -NlMtuBytes {to}",
            tun.index()
        ));
    };
    set("IPv6", 1300);
    tun.apply(&config).unwrap();
    assert_eq!((mtu("IPv4"), mtu("IPv6")), ("1400".into(), "1400".into()));
    // A change that fails leaves each version the MTU it had.
    set("IPv4", 1350);
    let to = "10.88.0.0/16";
    outside(&format!(
        "New-NetRoute -DestinationPrefix {to} -InterfaceIndex {} -NextHop 10.87.0.1 -RouteMetric 7 -PolicyStore ActiveStore | Out-Null",
        tun.index()
    ));
    let refused = Route::new(to.parse().unwrap())
        .with_gateway("10.87.0.1".parse().unwrap())
        .reserve();
    tun.apply(&config.clone().with_route(refused)).unwrap_err();
    assert_eq!((mtu("IPv4"), mtu("IPv6")), ("1350".into(), "1400".into()));
}

/// A direct route another program made stays when the description gives its
/// network a preference.
#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn anothers_direct_route_stays_under_an_address_of_its_network() {
    use nethertun::Preference;
    if !as_admin() {
        return;
    }
    let tun = Tun::create(&Config::new("nt-net9")).unwrap();
    outside(&format!(
        "New-NetRoute -DestinationPrefix 10.89.0.0/24 -InterfaceIndex {} -NextHop 0.0.0.0 -RouteMetric 7 -PolicyStore ActiveStore | Out-Null",
        tun.index()
    ));
    let before = route_to(tun.index(), "10.89.0.0/24").expect("the route was not made");
    let config = tun
        .config()
        .with_address("10.89.0.5/24".parse().unwrap())
        .with_network_preference(Preference::Reserve);
    let _ = tun.apply(&config);
    let after = route_to(tun.index(), "10.89.0.0/24").expect("the route went");
    assert_eq!(after.metric, before.metric);
}

/// What a tag's next run puts back of forwarding is what its last changed,
/// and nothing another program set since.
#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn forwarding_is_put_back_for_the_versions_changed() {
    use nethertun::{Forwarding, Tag, system};
    const NAME: &str = "forwarding_is_put_back_for_the_versions_changed";
    if !as_admin() {
        return;
    }
    let tag = Tag::new(224).unwrap();
    let on = Forwarding::new(true, false);
    if std::env::var_os("NETHERTUN_CASE").is_some() {
        system::set_forwarding(on, Some(tag)).unwrap();
        std::process::exit(0);
    }
    let before = system::forwarding().unwrap();
    if before.ipv4 || before.ipv6 {
        eprintln!("not run: the machine forwards already");
        return;
    }
    let tun = Tun::create(
        &Config::new("nt-fwd9")
            .with_address("10.90.0.5/24".parse().unwrap())
            .with_address("fd00:90::5/64".parse().unwrap()),
    )
    .unwrap();
    let forwards = |family: &str| {
        outside_says(&format!(
            "(Get-NetIPInterface -InterfaceIndex {} -AddressFamily {family}).Forwarding",
            tun.index()
        ))
        .trim()
        .to_string()
    };
    supervised(NAME, "forwards", STUCK);
    let text = ledger_of(224);
    assert!(text.contains(" 0 -"), "{text}");
    assert_eq!(forwards("IPv4"), "Enabled");
    outside(&format!(
        "Set-NetIPInterface -InterfaceIndex {} -AddressFamily IPv6 -Forwarding Enabled",
        tun.index()
    ));
    tag.clean_up().unwrap();
    assert_eq!(
        (forwards("IPv4"), forwards("IPv6")),
        ("Disabled".into(), "Enabled".into())
    );
    outside(&format!(
        "Set-NetIPInterface -InterfaceIndex {} -AddressFamily IPv6 -Forwarding Disabled",
        tun.index()
    ));
    // Set back by the tag itself, nothing is left to put back.
    system::set_forwarding(on, Some(tag)).unwrap();
    system::set_forwarding(before, Some(tag)).unwrap();
    assert!(!ledger_of(224).contains("forwarding"));
}

#[test]
#[ignore = "needs an administrator, and wintun.dll beside the test"]
fn the_network_has_the_name_of_the_interface() {
    /// Removes what Windows keeps of the networks named here, since it
    /// would keep one for every run.
    struct Forget(Vec<String>);
    impl Drop for Forget {
        fn drop(&mut self) {
            for name in &self.0 {
                let _ = powershell()
                    .args(["-NoProfile", "-NonInteractive", "-Command"])
                    .arg(format!(
                        "$list = 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList'; \
                         Get-ChildItem \"$list\\Profiles\" | \
                         Where-Object {{ $_.GetValue('ProfileName') -eq '{name}' }} | \
                         ForEach-Object {{ $id = $_.PSChildName; \
                         Get-ChildItem \"$list\\Signatures\\Unmanaged\" | \
                         Where-Object {{ $_.GetValue('ProfileGuid') -eq $id }} | Remove-Item; \
                         $_ | Remove-Item }}"
                    ))
                    .status();
            }
        }
    }
    /// Returns the name of the network of interface `index`: `name` once it
    /// is that, or what Windows says in the end. It takes a minute to
    /// identify the network of a TAP, whose name says so until then.
    fn network(index: u32, name: &str) -> String {
        let end = Instant::now() + Duration::from_secs(120);
        loop {
            let said = outside_says(&format!(
                "Get-NetConnectionProfile -InterfaceIndex {index} \
                 -ErrorAction SilentlyContinue | ForEach-Object {{ $_.Name }}; exit 0"
            ));
            if said == name || Instant::now() > end {
                return said;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    if !as_admin() {
        return;
    }
    // Names of this run's own: Windows keeps the name it first gave.
    let id = std::process::id();
    let (tun_name, tap_name) = (format!("nt-u{id}"), format!("nt-a{id}"));
    let _forget = Forget(vec![tun_name.clone(), tap_name.clone()]);
    let address = |a: &str| a.parse::<nethertun::Prefix>().unwrap();
    let tun = Tun::create(&Config::new(&tun_name).with_address(address("100.98.7.1/24"))).unwrap();
    assert_eq!(network(tun.index(), &tun_name), tun_name);
    drop(tun);
    if native_tap() {
        let config = Config::new(&tap_name)
            .with_tap_mode(TapMode::Native)
            .with_address(address("100.98.8.1/24"));
        let tap = Tap::create(&config).unwrap();
        assert_eq!(network(tap.index(), &tap_name), tap_name);
    }
}
