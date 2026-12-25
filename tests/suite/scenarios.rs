//! The scenarios of the suite, plain functions that panic where a check
//! fails: `tests/suite.rs` runs each as a test, and a host app on a phone
//! runs them in its own process, handing them the tunnel the system gave
//! it with [`hand_over`].

use std::net::{IpAddr, UdpSocket};
use std::time::{Duration, Instant};

use std::net::{Ipv6Addr, SocketAddr};

use nethertun::{
    Capability, Config, ErrorKind, Forwarding, Handover, Kind, Preference, Resolvers, Route,
    RouterAdvertisements, Tag, Tap, TapMode, Tun, supported, system,
};
use nethertun::{resolver, route, rule};

#[cfg(any(
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos",
    target_os = "android"
))]
#[cfg_attr(test, expect(dead_code, reason = "the app runs it, not the tests"))]
pub(crate) mod network;

mod capabilities;

/// The tunnel a host app was handed, on a system that makes interfaces
/// only from one, such as a phone's VPN app.
static HANDED: std::sync::OnceLock<nethertun::SystemTunnel> = std::sync::OnceLock::new();

/// Sets the crate up with `tunnel`, the one the system handed the host app
/// the suite runs in, as such an app does once at its start; every
/// scenario then runs as on any other system.
///
/// # Errors
///
/// Fails where the setup does.
pub(crate) fn hand_over(tunnel: nethertun::SystemTunnel) -> nethertun::Result<()> {
    nethertun::setup(&nethertun::Setup::new().with_system_tunnel(tunnel.clone()))?;
    let _ = HANDED.set(tunnel);
    Ok(())
}

/// What a scenario left untested, and why.
#[derive(Debug, Default)]
pub(crate) struct Untested {
    /// Whether the scenario tested nothing of what it names.
    pub(crate) whole: bool,
    /// The reason for each part it left untested.
    pub(crate) reasons: Vec<String>,
}

std::thread_local! {
    /// What the scenario running on this thread left untested so far.
    static UNTESTED: std::cell::RefCell<Untested> = std::cell::RefCell::default();
}

/// Returns what the last scenario run on this thread left untested, and
/// starts the next one afresh: a host that runs the scenarios itself
/// reports a scenario that tested nothing as skipped, not passed.
pub(crate) fn untested() -> Untested {
    UNTESTED.with(|u| std::mem::take(&mut *u.borrow_mut()))
}

/// Says that the scenario tests nothing here, and why; the scenario then
/// returns.
fn skip(reason: &str) {
    eprintln!("skipped: {reason}");
    UNTESTED.with(|u| {
        let mut u = u.borrow_mut();
        u.whole = true;
        u.reasons.push(reason.to_string());
    });
}

/// Says that the scenario leaves a part untested here, and why, and goes
/// on with the rest.
fn skip_part(reason: &str) {
    eprintln!("not tested here: {reason}");
    UNTESTED.with(|u| u.borrow_mut().reasons.push(reason.to_string()));
}

/// Runs a step of cleanup when dropped, at the end of a scenario or when a
/// check fails, so that a failed scenario leaves the machine as it found
/// it.
struct Finally<F: FnMut()>(F);

impl<F: FnMut()> Drop for Finally<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

/// Returns whether a host app handed the suite its tunnel.
fn handed() -> bool {
    HANDED.get().is_some()
}

/// Returns the description of an interface named `name`, the same on every
/// system: a phone's tunnel comes from the setup.
fn config(name: &str) -> Config {
    Config::new(name)
}

/// Asks the host app for traffic from outside this process, where the
/// scenarios run in an extension of it.
static ANOTHER_APP: std::sync::OnceLock<fn(&str)> = std::sync::OnceLock::new();

/// Takes `ask`, by which a scenario has another process of the device send
/// a datagram, with `SEND <address> <port> <payload>`, bound to an
/// interface with `SEND <address>@<interface> <port> <payload>`, look a
/// name up, with `LOOKUP <name>`, run a scenario as one that is killed, with
/// `LEAVE <scenario>`, show the user what to do, with
/// `TELL <what>`, or be the engine of the handover `name`, as [`engine`]
/// is, with `ENGINE <name>`.
pub(crate) fn ask_with(ask: fn(&str)) {
    let _ = ANOTHER_APP.set(ask);
}

/// Has another process do as `what` says, as [`ask_with`] has it, and
/// returns whether there is one.
fn another_app(what: &str) -> bool {
    ANOTHER_APP.get().map(|ask| ask(what)).is_some()
}

/// Returns whether this process's own sockets send into the tunnel the
/// system handed it. A packet tunnel provider's own connections on Apple's
/// systems leave outside its tunnel, but for those bound to it, so there
/// only another app's traffic shows where a route sends it.
fn own_traffic_enters() -> bool {
    !(handed()
        && cfg!(any(
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "macos"
        )))
}

/// Returns whether the tunnel handed is the stand-in of `tests/tunnel.rs`,
/// which, unlike the system's own, keeps no socket of the process out.
fn stand_in() -> bool {
    handed() && std::env::var_os("NETHERTUN_ROOT").is_some()
}

/// Binds `socket` to the interface `index` where this process's own
/// sockets would leave outside it.
fn into_tunnel(socket: &UdpSocket, index: u32) {
    if !own_traffic_enters() {
        system::bind(socket, index).unwrap();
    }
}

/// How long a scenario waits for what the system does.
const WAIT: Duration = Duration::from_secs(5);

/// How long a system may take to restart an interface for a new MAC, as
/// Windows restarts a TAP adapter, while a read waits for the device back:
/// the longest the crate waits for that.
const RESTART: Duration = Duration::from_secs(45);

/// Returns whether the test may change the machine, and says so where it
/// may not.
fn may_change() -> bool {
    let ok = handed()
        || std::env::var_os("NETHERTUN_CONTAINER").is_some()
        || std::env::var_os("NETHERTUN_ROOT").is_some();
    if !ok {
        skip("changes the machine, which only NETHERTUN_CONTAINER or NETHERTUN_ROOT allows");
    }
    ok
}

/// Returns `10x.80.n.h`: the scenario's own network, one per scenario.
fn at(n: u8, h: u8) -> [u8; 4] {
    [100, 80, n, h]
}

/// Returns whether `f` is an Ethernet frame of an IPv4 datagram to `to`:
/// a system sends datagrams of its own on a new interface, such as
/// multicast DNS, which a scenario must not take for the one it waits for.
fn udp_frame_to(f: &[u8], to: [u8; 4]) -> bool {
    f.len() >= 42 && f[12..14] == [0x08, 0x00] && f[14 + 9] == 17 && f[14 + 16..14 + 20] == to
}

fn ip(a: [u8; 4]) -> IpAddr {
    IpAddr::from(a)
}

fn prefix(n: u8, h: u8) -> nethertun::Prefix {
    format!("100.80.{n}.{h}/24").parse().unwrap()
}

/// Returns `fd00:80:n::h`, the scenario's own IPv6 network.
fn at6(n: u8, h: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfd00, 0x80, u16::from(n), 0, 0, 0, 0, h)
}

fn prefix6(n: u8, h: u16) -> nethertun::Prefix {
    nethertun::Prefix::new(IpAddr::V6(at6(n, h)), 64).unwrap()
}

/// Checks the answer to a call that needs `capability`: what the system
/// can do succeeds, and what it cannot fails with `Unsupported`, and
/// nothing else. Returns the value where there is one.
fn told<T: std::fmt::Debug>(capability: Capability, r: nethertun::Result<T>) -> Option<T> {
    if supported(capability) {
        Some(r.unwrap_or_else(|e| panic!("{capability:?} is supported, yet: {e}")))
    } else {
        let e = r.expect_err(&format!("{capability:?} is not supported, yet it worked"));
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{capability:?}: {e}");
        None
    }
}

/// Binds a UDP socket to `address`, waiting while the system still checks
/// that no other host has an IPv6 address.
fn bound(address: SocketAddr) -> UdpSocket {
    let end = Instant::now() + WAIT;
    loop {
        match UdpSocket::bind(address) {
            Ok(s) => return s,
            Err(e) if Instant::now() < end => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => panic!("binding {address}: {e}"),
        }
    }
}

/// Returns the IPv6 and UDP headers and `payload`, from `src` to `dst`,
/// with the UDP checksum IPv6 requires.
fn udp6(src: Ipv6Addr, sport: u16, dst: Ipv6Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(8 + payload.len()).unwrap();
    let mut u = sport.to_be_bytes().to_vec();
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&len.to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    let mut sum: u32 = 0;
    for w in src.octets().chunks(2).chain(dst.octets().chunks(2)) {
        sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    sum += u32::from(len) + 17;
    for w in u.chunks(2) {
        sum += u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let sum = !u16::try_from(sum).unwrap();
    u[6..8].copy_from_slice(&if sum == 0 { 0xffff } else { sum }.to_be_bytes());
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&len.to_be_bytes());
    p.extend_from_slice(&[17, 64]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(&u);
    p
}

/// Returns the IPv4 and UDP headers and `payload`, from `src` to `dst`,
/// with the IPv4 checksum and no UDP checksum, which IPv4 allows.
fn udp(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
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

/// Reads from `read` until a packet or frame that `pick` takes comes.
fn until(
    readable: impl Fn(Duration) -> nethertun::Result<bool>,
    read: impl Fn(&mut [u8]) -> nethertun::Result<usize>,
    what: &str,
    pick: impl FnMut(&[u8]) -> bool,
) -> Vec<u8> {
    until_within(WAIT, readable, read, what, pick)
}

/// Reads from `read` until a packet or frame that `pick` takes comes, for
/// at most `limit`.
fn until_within(
    limit: Duration,
    readable: impl Fn(Duration) -> nethertun::Result<bool>,
    read: impl Fn(&mut [u8]) -> nethertun::Result<usize>,
    what: &str,
    mut pick: impl FnMut(&[u8]) -> bool,
) -> Vec<u8> {
    let mut buf = vec![0; 2000];
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if !readable(Duration::from_millis(500)).unwrap() {
            continue;
        }
        let n = read(&mut buf).unwrap();
        if pick(&buf[..n]) {
            return buf[..n].to_vec();
        }
    }
    panic!("no {what} came");
}

/// Reads from the non-blocking `read` until it has nothing, for at most
/// [`WAIT`], and checks that it then fails with `WouldBlock`: the system
/// may send packets of its own meanwhile, so the first failure is the one
/// checked, not a later read's.
fn ran_dry(read: impl Fn(&mut [u8]) -> nethertun::Result<usize>) {
    let mut buf = vec![0; 2000];
    let end = Instant::now() + WAIT;
    let e = loop {
        match read(&mut buf) {
            Ok(_) => assert!(Instant::now() < end, "the device never ran dry"),
            Err(e) => break e,
        }
    };
    assert_eq!(e.kind(), ErrorKind::WouldBlock, "{e}");
}

/// Waits until the system holds no address of the interface `index`, as
/// once the interface has gone. The interface of a tunnel the system handed
/// an app stays with the system, which may keep a link-local address of its
/// own on it.
fn gone(index: u32) {
    let end = Instant::now() + WAIT;
    loop {
        let mut left = system::addresses().unwrap();
        left.retain(|a| a.index == index);
        if handed() {
            left.retain(
                |a| !matches!(a.address.address(), IpAddr::V6(a) if a.is_unicast_link_local()),
            );
        }
        if left.is_empty() {
            return;
        }
        assert!(Instant::now() < end, "the interface {index} keeps {left:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Returns the interfaces the system's default routes go through.
fn default_interfaces() -> Vec<(bool, u32)> {
    let mut all: Vec<(bool, u32)> = route::defaults()
        .unwrap()
        .iter()
        .map(|d| (d.ipv6, d.index))
        .collect();
    all.sort_unstable();
    all.dedup();
    all
}

pub(crate) fn a_default_route_takes_every_packet_until_it_goes() {
    if !may_change() {
        return;
    }
    let before = default_interfaces();
    let all = |s: &str| Route::new(s.parse().unwrap()).preferred();
    let tun = Tun::create(
        &config("nt-s48")
            .with_address(prefix(48, 5))
            .with_address(prefix6(48, 5))
            .with_route(all("0.0.0.0/0"))
            .with_route(all("::/0")),
    )
    .unwrap();
    let index = tun.index();
    // An address no other route of the machine leads to: one for
    // documentation (RFC 5737).
    if !another_app("SEND 198.51.100.7 5000 everything") {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.send_to(b"everything", "198.51.100.7:5000").unwrap();
    }
    assert!(
        comes_out(&tun, b"everything"),
        "the default route did not take the packet"
    );
    assert!(
        holds(index, "0.0.0.0/0") && holds(index, "::/0"),
        "a default route is not read back: {:?}",
        route::list().unwrap()
    );
    drop(tun);
    // The machine's own come back, or were never gone.
    assert!(
        settles(|| default_interfaces() == before),
        "the default routes were {before:?} and are {:?}",
        default_interfaces()
    );
}

/// The routes beside the default routes take every packet, while the system's
/// own default routes stay as they are and serve the sockets kept out.
pub(crate) fn routes_beside_the_default_route_leave_it_in_place() {
    if !may_change() {
        return;
    }
    let up = uplink(74);
    // A machine with no IPv6 network gets a default route of the test's.
    let has6 = route::defaults().unwrap().iter().any(|d| d.ipv6);
    let up6 = (!handed() && !has6).then(|| {
        let up = Tun::create(&config("nt-up6").with_address(prefix6(76, 5))).unwrap();
        route::add(up.index(), &Route::new("::/0".parse().unwrap()), None).unwrap();
        up
    });
    let mut described = config("nt-s75")
        .with_address(prefix(75, 5))
        .with_address(prefix6(75, 5));
    for all in ["0.0.0.0/0", "::/0"] {
        for r in Route::new(all.parse().unwrap()).beside_default() {
            described = described.with_route(r);
        }
    }
    let defaults = |tun: Option<u32>| -> Vec<route::SystemRoute> {
        let all = route::list().unwrap();
        all.into_iter()
            .filter(|r| r.route.destination().is_default() && Some(r.index) != tun)
            .collect()
    };
    let before = defaults(None);
    let tun = Tun::create(&described).unwrap();
    let index = tun.index();
    for r in described.routes() {
        let to = r.destination().to_string();
        assert!(holds(index, &to), "{to}: {:?}", route::list().unwrap());
    }
    assert_eq!(defaults(Some(index)), before);
    // Addresses that lead nowhere (RFC 5737, RFC 6598 and RFC 3849).
    for to in ["198.51.100.7", "100.80.77.7", "2001:db8:80::7"] {
        if !another_app(&format!("SEND {to} 5000 beside")) {
            socket_like(to).send_to(b"beside", (to, 5000)).unwrap();
        }
        assert!(ends_in(&tun, "beside"), "{to} stayed out");
    }
    if stand_in() {
        skip_part("a socket kept out: the system keeps it out, not the stand-in");
        return;
    }
    for (to, there, own) in [
        ("198.51.100.7", up.index.is_some(), &up.own),
        ("2001:db8:80::7", has6 || up6.is_some(), &up6),
    ] {
        if !there {
            skip_part("a socket kept out: the device has no such network beside its tunnel");
            continue;
        }
        let kept = socket_like(to);
        tun.protect(&kept).unwrap();
        kept.send_to(b"kept out", (to, 5000)).unwrap();
        assert!(!ends_in(&tun, "kept out"), "a protected socket went in");
        if let Some(own) = own {
            kept.send_to(b"kept out", (to, 5000)).unwrap();
            assert!(ends_in(own, "kept out"), "{to}: nothing left");
        }
    }
}

/// An interface made with one tag and given another is the other's: undoing
/// the first leaves it, its routes and resolvers, and its device.
pub(crate) fn undoing_a_tag_leaves_an_interface_given_another() {
    if !may_change() {
        return;
    }
    let mut modes = vec![TapMode::Emulated];
    if supported(Capability::CreateNativeTap) {
        modes.push(TapMode::Native);
    }
    for (first, mode) in (168..).zip(modes) {
        let (old, new) = (Tag::new(first).unwrap(), Tag::new(170).unwrap());
        let mut described = config("nt-s76")
            .with_tap_mode(mode)
            .with_address(prefix(76, 5))
            .with_route(Route::new("10.176.0.0/16".parse().unwrap()))
            .with_tag(old);
        if supported(Capability::SetDomainResolvers) {
            described = described
                .with_resolvers(Resolvers::new([ip(at(76, 53))]).with_domain("s76.example"));
        }
        let tap = Tap::create(&described).unwrap();
        let moved = described.with_tag(new);
        tap.apply(&moved).unwrap();
        old.undo().unwrap();
        assert!(holds(tap.index(), "10.176.0.0/16"), "{mode:?}");
        // Nothing is missing: the change finds nothing to do, and the device
        // still works.
        tap.apply(&moved).unwrap();
        assert!(
            !tap.readable(Duration::ZERO)
                .is_err_and(|e| e.kind() == ErrorKind::Stopped)
        );
        assert!(tap.mac().is_ok());
        tap.close().unwrap();
    }
    // At the same time, one of the two comes first: the interface is the new
    // tag's and works, or it is gone and the change says so.
    for (n, first) in (160..166).enumerate() {
        let (old, new) = (Tag::new(first).unwrap(), Tag::new(173).unwrap());
        let described = config("nt-s76").with_address(prefix(76, 5)).with_tag(old);
        let tun = Tun::create(&described).unwrap();
        let moved = described.with_tag(new);
        let applied = std::thread::scope(|s| {
            let applies = s.spawn(|| tun.apply(&moved));
            std::thread::sleep(Duration::from_millis(2 * n as u64));
            old.undo().unwrap();
            applies.join().unwrap()
        });
        match applied {
            Ok(()) => {
                tun.readable(Duration::ZERO).unwrap();
                tun.apply(&moved).unwrap();
            }
            Err(e) => {
                assert_eq!(e.kind(), ErrorKind::Stopped, "{e}");
                let e = tun.readable(Duration::ZERO).unwrap_err();
                assert_eq!(e.kind(), ErrorKind::Stopped, "{e}");
            }
        }
        tun.close().unwrap();
    }
}

/// Returns a socket of the version of `to`, whose datagrams no router passes
/// on.
fn socket_like(to: &str) -> UdpSocket {
    if to.contains(':') {
        UdpSocket::bind("[::]:0").unwrap()
    } else {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.set_ttl(1).unwrap();
        socket
    }
}

/// Returns whether the system holds `route` through the interface `index`.
fn holds(index: u32, destination: &str) -> bool {
    let d: nethertun::Prefix = destination.parse().unwrap();
    route::list()
        .unwrap()
        .iter()
        .any(|r| r.index == index && !r.route.is_scoped() && r.route.destination() == d)
}

/// Checks that an interface's forwarding is read where the system shows
/// its own state, and refused where it does not.
fn forwarding_told(read: nethertun::Result<Forwarding>) {
    match read {
        Ok(_) => assert!(supported(Capability::ReadForwarding)),
        Err(e) => {
            assert!(!supported(Capability::ReadForwarding));
            assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        }
    }
}

/// Checks the name an interface reports against the one asked.
fn named(asked: &str, got: &str) {
    if supported(Capability::ChooseName) {
        assert_eq!(got, asked);
    } else {
        assert_ne!(got, "");
    }
}

/// Runs the scenario `test` again in a child process, with
/// `NETHERTUN_LEAVE` set: the child does what a run does and ends without
/// dropping anything, as a run that is killed. Returns false, and runs
/// nothing, in a host app with no second process that can hold a tunnel. On
/// Android the app has one, which runs the scenario with [`leave_in`].
#[must_use]
fn killed_run(test: &str) -> bool {
    if handed() {
        if !cfg!(target_os = "android") || ANOTHER_APP.get().is_none() {
            skip_part("a killed run: an app starts no process of its own");
            return false;
        }
        // The app's second process takes the tunnel, and ends.
        let left = std::env::temp_dir().join(LEFT);
        let _ = std::fs::remove_file(&left);
        another_app(&format!("LEAVE {test}"));
        std::fs::remove_file(&left).expect("the killed run did not get to its end");
        return true;
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--include-ignored", "--exact", test, "--test-threads=1"])
        .env("NETHERTUN_LEAVE", "1")
        .spawn()
        .unwrap();
    let status = wait_for_exit(&mut child, Duration::from_secs(60))
        .unwrap_or_else(|| panic!("{test}: the killed run did not end within 60 s"));
    assert!(status.success(), "the killed run failed: {status}");
    true
}

fn in_killed_run() -> bool {
    LEAVING.load(std::sync::atomic::Ordering::SeqCst)
        || std::env::var_os("NETHERTUN_LEAVE").is_some()
}

/// Whether this process is a killed run in an app's second process.
static LEAVING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The file by which an app's second process says that its killed run got to
/// its end.
const LEFT: &str = "left";

/// Runs the scenario `test` as a killed run in this process, which it ends.
#[cfg(target_os = "android")]
pub(crate) fn leave_in(test: &str) {
    LEAVING.store(true, std::sync::atomic::Ordering::SeqCst);
    let (_, scenario) = ALL.iter().find(|(name, _)| *name == test).unwrap();
    scenario();
}

/// Ends a killed run, with nothing dropped.
fn leave() -> ! {
    if LEAVING.load(std::sync::atomic::Ordering::SeqCst) {
        std::fs::write(std::env::temp_dir().join(LEFT), "").unwrap();
    }
    std::process::exit(0);
}

/// The account the engine of a handover runs as: the test's own, which on
/// Android is the app's, named by its user id.
fn account() -> String {
    if cfg!(windows) {
        std::env::var("USERNAME").unwrap()
    } else if cfg!(any(
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    )) {
        // The user of every app.
        "mobile".to_string()
    } else if cfg!(target_os = "macos") && handed() && !stand_in() {
        // The user the app and its extension run as.
        std::env::var("USER").unwrap()
    } else if cfg!(target_os = "android") {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|l| l.split_whitespace().next())
            .unwrap()
            .to_string()
    } else {
        "root".to_string()
    }
}

/// Asks the system's resolver for `name`, in a thread of its own that the
/// test leaves to time out. Linux's own lookups do not go through
/// systemd-resolved in the test's container that runs it, so there it is
/// asked itself; elsewhere the system's lookup is.
fn look_up(name: &'static str) {
    // A packet tunnel provider's own lookups leave outside its tunnel.
    if !own_traffic_enters() && another_app(&format!("LOOKUP {name}")) {
        return;
    }
    std::thread::spawn(move || {
        if cfg!(target_os = "linux") && std::env::var_os("NETHERTUN_RESOLVED").is_some() {
            let _ = std::process::Command::new("resolvectl")
                .args(["query", "--cache=no", name])
                .output();
        } else {
            use std::net::ToSocketAddrs;
            let _ = (name, 80).to_socket_addrs();
        }
    });
}

/// Gives interface `index` the name server `server` for `domain` the way
/// the system's own network manager does, and returns whether it could:
/// the test has such a way only in the container that runs
/// systemd-resolved.
fn the_system_gives(index: u32, server: [u8; 4], domain: &str) -> bool {
    if !(cfg!(target_os = "linux") && std::env::var_os("NETHERTUN_RESOLVED").is_some()) {
        return false;
    }
    let link = index.to_string();
    for args in [
        ["dns", link.as_str(), &ip(server).to_string()],
        ["domain", link.as_str(), domain],
    ] {
        let done = std::process::Command::new("resolvectl")
            .args(args)
            .status()
            .unwrap();
        assert!(done.success(), "resolvectl {args:?}");
    }
    true
}

/// Returns whether the system asks `server` for `domain`.
fn asks_for(server: [u8; 4], domain: &str) -> bool {
    resolver::list()
        .unwrap()
        .iter()
        .any(|r| r.servers.contains(&ip(server)) && r.domains.iter().any(|d| d == domain))
}

/// Waits for the system's query to `server` to come out of `tun`.
fn a_query_comes(tun: &Tun, server: [u8; 4], name: &'static str) {
    look_up(name);
    until(
        |t| tun.readable(t),
        |b| tun.read(b),
        "query to the resolver",
        |p| {
            p.len() >= 28
                && p[0] >> 4 == 4
                && p[9] == 17
                && p[16..20] == server
                && p[22..24] == [0, 53]
        },
    );
}

pub(crate) fn a_description_is_checked_the_same_everywhere() {
    let r = |s: &str| Route::new(s.parse().unwrap());
    // A wrong description is refused before anything is asked of the
    // system, the same on every system, whatever it supports.
    for bad in [
        config(""),
        config("a name with spaces"),
        config("nt-x").with_mtu(100),
        config("nt-x")
            .with_mtu(1000)
            .with_address("fd80::5/64".parse().unwrap()),
        config("nt-x").with_mtu(1000).with_route(r("fd80::/32")),
        config("nt-x").with_resolvers(Resolvers::new([])),
        config("nt-x").with_resolvers(Resolvers::new([ip([255; 4])])),
        config("nt-x")
            .with_address(prefix(1, 5))
            .with_address("100.80.1.5/25".parse().unwrap()),
        config("nt-x").with_route(r("10.80.0.0/16").with_table(0)),
        config("nt-x").with_resolvers(Resolvers::new([ip(at(1, 53))]).with_domain("a..b")),
        config("nt-x").with_route(r("10.80.0.0/16").with_mtu(100)),
        config("nt-x").with_route(r("fd80::/32").with_mtu(1000)),
        config("nt-x").with_route(r("10.80.0.0/16").with_scope().with_table(7)),
        config("nt-x").with_mac([0x01, 0, 0, 0, 0, 1]),
        config("nt-x").with_mac([0x00, 0x16, 0x3e, 0, 0, 1]),
    ] {
        let e = Tun::create(&bad).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
    }
    for bad in [
        r("10.80.0.0/16").with_mtu(100),
        r("10.80.0.0/16").with_table(0),
        r("10.80.0.0/16").with_table(254),
        r("10.80.0.0/16").with_table(255),
        r("10.80.0.0/16").with_scope().with_table(7),
    ] {
        for e in [
            route::add(1, &bad, None).unwrap_err(),
            route::replace(1, &bad, None).unwrap_err(),
            route::remove(1, &bad, None).unwrap_err(),
        ] {
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
        }
    }
    if !supported(Capability::UseRoutingRules) {
        let table = r("10.80.0.0/16").with_table(100);
        for e in [
            route::remove(0, &table, None).unwrap_err(),
            Tun::create(&config("nt-x").with_route(table)).unwrap_err(),
        ] {
            assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        }
    }
    let e = resolver::set(1, &Resolvers::new([]), None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
    assert!(Tag::new(0).is_err() && Tag::new(4).is_err() && Tag::new(5).is_ok());
    // A route reads back as it was described.
    let full = r("10.80.0.9/16")
        .with_gateway(ip(at(1, 1)))
        .preferred()
        .with_mtu(1200)
        .with_onlink();
    assert_eq!(full.destination().to_string(), "10.80.0.0/16");
    assert_eq!(
        (
            full.gateway(),
            full.preference(),
            full.mtu(),
            full.is_onlink(),
            full.is_scoped()
        ),
        (
            Some(ip(at(1, 1))),
            Some(Preference::Preferred),
            Some(1200),
            true,
            false
        )
    );
    assert_eq!(full.reserve().preference(), Some(Preference::Reserve));
    // The system's resolvers are read on every system; on Android through
    // the app's context, which only a host app has.
    if !cfg!(target_os = "android") || handed() {
        let _ = resolver::list().unwrap();
    }
    // Wintun is Windows' alone: elsewhere the setup ignores the library.
    // The TAP driver is Windows' too: Linux and macOS need none, and the
    // phones have no native TAP interface, so there is nothing to install.
    if !cfg!(windows) {
        nethertun::setup(&nethertun::Setup::new().with_wintun(b"not a library")).unwrap();
        nethertun::install_tap_driver("/nonexistent/OemVista.inf").unwrap();
    }
}

pub(crate) fn packets_cross_a_tun_interface() {
    if !may_change() {
        return;
    }
    let tun = Tun::create(
        &config("nt-s1")
            .with_mtu(1280)
            .with_address(prefix(1, 5))
            .with_address(prefix6(1, 5))
            .with_route("10.81.0.0/16".parse().unwrap()),
    )
    .unwrap();
    named("nt-s1", &tun.name());
    assert_eq!(tun.device().kind(), Kind::Tun);
    assert!(!tun.accepts_redirects().unwrap() || cfg!(target_os = "linux"));
    forwarding_told(tun.forwarding());
    // The system's own view, the same on every system.
    assert!(holds(tun.index(), "10.81.0.0/16"));
    let addresses = system::addresses().unwrap();
    for a in [prefix(1, 5), prefix6(1, 5)] {
        assert!(
            addresses
                .iter()
                .any(|h| h.index == tun.index() && h.address == a),
            "{a}: {addresses:?}"
        );
    }
    // Out: the system sends to an address on the interface's network.
    let socket = UdpSocket::bind((ip(at(1, 5)), 4000)).unwrap();
    into_tunnel(&socket, tun.index());
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket
        .send_to(b"to the device", (ip(at(1, 9)), 5000))
        .unwrap();
    let packet = until(
        |t| tun.readable(t),
        |b| tun.read(b),
        "packet",
        |p| p.len() >= 28 && p[0] >> 4 == 4 && p[9] == 17 && p[16..20] == at(1, 9),
    );
    assert_eq!(&packet[28..], b"to the device");
    // In: the answer, written to the device, reaches the socket.
    tun.write(&udp(at(1, 9), 5000, at(1, 5), 4000, b"back"))
        .unwrap();
    let mut got = [0; 64];
    let (n, from) = socket.recv_from(&mut got).unwrap();
    assert_eq!((&got[..n], from.ip()), (&b"back"[..], ip(at(1, 9))));
    // The same over IPv6.
    let socket6 = bound(SocketAddr::from((at6(1, 5), 4000)));
    into_tunnel(&socket6, tun.index());
    socket6.set_read_timeout(Some(WAIT)).unwrap();
    socket6
        .send_to(b"to the device, v6", (at6(1, 9), 5000))
        .unwrap();
    let packet = until(
        |t| tun.readable(t),
        |b| tun.read(b),
        "IPv6 packet",
        |p| p.len() >= 48 && p[0] >> 4 == 6 && p[6] == 17 && p[24..40] == at6(1, 9).octets(),
    );
    assert_eq!(&packet[48..], b"to the device, v6");
    tun.write(&udp6(at6(1, 9), 5000, at6(1, 5), 4000, b"back, v6"))
        .unwrap();
    let (n, from) = socket6.recv_from(&mut got).unwrap();
    assert_eq!(
        (&got[..n], from.ip()),
        (&b"back, v6"[..], IpAddr::V6(at6(1, 9)))
    );
    // Another app's traffic takes the tunnel's route, bound to nothing.
    if another_app("SEND 10.81.0.7 5000 another") {
        assert!(
            comes_out(&tun, b"another"),
            "another app's traffic did not enter the tunnel"
        );
    }
    // A packet longer than the buffer is cut to it, and the rest is gone.
    socket.send_to(b"a long one", (ip(at(1, 9)), 5000)).unwrap();
    let end = Instant::now() + WAIT;
    let mut short = [0u8; 20];
    loop {
        assert!(Instant::now() < end, "no packet for the short buffer");
        if tun.readable(Duration::from_millis(200)).unwrap() {
            let n = tun.read(&mut short).unwrap();
            assert_eq!(n, 20);
            if short[16..20] == at(1, 9) && short[9] == 17 {
                break;
            }
        }
    }
    // What is not an IP packet is refused before it reaches the device.
    assert_eq!(
        tun.write(&[0x00, 1, 2, 3]).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(tun.write(&[]).unwrap_err().kind(), ErrorKind::InvalidInput);
    // A device that does not block says when it has nothing.
    tun.device().set_nonblocking(true).unwrap();
    ran_dry(|b| tun.read(b));
    let index = tun.index();
    drop(tun);
    gone(index);
    // A tunnel's interface is the system's, and stays with it.
    assert!(
        handed()
            || !system::interfaces()
                .unwrap()
                .iter()
                .any(|i| i.index == index)
    );
    assert!(!holds(index, "10.81.0.0/16"));
}

pub(crate) fn a_tap_interface_carries_frames_in_every_mode() {
    if !may_change() {
        return;
    }
    let peer = [0x02, 0x56, 0x54, 0x00, 0x00, 0x09];
    for (n, mode) in [
        (2, TapMode::Auto),
        (3, TapMode::Native),
        (4, TapMode::Emulated),
    ] {
        let mac = [0x02, 0x56, 0x54, 0x00, 0x01, n];
        let config = config(&format!("nt-s{n}"))
            .with_tap_mode(mode)
            .with_mac(mac)
            .with_address(prefix(n, 5));
        if mode == TapMode::Native && !supported(Capability::CreateNativeTap) {
            let e = Tap::create(&config).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
            continue;
        }
        let expected = match mode {
            TapMode::Auto if supported(Capability::CreateNativeTap) => TapMode::Native,
            TapMode::Auto => TapMode::Emulated,
            m => m,
        };
        let tap = Tap::create(&config).unwrap();
        named(&format!("nt-s{n}"), &tap.name());
        assert_eq!((tap.device().kind(), tap.mac().unwrap()), (Kind::Tap, mac));
        assert_eq!(tap.mode(), expected, "{mode:?}");
        let frame = |what: &str, pick: &dyn Fn(&[u8]) -> bool| {
            until(|t| tap.readable(t), |b| tap.read(b), what, pick)
        };
        // The program asks for the system's MAC, and is answered.
        tap.write(&arp([0xff; 6], 1, peer, at(n, 9), at(n, 5)))
            .unwrap();
        let reply = frame(&format!("ARP reply to the program ({mode:?})"), &|f| {
            f.len() >= 42 && f[12..14] == [0x08, 0x06] && f[20..22] == [0, 2]
        });
        assert_eq!(reply[..6], peer);
        let sys: [u8; 6] = reply[6..12].try_into().unwrap();
        // The system's side has the MAC described, native or emulated.
        assert_eq!(sys, mac, "{mode:?}");
        // To a neighbour it does not know, the system asks first.
        let socket = UdpSocket::bind((ip(at(n, 5)), 4000)).unwrap();
        into_tunnel(&socket, tap.index());
        socket.set_read_timeout(Some(WAIT)).unwrap();
        socket
            .send_to(b"to another", (ip(at(n, 10)), 5000))
            .unwrap();
        let request = frame(&format!("ARP request from the system ({mode:?})"), &|f| {
            f.len() >= 42
                && f[12..14] == [0x08, 0x06]
                && f[20..22] == [0, 1]
                && f[38..42] == at(n, 10)
        });
        assert_eq!(request[6..12], sys);
        let other = [0x02, 0x56, 0x54, 0x00, 0x00, 0x0a];
        tap.write(&arp(sys, 2, other, at(n, 10), at(n, 5))).unwrap();
        let f = frame(&format!("datagram to the neighbour ({mode:?})"), &|f| {
            udp_frame_to(f, at(n, 10))
        });
        assert_eq!(f[..6], other);
        assert_eq!(&f[14 + 28..], b"to another");
        // The answer, written as a frame to the system's MAC, reaches the
        // socket.
        let mut back = sys.to_vec();
        back.extend_from_slice(&other);
        back.extend_from_slice(&[0x08, 0x00]);
        back.extend(udp(at(n, 10), 5000, at(n, 5), 4000, b"back"));
        tap.write(&back).unwrap();
        let mut got = [0; 64];
        let (len, _) = socket.recv_from(&mut got).unwrap();
        assert_eq!(&got[..len], b"back");
        assert_eq!(
            tap.write(&[0; 10]).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        // A new MAC on the running interface takes effect beneath the
        // device the program holds, for a read that waits meanwhile too.
        let new_mac = [0x02, 0x56, 0x54, 0x00, 0x02, n];
        a_new_mac_reaches_a_waiting_read(&tap, &config.clone().with_mac(new_mac), n, peer);
        assert_eq!(tap.config(), config.clone().with_mac(new_mac));
        // An emulated interface's device is readable at once for its
        // emulator's answers.
        if tap.mode() == TapMode::Emulated {
            tap.device().set_nonblocking(true).unwrap();
            ran_dry(|b| tap.read(b));
            tap.write(&arp([0xff; 6], 1, peer, at(n, 9), at(n, 5)))
                .unwrap();
            assert!(tap.readable(Duration::ZERO).unwrap());
        }
    }
}

/// Asks behind a TAP interface of each kind for an address the machine has
/// on another, and compares the system's silence with what the interface says.
pub(crate) fn a_tap_says_whether_it_answers_only_for_itself() {
    if !may_change() {
        return;
    }
    // An app holds one tunnel, and asks for an address of the device's.
    let other =
        (!handed()).then(|| Tun::create(&config("nt-s72").with_address(prefix(72, 5))).unwrap());
    let theirs = if other.is_some() {
        Some(at(72, 5))
    } else {
        system::addresses()
            .unwrap()
            .iter()
            .find_map(|a| match a.address.address() {
                IpAddr::V4(a) if !a.is_loopback() => Some(a.octets()),
                _ => None,
            })
    };
    let Some(theirs) = theirs else {
        skip("the device has no other IPv4 address");
        return;
    };
    for mode in [TapMode::Emulated, TapMode::Native] {
        if mode == TapMode::Native && !supported(Capability::CreateNativeTap) {
            continue;
        }
        let described = config("nt-s73")
            .with_tap_mode(mode)
            .with_address(prefix(73, 5));
        let tap = Tap::create(&described).unwrap();
        let peer = [0x02, 0x56, 0x54, 0x00, 0x00, 0x09];
        // The answer for its own address, asked for after, ends the wait.
        for target in [theirs, at(73, 5)] {
            tap.write(&arp([0xff; 6], 1, peer, at(73, 9), target))
                .unwrap();
        }
        let mut told = false;
        until(
            |t| tap.readable(t),
            |b| tap.read(b),
            "ARP reply",
            |f| {
                let reply = f.len() >= 42 && f[12..14] == [0x08, 0x06] && f[20..22] == [0, 2];
                told |= reply && f[28..32] == theirs;
                reply && f[28..32] == at(73, 5)
            },
        );
        assert_eq!(tap.answers_only_for_itself().unwrap(), !told, "{mode:?}");
        tap.close().unwrap();
        let closed = tap.answers_only_for_itself().unwrap_err();
        assert_eq!(closed.kind(), ErrorKind::Stopped);
    }
}

/// Gives the running TAP interface `tap` of the scenario's network `n` the
/// description `changed`, a new MAC, while a reader waits on its device,
/// and checks that the reader gets the answer from the new MAC to `peer`'s
/// request. The reader waits through the longest restart a system may
/// take, and the answer to a request written once the restart is over
/// comes within the usual wait. The public API cannot tell that the
/// reader's wait has begun when the restart does, so this checks delivery
/// after the restart; the crate's own test of the Windows adapter makes
/// sure of a read that waits through one.
fn a_new_mac_reaches_a_waiting_read(tap: &Tap, changed: &Config, n: u8, peer: [u8; 6]) {
    let new_mac = changed.mac().unwrap();
    let mode = tap.mode();
    let waiting = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            waiting.wait();
            until_within(
                RESTART + WAIT,
                |t| tap.readable(t),
                |b| tap.read(b),
                &format!("ARP reply from the new MAC ({mode:?})"),
                |f| {
                    f.len() >= 42
                        && f[12..14] == [0x08, 0x06]
                        && f[20..22] == [0, 2]
                        && f[6..12] == new_mac
                },
            );
            Instant::now()
        });
        // The reader is most likely in its wait when the restart begins.
        waiting.wait();
        std::thread::sleep(Duration::from_millis(100));
        tap.apply(changed).unwrap();
        tap.write(&arp([0xff; 6], 1, peer, at(n, 9), at(n, 5)))
            .unwrap();
        let asked = Instant::now();
        let answered = reader.join().unwrap();
        assert!(
            answered.saturating_duration_since(asked) < WAIT,
            "the ARP reply from the new MAC came {:?} after the request ({mode:?})",
            answered.saturating_duration_since(asked)
        );
    });
}

pub(crate) fn a_running_interface_takes_a_new_description() {
    if !may_change() {
        return;
    }
    let first = config("nt-s5")
        .with_address(prefix(5, 5))
        .with_route("10.85.0.0/16".parse().unwrap());
    let tun = Tun::create(&first).unwrap();
    // A gateway, an MTU and a preference on every system; a route in
    // reserve where the system has one, and where it does not, a route in
    // reserve is refused and the interface left as it was.
    let via = Route::new("10.85.2.0/24".parse().unwrap())
        .with_gateway(ip(at(6, 1)))
        .with_mtu(1100)
        .preferred();
    let reserve = Route::new("10.85.4.0/24".parse().unwrap()).reserve();
    if told(
        Capability::ReserveRoutes,
        tun.apply(&first.clone().with_address(prefix(6, 5)).with_route(reserve)),
    )
    .is_none()
    {
        assert_eq!(tun.config(), first);
    }
    let second = config("nt-s5")
        .with_mtu(1300)
        .with_address(prefix(6, 5))
        .with_route(via)
        .with_route("10.85.3.0/24".parse().unwrap());
    tun.apply(&second).unwrap();
    assert_eq!(tun.config(), second);
    let addresses = system::addresses().unwrap();
    let mine: Vec<_> = addresses
        .iter()
        .filter(|a| a.index == tun.index())
        .collect();
    assert!(mine.iter().any(|a| a.address == prefix(6, 5)), "{mine:?}");
    assert!(!mine.iter().any(|a| a.address == prefix(5, 5)), "{mine:?}");
    assert!(!holds(tun.index(), "10.85.0.0/16"));
    assert!(holds(tun.index(), "10.85.3.0/24"));
    // The system's table shows the route as described: its gateway, its
    // MTU and its preference.
    let table = route::list().unwrap();
    let held = table
        .iter()
        .find(|r| r.index == tun.index() && r.route.destination() == via.destination())
        .unwrap_or_else(|| panic!("no {via}: {table:?}"));
    assert_eq!(held.route.gateway(), via.gateway(), "{held:?}");
    assert_eq!(held.route.mtu(), Some(1100), "{held:?}");
    assert_eq!(
        held.route.preference(),
        Some(Preference::Preferred),
        "{held:?}"
    );
    assert_eq!(
        system::interfaces()
            .unwrap()
            .iter()
            .find(|i| i.index == tun.index())
            .map(|i| i.mtu),
        Some(1300)
    );
    // The same description again changes nothing.
    tun.apply(&second).unwrap();
    // A running interface keeps its name.
    let e = tun.apply(&config("nt-other")).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
    // A gateway outside the interface's networks is refused, and the
    // interface is left as it was; on the link, it is taken.
    let far =
        Route::new("10.86.0.0/16".parse().unwrap()).with_gateway("172.31.255.1".parse().unwrap());
    let e = tun.apply(&second.clone().with_route(far)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert_eq!(tun.config(), second);
    tun.apply(&second.clone().with_route(far.with_onlink()))
        .unwrap();
    assert!(holds(tun.index(), "10.86.0.0/16"));
    // A table of its own is Linux's, with its rules; a scoped route is
    // where the system can scope one.
    let table = second
        .clone()
        .with_route(Route::new("10.87.0.0/16".parse().unwrap()).with_table(1000));
    told(Capability::UseRoutingRules, tun.apply(&table));
    let scoped = second
        .clone()
        .with_route(Route::new("10.87.0.0/16".parse().unwrap()).with_scope());
    if told(Capability::ScopeRoutes, tun.apply(&scoped)).is_some() {
        // Android shows no route that is not in the tunnel's settings.
        assert!(
            cfg!(target_os = "android")
                || route::list()
                    .unwrap()
                    .iter()
                    .any(|r| r.index == tun.index() && r.route.is_scoped()),
            "the scoped route is not read back as scoped"
        );
    }
}

pub(crate) fn a_taken_name_is_refused_where_names_are_chosen() {
    if !may_change() {
        return;
    }
    if handed() {
        skip("an app holds one tunnel at a time, whatever its name");
        return;
    }
    let first = Tun::create(&config("nt-s7")).unwrap();
    match Tun::create(&config("nt-s7")) {
        Err(e) => {
            assert!(supported(Capability::ChooseName));
            assert_eq!(e.kind(), ErrorKind::NameInUse, "{e}");
        }
        Ok(second) => {
            assert!(!supported(Capability::ChooseName));
            assert_ne!(second.name(), first.name());
        }
    }
}

/// An app that makes a second tunnel, as one whose service starts twice does,
/// keeps the first: it is neither taken down nor changed.
pub(crate) fn an_app_holds_one_tunnel_at_a_time() {
    if !may_change() {
        return;
    }
    if !handed() {
        skip("a program outside an app's tunnel makes as many interfaces as it asks for");
        return;
    }
    let described = config("nt-s82")
        .with_address(prefix(82, 5))
        .with_route("10.82.0.0/16".parse().unwrap())
        .with_resolvers(Resolvers::new([ip(at(82, 53))]));
    let other = config("nt-s83").with_address(prefix(83, 5));
    let first = Tun::create(&described).unwrap();
    let was = (first.index(), first.name());
    let socket = bound(SocketAddr::from((at(82, 5), 4000)));
    into_tunnel(&socket, first.index());
    // The same description again, another one, and as a TAP interface.
    let refused = [
        Tun::create(&described).map(drop),
        Tun::create(&other).map(drop),
        Tap::create(&other.clone().with_tap_mode(TapMode::Emulated)).map(drop),
    ];
    for r in refused {
        let e = r.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameInUse, "{e}");
    }
    assert_eq!((first.index(), first.name()), was);
    assert_eq!(first.config(), described);
    assert!(holds(first.index(), "10.82.0.0/16"));
    socket.send_to(b"the first", (ip(at(82, 9)), 5000)).unwrap();
    assert!(comes_out(&first, b"the first"), "it carries nothing");
    let changed = described
        .clone()
        .with_route("10.83.0.0/16".parse().unwrap());
    first.apply(&changed).unwrap();
    assert!(holds(first.index(), "10.83.0.0/16"));
    // One it changed is the app's tunnel still.
    let e = Tun::create(&other).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NameInUse, "{e}");
    // Once it is closed, the app makes another, and dropping the first then
    // touches nothing of it.
    first.close().unwrap();
    let next = Tun::create(&other).unwrap();
    drop(first);
    assert!(has_address(next.index(), prefix(83, 5)));
    let e = Tun::create(&described).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NameInUse, "{e}");
}

pub(crate) fn routes_through_any_interface_are_the_programs() {
    if !may_change() {
        return;
    }
    if !supported(Capability::ChangeRoutes) {
        let e = route::add(1, &Route::new("10.88.0.7/32".parse().unwrap()), None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        return;
    }
    let up = Tun::create(&config("nt-s8").with_address(prefix(8, 5))).unwrap();
    let tag = Some(Tag::new(208).unwrap());
    let relay = Route::new("10.88.0.7/32".parse().unwrap()).with_gateway(ip(at(8, 1)));
    let watch = route::Watch::new().unwrap();
    let _ = watch.changed(Duration::ZERO).unwrap();
    route::add(up.index(), &relay, tag).unwrap();
    route::add(up.index(), &relay, tag).unwrap();
    assert!(holds(up.index(), "10.88.0.7/32"));
    assert!(watch.changed(WAIT).unwrap(), "the watch saw no change");
    route::remove(up.index(), &relay, tag).unwrap();
    route::remove(up.index(), &relay, tag).unwrap();
    assert!(!holds(up.index(), "10.88.0.7/32"));
    // An interface that is not there: gone, the same on every system, and
    // nothing to remove from it.
    let e = route::add(999_999, &relay, tag).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Gone, "{e}");
    let e = route::replace(999_999, &relay, tag).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Gone, "{e}");
    route::remove(999_999, &relay, tag).unwrap();
    // A scoped route, read back as scoped, where the system scopes one.
    if told(
        Capability::ScopeRoutes,
        route::add(up.index(), &relay.with_scope(), tag),
    )
    .is_some()
    {
        assert!(
            route::list().unwrap().iter().any(|r| r.index == up.index()
                && r.route.is_scoped()
                && r.route.destination() == relay.destination()),
            "the scoped route is not read back"
        );
        route::remove(up.index(), &relay.with_scope(), tag).unwrap();
        assert!(!holds(up.index(), "10.88.0.7/32"));
    }
    // A route's MTU through an interface the crate made, on every system,
    // and through one it did not make where the system keeps route MTUs.
    let small = Route::new("10.88.1.0/24".parse().unwrap()).with_mtu(900);
    route::add(up.index(), &small, tag).unwrap();
    let mtu_of = |index: u32| {
        route::list()
            .unwrap()
            .into_iter()
            .find(|r| r.index == index && r.route.destination() == small.destination())
            .and_then(|r| r.route.mtu())
    };
    assert_eq!(mtu_of(up.index()), Some(900));
    route::remove(up.index(), &small, tag).unwrap();
    let lo = system::interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.kind == system::InterfaceKind::Loopback)
        .unwrap();
    // The loopback interface outlives the scenario, and so would a route
    // through it: whatever fails, from the addition on, the route goes.
    let _gone = Finally(|| {
        let _ = route::remove(lo.index, &small, tag);
    });
    if told(
        Capability::ChangeRouteMtus,
        route::add(lo.index, &small, tag),
    )
    .is_some()
    {
        assert_eq!(mtu_of(lo.index), Some(900));
        route::remove(lo.index, &small, tag).unwrap();
        assert!(!holds(lo.index, "10.88.1.0/24"), "the route stayed");
    }
    let defaults = route::defaults().unwrap();
    let mut sorted = defaults.clone();
    sorted.sort_by_key(|d| (d.ipv6, d.metric));
    assert_eq!(defaults, sorted, "the defaults come in the order preferred");
}

pub(crate) fn a_route_is_replaced_by_another_through_any_interface() {
    if !may_change() {
        return;
    }
    if !supported(Capability::ChangeRoutes) {
        let e = route::replace(1, &Route::new("10.88.0.7/32".parse().unwrap()), None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        return;
    }
    if handed() {
        skip("an app holds one tunnel at a time");
        return;
    }
    let a = Tun::create(&config("nt-s21").with_address(prefix(21, 5))).unwrap();
    let b = Tun::create(&config("nt-s22").with_address(prefix(22, 5))).unwrap();
    let tag = Some(Tag::new(221).unwrap());
    let via = |n: u8| Route::new("10.91.0.0/16".parse().unwrap()).with_gateway(ip(at(n, 1)));
    // Where there is no route to put it in place of, it is added.
    route::replace(a.index(), &via(21), tag).unwrap();
    assert!(holds(a.index(), "10.91.0.0/16"));
    // It takes the place of the route through the other interface...
    route::replace(b.index(), &via(22), tag).unwrap();
    assert!(holds(b.index(), "10.91.0.0/16"));
    assert!(!holds(a.index(), "10.91.0.0/16"));
    // ...and back, and the same again changes nothing.
    route::replace(a.index(), &via(21), tag).unwrap();
    route::replace(a.index(), &via(21), tag).unwrap();
    assert!(holds(a.index(), "10.91.0.0/16"));
    assert!(!holds(b.index(), "10.91.0.0/16"));
    route::remove(a.index(), &via(21), tag).unwrap();
    assert!(!holds(a.index(), "10.91.0.0/16"));
}

pub(crate) fn what_a_killed_run_left_goes_with_the_next_run() {
    const TEST: &str = "what_a_killed_run_left_goes_with_the_next_run";
    if !may_change() {
        return;
    }
    if handed() {
        skip("an app changes no route of another interface, for a killed run to leave");
        return;
    }
    let tag = Tag::new(209).unwrap();
    let up_name = "nt-s9u";
    let relay = Route::new("10.89.0.7/32".parse().unwrap()).with_gateway(ip(at(9, 1)));
    let left = config("nt-s9")
        .with_tag(tag)
        .with_address(prefix(10, 5))
        .with_route("10.90.0.0/16".parse().unwrap());
    if in_killed_run() {
        // The uplink is the parent's; the killed run routes through it.
        let up = system::addresses()
            .unwrap()
            .into_iter()
            .find(|a| a.address == prefix(9, 5))
            .unwrap();
        // What the process adds under the tag stays, whatever its order:
        // only what an earlier run left goes, once.
        route::add(up.index, &relay, Some(tag)).unwrap();
        std::mem::forget(Tun::create(&left).unwrap());
        assert!(holds(up.index, "10.89.0.7/32"));
        leave();
    }
    let up = Tun::create(&config(up_name).with_address(prefix(9, 5))).unwrap();
    assert!(killed_run(TEST));
    assert!(holds(up.index(), "10.89.0.7/32"));
    // The next run with the tag removes what the killed one left, makes
    // its own under the same name, and holds only what it asked for.
    let next = Tun::create(&left).unwrap();
    named("nt-s9", &next.name());
    assert!(!holds(up.index(), "10.89.0.7/32"));
    assert!(holds(next.index(), "10.90.0.0/16"));
}

pub(crate) fn resolvers_answer_where_the_system_holds_them() {
    const TEST: &str = "resolvers_answer_where_the_system_holds_them";
    if !may_change() {
        return;
    }
    let every = config("nt-s11")
        .with_address(prefix(11, 5))
        .with_resolvers(Resolvers::new([ip(at(11, 53))]));
    let domain = config("nt-s12")
        .with_tag(Tag::new(212).unwrap())
        .with_address(prefix(12, 5))
        .with_resolvers(Resolvers::new([ip(at(12, 53))]).with_domain("nethertun.test"));
    if in_killed_run() {
        std::mem::forget(Tun::create(&domain).unwrap());
        leave();
    }
    let Some(tun) = told(Capability::SetResolvers, Tun::create(&every)) else {
        return;
    };
    a_query_comes(&tun, at(11, 53), "every-name.nethertun.test");
    drop(tun);
    // The interface's resolvers went with it.
    if supported(Capability::ChangeResolvers) {
        assert!(
            !asks(at(11, 53)),
            "the resolvers stayed after the interface"
        );
    }
    // Without the tag, which the killed run below must find free: one
    // running process at a time holds a tag.
    let untagged = domain.clone().without_tag();
    let Some(tun) = told(Capability::SetDomainResolvers, Tun::create(&untagged)) else {
        return;
    };
    // A killed run's resolvers go with the next run with its tag, where
    // the test can start one.
    drop(tun);
    let (tun, domain) = if killed_run(TEST) {
        (Tun::create(&domain).unwrap(), domain)
    } else {
        (Tun::create(&untagged).unwrap(), untagged)
    };
    a_query_comes(&tun, at(12, 53), "a.nethertun.test");
    // The list tells the domains where the system does, and never tells
    // the servers as ones for every name.
    assert_eq!(
        asks_for(at(12, 53), "nethertun.test"),
        supported(Capability::ReadDomainResolvers)
    );
    assert!(
        supported(Capability::ReadDomainResolvers) || !asks(at(12, 53)),
        "resolvers for one domain are listed as for every name"
    );
    tun.apply(
        &domain
            .clone()
            .with_resolvers(Resolvers::new([ip(at(12, 54))]).with_domain("nethertun.test")),
    )
    .unwrap();
    a_query_comes(&tun, at(12, 54), "b.nethertun.test");
}

/// Returns whether the system holds an address `address` of interface
/// `index`.
fn has_address(index: u32, address: nethertun::Prefix) -> bool {
    system::addresses()
        .unwrap()
        .iter()
        .any(|a| a.index == index && a.address == address)
}

/// Returns whether the system asks `server`.
fn asks(server: [u8; 4]) -> bool {
    resolver::list()
        .unwrap()
        .iter()
        .any(|r| r.servers.contains(&ip(server)))
}

pub(crate) fn resolvers_and_addresses_of_any_interface_are_the_programs() {
    const TEST: &str = "resolvers_and_addresses_of_any_interface_are_the_programs";
    if !may_change() {
        return;
    }
    let tag = Tag::new(223).unwrap();
    let mine = config("nt-s23k").with_tag(tag);
    let resolvers = supported(Capability::ChangeResolvers);
    if in_killed_run() {
        let up = system::addresses()
            .unwrap()
            .into_iter()
            .find(|a| a.address == prefix(23, 5))
            .unwrap()
            .index;
        std::mem::forget(Tun::create(&mine).unwrap());
        system::add_address(up, prefix(24, 5), Some(tag)).unwrap();
        if resolvers {
            resolver::set(up, &Resolvers::new([ip(at(23, 54))]), Some(tag)).unwrap();
        }
        leave();
    }
    if !supported(Capability::ChangeAddresses) {
        let e = system::add_address(1, prefix(25, 5), None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        let e = system::remove_address(1, prefix(25, 5), None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        let e = resolver::set(1, &Resolvers::new([ip(at(23, 53))]), None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        let e = resolver::remove(1, None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        assert!(!supported(Capability::ChangeResolvers));
        let some = Resolvers::new([ip(at(23, 53))]).with_domain("some.nethertun.test");
        told(
            Capability::ChangeDomainResolvers,
            resolver::set(1, &some, None),
        );
        return;
    }
    let up = Tun::create(&config("nt-s23").with_address(prefix(23, 5))).unwrap();
    // An address on an interface the program did not describe.
    system::add_address(up.index(), prefix(25, 5), None).unwrap();
    system::add_address(up.index(), prefix(25, 5), None).unwrap();
    assert!(has_address(up.index(), prefix(25, 5)));
    system::remove_address(up.index(), prefix(25, 5), None).unwrap();
    system::remove_address(up.index(), prefix(25, 5), None).unwrap();
    assert!(!has_address(up.index(), prefix(25, 5)));
    let _ = resolver::list().unwrap();
    if handed() {
        // On macOS, where a tunnel's provider may change other interfaces.
        let e = resolver::set(up.index(), &Resolvers::new([ip(at(23, 53))]), None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        skip_part(
            "resolvers of another interface, and what a killed run left: an app holds one tunnel, whose resolvers are its description's",
        );
        return;
    }
    let e = resolver::set(999_999, &Resolvers::new([ip(at(23, 53))]), None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Gone, "{e}");
    // What the system itself gave the interface, where the test can give
    // it as the system does.
    let own = "system.nethertun.test";
    let systems = resolvers && the_system_gives(up.index(), at(23, 60), own);
    if resolvers {
        // Removing where the program set none changes nothing.
        resolver::remove(up.index(), None).unwrap();
        assert!(!systems || asks_for(at(23, 60), own));
        // Resolvers of an interface the program did not describe.
        resolver::set(up.index(), &Resolvers::new([ip(at(23, 53))]), None).unwrap();
        assert!(asks(at(23, 53)));
        a_query_comes(&up, at(23, 53), "any-interface.nethertun.test");
        resolver::remove(up.index(), None).unwrap();
        resolver::remove(up.index(), None).unwrap();
        assert!(!asks(at(23, 53)));
        // Resolvers for some domains alone.
        let some = Resolvers::new([ip(at(23, 53))]).with_domain("some.nethertun.test");
        let set = resolver::set(up.index(), &some, None);
        if told(Capability::ChangeDomainResolvers, set).is_some() {
            assert!(asks_for(at(23, 53), "some.nethertun.test"));
            resolver::remove(up.index(), None).unwrap();
            assert!(!asks(at(23, 53)));
        }
        // The interface holds again what it held before the program's.
        assert!(!systems || asks_for(at(23, 60), own));
        if systems {
            // A set the system takes part of and then refuses, as
            // systemd-resolved refuses its own address for a server,
            // leaves the interface what it held.
            let own_stub = Resolvers::new(["127.0.0.53".parse().unwrap()]);
            let e = resolver::set(up.index(), &own_stub, None).unwrap_err();
            assert_ne!(e.kind(), ErrorKind::InvalidInput, "{e}");
            assert!(asks_for(at(23, 60), own));
            assert!(!asks([127, 0, 0, 53]));
        }
    }
    // What a killed run gave the interface goes with the next run with
    // its tag.
    assert!(killed_run(TEST));
    assert!(has_address(up.index(), prefix(24, 5)));
    if resolvers {
        assert!(asks(at(23, 54)));
    }
    let _next = Tun::create(&mine).unwrap();
    assert!(!has_address(up.index(), prefix(24, 5)));
    if resolvers {
        assert!(!asks(at(23, 54)));
        assert!(!systems || asks_for(at(23, 60), own));
    }
}

pub(crate) fn a_device_is_handed_to_another_process() {
    if !may_change() {
        return;
    }
    let tun = Tun::create(&config("nt-s13").with_address(prefix(13, 5))).unwrap();
    match Handover::listen("suite-tun", &account()) {
        Err(e) => {
            assert!(!supported(Capability::HandOverDevice));
            assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        }
        Ok(handover) => std::thread::scope(|scope| {
            // A second helper under the name is refused, on every system,
            // and the first goes on to hand the device over.
            let Err(e) = Handover::listen("suite-tun", &account()) else {
                panic!("a second helper listened under the name of the first");
            };
            assert_eq!(e.kind(), ErrorKind::NameInUse, "{e}");
            let helper = scope.spawn(|| handover.send(tun.device(), WAIT));
            let device = Handover::receive("suite-tun", WAIT).unwrap();
            assert_eq!(device.kind(), Kind::Tun);
            // Both ways through the engine's device: the socket speaks
            // first, as a firewall lets in only an answer.
            let socket = UdpSocket::bind((ip(at(13, 5)), 4000)).unwrap();
            into_tunnel(&socket, tun.index());
            socket.set_read_timeout(Some(WAIT)).unwrap();
            socket
                .send_to(b"to the engine", (ip(at(13, 9)), 5000))
                .unwrap();
            until(
                |t| device.readable(t),
                |b| device.read(b),
                "packet",
                |p| p.len() >= 28 && p[9] == 17 && &p[28..] == b"to the engine",
            );
            device
                .write(&udp(at(13, 9), 5000, at(13, 5), 4000, b"from the engine"))
                .unwrap();
            let mut got = [0; 64];
            let (n, _) = socket.recv_from(&mut got).unwrap();
            assert_eq!(&got[..n], b"from the engine");
            drop(device);
            // A packet from the system brings a relay to its end.
            let _ = socket.send_to(b"x", (ip(at(13, 9)), 5000));
            helper.join().unwrap().unwrap();
        }),
    }
    // A helper that listens for another account hands this process
    // nothing, and gives up when no process of that account comes.
    if supported(Capability::HandOverDevice) && handed() {
        skip_part("a helper for another account: an app's processes share one user");
    }
    if supported(Capability::HandOverDevice) && !handed() {
        let other = Handover::listen("suite-other", &other_account()).unwrap();
        std::thread::scope(|scope| {
            let helper = scope.spawn(|| other.send(tun.device(), Duration::from_secs(2)));
            assert!(Handover::receive("suite-other", Duration::from_secs(2)).is_err());
            let e = helper.join().unwrap().unwrap_err();
            assert_eq!(e.kind(), ErrorKind::TimedOut, "{e}");
        });
    }
}

/// Answers every IPv4 datagram that comes out of `device` with its own
/// payload, or this process's id where the payload is `who`, from the
/// address it went to, until one says `end`.
fn answer(device: &nethertun::Device) {
    let end = Instant::now() + Duration::from_secs(60);
    let mut buf = vec![0; 2000];
    while Instant::now() < end {
        if !device.readable(Duration::from_millis(100)).unwrap() {
            continue;
        }
        let n = device.read(&mut buf).unwrap();
        let p = &buf[..n];
        // A header without options, and a datagram.
        if n < 28 || p[0] != 0x45 || p[9] != 17 {
            continue;
        }
        let four = |i: usize| <[u8; 4]>::try_from(&p[i..i + 4]).unwrap();
        let port = |i: usize| u16::from_be_bytes([p[i], p[i + 1]]);
        let said = &p[28..];
        if said == b"end" {
            return;
        }
        let me = std::process::id().to_string();
        let said = if said == b"who" { me.as_bytes() } else { said };
        let back = udp(four(16), port(22), four(12), port(20), said);
        match device.write(&back) {
            Ok(()) => {}
            // A full device loses a packet, as any link may.
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => panic!("{e}"),
        }
    }
    panic!("no datagram ended the engine");
}

/// Is the engine of the handover `name`, in a process of its own: takes the
/// device, answers what comes out of it, and closes it when told.
pub(crate) fn engine(name: &str) {
    let device = Handover::receive(name, WAIT).unwrap();
    answer(&device);
}

/// Sends datagrams from `socket` to `to` for `time`, and returns how many
/// came back, each whole and as it went.
fn load(socket: &UdpSocket, to: SocketAddr, time: Duration) -> usize {
    const LEN: usize = 1200;
    let payload = |n: u32| {
        let mut p = vec![n.to_le_bytes()[0]; LEN];
        p[..4].copy_from_slice(&n.to_le_bytes());
        p
    };
    let back = std::sync::atomic::AtomicUsize::new(0);
    let sent = std::sync::atomic::AtomicBool::new(false);
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut got = vec![0; 2 * LEN];
            loop {
                match socket.recv_from(&mut got) {
                    Ok((n, _)) => {
                        let first = u32::from_le_bytes(got[..4].try_into().unwrap());
                        assert!(got[..n] == payload(first), "a datagram came back changed");
                        back.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(_) if sent.load(std::sync::atomic::Ordering::Acquire) => return,
                    Err(_) => {}
                }
            }
        });
        let end = Instant::now() + time;
        let mut n = 0;
        while Instant::now() < end {
            // A full interface refuses one, and the next goes later.
            if socket.send_to(&payload(n), to).is_err() {
                std::thread::sleep(Duration::from_millis(1));
            }
            n = n.wrapping_add(1);
        }
        sent.store(true, std::sync::atomic::Ordering::Release);
    });
    back.into_inner()
}

pub(crate) fn a_tunnel_carries_a_load_both_ways() {
    if !may_change() {
        return;
    }
    let tun = Tun::create(&config("nt-s50").with_address(prefix(50, 5))).unwrap();
    let socket = UdpSocket::bind((ip(at(50, 5)), 4000)).unwrap();
    into_tunnel(&socket, tun.index());
    let to = SocketAddr::from((at(50, 9), 5000));
    std::thread::scope(|scope| {
        let answering = scope.spawn(|| answer(tun.device()));
        // The socket speaks first, as a firewall lets in only an answer.
        let back = load(&socket, to, Duration::from_secs(4));
        until_told_to_end(&socket, to, || answering.is_finished());
        answering.join().unwrap();
        println!("{back} datagrams of 1200 bytes came back in 4 s");
        assert!(back > 2000, "only {back} datagrams came back");
    });
}

/// Tells the engine to end until it has: a loaded device may lose one.
fn until_told_to_end(socket: &UdpSocket, to: SocketAddr, ended: impl Fn() -> bool) {
    let end = Instant::now() + WAIT;
    while !ended() {
        assert!(Instant::now() < end, "the engine did not end");
        let _ = socket.send_to(b"end", to);
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(crate) fn an_engine_in_another_process_carries_the_tunnel() {
    const TEST: &str = "an_engine_in_another_process_carries_the_tunnel";
    const NAME: &str = "suite-engine";
    if !may_change() {
        return;
    }
    if std::env::var_os("NETHERTUN_ENGINE").is_some() {
        engine(NAME);
        return;
    }
    if handed() && ANOTHER_APP.get().is_none() {
        skip("an app starts no process of its own");
        return;
    }
    let tun = Tun::create(&config("nt-s51").with_address(prefix(51, 5))).unwrap();
    let handover = Handover::listen(NAME, &account()).unwrap();
    let socket = UdpSocket::bind((ip(at(51, 5)), 4000)).unwrap();
    into_tunnel(&socket, tun.index());
    let to = SocketAddr::from((at(51, 9), 5000));
    std::thread::scope(|scope| {
        let helper = scope.spawn(|| handover.send(tun.device(), WAIT));
        let mut child = (!another_app(&format!("ENGINE {NAME}"))).then(|| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--include-ignored", "--exact", TEST, "--test-threads=1"])
                .env("NETHERTUN_ENGINE", "1")
                .spawn()
                .unwrap()
        });
        // The engine is another process, which says so once it is there.
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let end = Instant::now() + WAIT;
        let mut got = [0; 64];
        let who = loop {
            assert!(Instant::now() < end, "no engine answered");
            let _ = socket.send_to(b"who", to);
            if let Ok((n, _)) = socket.recv_from(&mut got) {
                break String::from_utf8_lossy(&got[..n]).into_owned();
            }
        };
        assert!(
            stand_in() || who != std::process::id().to_string(),
            "the engine is this process"
        );
        // The rest of its answers to `who`.
        while socket.recv_from(&mut got).is_ok() {}
        let back = load(&socket, to, Duration::from_secs(4));
        println!("{back} datagrams of 1200 bytes came back in 4 s");
        assert!(back > 1000, "only {back} datagrams came back");
        // The send ends with the engine's device.
        until_told_to_end(&socket, to, || helper.is_finished());
        helper.join().unwrap().unwrap();
        if let Some(child) = &mut child {
            let status = wait_for_exit(child, WAIT).expect("the engine did not end");
            assert!(status.success(), "the engine failed: {status}");
        }
    });
}

/// An account other than the test's, which a helper may name.
fn other_account() -> String {
    if cfg!(windows) {
        "SYSTEM".to_string()
    } else {
        "nobody".to_string()
    }
}

pub(crate) fn an_emulated_tap_is_handed_to_another_process() {
    if !may_change() {
        return;
    }
    if !supported(Capability::HandOverDevice) {
        let e = Handover::listen("suite-tap", &account()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        return;
    }
    let tap = Tap::create(
        &config("nt-s14")
            .with_tap_mode(TapMode::Emulated)
            .with_address(prefix(14, 5)),
    )
    .unwrap();
    let handover = Handover::listen("suite-tap", &account()).unwrap();
    std::thread::scope(|scope| {
        let helper = scope.spawn(|| handover.send(tap.device(), WAIT));
        let device = Handover::receive("suite-tap", WAIT).unwrap();
        assert_eq!(device.kind(), Kind::Tap);
        let peer = [0x02, 0x56, 0x54, 0x00, 0x00, 0x29];
        device
            .write(&arp([0xff; 6], 1, peer, at(14, 9), at(14, 5)))
            .unwrap();
        let reply = until(
            |t| device.readable(t),
            |b| device.read(b),
            "ARP reply",
            |f| f.len() >= 42 && f[12..14] == [0x08, 0x06] && f[20..22] == [0, 2],
        );
        let sys: [u8; 6] = reply[6..12].try_into().unwrap();
        let socket = UdpSocket::bind((ip(at(14, 5)), 4000)).unwrap();
        into_tunnel(&socket, tap.index());
        socket.set_read_timeout(Some(WAIT)).unwrap();
        socket.send_to(b"x", (ip(at(14, 9)), 5000)).unwrap();
        let mut frame = sys.to_vec();
        frame.extend_from_slice(&peer);
        frame.extend_from_slice(&[0x08, 0x00]);
        frame.extend(udp(at(14, 9), 5000, at(14, 5), 4000, b"relayed"));
        device.write(&frame).unwrap();
        let mut got = [0; 64];
        let (n, _) = socket.recv_from(&mut got).unwrap();
        assert_eq!(&got[..n], b"relayed");
        drop(device);
        let _ = socket.send_to(b"x", (ip(at(14, 9)), 5000));
        helper.join().unwrap().unwrap();
    });
}

pub(crate) fn the_systems_interfaces_are_read_the_same_everywhere() {
    use nethertun::system::InterfaceKind;
    if !may_change() {
        return;
    }
    let all = system::interfaces().unwrap();
    assert!(
        all.iter().any(|i| i.kind == InterfaceKind::Loopback),
        "{all:?}"
    );
    let mut indices: Vec<u32> = all.iter().map(|i| i.index).collect();
    indices.sort_unstable();
    indices.dedup();
    assert_eq!(indices.len(), all.len(), "{all:?}");
    let tun = Tun::create(
        &config("nt-s17")
            .with_mtu(1400)
            .with_address(prefix(17, 5))
            .with_resolvers(Resolvers::new([ip(at(17, 53))])),
    )
    .unwrap();
    // The system asks the interface's resolvers through it, as it shows
    // them, on every system.
    let read = resolver::list().unwrap();
    assert!(
        read.iter().any(|r| r.servers.contains(&ip(at(17, 53)))
            && r.index == tun.index()
            && r.interface == tun.name()
            && r.domains.is_empty()),
        "{read:?}"
    );
    if handed() {
        skip_part("a TAP interface beside the TUN one: an app holds one tunnel at a time");
        let all = system::interfaces().unwrap();
        let t = all.iter().find(|i| i.index == tun.index()).unwrap();
        assert_eq!(
            (t.name.as_str(), t.mtu, t.up, t.kind, t.mac),
            (
                tun.name().as_str(),
                1400,
                true,
                InterfaceKind::PointToPoint,
                None
            ),
            "{t:?}"
        );
        return;
    }
    let tap = Tap::create(&config("nt-s18").with_address(prefix(18, 5))).unwrap();
    let all = system::interfaces().unwrap();
    let find = |index: u32| all.iter().find(|i| i.index == index).unwrap();
    let t = find(tun.index());
    assert_eq!(
        (t.name.as_str(), t.mtu, t.up, t.kind, t.mac),
        (
            tun.name().as_str(),
            1400,
            true,
            InterfaceKind::PointToPoint,
            None
        ),
        "{t:?}"
    );
    let t = find(tap.index());
    assert_eq!(
        (t.name.as_str(), t.up),
        (tap.name().as_str(), true),
        "{t:?}"
    );
    if tap.mode() == TapMode::Native {
        assert_eq!(t.kind, InterfaceKind::Ethernet, "{t:?}");
        assert!(t.mac.is_some(), "{t:?}");
    } else {
        // The system's side of an emulated TAP interface is a TUN one.
        assert_eq!(t.kind, InterfaceKind::PointToPoint, "{t:?}");
    }
}

/// Returns the forwarding an interface named `name` reads back where `asked`
/// was set: on Linux before 6.17, which has no `force_forwarding` for one
/// interface, IPv6 follows the setting for all interfaces.
fn forwarding_held(name: &str, asked: Forwarding) -> Forwarding {
    if !cfg!(target_os = "linux") {
        return asked;
    }
    let v6 = |path: &str| std::fs::read_to_string(path).ok();
    if v6(&format!("/proc/sys/net/ipv6/conf/{name}/force_forwarding")).is_some() {
        return asked;
    }
    let all = v6("/proc/sys/net/ipv6/conf/all/forwarding").is_some_and(|s| s.trim() != "0");
    Forwarding::new(asked.ipv4, all)
}

/// Returns whether a UDP datagram with `payload` comes out of `tun` within
/// a second.
fn comes_out(tun: &Tun, payload: &[u8]) -> bool {
    let end = Instant::now() + Duration::from_secs(1);
    let mut buf = vec![0; 2000];
    while Instant::now() < end {
        if !tun.readable(Duration::from_millis(100)).unwrap() {
            continue;
        }
        let n = tun.read(&mut buf).unwrap();
        let p = &buf[..n];
        if p.len() >= 28 && p[0] >> 4 == 4 && p[9] == 17 && p.ends_with(payload) {
            return true;
        }
    }
    false
}

/// The machine's way out for IPv4.
struct Uplink {
    /// The interface of its default route, if it has one.
    index: Option<u32>,
    /// That interface where the test made it.
    own: Option<Tun>,
}

/// Returns the machine's IPv4 uplink, before the test makes the interface it
/// tests. Where the machine has none, as in the Linux container, which has
/// no network, the test makes one on its network `n`, but an app cannot.
fn uplink(n: u8) -> Uplink {
    let theirs = route::defaults()
        .unwrap()
        .into_iter()
        .find(|d| !d.ipv6)
        .map(|d| d.index);
    let own = (!handed() && theirs.is_none()).then(|| {
        let up = Tun::create(&config("nt-up").with_address(prefix(n, 5))).unwrap();
        route::add(up.index(), &Route::new("0.0.0.0/0".parse().unwrap()), None).unwrap();
        up
    });
    Uplink {
        index: theirs.or(own.as_ref().map(Tun::index)),
        own,
    }
}

pub(crate) fn a_socket_keeps_to_the_interface_it_is_bound_to() {
    if !may_change() {
        return;
    }
    // The datagrams kept out of the interface leave by the machine's
    // uplink, which on a phone or a desktop with a network is a real one:
    // they go to a documentation address (RFC 5737) with a hop limit of
    // one, so that no router passes them on.
    let uplink = uplink(29);
    let a = Tun::create(
        &config("nt-s27")
            .with_address(prefix(27, 5))
            .with_route("198.51.100.0/24".parse().unwrap()),
    )
    .unwrap();
    let outside = |socket: &UdpSocket, payload: &[u8]| {
        socket.set_ttl(1).unwrap();
        socket.send_to(payload, "198.51.100.7:5000").unwrap();
    };
    // A socket that is not bound to an interface that is there: gone.
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    let e = system::bind(&socket, 999_999).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Gone, "{e}");
    // Kept out of the interface, a socket's datagram to the interface's
    // route leaves by the uplink, on every system.
    if stand_in() {
        skip_part("a socket kept out of the tunnel: the system keeps it out, not the stand-in");
    } else if uplink.index.is_some() {
        let kept = UdpSocket::bind("0.0.0.0:0").unwrap();
        a.protect(&kept).unwrap();
        outside(&kept, b"kept out");
        assert!(
            !comes_out(&a, b"kept out"),
            "a protected socket used the interface"
        );
        if let Some(up) = &uplink.own {
            assert!(
                comes_out(up, b"kept out"),
                "the protected socket did not take the uplink"
            );
        }
    } else {
        skip_part(
            "a socket kept out of the tunnel, and one bound to the uplink: the device has no IPv4 network beside its tunnel",
        );
    }
    if own_traffic_enters() {
        let free = UdpSocket::bind("0.0.0.0:0").unwrap();
        free.send_to(b"free", "198.51.100.7:5000").unwrap();
        assert!(comes_out(&a, b"free"), "an unprotected socket kept out");
    } else if another_app("SEND 198.51.100.7 5000 free") {
        assert!(comes_out(&a, b"free"), "another app's socket kept out");
    } else {
        skip_part(
            "an unprotected socket: a packet tunnel provider's own sockets leave outside its tunnel",
        );
    }
    // Bound to an interface, a socket keeps to it whatever the routes say.
    if handed() {
        // An app's one tunnel: bound to the uplink, a socket leaves it.
        let Some(up) = uplink.index else {
            return;
        };
        let bound_up = UdpSocket::bind("0.0.0.0:0").unwrap();
        system::bind(&bound_up, up).unwrap();
        outside(&bound_up, b"bound up");
        assert!(
            !comes_out(&a, b"bound up"),
            "a socket bound to the uplink used the tunnel"
        );
        return;
    }
    let b = Tun::create(&config("nt-s28").with_address(prefix(28, 5))).unwrap();
    // The routes send the destination through b; a has a way there too,
    // which only a socket bound to it takes.
    let to = Route::new("10.96.0.0/16".parse().unwrap());
    route::add(b.index(), &to, None).unwrap();
    if supported(Capability::ScopeRoutes) {
        route::add(a.index(), &to.with_scope(), None).unwrap();
    } else {
        route::add(a.index(), &to.reserve(), None).unwrap();
    }
    let unbound = UdpSocket::bind("0.0.0.0:0").unwrap();
    unbound.send_to(b"unbound", "10.96.0.7:5000").unwrap();
    assert!(comes_out(&b, b"unbound"));
    let bound_a = UdpSocket::bind("0.0.0.0:0").unwrap();
    system::bind(&bound_a, a.index()).unwrap();
    bound_a.send_to(b"bound", "10.96.0.7:5000").unwrap();
    assert!(
        comes_out(&a, b"bound"),
        "the bound socket did not keep to its interface"
    );
    drop(uplink);
}

/// Returns a router advertisement from `fe80::1` to every node, with the
/// ICMPv6 checksum, a default router of `lifetime` seconds and `options`.
fn advertisement(lifetime: u16, options: &[u8]) -> Vec<u8> {
    let src: Ipv6Addr = "fe80::1".parse().unwrap();
    let dst: Ipv6Addr = "ff02::1".parse().unwrap();
    let mut icmp = vec![134, 0, 0, 0, 64, 0];
    icmp.extend_from_slice(&lifetime.to_be_bytes());
    icmp.extend_from_slice(&[0; 8]);
    icmp.extend_from_slice(options);
    let len = u32::try_from(icmp.len()).unwrap();
    let mut sum: u32 = 0;
    for w in src.octets().chunks(2).chain(dst.octets().chunks(2)) {
        sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    sum += (len >> 16) + (len & 0xffff) + 58;
    for w in icmp.chunks(2) {
        sum += u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]));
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

/// Writes a packet or frame to an interface of either kind.
type Writer = Box<dyn Fn(&[u8])>;
/// Returns an interface's index now.
type Index = Box<dyn Fn() -> u32>;

/// Returns a Route Information Option for `prefix` of `bits` bits.
fn route_option(prefix: &str, bits: u8, lifetime: u32) -> Vec<u8> {
    let mut o = vec![24, 3, bits, 0];
    o.extend_from_slice(&lifetime.to_be_bytes());
    o.extend_from_slice(&prefix.parse::<Ipv6Addr>().unwrap().octets());
    o
}

/// Waits until `held` says the system holds what it asks, or says no more.
fn settles(mut held: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + WAIT;
    while Instant::now() < end {
        if held() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

pub(crate) fn routes_alone_are_taken_from_router_advertisements() {
    if !may_change() {
        return;
    }
    let taken = "2001:db8:60::/48";
    let mut options = route_option("2001:db8:60::", 48, 1800);
    // A route wider than the shortest taken, and a prefix of addresses
    // on the link, which name nothing to take.
    options.extend(route_option("2001:db8:61::", 32, 1800));
    options.extend_from_slice(&[
        3, 4, 64, 0xc0, 0, 0, 0x07, 0x08, 0, 0, 0x07, 0x08, 0, 0, 0, 0,
    ]);
    options.extend_from_slice(&"2001:db8:62::".parse::<Ipv6Addr>().unwrap().octets());
    let all = advertisement(1800, &options);
    let gone = advertisement(0, &route_option("2001:db8:60::", 48, 0));
    // The TUN interface goes before the TAP one is made, so an app, which
    // holds one tunnel at a time, makes both.
    for (n, tap) in [(15u8, false), (16, true)] {
        let config = config(&format!("nt-s{n}"))
            .with_address(prefix(n, 5))
            .with_address(prefix6(n, 5))
            .with_router_advertisements(RouterAdvertisements::RoutesOnly { shortest: 48 });
        // The advertisement comes from the other end of the link: a frame
        // to every node on a TAP interface.
        let frame = move |p: &[u8]| {
            let mut f = vec![
                0x33, 0x33, 0, 0, 0, 1, 0x02, 0x56, 0x54, 0, 0, n, 0x86, 0xdd,
            ];
            f.extend_from_slice(p);
            f
        };
        // An Android tunnel takes the routes by being established anew, as
        // another interface, which the interface follows.
        let (index, write): (Index, Writer) = if tap {
            let Some(t) = told(Capability::UseAdvertisedRoutes, Tap::create(&config)) else {
                return;
            };
            if t.mode() == TapMode::Native && supported(Capability::ChangeRoutes) {
                // Changing the MAC may restart the adapter. A route
                // withdrawn by this same change must not come back with
                // the other routes after the restart.
                let extra = Route::new("10.78.16.0/24".parse().unwrap());
                route::add(t.index(), &extra, None).unwrap();
                t.write(&frame(&all)).unwrap();
                assert!(settles(|| holds(t.index(), taken)));
                let changed = config
                    .clone()
                    .with_mac([0x02, 0x56, 0x54, 0, 3, n])
                    .with_router_advertisements(RouterAdvertisements::RoutesOnly { shortest: 64 });
                t.apply(&changed).unwrap();
                assert!(!holds(t.index(), taken));
                assert!(holds(t.index(), "10.78.16.0/24"));
                route::remove(t.index(), &extra, None).unwrap();
                t.apply(&config).unwrap();
            }
            let t = std::sync::Arc::new(t);
            let w = std::sync::Arc::clone(&t);
            (
                Box::new(move || t.index()),
                Box::new(move |p| w.write(&frame(p)).unwrap()),
            )
        } else {
            let Some(t) = told(Capability::UseAdvertisedRoutes, Tun::create(&config)) else {
                return;
            };
            let t = std::sync::Arc::new(t);
            let w = std::sync::Arc::clone(&t);
            (
                Box::new(move || t.index()),
                Box::new(move |p| w.write(p).unwrap()),
            )
        };
        write(&all);
        assert!(
            settles(|| holds(index(), taken)),
            "the advertised route was not taken ({n})"
        );
        if supported(Capability::ChangeRoutes) {
            let path = Route::new(taken.parse().unwrap()).with_gateway("fe80::1".parse().unwrap());
            let e = route::add(index(), &path.with_mtu(1300), None).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
            write(&all);
            assert!(holds(index(), taken));
        }
        let table = route::list().unwrap();
        for not in ["2001:db8::/32", "2001:db8:62::/64", "::/0"] {
            assert!(
                !table.iter().any(|r| r.index == index()
                    && r.route.destination() == not.parse().unwrap()
                    && r.route
                        .gateway()
                        .is_some_and(|g| g.to_string() == "fe80::1")),
                "{not} was taken from the advertisement ({n}): {table:?}"
            );
        }
        assert!(
            !system::addresses()
                .unwrap()
                .iter()
                .any(|a| a.index == index() && a.address.to_string().starts_with("2001:db8:62:")),
            "an address was taken from the advertisement ({n})"
        );
        write(&gone);
        assert!(
            settles(|| !holds(index(), taken)),
            "the route stayed after its lifetime ({n})"
        );
    }
}

/// Reads what comes out of `tun` for a while, sending `send` each fifth of
/// a second, and returns every IP packet to `dst`.
fn sent_to(tun: &Tun, dst: IpAddr, send: &dyn Fn()) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = vec![0; 70_000];
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        send();
        let round = Instant::now() + Duration::from_millis(200);
        while Instant::now() < round {
            if !tun.readable(Duration::from_millis(50)).unwrap() {
                continue;
            }
            let n = tun.read(&mut buf).unwrap();
            let p = &buf[..n];
            let to = match p.first().map(|b| b >> 4) {
                Some(4) if p.len() >= 20 => IpAddr::from(<[u8; 4]>::try_from(&p[16..20]).unwrap()),
                Some(6) if p.len() >= 40 => IpAddr::from(<[u8; 16]>::try_from(&p[24..40]).unwrap()),
                _ => continue,
            };
            if to == dst {
                out.push(p.to_vec());
            }
        }
    }
    out
}

pub(crate) fn a_routes_mtu_holds_everywhere() {
    if !may_change() {
        return;
    }
    let tun = Tun::create(
        &config("nt-s30")
            .with_mtu(1500)
            .with_address(prefix(30, 5))
            .with_address(prefix6(30, 5))
            .with_route(Route::new("10.93.0.0/16".parse().unwrap()).with_mtu(1000))
            .with_route(Route::new("fd93::/32".parse().unwrap()).with_mtu(1280)),
    )
    .unwrap();
    // Every packet by the route is at most its MTU: a datagram that may be
    // cut comes in fragments, and the sender of one that may not is told,
    // and sends fragments after.
    let socket = UdpSocket::bind((ip(at(30, 5)), 0)).unwrap();
    into_tunnel(&socket, tun.index());
    let to = ip([10, 93, 0, 7]);
    let packets = sent_to(&tun, to, &|| {
        let _ = socket.send_to(&[7; 1400], (to, 5000));
    });
    assert!(!packets.is_empty(), "nothing came by the route");
    assert!(
        packets.iter().all(|p| p.len() <= 1000),
        "{:?}",
        packets.iter().map(Vec::len).collect::<Vec<_>>()
    );
    assert!(
        packets
            .iter()
            .any(|p| u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0),
        "no fragment came"
    );
    // The same over IPv6, whose sender alone cuts a packet.
    let socket6 = bound(SocketAddr::from((at6(30, 5), 0)));
    into_tunnel(&socket6, tun.index());
    let to6 = IpAddr::V6("fd93::7".parse().unwrap());
    let packets = sent_to(&tun, to6, &|| {
        let _ = socket6.send_to(&[6; 1400], (to6, 5000));
    });
    assert!(!packets.is_empty(), "nothing came by the IPv6 route");
    assert!(
        packets.iter().all(|p| p.len() <= 1280),
        "{:?}",
        packets.iter().map(Vec::len).collect::<Vec<_>>()
    );
    assert!(packets.iter().any(|p| p[6] == 44), "no IPv6 fragment came");
    // A packet within the MTU passes as it is.
    let small = sent_to(&tun, to, &|| {
        let _ = socket.send_to(&[8; 500], (to, 5000));
    });
    assert!(
        small.iter().any(|p| p.len() == 528),
        "the small datagram did not pass whole"
    );
}

/// Waits until `watch` sees no change for 300 ms, as once the system has
/// settled after the last one.
fn quiet(watch: &route::Watch) {
    let end = Instant::now() + 6 * WAIT;
    while watch.changed(Duration::from_millis(300)).unwrap() {
        assert!(Instant::now() < end, "the routes never settled");
    }
}

pub(crate) fn the_watch_sees_every_change() {
    if !may_change() {
        return;
    }
    let watch = route::Watch::new().unwrap();
    quiet(&watch);
    // The watch tells of a change within a moment, on every system: it
    // waits while the interface is made, and tells at once where the system
    // tells it of changes, or at its next look where it reads the system's
    // state again, every 250 ms. A wake before the interface was asked for
    // is of another change, and the watch waits on.
    let asked = std::sync::OnceLock::new();
    let (tun, told) = std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            let end = Instant::now() + WAIT;
            loop {
                let seen = watch
                    .changed(end.saturating_duration_since(Instant::now()))
                    .unwrap();
                let at = Instant::now();
                if !seen || asked.get().is_some_and(|a| at >= *a) {
                    return (seen, at);
                }
            }
        });
        std::thread::sleep(Duration::from_millis(100));
        let _ = asked.set(Instant::now());
        let tun = Tun::create(&config("nt-s31").with_address(prefix(31, 5))).unwrap();
        let made = Instant::now();
        let (seen, at) = waiting.join().unwrap();
        assert!(seen, "the watch missed a new interface");
        (tun, at.saturating_duration_since(made))
    });
    assert!(
        told < Duration::from_millis(400),
        "the watch told of the change {told:?} after it"
    );
    // A route alone, and an address alone, are changes too.
    let routed = config("nt-s31")
        .with_address(prefix(31, 5))
        .with_route("10.93.0.0/16".parse().unwrap());
    quiet(&watch);
    tun.apply(&routed).unwrap();
    assert!(watch.changed(WAIT).unwrap(), "the watch missed a new route");
    assert!(holds(tun.index(), "10.93.0.0/16"));
    quiet(&watch);
    tun.apply(&routed.with_address(prefix6(31, 5))).unwrap();
    assert!(
        watch.changed(WAIT).unwrap(),
        "the watch missed a new address"
    );
    quiet(&watch);
    drop(tun);
    assert!(
        watch.changed(WAIT).unwrap(),
        "the watch missed an interface going"
    );
}

/// A tunnel the system hands an app holds a route in reserve while the
/// system has no route to its destination through another interface, and
/// none while it has one.
fn a_reserve_waits_in_a_tunnel() {
    let bare = config("nt-s33").with_address(prefix(33, 5));
    let tun = Tun::create(&bare).unwrap();
    let connected = Route::new(prefix(33, 5).network()).reserve();
    let e = tun.apply(&bare.clone().with_route(connected)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
    let path = Route::new("10.96.0.0/16".parse().unwrap());
    let ordinary = path.with_mtu(1400);
    let preferred = path.preferred().with_mtu(1280);
    for [first, second] in [[ordinary, preferred], [preferred, ordinary]] {
        tun.apply(
            &bare
                .clone()
                .with_mtu(1500)
                .with_route(first)
                .with_route(second),
        )
        .unwrap();
        tun.apply(&bare).unwrap();
    }
    // A phone, and an emulator, routes its own network through it.
    let theirs = route::list().unwrap().into_iter().find(|r| {
        r.index != tun.index()
            && r.route.destination().address().is_ipv4()
            && !r.route.destination().is_default()
    });
    let behind = theirs.map(|t| Route::new(t.route.destination()).reserve());
    let alone = Route::new("10.97.0.0/16".parse().unwrap())
        .reserve()
        .with_mtu(1280);
    let dst = |r: &Route| r.destination().to_string();
    if let Some(behind) = behind {
        tun.apply(&bare.clone().with_route(behind).with_route(alone))
            .unwrap();
        assert!(
            !holds(tun.index(), &dst(&behind)),
            "the reserve was taken over the system's route to {}",
            dst(&behind)
        );
    } else {
        skip_part(
            "a reserve behind the system's route: the device has no network beside its tunnel",
        );
        tun.apply(&bare.clone().with_route(alone)).unwrap();
    }
    assert!(
        holds(tun.index(), &dst(&alone)),
        "the reserve alone to its destination was not taken"
    );
    // iOS keeps a scoped default route of its own on every tunnel, which is
    // not the reserve.
    let networks = route::defaults().unwrap();
    if networks.iter().any(|d| !d.ipv6 && d.index != tun.index()) {
        let default = Route::new("0.0.0.0/0".parse().unwrap()).reserve();
        tun.apply(&bare.clone().with_route(default).with_route(alone))
            .unwrap();
        assert!(
            !holds(tun.index(), "0.0.0.0/0"),
            "the reserve was taken over the system's default route: {:?}",
            route::list().unwrap()
        );
    }
    if own_traffic_enters() {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.send_to(b"alone", "10.97.0.7:5000").unwrap();
        assert!(
            comes_out(&tun, b"alone"),
            "the reserve alone carried nothing"
        );
    } else if another_app("SEND 10.97.0.7 5000 alone") {
        assert!(
            comes_out(&tun, b"alone"),
            "the reserve alone carried nothing of another app's"
        );
    } else {
        skip_part(
            "what the reserve carries: a packet tunnel provider's own sockets leave outside its tunnel",
        );
    }
    tun.apply(&bare).unwrap();
    assert!(!holds(tun.index(), &dst(&alone)), "the reserve stayed");
}

pub(crate) fn a_preferred_route_wins_and_a_reserve_waits_everywhere() {
    if !may_change() {
        return;
    }
    if handed() {
        skip_part("a preferred route over another of the program's: an app holds one tunnel");
        a_reserve_waits_in_a_tunnel();
        return;
    }
    let a = Tun::create(&config("nt-s33").with_address(prefix(33, 5))).unwrap();
    let b = Tun::create(&config("nt-s34").with_address(prefix(34, 5))).unwrap();
    let to = Route::new("10.97.0.0/16".parse().unwrap());
    let reads = |tun: &Tun, preference: Option<Preference>| {
        let table = route::list().unwrap();
        assert!(
            table.iter().any(|r| r.index == tun.index()
                && r.route.destination() == to.destination()
                && r.route.preference() == preference),
            "no {preference:?} route through {}: {table:?}",
            tun.name()
        );
    };
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    let send = |what: &'static [u8]| socket.send_to(what, "10.97.0.7:5000").unwrap();
    // A preferred route is taken over another to its destination, which
    // stays, and comes back when the preferred one goes.
    route::add(a.index(), &to, None).unwrap();
    route::add(b.index(), &to.preferred(), None).unwrap();
    reads(&b, Some(Preference::Preferred));
    send(b"preferred");
    assert!(
        comes_out(&b, b"preferred"),
        "the preferred route was not taken"
    );
    let bound = UdpSocket::bind("0.0.0.0:0").unwrap();
    system::bind(&bound, a.index()).unwrap();
    bound.send_to(b"bound", "10.97.0.7:5000").unwrap();
    assert!(
        comes_out(&a, b"bound"),
        "the other route went from its bound socket"
    );
    route::remove(b.index(), &to.preferred(), None).unwrap();
    send(b"back");
    assert!(comes_out(&a, b"back"), "the other route did not come back");
    // A route in reserve waits while another is there, serves the sockets
    // bound to its interface, and is taken once the other goes.
    if told(
        Capability::ReserveRoutes,
        route::add(b.index(), &to.reserve(), None),
    )
    .is_none()
    {
        return;
    }
    reads(&b, Some(Preference::Reserve));
    send(b"while there");
    assert!(
        comes_out(&a, b"while there"),
        "the reserve was taken over the other route"
    );
    let bound_b = UdpSocket::bind("0.0.0.0:0").unwrap();
    system::bind(&bound_b, b.index()).unwrap();
    bound_b
        .send_to(b"bound to the reserve", "10.97.0.7:5000")
        .unwrap();
    assert!(
        comes_out(&b, b"bound to the reserve"),
        "the reserve did not serve its bound socket"
    );
    route::remove(a.index(), &to, None).unwrap();
    send(b"alone");
    assert!(
        comes_out(&b, b"alone"),
        "the reserve was not taken once alone"
    );
}

pub(crate) fn advertised_routes_wait_behind_the_systems() {
    if !may_change() {
        return;
    }
    let to: IpAddr = "2001:db8:63::9".parse().unwrap();
    let net = "2001:db8:63::/48";
    let bare = |n: u8| {
        config(&format!("nt-s{n}"))
            .with_address(prefix(n, 5))
            .with_address(prefix6(n, 5))
    };
    let mine = bare(161)
        .with_router_advertisements(RouterAdvertisements::RoutesOnly { shortest: 48 })
        .with_advertised_preference(Preference::Reserve);
    let advertise = |tun: &Tun, lifetime: u32| {
        let option = route_option("2001:db8:63::", 48, lifetime);
        tun.write(&advertisement(0, &option)).unwrap();
    };
    if handed() {
        // The tunnel holds one while nothing else leads there.
        let tun = Tun::create(&mine).unwrap();
        advertise(&tun, 1800);
        assert!(
            settles(|| holds(tun.index(), net)),
            "the route was not taken"
        );
        tun.apply(
            &mine
                .clone()
                .with_route(Route::new("10.161.0.0/16".parse().unwrap())),
        )
        .unwrap();
        assert!(
            settles(|| holds(tun.index(), net)),
            "a change took the route"
        );
        // Its row tells the preference it was taken with, which changes.
        let told = || {
            route::list()
                .unwrap()
                .into_iter()
                .find(|r| {
                    r.index == tun.index()
                        && !r.route.is_scoped()
                        && r.route.destination() == net.parse().unwrap()
                })
                .and_then(|r| r.route.preference())
        };
        assert_eq!(told(), Some(Preference::Reserve));
        let first = mine
            .clone()
            .with_advertised_preference(Preference::Preferred);
        tun.apply(&first).unwrap();
        assert!(
            settles(|| told() == Some(Preference::Preferred)),
            "{:?}",
            told()
        );
        tun.apply(&mine).unwrap();
        assert!(
            settles(|| told() == Some(Preference::Reserve)),
            "{:?}",
            told()
        );
        advertise(&tun, 0);
        assert!(settles(|| !holds(tun.index(), net)), "the route stayed");
        return;
    }
    let other = Tun::create(&bare(162).with_route(Route::new(net.parse().unwrap()))).unwrap();
    let tun = Tun::create(&mine).unwrap();
    let (theirs, ours) = (IpAddr::V6(at6(162, 5)), IpAddr::V6(at6(161, 5)));
    advertise(&tun, 1800);
    assert!(
        settles(|| holds(tun.index(), net)),
        "the route was not taken in"
    );
    assert!(leaves_from(to, theirs), "from {:?}", source_to(to));
    // The preference changes for the routes taken before, too.
    let first = mine
        .clone()
        .with_advertised_preference(Preference::Preferred);
    tun.apply(&first).unwrap();
    assert!(leaves_from(to, ours), "from {:?}", source_to(to));
    tun.apply(&mine).unwrap();
    assert!(leaves_from(to, theirs), "from {:?}", source_to(to));
    drop(other);
    assert!(leaves_from(to, ours), "from {:?}", source_to(to));
    advertise(&tun, 0);
    assert!(settles(|| !holds(tun.index(), net)), "the route stayed");
}

pub(crate) fn a_tag_is_cleaned_up_without_an_interface() {
    let tag = Tag::new(214).unwrap();
    let address: nethertun::Prefix = "100.80.158.5/32".parse().unwrap();
    let loopback = || {
        system::interfaces()
            .unwrap()
            .into_iter()
            .find(|i| i.kind == system::InterfaceKind::Loopback)
            .unwrap()
            .index
    };
    if in_killed_run() {
        system::add_address(loopback(), address, Some(tag)).unwrap();
        leave();
    }
    if !may_change() {
        return;
    }
    if supported(Capability::ChangeAddresses)
        && killed_run("a_tag_is_cleaned_up_without_an_interface")
    {
        assert!(
            has_address(loopback(), address),
            "the killed run left nothing"
        );
    }
    tag.clean_up().unwrap();
    assert!(!has_address(loopback(), address), "the address stayed");
    // What this process holds under the tag since is not an earlier run's.
    if supported(Capability::ChangeAddresses) {
        system::add_address(loopback(), address, Some(tag)).unwrap();
        tag.clean_up().unwrap();
        assert!(has_address(loopback(), address), "the process's own went");
        system::remove_address(loopback(), address, Some(tag)).unwrap();
    }
}

/// An interface of either kind, for a scenario that is the same for both.
enum Either {
    Tun(Tun),
    Tap(Tap),
}

impl Either {
    fn create(tap: bool, config: &Config) -> nethertun::Result<Either> {
        if tap {
            Tap::create(config).map(Either::Tap)
        } else {
            Tun::create(config).map(Either::Tun)
        }
    }

    fn name(&self) -> String {
        match self {
            Either::Tun(t) => t.name(),
            Either::Tap(t) => t.name(),
        }
    }

    fn config(&self) -> Config {
        match self {
            Either::Tun(t) => t.config(),
            Either::Tap(t) => t.config(),
        }
    }

    fn apply(&self, config: &Config) -> nethertun::Result<()> {
        match self {
            Either::Tun(t) => t.apply(config),
            Either::Tap(t) => t.apply(config),
        }
    }
}

/// Returns the address a socket bound to nothing would send to `to` from,
/// where a route leads there.
fn source_to(to: IpAddr) -> Option<IpAddr> {
    let socket = UdpSocket::bind(if to.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).unwrap();
    socket.connect((to, 5000)).ok()?;
    Some(socket.local_addr().unwrap().ip())
}

/// Waits until a socket bound to nothing would send to `to` from `from`,
/// which tells through which interface it leaves.
fn leaves_from(to: IpAddr, from: IpAddr) -> bool {
    settles(|| source_to(to) == Some(from))
}

pub(crate) fn a_network_waits_behind_another_interfaces() {
    if !may_change() {
        return;
    }
    if handed() {
        skip("an app holds one tunnel: the capability's own test has it beside the device's");
        return;
    }
    for tap in [false, true] {
        // The two are in one network of each version, by their hosts 5 and 6.
        let theirs = |n: &str| {
            config(n)
                .with_address(prefix(151, 5))
                .with_address(prefix6(151, 5))
        };
        let ours = config("nt-s151")
            .with_address(prefix(151, 6))
            .with_address(prefix6(151, 6))
            .with_network_preference(Preference::Reserve);
        let to = [ip(at(151, 9)), IpAddr::V6(at6(151, 9))];
        let from = |h: u8| [ip(at(151, h)), IpAddr::V6(at6(151, u16::from(h)))];
        let check = |h: u8, when: &str| {
            for (to, from) in to.into_iter().zip(from(h)) {
                assert!(
                    leaves_from(to, from),
                    "{when} (tap {tap}): {to} is reached from {:?}, not {from}: {:#?}",
                    source_to(to),
                    route::list()
                        .unwrap()
                        .into_iter()
                        .filter(|r| r.route.destination().contains(to))
                        .collect::<Vec<_>>()
                );
            }
        };
        // The other interface is there first.
        let other = Either::create(tap, &theirs("nt-s152")).unwrap();
        let own = Either::create(tap, &ours).unwrap();
        check(5, "the machine's network was there first");
        drop(other);
        check(6, "the machine's network went");
        // It comes after.
        let other = Either::create(tap, &theirs("nt-s153")).unwrap();
        check(5, "the machine's network came after");
        // The preference changes while both run.
        let preferred = own.config().with_network_preference(Preference::Preferred);
        own.apply(&preferred).unwrap();
        check(6, "the network is preferred");
        own.apply(&ours).unwrap();
        check(5, "the network is in reserve again");
        assert_eq!(
            own.config().routes(),
            ours.routes(),
            "{}'s description names routes the program did not give",
            own.name()
        );
        // The interface in reserve goes first, and leaves the other whole.
        drop(own);
        check(5, "the interface in reserve went");
        drop(other);
        for net in [prefix(151, 5).network(), prefix6(151, 5).network()] {
            assert!(
                settles(|| !route::list()
                    .unwrap()
                    .iter()
                    .any(|r| r.route.destination() == net)),
                "a route to {net} stayed: {:?}",
                route::list().unwrap()
            );
        }
    }
}

pub(crate) fn each_network_is_reached_from_its_own_address() {
    if !may_change() {
        return;
    }
    if handed() {
        skip("only the system chooses which address of an app's tunnel a packet leaves from");
        return;
    }
    let bare = config("nt-s154")
        .with_address(prefix(154, 5))
        .with_address(prefix(155, 5))
        .with_address(prefix6(154, 5))
        .with_address(prefix6(155, 5));
    let check = |when: &str| {
        for n in [154u8, 155] {
            for (to, from) in [
                (ip(at(n, 9)), ip(at(n, 5))),
                (IpAddr::V6(at6(n, 9)), IpAddr::V6(at6(n, 5))),
            ] {
                assert!(
                    leaves_from(to, from),
                    "{when}: {to} is reached from {:?}, not {from}",
                    source_to(to)
                );
            }
        }
    };
    let tun = Tun::create(&bare).unwrap();
    check("without a preference");
    tun.apply(&bare.clone().with_network_preference(Preference::Reserve))
        .unwrap();
    check("in reserve");
    tun.apply(&bare.with_network_preference(Preference::Preferred))
        .unwrap();
    check("preferred");
}

/// What another program does to an interface of the scenario's.
#[derive(Clone, Copy, Debug)]
enum Harm {
    /// Switches it off and on again.
    Restart,
    /// Sets its MTU to 1300.
    Mtu,
    /// Takes its IPv4 address away.
    Address(IpAddr),
    /// Takes its route to a destination away.
    Route(nethertun::Prefix),
}

/// Has a program of the system's do `harm` to interface `name`, and returns
/// whether there is one for it.
fn outside(name: &str, harm: Harm) -> bool {
    let run = |line: &str| {
        // The name of an interface on Windows may hold spaces.
        let args: Vec<&str> = line
            .split(' ')
            .map(|a| if a == "NAME" { name } else { a })
            .collect();
        let done = std::process::Command::new(args[0])
            .args(&args[1..])
            .output()
            .unwrap();
        assert!(done.status.success(), "{line}: {done:?}");
    };
    if cfg!(target_os = "linux") {
        match harm {
            Harm::Restart => {
                run("ip link set dev NAME down");
                run("ip link set dev NAME up");
            }
            Harm::Mtu => run("ip link set dev NAME mtu 1300"),
            Harm::Address(a) => run(&format!("ip address del {a}/24 dev NAME")),
            Harm::Route(d) => run(&format!("ip route flush table all exact {d} dev NAME")),
        }
    } else if cfg!(target_os = "macos") {
        match harm {
            Harm::Restart => {
                run("/sbin/ifconfig NAME down");
                run("/sbin/ifconfig NAME up");
            }
            Harm::Mtu => run("/sbin/ifconfig NAME mtu 1300"),
            Harm::Address(a) => run(&format!("/sbin/ifconfig NAME inet {a} -alias")),
            Harm::Route(d) => run(&format!("/sbin/route -n delete -net {d} -interface NAME")),
        }
    } else if cfg!(windows) {
        match harm {
            // Wintun's adapter ends its session with this.
            Harm::Restart => return false,
            Harm::Mtu => {
                run("netsh interface ipv4 set subinterface NAME mtu=1300 store=active");
            }
            Harm::Address(a) => run(&format!(
                "netsh interface ipv4 delete address NAME addr={a} store=active"
            )),
            Harm::Route(d) => run(&format!(
                "netsh interface ipv4 delete route {d} NAME store=active"
            )),
        }
    } else {
        return false;
    }
    true
}

pub(crate) fn an_interface_changed_from_outside_is_put_right_by_apply() {
    if !may_change() {
        return;
    }
    if handed() {
        skip("only the system changes the tunnel of an app");
        return;
    }
    let to: nethertun::Prefix = "10.156.0.0/16".parse().unwrap();
    let to6: nethertun::Prefix = "fd00:156::/48".parse().unwrap();
    for (tap, preference) in [
        (false, None),
        (true, None),
        (false, Some(Preference::Reserve)),
        (true, Some(Preference::Reserve)),
    ] {
        let mut asked = config("nt-s156")
            .with_mtu(1400)
            .with_address(prefix(156, 5))
            .with_address(prefix6(156, 5))
            .with_route(Route::new(to))
            .with_route(Route::new(to6));
        if let Some(p) = preference {
            asked = asked.with_network_preference(p);
        }
        let own = Either::create(tap, &asked).unwrap();
        let whole = |after: Harm| {
            let index = system::interfaces()
                .unwrap()
                .into_iter()
                .find(|i| i.name == own.name())
                .unwrap()
                .index;
            assert_eq!(system_mtu(index), 1400, "the MTU after {after:?}");
            for a in [prefix(156, 5), prefix6(156, 5)] {
                assert!(has_address(index, a), "no {a} after {after:?}");
            }
            for (to, from) in [
                (ip([10, 156, 0, 9]), ip(at(156, 5))),
                (ip(at(156, 9)), ip(at(156, 5))),
                (
                    IpAddr::V6("fd00:156::9".parse().unwrap()),
                    IpAddr::V6(at6(156, 5)),
                ),
                (IpAddr::V6(at6(156, 9)), IpAddr::V6(at6(156, 5))),
            ] {
                assert!(
                    leaves_from(to, from),
                    "after {after:?} (tap {tap}, {preference:?}) {to} is reached from {:?}: {:?}",
                    source_to(to),
                    route::list().unwrap()
                );
            }
        };
        for harm in [
            Harm::Restart,
            Harm::Mtu,
            Harm::Address(ip(at(156, 5))),
            Harm::Route(to),
        ] {
            whole(harm);
            if !outside(&own.name(), harm) {
                skip_part("switching an adapter off, which ends the program's session with it");
                continue;
            }
            own.apply(&asked)
                .unwrap_or_else(|e| panic!("after {harm:?} (tap {tap}, {preference:?}): {e}"));
            whole(harm);
            // A change of something else puts right what was lost, too.
            assert!(outside(&own.name(), harm));
            let more = asked.clone().with_address(prefix(157, 5));
            own.apply(&more).unwrap_or_else(|e| {
                panic!("a change after {harm:?} (tap {tap}, {preference:?}): {e}")
            });
            whole(harm);
            own.apply(&asked).unwrap();
        }
    }
}

fn system_mtu(index: u32) -> u32 {
    system::interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.index == index)
        .unwrap()
        .mtu
}

pub(crate) fn a_route_without_a_preference_is_taken_over_the_systems() {
    if !may_change() {
        return;
    }
    if handed() {
        skip("an app holds one tunnel, whose routes are all taken over the system's");
        return;
    }
    // The system routes each interface's network through it; a route of
    // the program's to that network through another interface is taken
    // over it, which stays for the sockets bound to its interface.
    let a = Tun::create(&config("nt-s35").with_address(prefix(35, 5))).unwrap();
    let b = Tun::create(&config("nt-s36").with_address(prefix(36, 5))).unwrap();
    let net = Route::new("100.80.35.0/24".parse().unwrap());
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    let send = |what: &'static [u8]| socket.send_to(what, (ip(at(35, 9)), 5000)).unwrap();
    route::add(b.index(), &net, None).unwrap();
    send(b"the program's");
    assert!(
        comes_out(&b, b"the program's"),
        "the system's route was taken over the program's"
    );
    let bound = UdpSocket::bind("0.0.0.0:0").unwrap();
    system::bind(&bound, a.index()).unwrap();
    bound.send_to(b"bound", (ip(at(35, 9)), 5000)).unwrap();
    assert!(
        comes_out(&a, b"bound"),
        "the system's route went from its bound socket"
    );
    route::remove(b.index(), &net, None).unwrap();
    send(b"the system's");
    assert!(
        comes_out(&a, b"the system's"),
        "the system's route did not come back"
    );
    // The same when the interface goes rather than the route.
    let c = Tun::create(&config("nt-s44").with_address(prefix(44, 5))).unwrap();
    route::add(c.index(), &net.preferred(), None).unwrap();
    send(b"through c");
    assert!(
        comes_out(&c, b"through c"),
        "the preferred route was not taken"
    );
    drop(c);
    send(b"after c");
    assert!(
        comes_out(&a, b"after c"),
        "the system's route did not come back when the interface went"
    );
    // Of the program's routes to one destination, one of each preference:
    // a second is refused, the same on every system.
    let to = Route::new("10.98.0.0/16".parse().unwrap());
    route::add(b.index(), &to, None).unwrap();
    let e = route::add(a.index(), &to, None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    let e = Tun::create(&config("nt-s37").with_address(prefix(37, 5)).with_route(to)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    route::add(a.index(), &to.preferred(), None).unwrap();
    route::remove(a.index(), &to.preferred(), None).unwrap();
    route::remove(b.index(), &to, None).unwrap();
    route::add(a.index(), &to, None).unwrap();
    route::remove(a.index(), &to, None).unwrap();
}

/// Gives interface `index` the IPv4 metric `metric` of its own, as an
/// interface the crate did not make may have: Windows alone adds an
/// interface's metric to its routes', so elsewhere this changes nothing.
fn interface_metric(index: u32, metric: u32) {
    if cfg!(windows) {
        let done = std::process::Command::new("netsh")
            .args([
                "interface",
                "ipv4",
                "set",
                "interface",
                &format!("interface={index}"),
                &format!("metric={metric}"),
            ])
            .status()
            .unwrap();
        assert!(done.success(), "netsh did not set the metric");
    }
}

pub(crate) fn routes_keep_their_order_through_an_interface_of_any_metric() {
    if !may_change() {
        return;
    }
    if handed() {
        skip("an app holds one tunnel, whose routes are all taken over the system's");
        return;
    }
    // The system routes `a`'s network through it. Routes of the program's
    // to that network through `b`, whose own metric is above the system's
    // route's, still come before it, and it comes back as it was.
    let a = Tun::create(&config("nt-s40").with_address(prefix(40, 5))).unwrap();
    let b = Tun::create(&config("nt-s41").with_address(prefix(41, 5))).unwrap();
    interface_metric(b.index(), 3000);
    let net = Route::new("100.80.40.0/24".parse().unwrap());
    let metric = || {
        route::list()
            .unwrap()
            .into_iter()
            .find(|r| r.index == a.index() && r.route.destination() == net.destination())
            .and_then(|r| r.metric)
    };
    let before = metric();
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    let send = |what: &'static [u8]| socket.send_to(what, (ip(at(40, 9)), 5000)).unwrap();
    let bound = UdpSocket::bind("0.0.0.0:0").unwrap();
    system::bind(&bound, a.index()).unwrap();
    for route in [net.preferred(), net] {
        route::add(b.index(), &route, None).unwrap();
        send(b"the program's");
        assert!(
            comes_out(&b, b"the program's"),
            "the system's route was taken over the program's {route:?}"
        );
        bound.send_to(b"bound", (ip(at(40, 9)), 5000)).unwrap();
        assert!(
            comes_out(&a, b"bound"),
            "the system's route went from its bound socket"
        );
        route::remove(b.index(), &route, None).unwrap();
        send(b"the system's");
        assert!(
            comes_out(&a, b"the system's"),
            "the system's route did not come back after {route:?}"
        );
        assert_eq!(
            metric(),
            before,
            "the system's route did not come back as it was"
        );
    }
    // While the routes stay, a description that holds them is checked
    // like any other, and the system's route comes back as it was when
    // the interface goes.
    route::add(b.index(), &net.preferred(), None).unwrap();
    drop(b);
    let end = Instant::now() + WAIT;
    while metric() != before && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        metric(),
        before,
        "the system's route stayed raised after its rival went"
    );
}

pub(crate) fn a_scoped_route_serves_its_bound_sockets_alone() {
    if !may_change() {
        return;
    }
    let wide = Route::new("10.96.0.0/16".parse().unwrap());
    let scoped = Route::new("10.96.5.0/24".parse().unwrap()).with_scope();
    // Where the system has no scoped route, an interface's own is refused,
    // the one an app's tunnel holds included.
    let bare = config("nt-s43").with_address(prefix(43, 5));
    if !supported(Capability::ScopeRoutes) {
        let e = Tun::create(&bare.with_route(scoped)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        return;
    }
    if handed() {
        in_the_one_tunnel(&bare, scoped);
        return;
    }
    // Every other socket keeps the route it took before: here a wider one
    // through `a`.
    let a = Tun::create(&config("nt-s42").with_address(prefix(42, 5))).unwrap();
    let b = Tun::create(&bare).unwrap();
    route::add(a.index(), &wide, None).unwrap();
    route::add(b.index(), &scoped, None).unwrap();
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.send_to(b"unbound", "10.96.5.7:5000").unwrap();
    assert!(
        comes_out(&a, b"unbound"),
        "a socket not bound to the interface took the scoped route"
    );
    let bound = UdpSocket::bind("0.0.0.0:0").unwrap();
    system::bind(&bound, b.index()).unwrap();
    bound.send_to(b"bound", "10.96.5.7:5000").unwrap();
    assert!(
        comes_out(&b, b"bound"),
        "the bound socket did not take the scoped route"
    );
    route::remove(b.index(), &scoped, None).unwrap();
    assert!(
        !route::list()
            .unwrap()
            .iter()
            .any(|r| r.route.destination() == scoped.destination()),
        "a route to the scoped route's destination stayed"
    );
    route::remove(a.index(), &wide, None).unwrap();
}

/// Checks scoped routes in the one tunnel an app holds, where another app
/// sends as well, bound to the tunnel and not.
fn in_the_one_tunnel(bare: &Config, scoped: Route) {
    // A route the tunnel has no address of the version of is refused.
    let six = Route::new("2001:db8:43::/48".parse().unwrap()).with_scope();
    let e = Tun::create(&bare.clone().with_route(six)).unwrap_err();
    // Android reaches no IPv6 destination without a route of the tunnel.
    let only4 = cfg!(target_os = "android");
    let kind = if only4 {
        ErrorKind::Unsupported
    } else {
        ErrorKind::InvalidInput
    };
    assert_eq!(e.kind(), kind, "{e}");
    let default = Route::new("0.0.0.0/0".parse().unwrap()).with_scope();
    let mut config = bare
        .clone()
        .with_address(prefix6(43, 5))
        .with_route(scoped)
        .with_route(default.with_mtu(1300).reserve());
    if !only4 {
        config = config.with_route(six);
    }
    let tun = Tun::create(&config).unwrap();
    // The default route is scoped, so every other socket keeps its own.
    for (to, any) in [
        ("10.96.5.7", "0.0.0.0:0"),
        ("198.51.100.7", "0.0.0.0:0"),
        ("2001:db8:43::7", "[::]:0"),
    ] {
        if only4 && to.contains(':') {
            continue;
        }
        let at: SocketAddr = (to.parse::<IpAddr>().unwrap(), 5000).into();
        let bound = UdpSocket::bind(any).unwrap();
        system::bind(&bound, tun.index()).unwrap();
        let own = format!("bound to {to}");
        bound.send_to(own.as_bytes(), at).unwrap();
        assert!(ends_in(&tun, &own), "{own}: it stayed out of the tunnel");
        let what = format!("other-{to}");
        if another_app(&format!("SEND {to} 5000 {what}")) {
            assert!(!ends_in(&tun, &what), "{to}: an unbound socket went in");
            let what = format!("bound-{to}");
            another_app(&format!("SEND {to}@{} 5000 {what}", tun.name()));
            assert!(ends_in(&tun, &what), "{to}: another app's stayed out");
        }
    }
    // Beside a route of the tunnel's own, which every socket takes.
    let wide = Route::new("10.96.0.0/16".parse().unwrap());
    tun.apply(&config.clone().with_route(wide)).unwrap();
    if another_app("SEND 10.96.5.7 5000 wide") {
        assert!(ends_in(&tun, "wide"), "the wider route serves no socket");
    }
    tun.apply(&config).unwrap();
    if another_app("SEND 10.96.5.7 5000 again") {
        assert!(!ends_in(&tun, "again"), "the wider route stayed");
    }
    tun.apply(bare).unwrap();
}

/// Returns whether a packet of either version that ends in `payload` comes
/// out of `tun` within a second.
fn ends_in(tun: &Tun, payload: &str) -> bool {
    let end = Instant::now() + Duration::from_secs(1);
    let mut buf = vec![0; 2000];
    while Instant::now() < end {
        if tun.readable(Duration::from_millis(100)).unwrap() {
            let n = tun.read(&mut buf).unwrap();
            if buf[..n].ends_with(payload.as_bytes()) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn resolvers_for_the_same_names_keep_one_order_everywhere() {
    if !may_change() {
        return;
    }
    let every = |n: u8| Resolvers::new([ip(at(n, 53))]);
    if handed() {
        skip("an app holds one tunnel, whose resolvers are its own");
        return;
    }
    let a = config("nt-s38")
        .with_address(prefix(38, 5))
        .with_resolvers(every(38));
    let Some(a) = told(Capability::SetResolvers, Tun::create(&a)) else {
        return;
    };
    assert!(asks(at(38, 53)), "the first set is not asked");
    // A preferred set for the same names takes the place of the other,
    // which the system no longer asks.
    let b = Tun::create(
        &config("nt-s39")
            .with_address(prefix(39, 5))
            .with_resolvers(every(39).preferred()),
    )
    .unwrap();
    assert!(asks(at(39, 53)), "the preferred set is not asked");
    assert!(
        !asks(at(38, 53)),
        "the set without a preference is asked beside it"
    );
    a_query_comes(&b, at(39, 53), "preferred.nethertun.test");
    // A second set of one preference for the same names is refused.
    let e = Tun::create(
        &config("nt-s40")
            .with_address(prefix(40, 5))
            .with_resolvers(every(40)),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    // When the preferred set goes, the next comes back.
    drop(b);
    assert!(asks(at(38, 53)), "the next set did not come back");
    assert!(
        !asks(at(39, 53)),
        "the preferred set stayed after its interface"
    );
    a_query_comes(&a, at(38, 53), "next.nethertun.test");
}

pub(crate) fn a_reserve_is_taken_when_the_systems_route_goes() {
    if !may_change() {
        return;
    }
    if handed() {
        skip("an app cannot take away the system's own route that a reserve waits behind");
        return;
    }
    // The system routes a's network through a; a route in reserve to it
    // through b waits, and is taken once the system's route goes with a.
    let a = Tun::create(&config("nt-s41").with_address(prefix(41, 5))).unwrap();
    let b = Tun::create(&config("nt-s42").with_address(prefix(42, 5))).unwrap();
    let net = Route::new("100.80.41.0/24".parse().unwrap()).reserve();
    if told(Capability::ReserveRoutes, route::add(b.index(), &net, None)).is_none() {
        return;
    }
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket
        .send_to(b"the system's", (ip(at(41, 9)), 5000))
        .unwrap();
    assert!(
        comes_out(&a, b"the system's"),
        "the reserve was taken over the system's route"
    );
    drop(a);
    let end = Instant::now() + WAIT;
    loop {
        let _ = socket.send_to(b"the reserve", (ip(at(41, 9)), 5000));
        if comes_out(&b, b"the reserve") {
            break;
        }
        assert!(
            Instant::now() < end,
            "the reserve was not taken once the system's route went"
        );
    }
    route::remove(b.index(), &net, None).unwrap();
}

/// Every capability, by the name the README's table gives it.
const CAPABILITIES: &[(&str, Capability)] = &[
    ("CreateTun", Capability::CreateTun),
    ("CreateEmulatedTap", Capability::CreateEmulatedTap),
    ("SetAddresses", Capability::SetAddresses),
    ("SetMtu", Capability::SetMtu),
    ("SetRoutes", Capability::SetRoutes),
    ("RouteAllTraffic", Capability::RouteAllTraffic),
    ("SetResolvers", Capability::SetResolvers),
    ("UpdateWhileRunning", Capability::UpdateWhileRunning),
    ("CloseInterface", Capability::CloseInterface),
    ("ProtectSocket", Capability::ProtectSocket),
    ("BindSocket", Capability::BindSocket),
    ("WatchChanges", Capability::WatchChanges),
    ("CleanUpAfterCrash", Capability::CleanUpAfterCrash),
    ("UndoRun", Capability::UndoRun),
    ("PreferRoutes", Capability::PreferRoutes),
    ("ReserveRoutes", Capability::ReserveRoutes),
    ("PreferNetworks", Capability::PreferNetworks),
    ("ScopeRoutes", Capability::ScopeRoutes),
    ("PreferResolvers", Capability::PreferResolvers),
    ("SetRouteMtus", Capability::SetRouteMtus),
    ("SetMac", Capability::SetMac),
    ("HandOverDevice", Capability::HandOverDevice),
    ("IgnoreAdvertisements", Capability::IgnoreAdvertisements),
    ("UseAdvertisedRoutes", Capability::UseAdvertisedRoutes),
    ("ReadInterfaces", Capability::ReadInterfaces),
    ("ReadAddresses", Capability::ReadAddresses),
    ("ReadRoutes", Capability::ReadRoutes),
    ("ReadResolvers", Capability::ReadResolvers),
    ("CreateNativeTap", Capability::CreateNativeTap),
    ("ChooseName", Capability::ChooseName),
    ("SetDomainResolvers", Capability::SetDomainResolvers),
    ("SetInterfaceForwarding", Capability::SetInterfaceForwarding),
    ("DisableLocalNames", Capability::DisableLocalNames),
    ("ReadForwarding", Capability::ReadForwarding),
    ("ReadDomainResolvers", Capability::ReadDomainResolvers),
    ("ChangeRoutes", Capability::ChangeRoutes),
    ("ChangeAddresses", Capability::ChangeAddresses),
    ("ChangeResolvers", Capability::ChangeResolvers),
    ("ChangeDomainResolvers", Capability::ChangeDomainResolvers),
    ("ChangeForwarding", Capability::ChangeForwarding),
    ("ChangeRouteMtus", Capability::ChangeRouteMtus),
    ("UseRoutingRules", Capability::UseRoutingRules),
];

/// Splits a cell of the README's table into its mark, true for a check,
/// and the number of its note, if it has one.
fn mark(cell: &str) -> (bool, Option<usize>) {
    const DIGITS: [char; 10] = ['⁰', '¹', '²', '³', '⁴', '⁵', '⁶', '⁷', '⁸', '⁹'];
    let (yes, rest) = if let Some(rest) = cell.strip_prefix('✅') {
        (true, rest)
    } else if let Some(rest) = cell.strip_prefix('❌') {
        (false, rest)
    } else {
        panic!("a cell of the README's table is neither a check nor a cross: {cell:?}");
    };
    let mut note = None;
    for c in rest.chars() {
        let digit = DIGITS
            .iter()
            .position(|d| *d == c)
            .unwrap_or_else(|| panic!("a cell's note is not a number: {cell:?}"));
        note = Some(note.unwrap_or(0) * 10 + digit);
    }
    (yes, note)
}

/// The release that decides on Android is read from what `uname` tells.
fn a_kernels_release_is_read() {
    assert_eq!(release("5.6.19-android\n"), Some((5, 6)));
    assert_eq!(release("5.7.0"), Some((5, 7)));
    assert_eq!(release("5.10-rc1"), Some((5, 10)));
    assert_eq!(release("6.1.23-android14-4-g0"), Some((6, 1)));
    assert_eq!(release("linux"), None);
}

/// The README's table of features by platform says what `supported` says,
/// on this system, in one row for each capability.
pub(crate) fn the_readme_table_tells_what_is_supported() {
    a_kernels_release_is_read();
    let readme = include_str!("../../README.md");
    let section = readme
        .split("## Features by platform")
        .nth(1)
        .and_then(|s| s.split("\n## ").next())
        .unwrap();
    let column = if cfg!(target_os = "linux") {
        0
    } else if cfg!(target_os = "macos") {
        // The stand-in runs as root, outside an app's sandbox.
        if handed() && !stand_in() { 2 } else { 1 }
    } else if cfg!(windows) {
        3
    } else if cfg!(target_os = "android") {
        4
    } else {
        5
    };
    let notes: std::collections::HashMap<usize, &str> = section
        .lines()
        .filter_map(|l| {
            let (n, text) = l.split_once(". ")?;
            Some((n.parse().ok()?, text))
        })
        .collect();
    let mut named = Vec::new();
    let mut rows = 0;
    let mut everywhere = true;
    for line in section.lines().filter(|l| l.starts_with("| ")) {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let feature = cells[1];
        if feature == "Feature" {
            continue;
        }
        if feature.starts_with("**") {
            everywhere = feature.ends_with(", on every system**");
            continue;
        }
        rows += 1;
        let marks: Vec<(bool, Option<usize>)> = cells[3..9].iter().map(|c| mark(c)).collect();
        // What works on every system comes first, and the rest after it.
        assert_eq!(
            marks.iter().all(|(yes, _)| *yes),
            everywhere,
            "a row in the wrong part of the README's table: {line}"
        );
        assert_eq!(cells.len(), 10, "a row of the README's table: {line}");
        for (_, note) in &marks {
            if let Some(n) = note {
                assert!(notes.contains_key(n), "note {n} is not below the table");
            }
        }
        let capability = cells[2].strip_prefix('`').and_then(|f| f.strip_suffix('`'));
        let name = capability.unwrap_or_else(|| panic!("{feature} names no capability"));
        let (_, capability) = CAPABILITIES
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap_or_else(|| panic!("no capability {name}"));
        assert!(!named.contains(&name), "{name} has two rows");
        named.push(name);
        let (yes, note) = marks[column];
        // A cell whose note starts "Where " works where its condition
        // holds, which the test knows from its own fixture, and fails
        // elsewhere.
        let expected = match note.map(|n| notes[&n]) {
            Some(text) if text.starts_with("Where ") => {
                assert!(yes, "{name}: a cross cannot carry a condition: {text}");
                condition(text)
            }
            // A program that runs as root with a packet tunnel provider's
            // tunnel does what root does, but the tunnel carries IP alone.
            _ if *capability == Capability::CreateNativeTap && stand_in() => false,
            _ => yes,
        };
        assert_eq!(
            supported(*capability),
            expected,
            "the README says {name} is {} here",
            if expected { "supported" } else { "unsupported" }
        );
    }
    assert!(rows > 0, "the README has no table of features");
    for (name, _) in CAPABILITIES {
        assert!(named.contains(name), "the README's table names no {name}");
    }
    for c in Capability::ALL {
        assert!(
            CAPABILITIES.iter().any(|(_, k)| k == c),
            "the table's test names no {c:?}"
        );
    }
}

/// Returns the release of Linux's kernel that runs, as `uname` tells it.
fn kernel() -> Option<(u32, u32)> {
    let out = std::process::Command::new("uname")
        .arg("-r")
        .output()
        .ok()?;
    release(&String::from_utf8_lossy(&out.stdout))
}

/// Returns the first two numbers of `text`, such as `6.1.23-android14-4`.
fn release(text: &str) -> Option<(u32, u32)> {
    let mut parts = text.trim().split(|c: char| !c.is_ascii_digit());
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Returns whether the condition of a cell's note, `text`, holds here, as
/// the test knows it apart from the crate: in the containers of
/// `cargo xtask linux`, from which of them it runs in; elsewhere, from the
/// system.
fn condition(text: &str) -> bool {
    if text.starts_with("Where systemd-resolved runs") {
        return resolved_runs();
    }
    if text.starts_with("Where `/etc/resolv.conf` is not a link or systemd-resolved runs") {
        let link =
            std::fs::symlink_metadata("/etc/resolv.conf").is_ok_and(|m| m.file_type().is_symlink());
        return !link || resolved_runs();
    }
    if text.starts_with("Where the package of OpenVPN's `tap-windows6` driver") {
        return native_windows_process() && tap_driver_stored();
    }
    if text.starts_with("Where the kernel is Linux 5.7 or later") {
        return kernel().is_some_and(|k| k >= (5, 7));
    }
    panic!("the test cannot tell where this holds: {text}");
}

/// Returns whether systemd-resolved runs, as the test knows it apart from
/// the crate: in the containers of `cargo xtask linux`, from which of them
/// it runs in; elsewhere, from its socket for the programs that ask it and
/// the program the crate sets it with.
fn resolved_runs() -> bool {
    if std::env::var_os("NETHERTUN_CONTAINER").is_some() {
        return std::env::var_os("NETHERTUN_RESOLVED").is_some();
    }
    [
        "/run/systemd/resolve/io.systemd.Resolve",
        "/usr/bin/resolvectl",
    ]
    .iter()
    .all(|p| std::path::Path::new(p).exists())
}

/// Read the system's architecture independently of the crate. An x64
/// program on Arm sees AMD64 in its own environment.
fn native_windows_process() -> bool {
    let output = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            "/v",
            "PROCESSOR_ARCHITECTURE",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "cannot read the system architecture"
    );
    let text = String::from_utf8_lossy(&output.stdout);
    match text.split_ascii_whitespace().next_back() {
        Some("AMD64") => cfg!(target_arch = "x86_64"),
        Some("ARM64") => cfg!(target_arch = "aarch64"),
        _ => panic!("unknown Windows architecture: {text}"),
    }
}

/// Returns whether `tap-windows6`'s package is in the system's driver
/// store, by its provider's name.
fn tap_driver_stored() -> bool {
    pnputil(&["/enum-drivers", "/class", "Net"]).contains("TAP-Windows Provider V9")
}

/// Returns what Windows' `pnputil` prints for `args`, and fails where it
/// fails.
fn pnputil(args: &[&str]) -> String {
    let out = std::process::Command::new("pnputil")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "pnputil {args:?} failed");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Another program, this test started again in a process of its own,
/// with each line it prints.
struct Other {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
}

impl Other {
    /// Returns whether the other program printed a line that holds `what`
    /// within `limit`, and drops the lines before it.
    fn says(&self, what: &str, limit: Duration) -> bool {
        let end = Instant::now() + limit;
        while let Ok(line) = self
            .lines
            .recv_timeout(end.saturating_duration_since(Instant::now()))
        {
            if line.contains(what) {
                return true;
            }
        }
        false
    }

    /// Closes the other program's input, which ends it, and checks that it
    /// passed.
    fn end(mut self) {
        let status = self.stop();
        let status = status.unwrap_or_else(|| {
            panic!("the other program did not end within {OTHER_ENDS:?} of its input closing")
        });
        assert!(status.success(), "the other program failed: {status}");
    }

    /// Closes the other program's input, which ends it, and waits for it at
    /// most [`OTHER_ENDS`]. Returns how it ended, or `None` where it was
    /// still running and was killed.
    fn stop(&mut self) -> Option<std::process::ExitStatus> {
        drop(self.child.stdin.take());
        wait_for_exit(&mut self.child, OTHER_ENDS)
    }
}

/// Waits for the child, killing and reaping it if it misses the deadline.
fn wait_for_exit(
    child: &mut std::process::Child,
    limit: Duration,
) -> Option<std::process::ExitStatus> {
    let end = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(50)),
            _ => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

/// How long the other program may take to end once its input closes: its
/// interface and its route go with it.
const OTHER_ENDS: Duration = Duration::from_secs(30);

/// Ends the other program where a check failed before [`Other::end`], so
/// that no process of the test outlives it. Once it has ended, this only
/// reads the status it left.
impl Drop for Other {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// Starts this test again in a process of its own, as another program that
/// holds `mode`'s route until its input closes, and waits until it does.
fn other_program(test: &str, mode: &str) -> Other {
    use std::io::BufRead;
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--include-ignored",
            "--exact",
            test,
            "--test-threads=1",
            "--nocapture",
        ])
        .env("NETHERTUN_OTHER", mode)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let out = std::io::BufReader::new(child.stdout.take().unwrap());
    let (send, lines) = std::sync::mpsc::channel();
    // The thread ends with the other program, which closes its output.
    std::thread::spawn(move || {
        for line in out.lines() {
            let Ok(line) = line else { return };
            if send.send(line).is_err() {
                return;
            }
        }
    });
    let other = Other { child, lines };
    // The harness writes the test's name before what the test prints, on
    // the same line.
    assert!(
        other.says("other program ready", 6 * WAIT),
        "the other program did not start"
    );
    other
}

/// Runs the other program of `two_programs_keep_one_order_to_a_destination`
/// in `mode`: holds its route, and prints the payload of each datagram to
/// the destination that comes out of its interface, until its input
/// closes.
fn the_other_program(to: Route, mode: &str) {
    let route = if mode == "preferred" {
        to.preferred()
    } else {
        to
    };
    let other = Tun::create(
        &config("nt-s46")
            .with_address(prefix(46, 5))
            .with_route(route),
    )
    .unwrap();
    let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = std::sync::Arc::clone(&closed);
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        reader.store(true, std::sync::atomic::Ordering::Release);
    });
    println!("other program ready: {}", other.name());
    let mut buf = vec![0; 2000];
    while !closed.load(std::sync::atomic::Ordering::Acquire) {
        if !other.readable(Duration::from_millis(100)).unwrap() {
            continue;
        }
        let n = other.read(&mut buf).unwrap();
        let p = &buf[..n];
        if p.len() >= 28 && p[0] >> 4 == 4 && p[9] == 17 && p[16..20] == [10, 66, 0, 7] {
            println!("other program got: {}", String::from_utf8_lossy(&p[28..]));
        }
    }
    drop(other);
}

pub(crate) fn two_programs_keep_one_order_to_a_destination() {
    const TEST: &str = "two_programs_keep_one_order_to_a_destination";
    if !may_change() {
        return;
    }
    if handed() {
        skip("an app is one program, and its tunnel is the system's");
        return;
    }
    let to = Route::new("10.66.0.0/16".parse().unwrap());
    if let Ok(mode) = std::env::var("NETHERTUN_OTHER") {
        the_other_program(to, &mode);
        std::process::exit(0);
    }
    if !supported(Capability::ChangeRoutes) {
        return;
    }
    let mine = Tun::create(&config("nt-s45").with_address(prefix(45, 5)).with_route(to)).unwrap();
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    let ours = |what: &[u8]| {
        socket.send_to(what, "10.66.0.7:5000").unwrap();
        comes_out(&mine, what)
    };
    // Each route to the destination, with its metric, for a failure.
    let table = || -> Vec<_> {
        route::list()
            .unwrap()
            .into_iter()
            .filter(|r| r.route.destination() == to.destination())
            .collect()
    };
    assert!(ours(b"alone"), "the route was not taken: {:?}", table());
    // Another program's preferred route comes first, though this one came
    // to the destination first, and stays first: the two never take turns.
    let other = other_program(TEST, "preferred");
    for n in 0..3 {
        let probe = format!("preferred elsewhere {n}");
        assert!(
            !ours(probe.as_bytes()),
            "the other program's preferred route was not taken: {:?}",
            table()
        );
        assert!(
            other.says(&format!("other program got: {probe}"), WAIT),
            "the other program's interface did not carry {probe:?}: {:?}",
            table()
        );
    }
    other.end();
    // The system tells this program that the other's route went, and its
    // own takes the place.
    let back = (0..5).any(|_| ours(b"alone again"));
    assert!(back, "the route did not come back: {:?}", table());
    // Of two routes without a preference, the one of the program that came
    // to the destination first stays first.
    let other = other_program(TEST, "plain");
    for n in 0..3 {
        let probe = format!("first {n}");
        assert!(
            ours(probe.as_bytes()),
            "the later program's route was taken: {:?}",
            table()
        );
    }
    other.end();
    assert!(ours(b"alone at last"), "the route went: {:?}", table());
}

/// A waker a scenario waits on, as an async runtime's would wake a task.
#[derive(Default)]
struct Woken {
    woken: std::sync::Mutex<bool>,
    told: std::sync::Condvar,
}

impl std::task::Wake for Woken {
    fn wake(self: std::sync::Arc<Self>) {
        *self.woken.lock().unwrap() = true;
        self.told.notify_all();
    }
}

impl Woken {
    /// Returns whether the waker was woken within `timeout`, and readies it
    /// for the next time. A task that takes a wake looks again before it
    /// waits on, since the wake ended its wait.
    fn within(&self, timeout: Duration) -> bool {
        let woken = self.woken.lock().unwrap();
        let (mut woken, _) = self
            .told
            .wait_timeout_while(woken, timeout, |w| !*w)
            .unwrap();
        std::mem::take(&mut *woken)
    }

    /// Returns whether the waker was woken, and leaves the wake for
    /// [`Woken::within`] to take.
    fn seen(&self) -> bool {
        *self.woken.lock().unwrap()
    }
}

/// Returns a waker that nothing has woken yet, with the flag it sets: each
/// phase of a scenario waits with one of its own, so that a wake of an
/// earlier phase never stands for one of the next.
fn fresh() -> (std::sync::Arc<Woken>, std::task::Waker) {
    let woken = std::sync::Arc::new(Woken::default());
    let waker = std::task::Waker::from(std::sync::Arc::clone(&woken));
    (woken, waker)
}

/// Has a task wait as `wait` makes it, with a fresh waker each time, until
/// it waits and no wake has come: its one wait is then in place, and what
/// the scenario does next is what must wake it. A wake that comes
/// meanwhile, for a packet the system sent or a change it made of its own,
/// ends that wait, so the task waits again. Returns the waker and its
/// flag; a later wake stays for the caller to take.
fn waiting(
    what: &str,
    wait: impl Fn(&mut std::task::Context<'_>),
) -> (std::sync::Arc<Woken>, std::task::Waker) {
    let end = Instant::now() + WAIT;
    while Instant::now() < end {
        let (woken, waker) = fresh();
        wait(&mut std::task::Context::from_waker(&waker));
        if !woken.seen() {
            return (woken, waker);
        }
    }
    panic!("the {what} never stayed quiet long enough for a task to wait on it");
}

/// Reads away every packet or frame of `device`, which is non-blocking,
/// until a task would wait on it: returns once `poll_readable` says so.
fn drained(device: &nethertun::Device, cx: &mut std::task::Context<'_>) {
    let mut buf = vec![0; 2000];
    for _ in 0..200 {
        match device.poll_readable(cx) {
            std::task::Poll::Pending => return,
            std::task::Poll::Ready(r) => {
                r.unwrap();
                for _ in 0..200 {
                    match device.read(&mut buf) {
                        Ok(_) => {}
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) => panic!("draining the device: {e}"),
                    }
                }
            }
        }
    }
    panic!("the device never ran dry");
}

/// Takes every change `watch` has seen, until a task would wait on it:
/// returns once `poll_changed` says so.
fn watch_drained(watch: &route::Watch, cx: &mut std::task::Context<'_>) {
    for _ in 0..200 {
        match watch.poll_changed(cx) {
            std::task::Poll::Pending => return,
            std::task::Poll::Ready(r) => r.unwrap(),
        }
    }
    panic!("the watch never ran dry");
}

/// Waits as an async task does for a packet or frame of `device` that
/// `pick` takes: wakes when the device wakes it, and reads then.
fn awaited(
    device: &nethertun::Device,
    woken: &Woken,
    cx: &mut std::task::Context<'_>,
    what: &str,
    mut pick: impl FnMut(&[u8]) -> bool,
) {
    let mut buf = vec![0; 2000];
    let end = Instant::now() + WAIT;
    while Instant::now() < end {
        assert!(woken.within(WAIT), "no wake for the {what}");
        while Instant::now() < end {
            match device.poll_readable(cx) {
                std::task::Poll::Pending => break,
                std::task::Poll::Ready(r) => r.unwrap(),
            }
            match device.read(&mut buf) {
                Ok(n) if pick(&buf[..n]) => return,
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => panic!("reading the {what}: {e}"),
            }
        }
    }
    panic!("no {what} came");
}

pub(crate) fn an_async_task_waits_on_a_device_and_a_watch() {
    use std::task::{Context, Poll};
    if !may_change() {
        return;
    }
    // The watch wakes the task at a change, here a new interface. A task
    // that is woken looks again, and waits on where it sees no change: a
    // watch that reads the system's state again at intervals wakes it for
    // each look.
    let watch = route::Watch::new().unwrap();
    quiet(&watch);
    let (woken, waker) = waiting("watch", |cx| watch_drained(&watch, cx));
    let mut cx = Context::from_waker(&waker);
    let tun = Tun::create(&config("nt-s47").with_address(prefix(47, 5))).unwrap();
    let end = Instant::now() + WAIT;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        assert!(woken.within(left), "the watch did not wake the task");
        match watch.poll_changed(&mut cx) {
            Poll::Ready(Ok(())) => break,
            Poll::Ready(Err(e)) => panic!("the watch failed: {e}"),
            Poll::Pending => {}
        }
    }
    drop(watch);
    // The device wakes the task when the system sends it a packet.
    let device = tun.device();
    device.set_nonblocking(true).unwrap();
    let (woken, waker) = fresh();
    let mut cx = Context::from_waker(&waker);
    drained(device, &mut cx);
    let socket = UdpSocket::bind((ip(at(47, 5)), 4000)).unwrap();
    into_tunnel(&socket, tun.index());
    socket.send_to(b"awaited", (ip(at(47, 9)), 5000)).unwrap();
    awaited(device, &woken, &mut cx, "packet", |p| {
        p.len() >= 28 && p[0] >> 4 == 4 && p[16..20] == at(47, 9) && &p[28..] == b"awaited"
    });
    // A device that goes wakes the task that waits on it. A packet that
    // came while the task settled into its wait would wake it too, so the
    // task waits afresh until none has come just before the device goes:
    // the drop is then what must wake it. (The crate's own tests wake an
    // idle wait by a drop with no packet possible.)
    let end = Instant::now() + WAIT;
    let (woken, _waker) = loop {
        let (woken, waker) = waiting("device", |cx| drained(device, cx));
        if !device.readable(Duration::ZERO).unwrap() && !woken.seen() {
            break (woken, waker);
        }
        assert!(
            Instant::now() < end,
            "the device never stayed quiet long enough to go unread"
        );
    };
    drop(tun);
    assert!(
        woken.within(WAIT),
        "a device that went left its task asleep"
    );
    // An emulated TAP interface wakes the task for its emulator's answer,
    // which comes from no packet of the system's.
    let peer = [0x02, 0x56, 0x54, 0x00, 0x00, 0x09];
    let tap = Tap::create(
        &config("nt-s48")
            .with_tap_mode(TapMode::Emulated)
            .with_address(prefix(48, 5)),
    )
    .unwrap();
    let device = tap.device();
    device.set_nonblocking(true).unwrap();
    let (woken, waker) = fresh();
    let mut cx = Context::from_waker(&waker);
    drained(device, &mut cx);
    tap.write(&arp([0xff; 6], 1, peer, at(48, 9), at(48, 5)))
        .unwrap();
    awaited(device, &woken, &mut cx, "ARP reply", |f| {
        f.len() >= 42 && f[12..14] == [0x08, 0x06] && f[20..22] == [0, 2]
    });
}

/// Every scenario by its name, for a host that runs them itself.
pub(crate) const ALL: &[(&str, fn())] = &[
    ("capability_create_tun", capabilities::create_tun),
    (
        "capability_create_emulated_tap",
        capabilities::create_emulated_tap,
    ),
    ("capability_set_addresses", capabilities::set_addresses),
    ("capability_set_mtu", capabilities::set_mtu),
    ("capability_set_routes", capabilities::set_routes),
    (
        "capability_route_all_traffic",
        capabilities::route_all_traffic,
    ),
    ("capability_set_resolvers", capabilities::set_resolvers),
    (
        "capability_update_while_running",
        capabilities::update_while_running,
    ),
    ("capability_close_interface", capabilities::close_interface),
    ("capability_protect_socket", capabilities::protect_socket),
    ("capability_bind_socket", capabilities::bind_socket),
    ("capability_watch_changes", capabilities::watch_changes),
    (
        "capability_clean_up_after_crash",
        capabilities::clean_up_after_crash,
    ),
    ("capability_undo_run", capabilities::undo_run),
    ("capability_prefer_routes", capabilities::prefer_routes),
    ("capability_reserve_routes", capabilities::reserve_routes),
    ("capability_prefer_networks", capabilities::prefer_networks),
    ("capability_scope_routes", capabilities::scope_routes),
    (
        "capability_prefer_resolvers",
        capabilities::prefer_resolvers,
    ),
    ("capability_set_route_mtus", capabilities::set_route_mtus),
    ("capability_set_mac", capabilities::set_mac),
    (
        "capability_hand_over_device",
        capabilities::hand_over_device,
    ),
    (
        "capability_ignore_advertisements",
        capabilities::ignore_advertisements,
    ),
    (
        "capability_use_advertised_routes",
        capabilities::use_advertised_routes,
    ),
    ("capability_read_interfaces", capabilities::read_interfaces),
    ("capability_read_addresses", capabilities::read_addresses),
    ("capability_read_routes", capabilities::read_routes),
    ("capability_read_resolvers", capabilities::read_resolvers),
    ("capability_choose_name", capabilities::choose_name),
    (
        "capability_create_native_tap",
        capabilities::create_native_tap,
    ),
    (
        "capability_set_domain_resolvers",
        capabilities::set_domain_resolvers,
    ),
    (
        "capability_set_interface_forwarding",
        capabilities::set_interface_forwarding,
    ),
    (
        "capability_disable_local_names",
        capabilities::disable_local_names,
    ),
    ("capability_read_forwarding", capabilities::read_forwarding),
    (
        "capability_read_domain_resolvers",
        capabilities::read_domain_resolvers,
    ),
    ("capability_change_routes", capabilities::change_routes),
    (
        "capability_change_addresses",
        capabilities::change_addresses,
    ),
    (
        "capability_change_resolvers",
        capabilities::change_resolvers,
    ),
    (
        "capability_change_domain_resolvers",
        capabilities::change_domain_resolvers,
    ),
    (
        "capability_change_forwarding",
        capabilities::change_forwarding,
    ),
    (
        "capability_change_route_mtus",
        capabilities::change_route_mtus,
    ),
    (
        "capability_use_routing_rules",
        capabilities::use_routing_rules,
    ),
    (
        "routes_beside_the_default_route_leave_it_in_place",
        routes_beside_the_default_route_leave_it_in_place,
    ),
    (
        "a_tap_says_whether_it_answers_only_for_itself",
        a_tap_says_whether_it_answers_only_for_itself,
    ),
    (
        "undoing_a_tag_leaves_an_interface_given_another",
        undoing_a_tag_leaves_an_interface_given_another,
    ),
    (
        "a_tunnel_carries_a_load_both_ways",
        a_tunnel_carries_a_load_both_ways,
    ),
    (
        "an_engine_in_another_process_carries_the_tunnel",
        an_engine_in_another_process_carries_the_tunnel,
    ),
    (
        "a_default_route_takes_every_packet_until_it_goes",
        a_default_route_takes_every_packet_until_it_goes,
    ),
    (
        "an_async_task_waits_on_a_device_and_a_watch",
        an_async_task_waits_on_a_device_and_a_watch,
    ),
    (
        "two_programs_keep_one_order_to_a_destination",
        two_programs_keep_one_order_to_a_destination,
    ),
    (
        "the_readme_table_tells_what_is_supported",
        the_readme_table_tells_what_is_supported,
    ),
    (
        "a_description_is_checked_the_same_everywhere",
        a_description_is_checked_the_same_everywhere,
    ),
    (
        "packets_cross_a_tun_interface",
        packets_cross_a_tun_interface,
    ),
    (
        "a_tap_interface_carries_frames_in_every_mode",
        a_tap_interface_carries_frames_in_every_mode,
    ),
    (
        "a_running_interface_takes_a_new_description",
        a_running_interface_takes_a_new_description,
    ),
    (
        "a_taken_name_is_refused_where_names_are_chosen",
        a_taken_name_is_refused_where_names_are_chosen,
    ),
    (
        "an_app_holds_one_tunnel_at_a_time",
        an_app_holds_one_tunnel_at_a_time,
    ),
    (
        "routes_through_any_interface_are_the_programs",
        routes_through_any_interface_are_the_programs,
    ),
    (
        "a_route_is_replaced_by_another_through_any_interface",
        a_route_is_replaced_by_another_through_any_interface,
    ),
    (
        "what_a_killed_run_left_goes_with_the_next_run",
        what_a_killed_run_left_goes_with_the_next_run,
    ),
    (
        "resolvers_answer_where_the_system_holds_them",
        resolvers_answer_where_the_system_holds_them,
    ),
    (
        "resolvers_and_addresses_of_any_interface_are_the_programs",
        resolvers_and_addresses_of_any_interface_are_the_programs,
    ),
    (
        "a_device_is_handed_to_another_process",
        a_device_is_handed_to_another_process,
    ),
    (
        "an_emulated_tap_is_handed_to_another_process",
        an_emulated_tap_is_handed_to_another_process,
    ),
    (
        "the_systems_interfaces_are_read_the_same_everywhere",
        the_systems_interfaces_are_read_the_same_everywhere,
    ),
    (
        "a_socket_keeps_to_the_interface_it_is_bound_to",
        a_socket_keeps_to_the_interface_it_is_bound_to,
    ),
    (
        "routes_alone_are_taken_from_router_advertisements",
        routes_alone_are_taken_from_router_advertisements,
    ),
    (
        "a_routes_mtu_holds_everywhere",
        a_routes_mtu_holds_everywhere,
    ),
    ("the_watch_sees_every_change", the_watch_sees_every_change),
    (
        "a_preferred_route_wins_and_a_reserve_waits_everywhere",
        a_preferred_route_wins_and_a_reserve_waits_everywhere,
    ),
    (
        "an_interface_changed_from_outside_is_put_right_by_apply",
        an_interface_changed_from_outside_is_put_right_by_apply,
    ),
    (
        "advertised_routes_wait_behind_the_systems",
        advertised_routes_wait_behind_the_systems,
    ),
    (
        "a_tag_is_cleaned_up_without_an_interface",
        a_tag_is_cleaned_up_without_an_interface,
    ),
    (
        "a_network_waits_behind_another_interfaces",
        a_network_waits_behind_another_interfaces,
    ),
    (
        "each_network_is_reached_from_its_own_address",
        each_network_is_reached_from_its_own_address,
    ),
    (
        "a_route_without_a_preference_is_taken_over_the_systems",
        a_route_without_a_preference_is_taken_over_the_systems,
    ),
    (
        "routes_keep_their_order_through_an_interface_of_any_metric",
        routes_keep_their_order_through_an_interface_of_any_metric,
    ),
    (
        "a_scoped_route_serves_its_bound_sockets_alone",
        a_scoped_route_serves_its_bound_sockets_alone,
    ),
    (
        "resolvers_for_the_same_names_keep_one_order_everywhere",
        resolvers_for_the_same_names_keep_one_order_everywhere,
    ),
    (
        "a_reserve_is_taken_when_the_systems_route_goes",
        a_reserve_is_taken_when_the_systems_route_goes,
    ),
];
