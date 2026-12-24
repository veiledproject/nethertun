//! The suite in a packet tunnel, on macOS: every scenario runs with a
//! tunnel handed to the crate, as in a VPN app on an iPhone, through the
//! code that both systems share, where no app needs to be signed.
//!
//! The provider is a stand-in: an object made at run time with the method
//! of `NEPacketTunnelProvider` that the crate calls. It reads the settings
//! the crate built with the system's own classes, and carries them out on
//! a utun with `ifconfig`, `route` and `scutil`. It differs from the
//! system's in one respect the scenarios know of: this process's own
//! sockets do enter the tunnel, so they stand in for another app's.
//!
//! It makes an interface, so it needs root and runs only where
//! `NETHERTUN_ROOT` is set.

#![cfg(target_os = "macos")]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString, c_char, c_int, c_ulong, c_void};
use std::io::Write;
use std::net::{ToSocketAddrs, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

#[path = "suite/host.rs"]
mod host;

type Id = *mut c_void;
type Sel = *const c_void;

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_msgSend();
    fn objc_allocateClassPair(superclass: Id, name: *const c_char, extra: usize) -> Id;
    fn class_addMethod(class: Id, name: Sel, imp: *const c_void, types: *const c_char) -> u8;
    fn objc_registerClassPair(class: Id);
}

unsafe extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn connect(fd: c_int, address: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, len: *mut u32)
    -> c_int;
}

/// The start of a completion handler's block, as the block ABI lays it out.
#[repr(C)]
struct Block {
    isa: *const c_void,
    flags: c_int,
    reserved: c_int,
    invoke: unsafe extern "C" fn(*const Block, Id),
}

fn sel(name: &CStr) -> Sel {
    // SAFETY: registers a name ended with zero.
    unsafe { sel_registerName(name.as_ptr()) }
}

/// Sends `name`, a method of no arguments that returns an object, to `to`.
///
/// # Safety
///
/// `to` must be nil or a live object with such a method.
unsafe fn send0(to: Id, name: &CStr) -> Id {
    // SAFETY: typed as a method of no arguments that returns a pointer.
    let f: unsafe extern "C-unwind" fn(Id, Sel) -> Id =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    // SAFETY: as the caller says.
    unsafe { f(to, sel(name)) }
}

/// Sends `name`, a method of one object that returns one, to `to`.
///
/// # Safety
///
/// `to` must be nil or a live object with such a method, and `with` what
/// the method takes.
unsafe fn send1(to: Id, name: &CStr, with: *const c_void) -> Id {
    // SAFETY: typed as a method of one pointer that returns a pointer.
    let f: unsafe extern "C-unwind" fn(Id, Sel, *const c_void) -> Id =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    // SAFETY: as the caller says.
    unsafe { f(to, sel(name), with) }
}

/// Returns an `NSString` of `text`, which the pool of the caller frees.
fn string(text: &str) -> Id {
    let text = CString::new(text).unwrap();
    // SAFETY: looks a class of Foundation up by a name ended with zero.
    let class = unsafe { objc_getClass(c"NSString".as_ptr()) };
    // SAFETY: `+stringWithUTF8String:` copies a string ended with zero.
    unsafe { send1(class, c"stringWithUTF8String:", text.as_ptr().cast()) }
}

/// Returns the values at the key path `path` of `settings`, an array of
/// strings or numbers, as text; none where a part of the path is nil.
fn values(settings: Id, path: &str) -> Vec<String> {
    // SAFETY: `settings` is live, and every path asked for is of its
    // properties.
    let array = unsafe { send1(settings, c"valueForKeyPath:", string(path)) };
    // SAFETY: `array` is nil or an array.
    let joined = unsafe { send1(array, c"componentsJoinedByString:", string("\n")) };
    text(joined)
        .map(|t| t.split('\n').map(str::to_string).collect())
        .unwrap_or_default()
}

/// Returns the text of the `NSString` `s`, or `None` for nil.
fn text(s: Id) -> Option<String> {
    // SAFETY: `s` is nil or a string; `-UTF8String` returns a C string the
    // pool frees, or null.
    let c: *const c_char = unsafe { send0(s, c"UTF8String") }.cast();
    if c.is_null() {
        return None;
    }
    // SAFETY: a string ended with zero, alive until the pool pops.
    let c = unsafe { CStr::from_ptr(c) };
    Some(c.to_string_lossy().into_owned())
}

/// What the utun holds of the settings: each address and each route as the
/// arguments of `ifconfig` and `route`.
#[derive(Default)]
struct Held {
    addresses: BTreeSet<Vec<String>>,
    routes: BTreeSet<Vec<String>>,
    /// The gateway of the machine's own default route of each version that
    /// the tunnel's took the place of.
    displaced: BTreeMap<String, String>,
}

/// Returns the gateway of the machine's default route of the version
/// `version`, `-inet` or `-inet6`.
fn default_gateway(version: &str) -> Option<String> {
    let out = Command::new("/sbin/route")
        .args(["-n", "get", version, "default"])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.trim().strip_prefix("gateway: "))
        .map(str::to_string)
}

/// Returns whether `r` is a default route.
fn is_default(r: &[String]) -> bool {
    matches!(r[2].as_str(), "0.0.0.0" | "::") && matches!(r[4].as_str(), "0.0.0.0" | "0")
}

static HELD: Mutex<Option<Held>> = Mutex::new(None);
static NAME: OnceLock<String> = OnceLock::new();

/// The key of the tunnel's name servers in the system's store.
const DNS: &str = "State:/Network/Service/nethertun-tests-tunnel/DNS";

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_string()).collect()
}

/// Runs `program`, and says what it said where it fails.
fn runs(program: &str, args: &[String]) -> Result<(), String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "{program} {args:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ))
}

/// Returns the default route that the system keeps on every packet tunnel
/// for the sockets bound to it, for each version the tunnel has an address
/// of, whatever routes its settings name.
fn scoped_default(version: &str, name: &str) -> Vec<String> {
    args(&[
        version,
        "-ifscope",
        name,
        "-net",
        "default",
        "-interface",
        name,
    ])
}

/// Returns the addresses and routes `settings` gives the utun `name`.
fn described(settings: Id, name: &str) -> Held {
    let read = |path: &str| values(settings, path);
    let mut next = Held::default();
    for (address, mask) in read("IPv4Settings.addresses")
        .iter()
        .zip(&read("IPv4Settings.subnetMasks"))
    {
        next.addresses
            .insert(args(&["inet", address, address, "netmask", mask]));
        next.routes.insert(scoped_default("-inet", name));
    }
    for (address, len) in read("IPv6Settings.addresses")
        .iter()
        .zip(&read("IPv6Settings.networkPrefixLengths"))
    {
        next.addresses
            .insert(args(&["inet6", address, "prefixlen", len]));
        next.routes.insert(scoped_default("-inet6", name));
    }
    for (to, mask) in read("IPv4Settings.includedRoutes.destinationAddress")
        .iter()
        .zip(&read("IPv4Settings.includedRoutes.destinationSubnetMask"))
        .filter(|(to, _)| !to.is_empty())
    {
        next.routes.insert(args(&[
            "-inet",
            "-net",
            to,
            "-netmask",
            mask,
            "-interface",
            name,
        ]));
    }
    for (to, len) in read("IPv6Settings.includedRoutes.destinationAddress")
        .iter()
        .zip(&read(
            "IPv6Settings.includedRoutes.destinationNetworkPrefixLength",
        ))
        .filter(|(to, _)| !to.is_empty())
    {
        next.routes.insert(args(&[
            "-inet6",
            "-net",
            to,
            "-prefixlen",
            len,
            "-interface",
            name,
        ]));
    }
    next
}

/// Gives the utun what `settings` says in place of what it holds, or takes
/// all of it away where `settings` is nil. What stays is left alone, as
/// the system leaves it.
fn carry_out(settings: Id) -> Result<(), String> {
    let name = NAME.get().map(String::as_str).unwrap_or_default();
    let mut next = described(settings, name);
    let mut held = HELD.lock().map_err(|e| e.to_string())?;
    let before = held.take().unwrap_or_default();
    next.displaced.clone_from(&before.displaced);
    let route = |what: &str, r: &[String]| {
        let mut all = args(&["-n", what]);
        all.extend_from_slice(r);
        runs("/sbin/route", &all)
    };
    for r in before.routes.difference(&next.routes) {
        if is_default(r)
            && let Some(gateway) = next.displaced.remove(&r[0])
        {
            runs("/sbin/route", &args(&["-n", "delete", &r[0], "default"]))?;
            let own = args(&["-n", "add", &r[0], "default", &gateway]);
            runs("/sbin/route", &own)?;
            continue;
        }
        // One that went with its address is gone already.
        let _ = route("delete", r);
    }
    for a in before.addresses.difference(&next.addresses) {
        runs("/sbin/ifconfig", &args(&[name, &a[0], &a[1], "-alias"]))?;
    }
    // SAFETY: `MTU` is a property of the settings, a number or nil.
    let mtu = unsafe { send1(settings, c"valueForKeyPath:", string("MTU.stringValue")) };
    if let Some(mtu) = text(mtu) {
        runs("/sbin/ifconfig", &args(&[name, "mtu", &mtu, "up"]))?;
    }
    for a in next.addresses.difference(&before.addresses) {
        let mut all = args(&[name]);
        all.extend_from_slice(a);
        all.push("alias".to_string());
        runs("/sbin/ifconfig", &all)?;
    }
    for r in &next
        .routes
        .difference(&before.routes)
        .cloned()
        .collect::<Vec<_>>()
    {
        // The machine's own default route gives way to the tunnel's, and
        // comes back once that goes.
        if is_default(r)
            && let Some(gateway) = default_gateway(&r[0])
        {
            next.displaced.insert(r[0].clone(), gateway);
            runs("/sbin/route", &args(&["-n", "delete", &r[0], "default"]))?;
        }
        route("add", r)?;
    }
    *held = Some(next);
    resolvers(
        &values(settings, "DNSSettings.servers"),
        &values(settings, "DNSSettings.matchDomains"),
    )
}

/// Has the system ask `servers` for `domains`, or nothing where there is
/// no server.
fn resolvers(servers: &[String], domains: &[String]) -> Result<(), String> {
    let script = if servers.is_empty() {
        format!("open\nremove {DNS}\nquit\n")
    } else {
        let domains: Vec<String> = domains
            .iter()
            .map(|d| {
                if d.is_empty() {
                    "\"\"".to_string()
                } else {
                    d.clone()
                }
            })
            .collect();
        format!(
            "open\nd.init\nd.add ServerAddresses * {}\nd.add SupplementalMatchDomains * {}\nset {DNS}\nquit\n",
            servers.join(" "),
            domains.join(" ")
        )
    };
    let mut child = Command::new("/usr/sbin/scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    child
        .stdin
        .take()
        .ok_or("scutil has no input")?
        .write_all(script.as_bytes())
        .map_err(|e| e.to_string())?;
    child.wait().map_err(|e| e.to_string())?;
    Ok(())
}

/// `-[NEPacketTunnelProvider setTunnelNetworkSettings:completionHandler:]`.
unsafe extern "C" fn take(_this: Id, _sel: Sel, settings: Id, block: *const Block) {
    let error = match std::panic::catch_unwind(|| carry_out(settings)) {
        Ok(Ok(())) => std::ptr::null_mut(),
        failed => {
            let said = match failed {
                Ok(Err(e)) => e,
                _ => "the stand-in panicked".to_string(),
            };
            println!("the stand-in provider: {said}");
            // SAFETY: looks a class of Foundation up.
            let class = unsafe { objc_getClass(c"NSError".as_ptr()) };
            // SAFETY: typed as `+[NSError errorWithDomain:code:userInfo:]`.
            let f: unsafe extern "C-unwind" fn(Id, Sel, Id, isize, Id) -> Id =
                unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
            // SAFETY: a domain, a code and no user info.
            unsafe {
                f(
                    class,
                    sel(c"errorWithDomain:code:userInfo:"),
                    string(&said),
                    1,
                    std::ptr::null_mut(),
                )
            }
        }
    };
    // SAFETY: `block` is the live completion handler the crate passed.
    let invoke = unsafe { (*block).invoke };
    // SAFETY: calls the block with an error or nil, once.
    unsafe { invoke(block, error) };
}

/// Returns a new provider, which lives while the process does.
fn provider() -> Id {
    // SAFETY: looks a class up by a name ended with zero.
    let object = unsafe { objc_getClass(c"NSObject".as_ptr()) };
    // SAFETY: makes one class of `NSObject`'s, once in this process.
    let class = unsafe { objc_allocateClassPair(object, c"NethertunStandIn".as_ptr(), 0) };
    assert!(!class.is_null());
    // SAFETY: gives the class one method, of the signature named.
    let added = unsafe {
        class_addMethod(
            class,
            sel(c"setTunnelNetworkSettings:completionHandler:"),
            take as *const c_void,
            c"v@:@@?".as_ptr(),
        )
    };
    assert_ne!(added, 0);
    // SAFETY: registers the class made above, once.
    unsafe { objc_registerClassPair(class) };
    // SAFETY: `+new` of a class of `NSObject`'s.
    unsafe { send0(class, c"new") }
}

/// Makes a utun, and returns its control socket and its name.
fn utun() -> (OwnedFd, String) {
    #[repr(C)]
    struct Info {
        id: u32,
        name: [u8; 96],
    }
    #[repr(C)]
    struct Address {
        len: u8,
        family: u8,
        sysaddr: u16,
        id: u32,
        unit: u32,
        reserved: [u32; 5],
    }
    // SAFETY: opens a control socket of the system: `PF_SYSTEM`,
    // `SOCK_DGRAM` and `SYSPROTO_CONTROL`.
    let fd = unsafe { socket(32, 2, 2) };
    assert!(fd >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: a descriptor just made, held by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut info = Info {
        id: 0,
        name: [0; 96],
    };
    let control = b"com.apple.net.utun_control";
    info.name[..control.len()].copy_from_slice(control);
    // SAFETY: `CTLIOCGINFO` reads and writes one `Info`.
    let r = unsafe { ioctl(fd.as_raw_fd(), 0xc064_4e03, &raw mut info) };
    assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
    let address = Address {
        len: 32,
        family: 32,
        sysaddr: 2,
        id: info.id,
        unit: 0,
        reserved: [0; 5],
    };
    // SAFETY: a `sockaddr_ctl` of the 32 bytes named; unit 0 is any.
    let r = unsafe { connect(fd.as_raw_fd(), (&raw const address).cast(), 32) };
    assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
    let mut name = [0u8; 16];
    let mut len = 16;
    // SAFETY: `UTUN_OPT_IFNAME` writes at most `len` bytes to `name`.
    let r = unsafe { getsockopt(fd.as_raw_fd(), 2, 2, (&raw mut name).cast(), &raw mut len) };
    assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
    let name = CStr::from_bytes_until_nul(&name).unwrap();
    (fd, name.to_str().unwrap().to_string())
}

/// Sends or looks up what a scenario asks of another app.
fn ask(what: &str) {
    let words: Vec<&str> = what.splitn(4, ' ').collect();
    match words[..] {
        ["LOOKUP", name] => {
            let name = name.to_string();
            std::thread::spawn(move || {
                let _ = (name, 80).to_socket_addrs();
            });
        }
        ["SEND", address, port, payload] => {
            // `<address>@<interface>` is from a socket bound to it.
            let (address, bound) = match address.split_once('@') {
                Some((address, name)) => (address, Some(name)),
                None => (address, None),
            };
            let any = if address.contains(':') {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(any).unwrap();
            let _ = socket.set_ttl(1);
            if let Some(name) = bound {
                let all = nethertun::system::interfaces().unwrap();
                let to = all.iter().find(|i| i.name == name).unwrap();
                nethertun::system::bind(&socket, to.index).unwrap();
            }
            // Where no route leads there, the system says so, and the
            // scenario sees that nothing came.
            let _ = socket.send_to(payload.as_bytes(), (address, port.parse().unwrap()));
        }
        // In a thread of this process: the suite outside a tunnel runs an
        // engine in a process of its own.
        ["ENGINE", name] => {
            let name = name.to_string();
            std::thread::spawn(move || host::engine(&name));
        }
        _ => panic!("another app was asked for {what}"),
    }
}

static RECORDS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn log(_: bool, line: &str) {
    println!("{line}");
    RECORDS.lock().unwrap().push(line.to_string());
}

#[test]
#[ignore = "changes the machine"]
fn the_suite_passes_in_a_packet_tunnel() {
    if std::env::var_os("NETHERTUN_ROOT").is_none() {
        return;
    }
    let (_utun, name) = utun();
    NAME.set(name).unwrap();
    let provider = provider();
    host::run(log, Some("tunnel"), host::scenarios::ALL, Some(ask), || {
        // SAFETY: the provider made above lives while the process does,
        // and has the one method the crate calls.
        Ok(unsafe { nethertun::SystemTunnel::apple(provider) })
    });
    let _ = resolvers(&[], &[]);
    let records = RECORDS.lock().unwrap();
    let failed: Vec<&String> = records
        .iter()
        .filter(|r| r.starts_with("tunnel FAIL") || r.starts_with("tunnel ABORT"))
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
    assert!(
        records.last().is_some_and(|r| r.starts_with("tunnel DONE")),
        "the suite did not end"
    );
    a_route_added_beside_the_settings_goes_with_the_interface(provider);
}

/// The provider's utun stays when the interface closes, and would keep a route
/// the program added through it itself.
fn a_route_added_beside_the_settings_goes_with_the_interface(provider: Id) {
    use nethertun::{Config, Route, Setup, SystemTunnel, Tun, route};
    // SAFETY: the provider lives while the process does.
    let system = unsafe { SystemTunnel::apple(provider) };
    nethertun::setup(&Setup::new().with_system_tunnel(system)).unwrap();
    let config = Config::new("tun0").with_address("10.169.0.2/24".parse().unwrap());
    let tun = Tun::create(&config).unwrap();
    let index = tun.index();
    let plain = Route::new("10.169.5.0/24".parse().unwrap());
    let scoped = Route::new("10.169.6.0/24".parse().unwrap()).with_scope();
    let held = |r: &Route| {
        route::list()
            .unwrap()
            .iter()
            .any(|l| l.index == index && l.route.destination() == r.destination())
    };
    for r in [&plain, &scoped] {
        route::add(index, r, None).unwrap();
        assert!(held(r), "{r} was not added");
    }
    tun.close().unwrap();
    for r in [&plain, &scoped] {
        assert!(!held(r), "{r} stayed");
    }
    nethertun::setup(&Setup::new().without_system_tunnel()).unwrap();
}
