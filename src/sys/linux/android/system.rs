//! Android: the system's interfaces, addresses and routes, as Java's own
//! classes show them to an app, and binding a socket to one of the
//! system's networks. An app may read no routing table of the kernel's,
//! so the crate reads them through JNI: the interfaces from
//! `java.net.NetworkInterface`, and the routes of each network from
//! `ConnectivityManager`, which needs the permission
//! `ACCESS_NETWORK_STATE`. It reaches them through the app's context, which
//! [`remember`] takes from the `VpnService` the app hands over first.
//!
//! The calls safe Rust cannot make are here, as in the module above:
//! the JNI functions, each found by its documented index and typed to its
//! own signature; and `android_setsocknetwork`.

use std::ffi::c_int;
use std::io;
use std::net::IpAddr;
use std::sync::OnceLock;

use super::{Attached, JMethod, JObject, Value, denied};
use crate::config::{Prefix, Route};
use crate::route::{DefaultRoute, SystemRoute};
use crate::system::{InterfaceKind, SystemAddress, SystemInterface};

#[link(name = "android")]
unsafe extern "C" {
    /// `<android/multinetwork.h>`: binds a socket to a network, by the
    /// handle `Network.getNetworkHandle()` gives.
    fn android_setsocknetwork(network: u64, fd: c_int) -> c_int;
}

const NEW_GLOBAL_REF: usize = 21;
const DELETE_GLOBAL_REF: usize = 22;
const CALL_SHORT_METHOD_A: usize = 48;
const CALL_LONG_METHOD_A: usize = 54;
const GET_STATIC_METHOD_ID: usize = 113;
const CALL_STATIC_OBJECT_METHOD_A: usize = 116;
const GET_ARRAY_LENGTH: usize = 171;
const GET_OBJECT_ARRAY_ELEMENT: usize = 173;
const GET_BYTE_ARRAY_REGION: usize = 200;
/// `RouteInfo.RTN_UNICAST`: a route that leads somewhere.
const RTN_UNICAST: i32 = 1;
const EPERM: i32 = 1;
const ENOPROTOOPT: i32 = 92;
/// `NetworkCapabilities.TRANSPORT_VPN` and `NET_CAPABILITY_VALIDATED`.
const TRANSPORT_VPN: i32 = 4;
const VALIDATED: i32 = 16;
/// `NET_CAPABILITY_INTERNET`, and `NET_CAPABILITY_NOT_RESTRICTED`, which a
/// network lacks that Android keeps from apps.
const INTERNET: i32 = 12;
const NOT_RESTRICTED: i32 = 13;
/// `NetworkCapabilities.TRANSPORT_CELLULAR` and `NET_CAPABILITY_FOREGROUND`,
/// which Android before 9 gives no network.
const TRANSPORT_CELLULAR: i32 = 0;
const FOREGROUND: i32 = 19;
/// The most networks, interfaces, and entries of one list, read.
const MAX_NETWORKS: usize = 64;
const MAX_ITEMS: usize = 1024;

/// The process's VM, and a global reference to the app's context.
static APP: OnceLock<(usize, usize)> = OnceLock::new();

/// Takes the app's context from `service`, the app's `VpnService`, the
/// first time an app hands one over: the crate reaches the system's
/// services through it while the process lives.
///
/// # Errors
///
/// Fails where the thread cannot be attached to the VM, or the service
/// gives no context; nothing is kept then, and a later call tries again.
pub(crate) fn remember(vm: usize, service: usize) -> io::Result<()> {
    if APP.get().is_some() {
        return Ok(());
    }
    let env = Attached::new(vm)?;
    let class = env.find(c"android/content/Context")?;
    let m = env.method(
        class,
        "getApplicationContext",
        "()Landroid/content/Context;",
    );
    env.drop_local(class);
    let local = env.call(service as JObject, m?, &[])?;
    if local.is_null() {
        return Err(io::Error::other("the app's VpnService gave no context"));
    }
    // SAFETY: the pointer is `NewGlobalRef`, of this signature.
    let global: unsafe extern "C" fn(super::Env, JObject) -> JObject =
        unsafe { std::mem::transmute(env.function(NEW_GLOBAL_REF)) };
    // SAFETY: `local` is a live local reference; the global one is kept
    // while the process lives, and never deleted.
    let g = unsafe { global(env.env, local) };
    env.drop_local(local);
    env.thrown("taking a global reference to the app's context")?;
    if g.is_null() {
        return Err(io::Error::other(
            "the Java VM made no global reference to the app's context",
        ));
    }
    if APP.set((vm, g as usize)).is_err() {
        // Another thread kept a context first: this reference goes.
        // SAFETY: the pointer is `DeleteGlobalRef`, of this signature.
        let delete: unsafe extern "C" fn(super::Env, JObject) =
            unsafe { std::mem::transmute(env.function(DELETE_GLOBAL_REF)) };
        // SAFETY: `g` is the global reference made above, kept nowhere,
        // deleted once.
        unsafe { delete(env.env, g) };
    }
    Ok(())
}

/// Returns a global reference of the crate's own to `service`, a
/// reference to the app's `VpnService` valid on this thread, which
/// [`release_service`] deletes.
pub(crate) fn hold_service(vm: usize, service: usize) -> io::Result<usize> {
    let env = Attached::new(vm)?;
    // SAFETY: the pointer is `NewGlobalRef`, of this signature.
    let global: unsafe extern "C" fn(super::Env, JObject) -> JObject =
        unsafe { std::mem::transmute(env.function(NEW_GLOBAL_REF)) };
    // SAFETY: `service` is a live reference on this thread, as
    // `SystemTunnel::android` requires; the global one is the caller's.
    let g = unsafe { global(env.env, service as JObject) };
    env.thrown("taking a global reference")?;
    if g.is_null() {
        return Err(io::Error::other(
            "the Java VM made no global reference to the VpnService",
        ));
    }
    Ok(g as usize)
}

/// Deletes `service`, a global reference [`hold_service`] made, on
/// whichever thread lets go of it last.
pub(crate) fn release_service(vm: usize, service: usize) {
    let Ok(env) = Attached::new(vm) else {
        return;
    };
    // SAFETY: the pointer is `DeleteGlobalRef`, of this signature.
    let delete: unsafe extern "C" fn(super::Env, JObject) =
        unsafe { std::mem::transmute(env.function(DELETE_GLOBAL_REF)) };
    // SAFETY: `service` is a global reference `hold_service` made, deleted
    // once, here, when its last holder goes.
    unsafe { delete(env.env, service as JObject) };
}

/// Returns this thread's environment and the app's context.
pub(super) fn app() -> io::Result<(Attached, JObject)> {
    let &(vm, context) = APP.get().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "on android, the crate reaches the system through the app's VpnService: give it to nethertun::setup first",
        )
    })?;
    Ok((Attached::new(vm)?, context as JObject))
}

impl Attached {
    pub(super) fn call_long(&self, object: JObject, method: JMethod) -> io::Result<i64> {
        Attached::present(object, method)?;
        // SAFETY: the pointer is `CallLongMethodA`, of this signature.
        let call: unsafe extern "C" fn(super::Env, JObject, JMethod, *const Value) -> i64 =
            unsafe { std::mem::transmute(self.function(CALL_LONG_METHOD_A)) };
        // SAFETY: `method` is a method of `object`'s class that takes no
        // arguments and returns a long.
        let r = unsafe { call(self.env, object, method, std::ptr::null()) };
        self.thrown("calling a method")?;
        Ok(r)
    }

    fn call_short(&self, object: JObject, method: JMethod) -> io::Result<i16> {
        Attached::present(object, method)?;
        // SAFETY: the pointer is `CallShortMethodA`, of this signature.
        let call: unsafe extern "C" fn(super::Env, JObject, JMethod, *const Value) -> i16 =
            unsafe { std::mem::transmute(self.function(CALL_SHORT_METHOD_A)) };
        // SAFETY: `method` is a method of `object`'s class that takes no
        // arguments and returns a short.
        let r = unsafe { call(self.env, object, method, std::ptr::null()) };
        self.thrown("calling a method")?;
        Ok(r)
    }

    /// Calls the static method `name` of `class`, which takes no arguments
    /// and returns an object.
    fn call_static(&self, class: JObject, name: &str, signature: &str) -> io::Result<JObject> {
        if class.is_null() {
            return Err(io::Error::other("no class to call a static method of"));
        }
        let n = std::ffi::CString::new(name).map_err(|_| io::Error::other("a method's name"))?;
        let s = std::ffi::CString::new(signature)
            .map_err(|_| io::Error::other("a method's signature"))?;
        // SAFETY: the pointer is `GetStaticMethodID`, of this signature.
        let get: unsafe extern "C" fn(
            super::Env,
            JObject,
            *const std::ffi::c_char,
            *const std::ffi::c_char,
        ) -> JMethod = unsafe { std::mem::transmute(self.function(GET_STATIC_METHOD_ID)) };
        // SAFETY: `class` is a live class, and both strings end with zero.
        let m = unsafe { get(self.env, class, n.as_ptr(), s.as_ptr()) };
        self.thrown("finding a static method")?;
        Attached::present(class, m)?;
        // SAFETY: the pointer is `CallStaticObjectMethodA`, of this
        // signature.
        let call: unsafe extern "C" fn(super::Env, JObject, JMethod, *const Value) -> JObject =
            unsafe { std::mem::transmute(self.function(CALL_STATIC_OBJECT_METHOD_A)) };
        // SAFETY: `m` is a static method of `class` that takes no arguments
        // and returns an object.
        let r = unsafe { call(self.env, class, m, std::ptr::null()) };
        self.thrown("calling a static method")?;
        Ok(r)
    }

    /// Returns the length of the array `array`, bounded to `max`.
    fn length(&self, array: JObject, max: usize) -> io::Result<usize> {
        if array.is_null() {
            return Ok(0);
        }
        // SAFETY: the pointer is `GetArrayLength`, of this signature.
        let len: unsafe extern "C" fn(super::Env, JObject) -> i32 =
            unsafe { std::mem::transmute(self.function(GET_ARRAY_LENGTH)) };
        // SAFETY: `array` is a live array.
        let n = unsafe { len(self.env, array) };
        self.thrown("reading an array's length")?;
        usize::try_from(n)
            .ok()
            .filter(|n| *n <= max)
            .ok_or_else(|| io::Error::other("an array of java is longer than the crate reads"))
    }

    /// Returns element `i` of the object array `array`, a local reference.
    fn element(&self, array: JObject, i: usize) -> io::Result<JObject> {
        // SAFETY: the pointer is `GetObjectArrayElement`, of this
        // signature.
        let get: unsafe extern "C" fn(super::Env, JObject, i32) -> JObject =
            unsafe { std::mem::transmute(self.function(GET_OBJECT_ARRAY_ELEMENT)) };
        let i = i32::try_from(i).map_err(|_| io::Error::other("an index too large"))?;
        // SAFETY: `array` is a live object array, and `i` is below its
        // length, which the caller read.
        let e = unsafe { get(self.env, array, i) };
        self.thrown("reading an array")?;
        Ok(e)
    }

    /// Returns the bytes of the byte array `array`, at most `max`.
    fn bytes(&self, array: JObject, max: usize) -> io::Result<Vec<u8>> {
        let n = self.length(array, max)?;
        let mut out = vec![0u8; n];
        if n == 0 {
            return Ok(out);
        }
        // SAFETY: the pointer is `GetByteArrayRegion`, of this signature.
        let get: unsafe extern "C" fn(super::Env, JObject, i32, i32, *mut u8) =
            unsafe { std::mem::transmute(self.function(GET_BYTE_ARRAY_REGION)) };
        let len = i32::try_from(n).map_err(|_| io::Error::other("an array too long"))?;
        // SAFETY: copies `n` bytes, no more than the array holds, into
        // `out`, which has that many.
        unsafe { get(self.env, array, 0, len, out.as_mut_ptr()) };
        self.thrown("reading a byte array")?;
        Ok(out)
    }

    /// Returns the methods `wanted` of the class named `class`.
    fn methods(&self, class: &std::ffi::CStr, wanted: &[(&str, &str)]) -> io::Result<Vec<JMethod>> {
        let c = self.find(class)?;
        let found = wanted.iter().map(|(n, s)| self.method(c, n, s)).collect();
        self.drop_local(c);
        found
    }

    /// Returns the text of what the method `m` of `object` returns, a
    /// string; no text where Java gave no object.
    fn text_from(&self, object: JObject, m: JMethod) -> io::Result<String> {
        if object.is_null() {
            return Ok(String::new());
        }
        let s = self.call(object, m, &[])?;
        let t = self.text(s);
        self.drop_local(s);
        t
    }

    /// Calls `each` with every element of `list`, a `java.util.List`, at
    /// most [`MAX_ITEMS`] of them, and returns whether that was all.
    fn each(
        &self,
        list: JObject,
        mut each: impl FnMut(JObject) -> io::Result<()>,
    ) -> io::Result<bool> {
        if list.is_null() {
            return Ok(true);
        }
        let m = self.methods(
            c"java/util/List",
            &[("size", "()I"), ("get", "(I)Ljava/lang/Object;")],
        )?;
        let n = usize::try_from(self.call_int(list, m[0], &[])?).unwrap_or(0);
        for i in 0..n.min(MAX_ITEMS) {
            let item = self.call(
                list,
                m[1],
                &[Value {
                    int: i32::try_from(i).unwrap_or(0),
                }],
            )?;
            // A list may hold null.
            if item.is_null() {
                continue;
            }
            let r = each(item);
            self.drop_local(item);
            r?;
        }
        Ok(n <= MAX_ITEMS)
    }
}

/// Reads `address/len`, or an address alone, as Java shows it, without a
/// zone such as `%wlan0`.
fn prefix_of(text: &str, len: Option<u8>) -> Option<Prefix> {
    let text = text.trim_start_matches('/');
    let (address, shown_len) = match text.split_once('/') {
        Some((a, l)) => (a, l.parse().ok()),
        None => (text, None),
    };
    let address = address.split('%').next()?;
    let address: IpAddr = address.parse().ok()?;
    let full = if address.is_ipv4() { 32 } else { 128 };
    Prefix::new(address, len.or(shown_len).unwrap_or(full)).ok()
}

/// An interface as `java.net.NetworkInterface` shows it.
struct Shown {
    interface: SystemInterface,
    addresses: Vec<Prefix>,
}

/// Returns the system's interfaces and their addresses.
fn shown(env: &Attached) -> io::Result<Vec<Shown>> {
    let class = env.find(c"java/net/NetworkInterface")?;
    let all = env.call_static(class, "getNetworkInterfaces", "()Ljava/util/Enumeration;");
    env.drop_local(class);
    let all = all?;
    if all.is_null() {
        return Ok(Vec::new());
    }
    let result = (|| {
        let e = env.methods(
            c"java/util/Enumeration",
            &[
                ("hasMoreElements", "()Z"),
                ("nextElement", "()Ljava/lang/Object;"),
            ],
        )?;
        let n = env.methods(
            c"java/net/NetworkInterface",
            &[
                ("getName", "()Ljava/lang/String;"),
                ("getIndex", "()I"),
                ("getMTU", "()I"),
                ("isUp", "()Z"),
                ("isLoopback", "()Z"),
                ("isPointToPoint", "()Z"),
                ("getHardwareAddress", "()[B"),
                ("getInterfaceAddresses", "()Ljava/util/List;"),
            ],
        )?;
        let a = env.methods(
            c"java/net/InterfaceAddress",
            &[
                ("getAddress", "()Ljava/net/InetAddress;"),
                ("getNetworkPrefixLength", "()S"),
            ],
        )?;
        let host = env.methods(
            c"java/net/InetAddress",
            &[("getHostAddress", "()Ljava/lang/String;")],
        )?[0];
        let mut out = Vec::new();
        // Each step counts, those whose interface is left out included, so
        // that an enumeration that keeps giving such ones ends.
        let mut steps = 0;
        while steps < MAX_ITEMS && env.call_bool(all, e[0], &[])? {
            steps += 1;
            let i = env.call(all, e[1], &[])?;
            // An interface that goes while it is read is left out.
            let one = interface(env, i, &n, &a, host);
            env.drop_local(i);
            if let Ok(s) = one {
                out.push(s);
            }
        }
        Ok(out)
    })();
    env.drop_local(all);
    result
}

/// Reads the interface `i`, a `java.net.NetworkInterface`, by its methods
/// `n` and those `a` of its addresses, and `host`, which shows an address.
fn interface(
    env: &Attached,
    i: JObject,
    n: &[JMethod],
    a: &[JMethod],
    host: JMethod,
) -> io::Result<Shown> {
    let name = env.text_from(i, n[0])?;
    let index = u32::try_from(env.call_int(i, n[1], &[])?).unwrap_or(0);
    let mtu = u32::try_from(env.call_int(i, n[2], &[])?).unwrap_or(0);
    let up = env.call_bool(i, n[3], &[])?;
    let loopback = env.call_bool(i, n[4], &[])?;
    let p2p = env.call_bool(i, n[5], &[])?;
    let mac_array = env.call(i, n[6], &[])?;
    let mac = env.bytes(mac_array, 6);
    env.drop_local(mac_array);
    let mac = <[u8; 6]>::try_from(mac?.as_slice())
        .ok()
        .filter(|m| m.iter().any(|b| *b != 0));
    let kind = if loopback {
        InterfaceKind::Loopback
    } else if p2p {
        InterfaceKind::PointToPoint
    } else if mac.is_some()
        || ["wlan", "eth", "swlan", "ap", "p2p"]
            .iter()
            .any(|p| name.starts_with(p))
    {
        // Android hides an interface's MAC from apps.
        InterfaceKind::Ethernet
    } else {
        InterfaceKind::Other
    };
    let list = env.call(i, n[7], &[])?;
    let mut addresses = Vec::new();
    let read = env.each(list, |ia| {
        let address = env.call(ia, a[0], &[])?;
        let text = if address.is_null() {
            Ok(String::new())
        } else {
            env.text_from(address, host)
        };
        env.drop_local(address);
        let len = u8::try_from(env.call_short(ia, a[1])?).ok();
        if let Some(p) = prefix_of(&text?, len) {
            addresses.push(p);
        }
        Ok(())
    });
    env.drop_local(list);
    read?;
    Ok(Shown {
        interface: SystemInterface {
            name,
            index,
            mtu,
            up,
            kind,
            mac,
        },
        addresses,
    })
}

/// A network of the system's, as `ConnectivityManager` shows it.
struct Network {
    handle: i64,
    name: String,
    vpn: bool,
    /// Whether Android keeps it from apps without a right of the system's,
    /// as the network of a carrier's calls.
    restricted: bool,
    /// Where Android puts it among the networks: the lowest comes first.
    rank: u32,
    routes: Routes,
    /// The name servers the system asks for the network, in order.
    servers: Option<Vec<IpAddr>>,
}

/// The routes of a network: each one's destination and gateway.
type Routes = Vec<(Prefix, Option<IpAddr>)>;

/// What a network's `LinkProperties` show: its interface's name, its
/// routes and its name servers.
struct Link {
    name: String,
    routes: Routes,
    servers: Option<Vec<IpAddr>>,
}

/// Reads the name, the routes and the name servers of `props`, a network's
/// `LinkProperties`, by its methods `link`, those `route` of each route,
/// and `shown` and `host`, which show a prefix and an address.
fn link_of(
    env: &Attached,
    props: JObject,
    link: &[JMethod],
    route: &[JMethod],
    shown: JMethod,
    host: JMethod,
) -> io::Result<Link> {
    let name = env.text_from(props, link[0])?;
    let list = env.call(props, link[1], &[])?;
    let mut routes = Vec::new();
    let walked = env.each(list, |ri| {
        // A route that throws or rejects a packet, such as the unreachable
        // default a VPN blocks a version with, leads nowhere.
        if let Some(&kind) = route.get(3)
            && env.call_int(ri, kind, &[])? != RTN_UNICAST
        {
            return Ok(());
        }
        let dst = env.call(ri, route[0], &[])?;
        let dst_text = env.text_from(dst, shown);
        env.drop_local(dst);
        let gateway = if env.call_bool(ri, route[2], &[])? {
            let gw = env.call(ri, route[1], &[])?;
            let text = env.text_from(gw, host);
            env.drop_local(gw);
            prefix_of(&text?, None).map(|p| p.address())
        } else {
            None
        };
        if let Some(p) = prefix_of(&dst_text?, None) {
            routes.push((p, gateway));
        }
        Ok(())
    });
    env.drop_local(list);
    walked?;
    let list = env.call(props, link[2], &[])?;
    let mut servers = Some(Vec::new());
    let walked = env.each(list, |a| {
        // One that cannot be read leaves the others without meaning.
        match (prefix_of(&env.text_from(a, host)?, None), &mut servers) {
            (Some(p), Some(s)) => s.push(p.address()),
            _ => servers = None,
        }
        Ok(())
    });
    env.drop_local(list);
    let servers = servers.filter(|_| walked.as_ref().is_ok_and(|all| *all));
    walked?;
    Ok(Link {
        name,
        routes,
        servers,
    })
}

/// Returns the system's networks.
fn networks(env: &Attached, context: JObject) -> io::Result<Vec<Network>> {
    let manager = env.connectivity(context)?;
    let result = (|| {
        let cm = env.methods(
            c"android/net/ConnectivityManager",
            &[
                ("getAllNetworks", "()[Landroid/net/Network;"),
                (
                    "getNetworkCapabilities",
                    "(Landroid/net/Network;)Landroid/net/NetworkCapabilities;",
                ),
                (
                    "getLinkProperties",
                    "(Landroid/net/Network;)Landroid/net/LinkProperties;",
                ),
            ],
        )?;
        let caps = env.methods(
            c"android/net/NetworkCapabilities",
            &[("hasTransport", "(I)Z"), ("hasCapability", "(I)Z")],
        )?;
        let link = env.methods(
            c"android/net/LinkProperties",
            &[
                ("getInterfaceName", "()Ljava/lang/String;"),
                ("getRoutes", "()Ljava/util/List;"),
                ("getDnsServers", "()Ljava/util/List;"),
            ],
        )?;
        let mut route = env.methods(
            c"android/net/RouteInfo",
            &[
                ("getDestination", "()Landroid/net/IpPrefix;"),
                ("getGateway", "()Ljava/net/InetAddress;"),
                ("hasGateway", "()Z"),
            ],
        )?;
        // A route's type, which Android shows apps from version 10: a
        // release before it shows them unicast routes alone.
        if let Ok(kind) = env.methods(c"android/net/RouteInfo", &[("getType", "()I")]) {
            route.extend(kind);
        }
        let handle = env.methods(c"android/net/Network", &[("getNetworkHandle", "()J")])?[0];
        let shown = env.methods(c"java/lang/Object", &[("toString", "()Ljava/lang/String;")])?[0];
        let host = env.methods(
            c"java/net/InetAddress",
            &[("getHostAddress", "()Ljava/lang/String;")],
        )?[0];
        let all = env.call(manager, cm[0], &[]).map_err(|e| denied(&e))?;
        let mut out = Vec::new();
        let count = env.length(all, MAX_NETWORKS)?;
        for i in 0..count {
            let net = env.element(all, i)?;
            if net.is_null() {
                continue;
            }
            let one = (|| -> io::Result<Option<Network>> {
                let held = env
                    .call(manager, cm[1], &[Value { object: net }])
                    .map_err(|e| denied(&e))?;
                let (vpn, restricted, rank) = if held.is_null() {
                    (false, false, rank(false, false, false))
                } else {
                    let read = place_of(env, held, &caps);
                    env.drop_local(held);
                    read?
                };
                let props = env
                    .call(manager, cm[2], &[Value { object: net }])
                    .map_err(|e| denied(&e))?;
                if props.is_null() {
                    return Ok(None);
                }
                let read = link_of(env, props, &link, &route, shown, host);
                env.drop_local(props);
                let Link {
                    name,
                    routes,
                    servers,
                } = read?;
                Ok(Some(Network {
                    handle: env.call_long(net, handle)?,
                    name,
                    vpn,
                    restricted,
                    rank,
                    routes,
                    servers,
                }))
            })();
            env.drop_local(net);
            if let Some(found) = one? {
                out.push(found);
            }
        }
        env.drop_local(all);
        Ok(out)
    })();
    env.drop_local(manager);
    result
}

pub(crate) fn system_interfaces() -> io::Result<Vec<SystemInterface>> {
    let (env, _) = app()?;
    env.framed(|| Ok(shown(&env)?.into_iter().map(|s| s.interface).collect()))
}

pub(crate) fn system_addresses() -> io::Result<Vec<SystemAddress>> {
    let (env, _) = app()?;
    env.framed(|| {
        Ok(shown(&env)?
            .into_iter()
            .flat_map(|s| {
                s.addresses.into_iter().map(move |address| SystemAddress {
                    interface: s.interface.name.clone(),
                    index: s.interface.index,
                    address,
                })
            })
            .collect())
    })
}

/// Returns the index of each interface by its name.
fn indexes(env: &Attached) -> io::Result<Vec<(String, u32)>> {
    Ok(shown(env)?
        .into_iter()
        .map(|s| (s.interface.name, s.interface.index))
        .collect())
}

pub(crate) fn system_routes() -> io::Result<Vec<SystemRoute>> {
    let (env, context) = app()?;
    env.framed(|| system_routes_in(&env, context))
}

/// Reads what [`system_routes`] returns, in the caller's frame.
fn system_routes_in(env: &Attached, context: JObject) -> io::Result<Vec<SystemRoute>> {
    let indexes = indexes(env)?;
    let mut out = Vec::new();
    // Each route once, found in a set: the system may show a thousand
    // routes for each of its networks.
    let mut seen = std::collections::HashSet::new();
    for n in networks(env, context)? {
        let Some(&(_, index)) = indexes.iter().find(|(name, _)| *name == n.name) else {
            continue;
        };
        for (dst, gateway) in n.routes {
            let route = Route::held(dst, gateway, None, None, false);
            if seen.insert((index, dst, gateway)) {
                out.push(SystemRoute {
                    interface: n.name.clone(),
                    index,
                    route,
                    metric: None,
                });
            }
        }
    }
    Ok(out)
}

/// Returns whether the network whose `NetworkCapabilities` are `held` is a
/// VPN's, whether it is restricted, and its rank. `caps` are the methods `hasTransport` and
/// `hasCapability`.
fn place_of(env: &Attached, held: JObject, caps: &[JMethod]) -> io::Result<(bool, bool, u32)> {
    let has = |method: usize, what: i32| env.call_bool(held, caps[method], &[Value { int: what }]);
    if has(0, TRANSPORT_VPN)? {
        return Ok((true, false, 0));
    }
    // One that does not reach the internet comes after every one that does.
    let apart = if has(1, INTERNET)? { 0 } else { NO_INTERNET };
    let rank = apart
        + rank(
            has(1, VALIDATED)?,
            has(1, FOREGROUND)?,
            has(0, TRANSPORT_CELLULAR)?,
        );
    Ok((false, !has(1, NOT_RESTRICTED)?, rank))
}

/// What a network that does not reach the internet ranks behind the others,
/// more than any two of them are apart.
const NO_INTERNET: u32 = 200;

/// Ranks a network that is no VPN's. Android prefers one it `validated`,
/// and Wi-Fi or a cable to the mobile network, `cellular`, which stays up
/// beside them: first in the `foreground` and then for the system alone,
/// where it refuses an app's socket.
fn rank(validated: bool, foreground: bool, cellular: bool) -> u32 {
    100 + u32::from(!validated) * 100 + u32::from(!foreground) * 50 + u32::from(cellular) * 10
}

/// Returns the system's default routes. Android shows no metric: a VPN's
/// is 0, since the system takes it for an app's traffic, and the others'
/// follow the order in which it prefers them. A network Android keeps from
/// apps is left out: no app's traffic goes there, and no socket of the
/// app's can.
pub(crate) fn default_routes() -> io::Result<Vec<DefaultRoute>> {
    let (env, context) = app()?;
    env.framed(|| default_routes_in(&env, context))
}

/// Reads what [`default_routes`] returns, in the caller's frame.
fn default_routes_in(env: &Attached, context: JObject) -> io::Result<Vec<DefaultRoute>> {
    let indexes = indexes(env)?;
    let mut out = Vec::new();
    for n in networks(env, context)? {
        if n.restricted {
            continue;
        }
        let Some(&(_, index)) = indexes.iter().find(|(name, _)| *name == n.name) else {
            continue;
        };
        for (dst, gateway) in &n.routes {
            if dst.is_default() {
                out.push(DefaultRoute {
                    interface: n.name.clone(),
                    index,
                    gateway: *gateway,
                    metric: n.rank,
                    ipv6: dst.address().is_ipv6(),
                });
            }
        }
    }
    Ok(out)
}

/// Returns the name servers the system asks for each network, by its
/// interface: Android asks a network's servers for every name.
pub(crate) fn system_resolvers() -> io::Result<Vec<crate::resolver::SystemResolvers>> {
    let (env, context) = app()?;
    env.framed(|| system_resolvers_in(&env, context))
}

/// Reads what [`system_resolvers`] returns, in the caller's frame.
fn system_resolvers_in(
    env: &Attached,
    context: JObject,
) -> io::Result<Vec<crate::resolver::SystemResolvers>> {
    let indexes = indexes(env)?;
    let mut out = Vec::new();
    for n in networks(env, context)? {
        let servers = n.servers.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the servers of {} cannot all be read", n.name),
            )
        })?;
        if servers.is_empty() {
            continue;
        }
        let index = indexes
            .iter()
            .find(|(name, _)| *name == n.name)
            .map_or(0, |(_, i)| *i);
        out.push(crate::resolver::SystemResolvers {
            index,
            interface: n.name,
            own: crate::order::gave(Some(index), &servers, &[]),
            servers,
            domains: Vec::new(),
        });
    }
    Ok(out)
}

/// Binds the socket `fd` to the system's network on interface `index`.
pub(crate) fn bind(fd: i64, index: u32) -> io::Result<()> {
    let fd = c_int::try_from(fd).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // An app may bind a socket to an interface once, and not change it.
    let held = crate::sys::bind::index_held(fd);
    if held != 0 && held != index {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the socket is bound to interface {held} already"),
        ));
    }
    let (env, context) = app()?;
    let (network, vpn) = env.framed(|| network_on(&env, context, index))?;
    let handle = u64::from_ne_bytes(network.to_ne_bytes());
    // SAFETY: `android_setsocknetwork` takes a network's handle and a
    // socket's descriptor, and touches no memory of ours.
    if unsafe { android_setsocknetwork(handle, fd) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Android lets a socket kept to a VPN's network fall through to the
    // network beneath where the tunnel has no route to its destination.
    // Bound to the tunnel's interface as well, it leaves by no other. The
    // system tells which network is a VPN's, since the app's other processes
    // hold no record of the tunnel.
    if held == 0 && vpn {
        match crate::sys::bind::to_index(fd, index) {
            // A kernel before 5.1 has no such option, and one before 5.7
            // refuses it to an app. Later ones refuse it for a socket held
            // to an interface already.
            Err(e)
                if !crate::sys::bind::apps_may()
                    && matches!(e.raw_os_error(), Some(ENOPROTOOPT | EPERM)) => {}
            bound => bound?,
        }
    }
    Ok(())
}

/// Returns the handle of the system's network on interface `index`, in
/// the caller's frame.
fn network_on(env: &Attached, context: JObject, index: u32) -> io::Result<(i64, bool)> {
    let name = indexes(env)?
        .into_iter()
        .find(|(_, i)| *i == index)
        .map(|(n, _)| n)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no interface {index}")))?;
    networks(env, context)?
        .into_iter()
        .find(|n| n.name == name)
        .map(|n| (n.handle, n.vpn))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no network of the system's is on {name}"),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_in_the_background_comes_after_the_one_in_use() {
        let wifi = rank(true, true, false);
        let mobile = rank(true, true, true);
        let kept = rank(true, false, true);
        let unchecked = rank(false, true, false);
        let last = rank(false, false, true);
        assert!(wifi < mobile && mobile < kept && kept < unchecked && unchecked < last);
        assert!(last < NO_INTERNET + wifi);
    }

    #[test]
    fn javas_addresses_are_read() {
        assert_eq!(
            prefix_of("10.0.2.15/24", None),
            Some("10.0.2.15/24".parse().unwrap())
        );
        assert_eq!(
            prefix_of("fe80::1%wlan0", Some(64)),
            Some("fe80::1/64".parse().unwrap())
        );
        assert_eq!(
            prefix_of("/10.0.2.2", None),
            Some("10.0.2.2/32".parse().unwrap())
        );
        assert_eq!(prefix_of("::/0", None), Some("::/0".parse().unwrap()));
        assert_eq!(prefix_of("wlan0", None), None);
        assert_eq!(prefix_of("10.0.0.1/99", None), None);
        assert_eq!(prefix_of("", None), None);
    }
}
