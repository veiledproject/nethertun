//! The settings of a Network Extension's packet tunnel, on iOS and on
//! macOS: `NEPacketTunnelNetworkSettings` built from a description and
//! handed to the app's `NEPacketTunnelProvider`, and the utun the provider
//! holds.
//!
//! The crate takes no crate for Objective-C: it calls the runtime of
//! `libobjc` by hand, each message sent through `objc_msgSend` typed to the
//! method's own signature, as arm64 requires. The settings are handed over
//! with a completion handler, a block written by hand to the Blocks ABI,
//! and the caller waits for it, then reads the utun back until it holds
//! them, as the crate does after every change on every system.

use std::ffi::{CStr, CString, c_char, c_int, c_ulong, c_void};
use std::io;
use std::net::IpAddr;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::config::Prefix;
pub(crate) use crate::sys::handed::Settings;
use crate::tunnel::{Handed, SystemTunnel};

type Id = *mut c_void;
type Sel = *mut c_void;

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}

// A method may raise an exception, which unwinds through the call: every
// message is sent through a pointer of an ABI that lets it.
#[link(name = "objc")]
unsafe extern "C-unwind" {
    fn objc_msgSend();
}

unsafe extern "C" {
    /// The class of a block on the stack, in `libSystem`.
    static _NSConcreteStackBlock: [*const c_void; 32];
    fn dlopen(path: *const c_char, mode: c_int) -> *mut c_void;
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        name: c_int,
        value: *mut c_void,
        length: *mut u32,
    ) -> c_int;
}

const RTLD_LAZY: c_int = 1;
/// `F_DUPFD_CLOEXEC` in `<sys/fcntl.h>`.
const F_DUPFD_CLOEXEC: c_int = 67;
/// The flags of a block with helpers that copy and dispose of what it
/// holds, and with a signature: `BLOCK_HAS_COPY_DISPOSE` and
/// `BLOCK_HAS_SIGNATURE` in the Blocks ABI.
const BLOCK_HAS_COPY_DISPOSE: c_int = 1 << 25;
const BLOCK_HAS_SIGNATURE: c_int = 1 << 30;
/// The most bytes of the system's description of an error kept.
const MAX_ERROR: usize = 512;
const SYSPROTO_CONTROL: c_int = 2;
/// `UTUN_OPT_IFNAME` in `<net/if_utun.h>`.
const UTUN_OPT_IFNAME: c_int = 2;
/// The most descriptors looked through for the provider's utun.
const MAX_FD: c_int = 4096;
const NETWORK_EXTENSION: &CStr =
    c"/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension";

/// An autorelease pool, popped when it drops, so that the objects the
/// runtime hands back for the length of a call are freed.
struct Pool(*mut c_void);

impl Pool {
    fn push() -> Pool {
        // SAFETY: pushing a pool takes nothing and returns a token for its
        // pop.
        Pool(unsafe { objc_autoreleasePoolPush() })
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // SAFETY: the token is the one `push` returned, popped once, on the
        // thread that pushed it.
        unsafe { objc_autoreleasePoolPop(self.0) };
    }
}

fn sel(name: &CStr) -> Sel {
    // SAFETY: `sel_registerName` reads a string the caller ends with zero
    // and returns the selector of that name.
    unsafe { sel_registerName(name.as_ptr()) }
}

fn class(name: &CStr) -> io::Result<Id> {
    // SAFETY: `objc_getClass` reads a string ended with zero and returns
    // the class of that name, or null.
    let c = unsafe { objc_getClass(name.as_ptr()) };
    if c.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("the class {} is not there", name.to_string_lossy()),
        ));
    }
    Ok(c)
}

/// Sends a message of no arguments that returns an object.
///
/// # Safety
///
/// `to` must be a live object or class, or nil, and `name` a method of it
/// that takes no arguments and returns an object.
unsafe fn send0(to: Id, name: &CStr) -> Id {
    // SAFETY: `objc_msgSend` takes the receiver and the selector, then the
    // method's arguments, and returns what the method returns; typed here as
    // a method of no arguments that returns an object.
    let f: unsafe extern "C-unwind" fn(Id, Sel) -> Id =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
    // SAFETY: the receiver and the method's signature are as the caller
    // vouches.
    unsafe { f(to, sel(name)) }
}

/// Sends a message of two objects that returns an object.
///
/// # Safety
///
/// As for [`send0`], of a method that takes two objects.
unsafe fn send2(to: Id, name: &CStr, a: Id, b: Id) -> Id {
    // SAFETY: as in `send0`, typed as a method of two object arguments.
    let f: unsafe extern "C-unwind" fn(Id, Sel, Id, Id) -> Id =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
    // SAFETY: as the caller vouches.
    unsafe { f(to, sel(name), a, b) }
}

/// Sends a message of one object that returns an object: an initialiser.
///
/// # Safety
///
/// As for [`send0`], of a method that takes one object.
unsafe fn init1(to: Id, name: &CStr, a: Id) -> Id {
    // SAFETY: as in `send0`, typed as a method of one object argument
    // that returns an object.
    let f: unsafe extern "C-unwind" fn(Id, Sel, Id) -> Id =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
    // SAFETY: as the caller vouches.
    unsafe { f(to, sel(name), a) }
}

/// Sends a message of one object that returns nothing: a setter.
///
/// # Safety
///
/// `to` must be a live object, or nil, and `name` a method of it that
/// takes one object and returns nothing, as every property's setter does.
unsafe fn set(to: Id, name: &CStr, a: Id) {
    // SAFETY: as in `send0`, typed as a method of one object argument
    // that returns nothing.
    let f: unsafe extern "C-unwind" fn(Id, Sel, Id) =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
    // SAFETY: as the caller vouches.
    unsafe { f(to, sel(name), a) }
}

/// Sends a message of one Boolean that returns nothing: a setter of a
/// `BOOL` property.
///
/// # Safety
///
/// As for [`set`], of a method that takes one `BOOL`.
unsafe fn set_flag(to: Id, name: &CStr, a: bool) {
    // SAFETY: as in `send0`, typed as a method of one `BOOL` argument that
    // returns nothing; `BOOL` is one byte, and `true` is 1 on every Apple
    // architecture.
    let f: unsafe extern "C-unwind" fn(Id, Sel, bool) =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
    // SAFETY: as the caller vouches.
    unsafe { f(to, sel(name), a) }
}

/// Releases `object`, where it is not nil.
///
/// # Safety
///
/// `object` must be nil or a live object of which the caller owns a
/// reference, which this gives up.
unsafe fn release(object: Id) {
    if object.is_null() {
        return;
    }
    // SAFETY: as in `send0`, typed as `-[NSObject release]`, which takes
    // nothing and returns nothing.
    let f: unsafe extern "C-unwind" fn(Id, Sel) =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
    // SAFETY: `object` is live and the caller's to give up, as it vouches.
    unsafe { f(object, sel(c"release")) }
}

/// Makes an object of the class `class` with the initialiser `init`, of
/// the arguments `args` that `call` gives it, and returns it, owned by the
/// caller; a class, allocation or initialiser that gives nil fails, with
/// nothing left to release. The arguments are made before the allocation,
/// so that none that fails leaves it.
///
/// # Safety
///
/// `call` must send the initialiser it is given to the allocation, with
/// the signature of a method of the class.
unsafe fn make(class_name: &CStr, call: impl FnOnce(Id) -> Id) -> io::Result<Id> {
    let class = class(class_name)?;
    // SAFETY: `+alloc` of a class takes nothing and returns a new object
    // the caller owns, or nil.
    let alloc = unsafe { send0(class, c"alloc") };
    if alloc.is_null() {
        return Err(io::Error::other(format!(
            "{} was not made",
            class_name.to_string_lossy()
        )));
    }
    // An initialiser that fails releases the allocation and gives nil.
    let made = call(alloc);
    if made.is_null() {
        return Err(io::Error::other(format!(
            "{} was not made",
            class_name.to_string_lossy()
        )));
    }
    Ok(made)
}

/// Retains the provider `provider`, for a `SystemTunnel` to hold.
///
/// # Safety
///
/// `provider` must be zero or a live object's address.
pub(crate) unsafe fn retain_provider(provider: usize) {
    if provider != 0 {
        // `retain` returns its receiver, which is not needed again.
        // SAFETY: the provider is a live object, as the caller vouches, and
        // `-retain` takes nothing and returns its receiver.
        let _ = unsafe { send0(provider as Id, c"retain") };
    }
}

/// Releases the provider a `SystemTunnel` held.
///
/// # Safety
///
/// `provider` must be zero or an object this process retained with
/// [`retain_provider`] and has not released since.
pub(crate) unsafe fn release_provider(provider: usize) {
    // SAFETY: the provider is zero or live, with a reference the caller
    // gives up, as it vouches.
    unsafe { release(provider as Id) };
}

/// Returns an `NSString`, which the pool frees.
fn string(text: &str) -> io::Result<Id> {
    let c = CString::new(text)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a string with a zero byte"))?;
    // SAFETY: as in `send0`, typed as `+[NSString stringWithUTF8String:]`,
    // which takes one C string.
    let f: unsafe extern "C-unwind" fn(Id, Sel, *const c_char) -> Id =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
    let class = class(c"NSString")?;
    // SAFETY: the class is `NSString`, and `c` a string ended with zero,
    // alive for the call.
    let made = unsafe { f(class, sel(c"stringWithUTF8String:"), c.as_ptr()) };
    if made.is_null() {
        return Err(io::Error::other("a string was not made"));
    }
    Ok(made)
}

/// Returns an `NSNumber` of `n`, which the pool frees.
fn number(n: u32) -> io::Result<Id> {
    // SAFETY: as in `send0`, typed as `+[NSNumber numberWithUnsignedInt:]`.
    let f: unsafe extern "C-unwind" fn(Id, Sel, u32) -> Id =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
    let class = class(c"NSNumber")?;
    // SAFETY: the class is `NSNumber`, and the method takes one unsigned
    // int.
    let made = unsafe { f(class, sel(c"numberWithUnsignedInt:"), n) };
    if made.is_null() {
        return Err(io::Error::other("a number was not made"));
    }
    Ok(made)
}

/// Returns an `NSArray` of `objects`, which the pool frees.
fn array(objects: &[Id]) -> io::Result<Id> {
    // SAFETY: as in `send0`, typed as `+[NSArray arrayWithObjects:count:]`.
    let f: unsafe extern "C-unwind" fn(Id, Sel, *const Id, usize) -> Id =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
    // It raises on a nil object, which no caller passes: each checks what
    // it made.
    let class = class(c"NSArray")?;
    // SAFETY: the method reads `count` objects at the pointer, `objects`,
    // alive for the call, and retains each.
    let list = unsafe {
        f(
            class,
            sel(c"arrayWithObjects:count:"),
            objects.as_ptr(),
            objects.len(),
        )
    };
    if list.is_null() {
        return Err(io::Error::other("an array was not made"));
    }
    Ok(list)
}

/// Returns an address as text.
fn text(a: IpAddr) -> String {
    a.to_string()
}

/// Returns the netmask of an IPv4 prefix as text.
fn mask(len: u8) -> String {
    let m = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    std::net::Ipv4Addr::from(m).to_string()
}

/// Fails for what a packet tunnel's settings cannot hold.
pub(crate) fn check(settings: &Settings) -> io::Result<()> {
    for r in &settings.routes {
        // A packet tunnel's gateway is a label the system keeps, so one on
        // the link is taken as any other; every route of the tunnel is taken
        // over the system's, so each is preferred and none in reserve; a
        // table it has not.
        if r.table().is_some()
            || r.is_scoped()
            || r.preference() == Some(crate::Preference::Reserve)
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("a route's table or scope in a packet tunnel's settings: {r}"),
            ));
        }
    }
    if settings.addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a packet tunnel needs an address",
        ));
    }
    // The system makes a tunnel's name servers its resolver for every name
    // once the tunnel carries a default route, whatever domains they were
    // given: names outside them would go to the tunnel's servers. The
    // routes handed are the described ones and each address's network, so
    // an address with a prefix of no bits carries a default route too.
    if settings
        .resolvers
        .as_ref()
        .is_some_and(|r| !r.domains().is_empty())
        && settings
            .routed()
            .iter()
            .any(|r| r.destination().is_default())
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "resolvers for some domains alone beside a default route in a packet tunnel's settings",
        ));
    }
    for v6 in [false, true] {
        let routes = settings
            .routes
            .iter()
            .any(|r| r.destination().address().is_ipv6() == v6);
        let addresses = settings
            .addresses
            .iter()
            .any(|a| a.address().is_ipv6() == v6);
        if routes && !addresses {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a packet tunnel takes routes of {} only beside an address of it",
                    if v6 { "IPv6" } else { "IPv4" }
                ),
            ));
        }
    }
    Ok(())
}

/// Builds the routes of one version; each is released once the array
/// holds it, or where building the array fails.
fn routes(settings: &Settings, v6: bool) -> io::Result<Id> {
    let route_class = class(if v6 { c"NEIPv6Route" } else { c"NEIPv4Route" })?;
    let mut made = Vec::new();
    let built = (|| {
        for r in settings
            .routed()
            .iter()
            .filter(|r| r.destination().address().is_ipv6() == v6)
        {
            let route = route(route_class, r, v6)?;
            made.push(route);
            if let Some(g) = r.gateway() {
                let g = string(&text(g))?;
                // SAFETY: `route` is a live route of this version, whose
                // `gatewayAddress` property takes a string.
                unsafe { set(route, c"setGatewayAddress:", g) };
            }
        }
        array(&made)
    })();
    for r in made {
        // SAFETY: each route was made here, and is this function's to
        // release; the array retains those it holds.
        unsafe { release(r) };
    }
    built
}

/// Returns a new route object of `route_class` for `r`, owned by the
/// caller, without its gateway.
fn route(route_class: Id, r: &crate::Route, v6: bool) -> io::Result<Id> {
    let d = r.destination();
    let route = if d.is_default() && r.gateway().is_none() {
        // `+defaultRoute` returns an object the pool frees; it is
        // retained here, to be released as the others are. One with a
        // gateway is made anew, as this one may be shared.
        // SAFETY: `route_class` is a route class, whose `+defaultRoute`
        // takes nothing and returns a route or nil.
        let def = unsafe { send0(route_class, c"defaultRoute") };
        // SAFETY: `def` is a live route, or nil, which ignores it;
        // `-retain` takes nothing and returns its receiver.
        unsafe { send0(def, c"retain") }
    } else {
        let dst = string(&text(d.address()))?;
        let detail = if v6 {
            number(u32::from(d.prefix_len()))?
        } else {
            string(&mask(d.prefix_len()))?
        };
        // SAFETY: `route_class` is a class, whose `+alloc` takes nothing
        // and returns a new object the caller owns, or nil.
        let alloc = unsafe { send0(route_class, c"alloc") };
        if alloc.is_null() {
            return Err(io::Error::other("a route of a packet tunnel was not made"));
        }
        let init = if v6 {
            c"initWithDestinationAddress:networkPrefixLength:"
        } else {
            c"initWithDestinationAddress:subnetMask:"
        };
        // SAFETY: each initialiser of the route's version takes the two
        // objects made above and returns the route, or nil.
        unsafe { send2(alloc, init, dst, detail) }
    };
    if route.is_null() {
        return Err(io::Error::other(format!(
            "a packet tunnel's route to {d} was not made"
        )));
    }
    Ok(route)
}

/// What a completion handler heard: nothing yet, or how the provider
/// ended the change.
#[derive(Debug, Default)]
struct Done {
    said: Mutex<Option<Result<(), String>>>,
    ready: Condvar,
}

impl Done {
    fn tell(&self, result: Result<(), String>) {
        *self.said.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
        self.ready.notify_all();
    }

    /// Waits until the provider ends the change, or `wait` passes.
    fn wait(&self, wait: Duration) -> io::Result<()> {
        let end = Instant::now() + wait;
        let mut said = self.said.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            match said.take() {
                Some(Ok(())) => return Ok(()),
                Some(Err(e)) => {
                    return Err(io::Error::other(format!(
                        "the packet tunnel provider refused its settings: {e}"
                    )));
                }
                None => {}
            }
            let now = Instant::now();
            if now >= end {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the packet tunnel provider did not say in time that it took its settings",
                ));
            }
            said = self
                .ready
                .wait_timeout(said, end - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// A block's descriptor, with the helpers that copy and dispose of what
/// the block holds, its signature and its layout, as the Blocks runtime's
/// `Block_descriptor_1`, `_2` and `_3` follow one another.
#[repr(C)]
struct Descriptor {
    reserved: c_ulong,
    size: c_ulong,
    copy: unsafe extern "C" fn(*mut Block, *const Block),
    dispose: unsafe extern "C" fn(*const Block),
    signature: *const c_char,
    /// The layout of what the block holds for a collector, which follows
    /// the signature; null, as Clang writes it for a block whose captures
    /// the copy and dispose helpers manage.
    layout: *const c_char,
}

/// A completion handler, `void (^)(NSError *)`, laid out as the Blocks ABI
/// lays out a block literal, holding a `Done` it tells.
#[repr(C)]
struct Block {
    isa: *const c_void,
    flags: c_int,
    reserved: c_int,
    invoke: unsafe extern "C" fn(*const Block, Id),
    descriptor: *const Descriptor,
    /// A reference the block borrows on the stack, and owns, counted, in
    /// each copy the runtime makes of it.
    done: *const Done,
}

static DESCRIPTOR: Descriptor = Descriptor {
    reserved: 0,
    size: size_of::<Block>() as c_ulong,
    copy: copy_block,
    dispose: dispose_block,
    signature: c"v16@?0@\"NSError\"8".as_ptr(),
    layout: std::ptr::null(),
};

// SAFETY: the descriptor is never written, its signature points to a
// string that lives for the program, and its layout is null.
unsafe impl Sync for Descriptor {}

/// Called by `Block_copy` when the runtime copies the block to the heap:
/// the copy takes a reference to the `Done` of its own.
unsafe extern "C" fn copy_block(_to: *mut Block, from: *const Block) {
    // SAFETY: `from` is a block this module made, or a copy of one, whose
    // `done` is a live `Arc` the block borrows or owns.
    let done = unsafe { (*from).done };
    // SAFETY: `done` came from `Arc::as_ptr` of an `Arc` that is alive
    // while the block or a copy of it is; the copy's count is given back
    // in `dispose_block`. The runtime has copied the field to `_to`.
    unsafe { Arc::increment_strong_count(done) };
}

/// Called when the runtime frees a copy of the block.
unsafe extern "C" fn dispose_block(block: *const Block) {
    // SAFETY: `block` is a copy that `copy_block` gave a count of its own.
    let done = unsafe { (*block).done };
    // SAFETY: gives back the count `copy_block` took, once.
    unsafe { Arc::decrement_strong_count(done) };
}

/// Called by the provider when the change ends, with the error or nil.
unsafe extern "C" fn invoke_block(block: *const Block, error: Id) {
    // SAFETY: `block` is this module's block or a copy, alive for the
    // call.
    let done = unsafe { (*block).done };
    // SAFETY: the block's `done` is alive while the block is.
    let done = unsafe { &*done };
    if error.is_null() {
        done.tell(Ok(()));
        return;
    }
    let _pool = Pool::push();
    // SAFETY: `error` is the live `NSError` the provider passed, whose
    // `-localizedDescription` takes nothing and returns a string.
    let said = unsafe { send0(error, c"localizedDescription") };
    let text = if said.is_null() {
        String::new()
    } else {
        // SAFETY: typed as `-[NSString UTF8String]`, which takes nothing and
        // returns a C string the pool frees, or null.
        let f: unsafe extern "C-unwind" fn(Id, Sel) -> *const c_char =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
        // SAFETY: `said` is a live `NSString`.
        let c = unsafe { f(said, sel(c"UTF8String")) };
        if c.is_null() {
            String::new()
        } else {
            // SAFETY: `c` is a string ended with zero, alive until the pool
            // pops.
            let bytes = unsafe { CStr::from_ptr(c) }.to_bytes();
            String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_ERROR)]).into_owned()
        }
    };
    done.tell(Err(text));
}

/// Hands `settings` to the packet tunnel provider `system` holds, naming
/// its remote end, or with `None` clears the settings the provider holds,
/// and waits up to `wait` for the provider to say it took them.
///
/// # Errors
///
/// Fails where the settings cannot be built, the provider refuses them,
/// or it does not answer in time, and with [`io::ErrorKind::Unsupported`]
/// for an Android tunnel.
pub(crate) fn apply(
    system: &SystemTunnel,
    settings: Option<&Settings>,
    wait: Duration,
) -> io::Result<()> {
    let Handed::Apple { provider, remote } = system.0 else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "an Android tunnel in a packet tunnel's place",
        ));
    };
    if let Some(s) = settings {
        check(s)?;
    }
    // SAFETY: `dlopen` reads a path ended with zero and loads the system's
    // framework, or returns null; the classes below are then registered.
    if unsafe { dlopen(NETWORK_EXTENSION.as_ptr(), RTLD_LAZY) }.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NetworkExtension could not be loaded",
        ));
    }
    let _pool = Pool::push();
    let tunnel = match settings {
        Some(s) => build(remote, s)?,
        None => std::ptr::null_mut(),
    };
    let done = Arc::new(Done::default());
    let block = Block {
        isa: (&raw const _NSConcreteStackBlock).cast(),
        flags: BLOCK_HAS_COPY_DISPOSE | BLOCK_HAS_SIGNATURE,
        reserved: 0,
        invoke: invoke_block,
        descriptor: &raw const DESCRIPTOR,
        done: Arc::as_ptr(&done),
    };
    // SAFETY: typed as `-[NETunnelProvider
    // setTunnelNetworkSettings:completionHandler:]`, which takes an object,
    // or nil, and a block, and returns nothing.
    let f: unsafe extern "C-unwind" fn(Id, Sel, Id, *const Block) =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
    // SAFETY: `provider` is the provider `system` retains, live while it
    // is borrowed; the block lives on this stack for the call, and the runtime
    // copies it, with its own reference to `done`, to call it later.
    unsafe {
        f(
            provider as Id,
            sel(c"setTunnelNetworkSettings:completionHandler:"),
            tunnel,
            &raw const block,
        );
    }
    // SAFETY: `tunnel` is nil or the settings `build` made, which this
    // function owns; the provider retains what it keeps.
    unsafe { release(tunnel) };
    done.wait(wait)
}

/// Builds the `NEPacketTunnelNetworkSettings` of `settings`, which the
/// caller releases.
fn build(remote: IpAddr, settings: &Settings) -> io::Result<Id> {
    let remote = string(&text(remote))?;
    let init = |alloc| {
        // SAFETY: `-initWithTunnelRemoteAddress:` takes one string.
        unsafe { init1(alloc, c"initWithTunnelRemoteAddress:", remote) }
    };
    // SAFETY: `init` sends the initialiser to the allocation it is given.
    let tunnel = unsafe { make(c"NEPacketTunnelNetworkSettings", init) }?;
    let result = fill(tunnel, settings);
    if let Err(e) = result {
        // SAFETY: `tunnel` was made above and is this function's.
        unsafe { release(tunnel) };
        return Err(e);
    }
    Ok(tunnel)
}

/// Gives `tunnel`, a live `NEPacketTunnelNetworkSettings`, what `settings`
/// holds: its MTU, addresses, routes and resolvers.
fn fill(tunnel: Id, settings: &Settings) -> io::Result<()> {
    if let Some(mtu) = settings.mtu {
        let mtu = number(mtu)?;
        // SAFETY: `tunnel` is live; `MTU` is a property of a number.
        unsafe { set(tunnel, c"setMTU:", mtu) };
    }
    for v6 in [false, true] {
        let of: Vec<&Prefix> = settings
            .addresses
            .iter()
            .filter(|a| a.address().is_ipv6() == v6)
            .collect();
        if of.is_empty() {
            continue;
        }
        let addresses = of
            .iter()
            .map(|a| string(&text(a.address())))
            .collect::<io::Result<Vec<_>>>()?;
        let lengths = of
            .iter()
            .map(|a| {
                if v6 {
                    number(u32::from(a.prefix_len()))
                } else {
                    string(&mask(a.prefix_len()))
                }
            })
            .collect::<io::Result<Vec<_>>>()?;
        let (addresses, lengths) = (array(&addresses)?, array(&lengths)?);
        let (class, init, property) = if v6 {
            (
                c"NEIPv6Settings",
                c"initWithAddresses:networkPrefixLengths:",
                c"setIPv6Settings:",
            )
        } else {
            (
                c"NEIPv4Settings",
                c"initWithAddresses:subnetMasks:",
                c"setIPv4Settings:",
            )
        };
        let initialised = |alloc| {
            // SAFETY: the initialiser of each version's settings takes two
            // arrays.
            unsafe { send2(alloc, init, addresses, lengths) }
        };
        // SAFETY: `initialised` sends the initialiser to the allocation it
        // is given.
        let version = unsafe { make(class, initialised) }?;
        let routes = routes(settings, v6);
        if let Ok(r) = &routes {
            // SAFETY: `version` is live, and its `includedRoutes` property
            // takes an array; the tunnel's property takes the version's
            // settings, and retains them.
            unsafe { set(version, c"setIncludedRoutes:", *r) };
            // SAFETY: as above.
            unsafe { set(tunnel, property, version) };
        }
        // SAFETY: `version` was made above and is this function's.
        unsafe { release(version) };
        routes?;
    }
    if let Some(r) = &settings.resolvers {
        let servers = r
            .servers()
            .iter()
            .map(|s| string(&text(*s)))
            .collect::<io::Result<Vec<_>>>()?;
        let servers = array(&servers)?;
        // The empty domain makes the servers the system's resolver for
        // every name; without match domains they would answer only while
        // the tunnel carries the default route.
        let domains = if r.domains().is_empty() {
            vec![string("")]
        } else {
            r.domains().iter().map(|d| string(d)).collect()
        };
        let domains = domains
            .into_iter()
            .collect::<io::Result<Vec<_>>>()
            .and_then(|d| array(&d))?;
        let init = |alloc| {
            // SAFETY: `-initWithServers:` takes one array.
            unsafe { init1(alloc, c"initWithServers:", servers) }
        };
        // SAFETY: `init` sends the initialiser to the allocation it is
        // given.
        let dns = unsafe { make(c"NEDNSSettings", init) }?;
        // SAFETY: `dns` is live, and its `matchDomains` property takes an
        // array.
        unsafe { set(dns, c"setMatchDomains:", domains) };
        // Match domains are not search domains: by default the system
        // appends them to single-label names too, which the program did
        // not ask for.
        // SAFETY: `matchDomainsNoSearch` is a `BOOL` property of `dns`.
        unsafe { set_flag(dns, c"setMatchDomainsNoSearch:", true) };
        // SAFETY: the tunnel's `DNSSettings` property takes `dns`, and
        // retains it.
        unsafe { set(tunnel, c"setDNSSettings:", dns) };
        // SAFETY: `dns` was made above and is this function's.
        unsafe { release(dns) };
    }
    Ok(())
}

/// Returns a descriptor of the process's own for the utun a packet tunnel
/// provider made for it, and the utun's name.
///
/// The provider holds its utun's descriptor, and the system says nothing
/// of which one it is, so every descriptor of the process is asked for the
/// name of its utun. Where the process holds descriptors of more than one
/// utun, which is the provider's cannot be told, and this fails rather
/// than take another's. The descriptor returned is a duplicate the caller
/// owns: it stays open whatever happens to the provider's.
pub(crate) fn find_utun() -> io::Result<(OwnedFd, String)> {
    let mut found: Option<(RawFd, String)> = None;
    for fd in 0..MAX_FD {
        let Some(n) = utun_of(fd) else {
            continue;
        };
        match &found {
            None => found = Some((fd, n)),
            Some((_, first)) if *first == n => {}
            Some((_, first)) => {
                return Err(io::Error::other(format!(
                    "the process holds the utuns {first} and {n}, and which is the packet tunnel provider's cannot be told"
                )));
            }
        }
    }
    let (fd, name) =
        found.ok_or_else(|| io::Error::other("the packet tunnel provider holds no utun"))?;
    // SAFETY: `fcntl` with `F_DUPFD_CLOEXEC` takes a descriptor and the
    // lowest number of the new one, and returns a new descriptor of the
    // same socket or -1; it touches no memory of ours.
    let dup = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dup` is a descriptor the kernel has just made for us, that
    // nothing else holds.
    let dup = unsafe { OwnedFd::from_raw_fd(dup) };
    // The number may have been closed and given to another file between
    // the search and the duplicate: the duplicate itself is asked.
    if utun_of(std::os::fd::AsRawFd::as_raw_fd(&dup)).as_deref() != Some(name.as_str()) {
        return Err(io::Error::other(
            "the packet tunnel provider's utun changed while it was looked for",
        ));
    }
    Ok((dup, name))
}

/// Returns the name of the utun whose control socket is `fd`, where it is
/// one.
pub(crate) fn utun_of(fd: RawFd) -> Option<String> {
    let mut name = [0u8; 16];
    let mut len: u32 = 16;
    // SAFETY: `getsockopt` writes at most `len` bytes at the pointer,
    // `name`'s 16, and the length back into `len`, whatever the descriptor
    // is; the name written tells a utun.
    let r = unsafe {
        getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            (&raw mut name).cast(),
            &raw mut len,
        )
    };
    if r != 0 {
        return None;
    }
    utun_name(&name, len)
}

/// Returns the name of a utun that `getsockopt` wrote, `len` bytes of
/// `name`, where it is one.
fn utun_name(name: &[u8; 16], len: u32) -> Option<String> {
    let given = name.get(..usize::try_from(len).ok()?)?;
    let end = given.iter().position(|b| *b == 0).unwrap_or(given.len());
    let n = std::str::from_utf8(&given[..end]).ok()?;
    let unit = n.strip_prefix("utun")?;
    (!unit.is_empty() && unit.bytes().all(|b| b.is_ascii_digit())).then(|| n.to_string())
}

/// A packet tunnel provider made at run time for the crate's tests: an
/// object whose `setTunnelNetworkSettings:completionHandler:` keeps what it
/// was handed and answers as the test says, on another thread, as the
/// system's does.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;

    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_allocateClassPair(superclass: Id, name: *const c_char, extra: usize) -> Id;
        fn class_addMethod(class: Id, name: Sel, imp: *const c_void, types: *const c_char) -> u8;
        fn objc_registerClassPair(class: Id);
    }

    unsafe extern "C" {
        fn _Block_copy(block: *const c_void) -> *mut c_void;
        fn _Block_release(block: *const c_void);
    }

    /// How the provider answers.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Answer {
        Took,
        Refused,
        Silent,
    }

    /// What the provider was handed, in order: whether each change had
    /// settings, or cleared them.
    pub(crate) static HANDED: Mutex<Vec<bool>> = Mutex::new(Vec::new());
    pub(crate) static ANSWER: Mutex<Answer> = Mutex::new(Answer::Took);

    struct Copied(*mut c_void);
    // SAFETY: a block copied to the heap may be called and released on any
    // thread.
    unsafe impl Send for Copied {}

    unsafe extern "C" fn take(_this: Id, _sel: Sel, settings: Id, block: *const Block) {
        HANDED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(!settings.is_null());
        let answer = *ANSWER.lock().unwrap_or_else(PoisonError::into_inner);
        if answer == Answer::Silent {
            return;
        }
        // SAFETY: `block` is a live block, copied as the system copies one
        // it calls later.
        let copied = Copied(unsafe { _Block_copy(block.cast()) });
        std::thread::spawn(move || {
            let copied = copied;
            let _pool = Pool::push();
            let error = if answer == Answer::Refused {
                let domain = string("nethertun").unwrap();
                // SAFETY: typed as `+[NSError errorWithDomain:code:userInfo:]`.
                let f: unsafe extern "C-unwind" fn(Id, Sel, Id, isize, Id) -> Id =
                    unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
                // SAFETY: the class is `NSError`, with a domain, a code and
                // no user info.
                unsafe {
                    f(
                        class(c"NSError").unwrap(),
                        sel(c"errorWithDomain:code:userInfo:"),
                        domain,
                        7,
                        std::ptr::null_mut(),
                    )
                }
            } else {
                std::ptr::null_mut()
            };
            let block: *const Block = copied.0.cast();
            // SAFETY: the copy is a live block of this module's.
            let invoke = unsafe { (*block).invoke };
            // SAFETY: calls the copy as the system would, with the error or
            // nil.
            unsafe { invoke(block, error) };
            // SAFETY: gives back the copy made above, once.
            unsafe { _Block_release(copied.0) };
        });
    }

    /// Returns a new provider, which the caller releases.
    pub(crate) fn provider() -> Id {
        static CLASS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let c = *CLASS.get_or_init(|| {
            let object = class(c"NSObject").unwrap();
            // SAFETY: makes, once, a class of `NSObject`'s, named by a
            // string ended with zero.
            let c = unsafe { objc_allocateClassPair(object, c"NethertunTestProvider".as_ptr(), 0) };
            assert!(!c.is_null());
            // SAFETY: gives the class the one method, an implementation of
            // the provider's signature.
            let added = unsafe {
                class_addMethod(
                    c,
                    sel(c"setTunnelNetworkSettings:completionHandler:"),
                    take as *const c_void,
                    c"v@:@@?".as_ptr(),
                )
            };
            assert_ne!(added, 0);
            // SAFETY: the class was made above and is registered once.
            unsafe { objc_registerClassPair(c) };
            c as usize
        });
        // SAFETY: the class made above takes `+alloc` of `NSObject`, of no
        // arguments.
        init0(unsafe { send0(c as Id, c"alloc") })
    }

    fn init0(alloc: Id) -> Id {
        // SAFETY: `alloc` is a live allocation of a class of `NSObject`'s,
        // whose `-init` takes nothing.
        unsafe { send0(alloc, c"init") }
    }

    /// Returns how many references `object` has.
    pub(crate) fn retains(object: Id) -> usize {
        // SAFETY: typed as `-[NSObject retainCount]`.
        let f: unsafe extern "C-unwind" fn(Id, Sel) -> usize =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
        // SAFETY: `object` is live.
        unsafe { f(object, sel(c"retainCount")) }
    }

    /// Releases an object of a test.
    pub(crate) fn release_object(object: Id) {
        // SAFETY: each test passes an object it made and owns.
        unsafe { release(object) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Route;

    #[test]
    fn what_a_packet_tunnel_cannot_hold_is_refused() {
        let ok = Settings {
            mtu: Some(1400),
            addresses: vec!["10.7.0.1/24".parse().unwrap()],
            routes: vec!["0.0.0.0/0".parse().unwrap()],
            ..Settings::default()
        };
        assert!(check(&ok).is_ok());
        let mut metric = ok.clone();
        metric
            .routes
            .push(Route::new("10.8.0.0/16".parse().unwrap()).preferred());
        assert!(check(&metric).is_ok());
        let mut reserve = ok.clone();
        reserve
            .routes
            .push(Route::new("10.8.0.0/16".parse().unwrap()).reserve());
        assert_eq!(
            check(&reserve).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let mut table = ok.clone();
        table
            .routes
            .push(Route::new("10.8.0.0/16".parse().unwrap()).with_table(5));
        assert_eq!(
            check(&table).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let mut v6 = ok.clone();
        v6.routes.push("::/0".parse().unwrap());
        assert_eq!(check(&v6).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(mask(22), "255.255.252.0");
    }

    #[test]
    fn a_packet_tunnel_needs_an_address() {
        assert_eq!(
            check(&Settings::default()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let resolvers_alone = Settings {
            resolvers: Some(crate::Resolvers::new(["10.7.0.53".parse().unwrap()])),
            ..Settings::default()
        };
        assert_eq!(
            check(&resolvers_alone).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn domains_beside_a_default_route_are_refused() {
        let corp = crate::Resolvers::new(["10.9.0.1".parse().unwrap()]).with_domain("corp.example");
        let split = Settings {
            addresses: vec!["10.9.0.2/32".parse().unwrap()],
            routes: vec!["10.9.0.0/16".parse().unwrap()],
            resolvers: Some(corp.clone()),
            ..Settings::default()
        };
        assert!(check(&split).is_ok());
        let mut full = split.clone();
        full.routes.push("0.0.0.0/0".parse().unwrap());
        assert_eq!(check(&full).unwrap_err().kind(), io::ErrorKind::Unsupported);
        // Servers for every name may go beside it.
        full.resolvers = Some(crate::Resolvers::new(["10.9.0.1".parse().unwrap()]));
        assert!(check(&full).is_ok());
        // An address's network of no bits is a default route too, of
        // either version, with explicit routes or none.
        for (address, route) in [("10.9.0.2/0", "10.9.0.0/16"), ("fd00::2/0", "fd00::/16")] {
            for routes in [vec![], vec![route.parse().unwrap()]] {
                let derived = Settings {
                    addresses: vec![address.parse().unwrap()],
                    routes,
                    resolvers: Some(corp.clone()),
                    ..Settings::default()
                };
                assert_eq!(
                    check(&derived).unwrap_err().kind(),
                    io::ErrorKind::Unsupported,
                    "{address}"
                );
            }
        }
    }

    #[test]
    fn match_domains_are_not_search_domains() {
        // SAFETY: as in `apply`.
        assert!(!unsafe { dlopen(NETWORK_EXTENSION.as_ptr(), RTLD_LAZY) }.is_null());
        let _pool = Pool::push();
        for resolvers in [
            crate::Resolvers::new(["10.9.0.1".parse().unwrap()]).with_domain("corp.example"),
            crate::Resolvers::new(["10.9.0.1".parse().unwrap()]),
        ] {
            let settings = Settings {
                addresses: vec!["10.9.0.2/32".parse().unwrap()],
                routes: vec!["10.9.0.0/16".parse().unwrap()],
                resolvers: Some(resolvers),
                ..Settings::default()
            };
            let tunnel = build("192.0.2.1".parse().unwrap(), &settings).unwrap();
            // SAFETY: `tunnel` is live, and the getter takes nothing.
            let dns = unsafe { send0(tunnel, c"DNSSettings") };
            assert!(!dns.is_null());
            // SAFETY: typed as the getter of `matchDomainsNoSearch`, a
            // `BOOL` property of `NEDNSSettings`.
            let f: unsafe extern "C-unwind" fn(Id, Sel) -> bool =
                unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C-unwind" fn()) };
            // SAFETY: `dns` is the tunnel's live `NEDNSSettings`.
            assert!(unsafe { f(dns, sel(c"matchDomainsNoSearch")) });
            // SAFETY: `build` made `tunnel` for this test.
            unsafe { release(tunnel) };
        }
    }

    #[test]
    fn only_a_whole_utun_name_is_taken() {
        let of = |s: &[u8]| {
            let mut n = [0u8; 16];
            n[..s.len()].copy_from_slice(s);
            n
        };
        assert_eq!(utun_name(&of(b"utun3\0"), 6).as_deref(), Some("utun3"));
        assert_eq!(utun_name(&of(b"utun12"), 6).as_deref(), Some("utun12"));
        // A length shorter than the name cuts it.
        assert_eq!(utun_name(&of(b"utun12"), 3), None);
        assert_eq!(utun_name(&of(b"utun"), 5), None);
        assert_eq!(utun_name(&of(b"utunx"), 6), None);
        assert_eq!(utun_name(&of(b"feth0"), 6), None);
        assert_eq!(utun_name(&[b'7'; 16], 99), None);
        assert_eq!(utun_name(&of(b"utun1"), 16).as_deref(), Some("utun1"));
        // A length past the buffer is no answer.
        assert_eq!(utun_name(&of(b"utun1"), 17), None);
    }

    #[test]
    fn a_completion_is_waited_for_and_its_error_told() {
        let done = Arc::new(Done::default());
        assert_eq!(
            done.wait(Duration::from_millis(10)).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        let later = Arc::clone(&done);
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            later.tell(Err("no".to_string()));
        });
        let e = done.wait(Duration::from_secs(5)).unwrap_err();
        assert!(e.to_string().contains("no"), "{e}");
        t.join().unwrap();
        done.tell(Ok(()));
        assert!(done.wait(Duration::ZERO).is_ok());
    }

    #[test]
    fn a_copied_block_holds_its_completion_until_disposed() {
        let done = Arc::new(Done::default());
        let block = Block {
            isa: std::ptr::null(),
            flags: BLOCK_HAS_COPY_DISPOSE | BLOCK_HAS_SIGNATURE,
            reserved: 0,
            invoke: invoke_block,
            descriptor: &raw const DESCRIPTOR,
            done: Arc::as_ptr(&done),
        };
        let mut copy = Block { ..block };
        // SAFETY: as `Block_copy` calls the helpers: the copy takes a
        // count, the completion is told through it, and it is disposed of.
        unsafe { copy_block(&raw mut copy, &raw const block) };
        assert_eq!(Arc::strong_count(&done), 2);
        // SAFETY: the copy is a live block of this module's.
        unsafe { invoke_block(&raw const copy, std::ptr::null_mut()) };
        // SAFETY: the copy took a count above, given back once.
        unsafe { dispose_block(&raw const copy) };
        assert_eq!(Arc::strong_count(&done), 1);
        assert!(done.wait(Duration::ZERO).is_ok());
    }

    #[test]
    fn the_blocks_runtime_reads_the_descriptor_as_clang_writes_it() {
        unsafe extern "C" {
            fn _Block_copy(block: *const c_void) -> *mut c_void;
            fn _Block_release(block: *const c_void);
            fn _Block_signature(block: *const c_void) -> *const c_char;
            fn _Block_layout(block: *const c_void) -> *const c_char;
        }
        // Six words: the size and copy, dispose, signature and layout.
        assert_eq!(size_of::<Descriptor>(), 6 * size_of::<usize>());
        assert_eq!(
            std::mem::offset_of!(Descriptor, layout),
            5 * size_of::<usize>()
        );
        let done = Arc::new(Done::default());
        let block = Block {
            isa: (&raw const _NSConcreteStackBlock).cast(),
            flags: BLOCK_HAS_COPY_DISPOSE | BLOCK_HAS_SIGNATURE,
            reserved: 0,
            invoke: invoke_block,
            descriptor: &raw const DESCRIPTOR,
            done: Arc::as_ptr(&done),
        };
        // SAFETY: the block is a stack block of this module's, alive for
        // the copy, which takes a count of `done` through `copy_block`.
        let copy = unsafe { _Block_copy((&raw const block).cast()) };
        assert_eq!(Arc::strong_count(&done), 2);
        // SAFETY: `copy` is a live block with a signature.
        let signature = unsafe { _Block_signature(copy) };
        // SAFETY: the signature is the descriptor's, a string ended with
        // zero that lives for the program.
        assert_eq!(unsafe { CStr::from_ptr(signature) }, c"v16@?0@\"NSError\"8");
        // SAFETY: `copy` is a live block with a signature, and so the
        // layout field after it.
        assert!(unsafe { _Block_layout(copy) }.is_null());
        // SAFETY: gives back the copy made above, once.
        unsafe { _Block_release(copy) };
        assert_eq!(Arc::strong_count(&done), 1);
    }
}
