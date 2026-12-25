//! Android: the tunnel of an app's `VpnService`. An app may not make an
//! interface itself; the system makes one from a `VpnService.Builder` and
//! hands its descriptor back from `establish()`. The crate builds the
//! builder from the description through JNI, which it calls by hand, and
//! reads and writes the descriptor as Linux's TUN device.
//!
//! A builder takes the whole description at once, so a change establishes
//! the tunnel anew; the new descriptor then takes the old one's number
//! (`dup3`), so the device a program holds goes on with the new tunnel.
//! A read in progress at that moment may fail once. Android takes the old
//! tunnel down when it establishes the new one, so from that moment the
//! new one is the only tunnel there is, and it is kept whatever comes
//! after.
//!
//! The calls safe Rust cannot make are here: the functions of the JNI
//! tables of the `JavaVM` and of a `JNIEnv`, each found by its documented
//! index and typed to its own signature; and `dup3` and `close`.
//!
//! What Java gives is read as untrusted input: an object it gives may be
//! null, and a method called on a null object would end the process, so
//! every call checks its object first and fails instead.

use std::ffi::{CString, c_char, c_int, c_void};
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::config::{Prefix, Route};
use crate::iface::State;
use crate::sys::handed::Settings;

pub(crate) mod system;
pub(crate) mod watch;

unsafe extern "C" {
    fn dup3(old: c_int, new: c_int, flags: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
}

/// `O_CLOEXEC`: a program the app starts does not inherit the descriptor.
const O_CLOEXEC: c_int = 0o2_000_000;

type JObject = *mut c_void;
type JMethod = *mut c_void;
/// `JNIEnv *`: a pointer to the table of the environment's functions.
type Env = *mut *const *const c_void;
/// `JavaVM *`: a pointer to the table of the VM's functions.
type Vm = *mut *const *const c_void;

/// `JNI_VERSION_1_6`.
const JNI_VERSION: i32 = 0x0001_0006;
/// `JNI_EDETACHED`: the thread is not attached to the VM.
const JNI_EDETACHED: i32 = -2;

// The indices of the functions in the tables, from `jni.h`.
const VM_ATTACH: usize = 4;
const VM_DETACH: usize = 5;
const VM_GET_ENV: usize = 6;
const FIND_CLASS: usize = 6;
const EXCEPTION_CLEAR: usize = 17;
const PUSH_LOCAL_FRAME: usize = 19;
const POP_LOCAL_FRAME: usize = 20;
const DELETE_LOCAL_REF: usize = 23;
const NEW_OBJECT_A: usize = 30;
const GET_METHOD_ID: usize = 33;
const CALL_OBJECT_METHOD_A: usize = 36;
const CALL_INT_METHOD_A: usize = 51;
const CALL_VOID_METHOD_A: usize = 63;
const CALL_BOOLEAN_METHOD_A: usize = 39;
const GET_STRING_UTF_CHARS: usize = 169;
const RELEASE_STRING_UTF_CHARS: usize = 170;
/// `NetworkCapabilities.TRANSPORT_VPN`.
const TRANSPORT_VPN: i32 = 4;
/// The local references a frame has room for at least; the crate holds
/// far fewer at a time.
const FRAME: i32 = 64;
/// The longest wait for the system to route the app's traffic into a new
/// tunnel.
const ROUTED: Duration = Duration::from_secs(5);
const NEW_STRING_UTF: usize = 167;
const EXCEPTION_CHECK: usize = 228;

/// `OsConstants.AF_INET` and `AF_INET6`, the versions
/// `VpnService.Builder.allowFamily` takes.
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const BUILDER: &std::ffi::CStr = c"android/net/VpnService$Builder";
const RETURNS_BUILDER: &str = "Landroid/net/VpnService$Builder;";

/// A `jvalue`: eight bytes, of which an object or an int takes its part.
#[repr(C)]
#[derive(Clone, Copy)]
union Value {
    object: JObject,
    int: i32,
    wide: u64,
}

/// Returns the function at `index` of the table `table` points to.
///
/// # Safety
///
/// `table` must be a live `JavaVM *` or `JNIEnv *`, and `index` within its
/// table.
unsafe fn function(table: *mut *const *const c_void, index: usize) -> *const c_void {
    // SAFETY: the caller promises `table` points at a live table pointer,
    // whose table holds at least `index + 1` function pointers.
    let functions = unsafe { *table };
    // SAFETY: as above, `index` is within the table.
    let slot = unsafe { functions.add(index) };
    // SAFETY: `slot` is a function pointer of the table.
    unsafe { *slot }
}

/// A thread's environment of the VM, attached for as long as it lives
/// where the thread was not attached before.
struct Attached {
    vm: Vm,
    env: Env,
    detach: bool,
}

impl Attached {
    fn new(vm: usize) -> io::Result<Attached> {
        let vm = vm as Vm;
        let mut env: Env = std::ptr::null_mut();
        // SAFETY: `vm` is the process's `JavaVM *`, as `SystemTunnel::android`
        // promises; `GetEnv` is at its index.
        let get_env = unsafe { function(vm, VM_GET_ENV) };
        // SAFETY: the pointer is `GetEnv`, of this signature in `jni.h`.
        let get_env: unsafe extern "C" fn(Vm, *mut Env, i32) -> i32 =
            unsafe { std::mem::transmute(get_env) };
        // SAFETY: `GetEnv` writes the thread's environment into `env`, live
        // for the call.
        let r = unsafe { get_env(vm, &raw mut env, JNI_VERSION) };
        if r == 0 {
            return Ok(Attached {
                vm,
                env,
                detach: false,
            });
        }
        if r != JNI_EDETACHED {
            return Err(io::Error::other(format!("the Java VM answered {r}")));
        }
        // SAFETY: as above; `AttachCurrentThread` is at its index.
        let attach = unsafe { function(vm, VM_ATTACH) };
        // SAFETY: the pointer is `AttachCurrentThread`, of this signature.
        let attach: unsafe extern "C" fn(Vm, *mut Env, *mut c_void) -> i32 =
            unsafe { std::mem::transmute(attach) };
        // SAFETY: it writes the environment into `env`, and takes no
        // arguments of attachment.
        if unsafe { attach(vm, &raw mut env, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::other(
                "the thread could not attach to the Java VM",
            ));
        }
        Ok(Attached {
            vm,
            env,
            detach: true,
        })
    }

    /// Returns the environment's function at `index`.
    fn function(&self, index: usize) -> *const c_void {
        // SAFETY: `env` is the thread's live environment, and every index
        // used is one of `jni.h`'s.
        unsafe { function(self.env, index) }
    }

    /// Fails with what Java threw, after clearing it.
    fn thrown(&self, what: &str) -> io::Result<()> {
        // SAFETY: the pointer is `ExceptionCheck`, of this signature.
        let check: unsafe extern "C" fn(Env) -> u8 =
            unsafe { std::mem::transmute(self.function(EXCEPTION_CHECK)) };
        // SAFETY: it reads the environment's state alone.
        if unsafe { check(self.env) } == 0 {
            return Ok(());
        }
        // SAFETY: the pointer is `ExceptionClear`, of this signature.
        let clear: unsafe extern "C" fn(Env) =
            unsafe { std::mem::transmute(self.function(EXCEPTION_CLEAR)) };
        // SAFETY: it clears the pending exception.
        unsafe { clear(self.env) };
        Err(io::Error::other(format!("Java threw while {what}")))
    }

    /// Runs `f` in a frame of local references of its own, which releases
    /// every local reference `f` made, however `f` ends. What `f` returns
    /// holds none of them.
    fn framed<T>(&self, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        // SAFETY: the pointer is `PushLocalFrame`, of this signature.
        let push: unsafe extern "C" fn(Env, i32) -> i32 =
            unsafe { std::mem::transmute(self.function(PUSH_LOCAL_FRAME)) };
        // SAFETY: it takes the number of references the frame has room
        // for at least, and makes the frame or fails.
        if unsafe { push(self.env, FRAME) } != 0 {
            self.thrown("making room for references")?;
            return Err(io::Error::other("the Java VM has no room for references"));
        }
        let result = f();
        // SAFETY: the pointer is `PopLocalFrame`, of this signature.
        let pop: unsafe extern "C" fn(Env, JObject) -> JObject =
            unsafe { std::mem::transmute(self.function(POP_LOCAL_FRAME)) };
        // SAFETY: ends the frame made above, and keeps no reference of it.
        unsafe { pop(self.env, std::ptr::null_mut()) };
        result
    }

    /// Fails where `object` or `method` is null: a call with either would
    /// end the process.
    fn present(object: JObject, method: JMethod) -> io::Result<()> {
        if object.is_null() || method.is_null() {
            return Err(io::Error::other(
                "Java gave no object where the crate calls one",
            ));
        }
        Ok(())
    }

    /// Makes an object of `class` with its constructor `init` and `args`.
    fn new_object(&self, class: JObject, init: JMethod, args: &[Value]) -> io::Result<JObject> {
        Attached::present(class, init)?;
        // SAFETY: the pointer is `NewObjectA`, of this signature.
        let new: unsafe extern "C" fn(Env, JObject, JMethod, *const Value) -> JObject =
            unsafe { std::mem::transmute(self.function(NEW_OBJECT_A)) };
        // SAFETY: `init` is a constructor of `class` whose arguments are
        // those of `args`, in order.
        let o = unsafe { new(self.env, class, init, args.as_ptr()) };
        self.thrown("making an object")?;
        if o.is_null() {
            return Err(io::Error::other("an object could not be made"));
        }
        Ok(o)
    }

    /// Calls a method of `object` that returns an int, with `args`.
    fn call_int(&self, object: JObject, method: JMethod, args: &[Value]) -> io::Result<i32> {
        Attached::present(object, method)?;
        // SAFETY: the pointer is `CallIntMethodA`, of this signature.
        let call: unsafe extern "C" fn(Env, JObject, JMethod, *const Value) -> i32 =
            unsafe { std::mem::transmute(self.function(CALL_INT_METHOD_A)) };
        // SAFETY: `method` is a method of `object`'s class that returns an
        // int, whose arguments are those of `args`, in order.
        let r = unsafe { call(self.env, object, method, args.as_ptr()) };
        self.thrown("calling a method")?;
        Ok(r)
    }

    /// Calls a method of `object` that returns nothing, with `args`.
    fn call_void(&self, object: JObject, method: JMethod, args: &[Value]) -> io::Result<()> {
        Attached::present(object, method)?;
        // SAFETY: the pointer is `CallVoidMethodA`, of this signature.
        let call: unsafe extern "C" fn(Env, JObject, JMethod, *const Value) =
            unsafe { std::mem::transmute(self.function(CALL_VOID_METHOD_A)) };
        // SAFETY: `method` is a method of `object`'s class that returns
        // nothing, whose arguments are those of `args`, in order.
        unsafe { call(self.env, object, method, args.as_ptr()) };
        self.thrown("calling a method")
    }

    /// Returns the `ConnectivityManager` of `context`, the app's context
    /// or its `VpnService`, a local reference.
    fn connectivity(&self, context: JObject) -> io::Result<JObject> {
        let class = self.find(c"android/content/Context")?;
        let get = self.method(
            class,
            "getSystemService",
            "(Ljava/lang/String;)Ljava/lang/Object;",
        );
        self.drop_local(class);
        let which = self.string("connectivity")?;
        let manager = self.call(context, get?, &[Value { object: which }]);
        self.drop_local(which);
        let manager = manager?;
        if manager.is_null() {
            return Err(io::Error::other(
                "the system gave the app no connectivity service",
            ));
        }
        Ok(manager)
    }

    fn drop_local(&self, object: JObject) {
        if object.is_null() {
            return;
        }
        // SAFETY: the pointer is `DeleteLocalRef`, of this signature.
        let delete: unsafe extern "C" fn(Env, JObject) =
            unsafe { std::mem::transmute(self.function(DELETE_LOCAL_REF)) };
        // SAFETY: `object` is a local reference this environment made.
        unsafe { delete(self.env, object) };
    }

    /// Finds the class named `name`, a local reference.
    fn find(&self, name: &std::ffi::CStr) -> io::Result<JObject> {
        // SAFETY: the pointer is `FindClass`, of this signature.
        let find: unsafe extern "C" fn(Env, *const c_char) -> JObject =
            unsafe { std::mem::transmute(self.function(FIND_CLASS)) };
        // SAFETY: it reads the class's name, ended with zero.
        let class = unsafe { find(self.env, name.as_ptr()) };
        self.thrown("finding a class")?;
        if class.is_null() {
            return Err(io::Error::other("a class was not found"));
        }
        Ok(class)
    }

    /// Returns the text of the Java string `s`, bounded to 256 bytes.
    fn text(&self, s: JObject) -> io::Result<String> {
        self.text_of(s, 256)
    }

    /// Returns the text of the Java string `s`, bounded to `max` bytes.
    fn text_of(&self, s: JObject, max: usize) -> io::Result<String> {
        if s.is_null() {
            return Ok(String::new());
        }
        // SAFETY: the pointer is `GetStringUTFChars`, of this signature.
        let get: unsafe extern "C" fn(Env, JObject, *mut u8) -> *const c_char =
            unsafe { std::mem::transmute(self.function(GET_STRING_UTF_CHARS)) };
        // SAFETY: `s` is a live string; the copy is released below.
        let chars = unsafe { get(self.env, s, std::ptr::null_mut()) };
        self.thrown("reading a string")?;
        if chars.is_null() {
            return Ok(String::new());
        }
        let mut len = 0;
        // The copy ends with zero; the walk stops there or at the bound,
        // whichever comes first.
        while len < max {
            // SAFETY: `len` is within the copy, before its ending zero.
            let at = unsafe { chars.add(len) };
            // SAFETY: as above.
            if unsafe { *at } == 0 {
                break;
            }
            len += 1;
        }
        // SAFETY: the first `len` bytes of the copy are written and alive.
        let bytes = unsafe { std::slice::from_raw_parts(chars.cast::<u8>(), len) };
        let text = String::from_utf8_lossy(bytes).into_owned();
        // SAFETY: the pointer is `ReleaseStringUTFChars`, of this signature.
        let release: unsafe extern "C" fn(Env, JObject, *const c_char) =
            unsafe { std::mem::transmute(self.function(RELEASE_STRING_UTF_CHARS)) };
        // SAFETY: releases the copy `get` made of `s`, once.
        unsafe { release(self.env, s, chars) };
        Ok(text)
    }

    /// Calls a method of `object` that returns a boolean, with `args`.
    fn call_bool(&self, object: JObject, method: JMethod, args: &[Value]) -> io::Result<bool> {
        Attached::present(object, method)?;
        // SAFETY: the pointer is `CallBooleanMethodA`, of this signature.
        let call: unsafe extern "C" fn(Env, JObject, JMethod, *const Value) -> u8 =
            unsafe { std::mem::transmute(self.function(CALL_BOOLEAN_METHOD_A)) };
        // SAFETY: `method` is a method of `object`'s class that returns a
        // boolean, whose arguments are those of `args`, in order.
        let r = unsafe { call(self.env, object, method, args.as_ptr()) };
        self.thrown("calling a method")?;
        Ok(r != 0)
    }

    fn method(&self, class: JObject, name: &str, signature: &str) -> io::Result<JMethod> {
        let name = CString::new(name).map_err(|_| io::Error::other("a method's name"))?;
        let signature =
            CString::new(signature).map_err(|_| io::Error::other("a method's signature"))?;
        // SAFETY: the pointer is `GetMethodID`, of this signature.
        let get: unsafe extern "C" fn(Env, JObject, *const c_char, *const c_char) -> JMethod =
            unsafe { std::mem::transmute(self.function(GET_METHOD_ID)) };
        if class.is_null() {
            return Err(io::Error::other("a method of no class"));
        }
        // SAFETY: `class` is a live class, and both strings end with zero.
        let m = unsafe { get(self.env, class, name.as_ptr(), signature.as_ptr()) };
        self.thrown("finding a method")?;
        if m.is_null() {
            return Err(io::Error::other("a method was not found"));
        }
        Ok(m)
    }

    fn string(&self, text: &str) -> io::Result<JObject> {
        let text = CString::new(text).map_err(|_| io::Error::other("a string with a zero byte"))?;
        // SAFETY: the pointer is `NewStringUTF`, of this signature.
        let new: unsafe extern "C" fn(Env, *const c_char) -> JObject =
            unsafe { std::mem::transmute(self.function(NEW_STRING_UTF)) };
        // SAFETY: it reads a string ended with zero.
        let s = unsafe { new(self.env, text.as_ptr()) };
        self.thrown("making a string")?;
        Ok(s)
    }

    /// Calls a method of `object` that returns an object, with `args`.
    fn call(&self, object: JObject, method: JMethod, args: &[Value]) -> io::Result<JObject> {
        Attached::present(object, method)?;
        // SAFETY: the pointer is `CallObjectMethodA`, of this signature.
        let call: unsafe extern "C" fn(Env, JObject, JMethod, *const Value) -> JObject =
            unsafe { std::mem::transmute(self.function(CALL_OBJECT_METHOD_A)) };
        // SAFETY: `method` is a method of `object`'s class whose arguments
        // are those of `args`, in order.
        let r = unsafe { call(self.env, object, method, args.as_ptr()) };
        self.thrown("calling a method")?;
        Ok(r)
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        if self.detach {
            // SAFETY: `vm` is live, and `DetachCurrentThread` is at its index.
            let detach = unsafe { function(self.vm, VM_DETACH) };
            // SAFETY: the pointer is `DetachCurrentThread`, of this
            // signature.
            let detach: unsafe extern "C" fn(Vm) -> i32 = unsafe { std::mem::transmute(detach) };
            // SAFETY: this thread was attached by `new`, and nothing of its
            // environment is used after.
            unsafe { detach(self.vm) };
        }
    }
}

/// Fails for what a `VpnService.Builder` cannot hold. A route's gateway is
/// the description's: every route of the tunnel leads into it alike, so it
/// changes nothing of where a packet goes, and an emulated TAP interface
/// takes its next hop from it. Every route of the tunnel is taken over the
/// system's, so each is preferred, and none can be kept in reserve.
fn check(settings: &Settings) -> io::Result<()> {
    for r in &settings.routes {
        if r.table().is_some()
            || r.is_scoped()
            || r.preference() == Some(crate::Preference::Reserve)
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "a route in a table, scoped or in reserve is not supported on android: {r}"
                ),
            ));
        }
    }
    if settings.addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Android establishes a tunnel only with an address",
        ));
    }
    // A builder's name servers answer every name: it has no domains of
    // their own.
    if settings
        .resolvers
        .as_ref()
        .is_some_and(|r| !r.domains().is_empty())
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "resolvers for some domains alone are not supported on android",
        ));
    }
    Ok(())
}

/// Fails for a route in reserve of `routes` that a `VpnService.Builder`
/// could not hold once the crate puts it in the tunnel, as it does while
/// the system has no route to its destination: checked before anything is
/// established, since a refusal after would leave the tunnel the new one
/// took the place of down.
pub(crate) fn check_reserve(routes: &[Route]) -> io::Result<()> {
    let reserve = || {
        routes
            .iter()
            .filter(|r| r.preference() == Some(crate::Preference::Reserve) && !r.is_scoped())
    };
    // The tunnel holds no more routes in reserve than this: one past it
    // would be found missing only after the tunnel it takes the place of
    // went down.
    if reserve().count() > crate::reserve::MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "more than {} routes in reserve in a tunnel",
                crate::reserve::MAX
            ),
        ));
    }
    for r in reserve() {
        let taken = r.held_preference(None).without_mtu();
        check(&Settings {
            routes: vec![taken],
            addresses: vec![Prefix::host(taken.destination().address())],
            ..Settings::default()
        })?;
    }
    Ok(())
}

/// The descriptor of the app's tunnel, which alone may renew itself: a tunnel
/// the system took down must not come back over the one after it. The device
/// keeps its descriptor number across a renewal. A tunnel that went without
/// [`Tunnel::close`] leaves its number here, so [`taken`] asks the system.
static ACTIVE: Mutex<Option<RawFd>> = Mutex::new(None);

/// How many times a tunnel established anew was put in its device's place.
static RENEWALS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Returns how many times a tunnel was put in its device's place, for
/// [`renewed_since`]: read before the device is.
pub(crate) fn renewals() -> u64 {
    RENEWALS.load(Ordering::Acquire)
}

/// Returns whether a tunnel was put in its device's place since `before`,
/// which it brings up to date, once a change in progress has ended: a call
/// on a device that failed is then made again, since what failed was the
/// tunnel the change took down. Returns `None` where the change goes on past
/// `end`.
pub(crate) fn renewed_since(before: &mut u64, end: Option<Instant>) -> Option<bool> {
    // Held from before the system takes the old tunnel down until the new
    // one has the device's number.
    let _active = loop {
        match ACTIVE.try_lock() {
            Ok(active) => break active,
            Err(std::sync::TryLockError::Poisoned(p)) => break p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {}
        }
        let left = end.map(|end| end.saturating_duration_since(Instant::now()));
        if left.is_some_and(|left| left.is_zero()) {
            return None;
        }
        let pause = Duration::from_millis(2);
        std::thread::sleep(left.map_or(pause, |left| left.min(pause)));
    };
    let now = renewals();
    Some(std::mem::replace(before, now) != now)
}

/// Fails with [`io::ErrorKind::AlreadyExists`] where the app's tunnel is an
/// interface already: the system would take it down for another.
pub(crate) fn check_free() -> io::Result<()> {
    let active = ACTIVE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    taken(*active)
}

/// Does what [`check_free`] says for the tunnel `active`, whose hold the
/// caller keeps. One the system took down, for another VPN or because its
/// user turned it off, is in nobody's way: Android leaves the interface of
/// such a tunnel switched off until its descriptor closes.
fn taken(active: Option<RawFd>) -> io::Result<()> {
    let Some(name) = active.and_then(super::tun_name) else {
        return Ok(());
    };
    if crate::sys::system_interfaces()?
        .iter()
        .any(|i| i.name == name && i.up)
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("the app's tunnel is the interface {name} already"),
        ));
    }
    Ok(())
}

/// Builds a `VpnService.Builder` of `service` from `settings`, establishes
/// the app's tunnel where it has none, and returns its descriptor, which the
/// caller owns. Where the system does not route into it in time, the tunnel
/// is closed.
pub(crate) fn establish(
    vm: usize,
    service: usize,
    name: &str,
    settings: &Settings,
) -> io::Result<RawFd> {
    let mut active = ACTIVE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    taken(*active)?;
    let before = left_behind(vm, service)?;
    let replaced = AtomicBool::new(false);
    let result = begin(vm, service, name, settings, &replaced);
    if replaced.load(Ordering::Acquire) {
        *active = None;
    }
    let fd = result?;
    if let Err(e) = await_routed(vm, service, fd, &settings.lone_addresses(), before.as_ref()) {
        // SAFETY: `fd` is the tunnel's descriptor, which this function
        // owns until it returns, and is closed once.
        unsafe { close(fd) };
        return Err(e);
    }
    *active = Some(fd);
    Ok(fd)
}

/// Builds a `VpnService.Builder` of `service` from `settings`, establishes
/// the tunnel, and returns its descriptor, which the caller owns, without
/// waiting for the system to route into it. `established` is set once the
/// system has established it: a tunnel that was there before is then down,
/// even where this fails after.
fn begin(
    vm: usize,
    service: usize,
    name: &str,
    settings: &Settings,
    established: &AtomicBool,
) -> io::Result<RawFd> {
    check(settings)?;
    let env = Attached::new(vm)?;
    let service = service as JObject;
    env.framed(|| build(&env, service, name, settings, established))
}

/// Waits until the system routes the app's traffic into the tunnel whose
/// descriptor is `fd`: Android does so a moment after it hands the tunnel
/// over, and until then what the app sends leaves by the network it had.
/// `before` is the VPN's network that was there before this one.
fn await_routed(
    vm: usize,
    service: usize,
    fd: RawFd,
    addresses: &[Prefix],
    before: Option<&Active>,
) -> io::Result<()> {
    let env = Attached::new(vm)?;
    let service = service as JObject;
    env.framed(|| routed_fd(&env, service, fd, addresses, before))
}

/// Returns the VPN's network that is there before a new tunnel, if any.
/// Where the interface it was on is gone, as a killed run's goes with its
/// process, Android is taking the network down, and this waits for that, so
/// that the network is not taken for the new tunnel's.
fn left_behind(vm: usize, service: usize) -> io::Result<Option<Active>> {
    let end = Instant::now() + ROUTED;
    loop {
        let before = active_now(vm, service)?;
        let ending = before.as_ref().is_some_and(|b| {
            crate::system::interfaces().is_ok_and(|all| all.iter().all(|i| i.name != b.name))
        });
        if !ending || Instant::now() >= end {
            return Ok(before);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Returns the app's active network where it is a VPN's.
fn active_now(vm: usize, service: usize) -> io::Result<Option<Active>> {
    let env = Attached::new(vm)?;
    let service = service as JObject;
    env.framed(|| {
        let manager = env.connectivity(service)?;
        let found = Connectivity::find(&env).and_then(|m| active(&env, manager, &m));
        env.drop_local(manager);
        found
    })
}

/// Makes the builder, gives it `settings`, and returns the descriptor of
/// the tunnel it establishes, setting `established` once the system has
/// established it. The caller's frame releases the references.
fn build(
    env: &Attached,
    service: JObject,
    name: &str,
    settings: &Settings,
    established: &AtomicBool,
) -> io::Result<RawFd> {
    let class = env.find(BUILDER)?;
    let init = env.method(class, "<init>", "(Landroid/net/VpnService;)V")?;
    // The constructor takes one `VpnService`, the global reference the app
    // handed over.
    let builder = env.new_object(class, init, &[Value { object: service }])?;
    let returns = |args: &str| format!("({args}){RETURNS_BUILDER}");
    // Each method returns the builder again, a reference released at once,
    // as each string is: a description of many routes holds few at a time.
    let call = |method: &str, signature: String, args: &[Value]| -> io::Result<()> {
        let m = env.method(class, method, &signature)?;
        let same = env.call(builder, m, args)?;
        env.drop_local(same);
        Ok(())
    };
    let with_text = |method: &str, text: &str, len: Option<u8>| -> io::Result<()> {
        let s = env.string(text)?;
        let result = match len {
            Some(len) => call(
                method,
                returns("Ljava/lang/String;I"),
                &[
                    Value { object: s },
                    Value {
                        int: i32::from(len),
                    },
                ],
            ),
            None => call(
                method,
                returns("Ljava/lang/String;"),
                &[Value { object: s }],
            ),
        };
        env.drop_local(s);
        result
    };
    with_text("setSession", name, None)?;
    if let Some(mtu) = settings.mtu {
        let mtu = i32::try_from(mtu).unwrap_or(i32::MAX);
        call("setMtu", returns("I"), &[Value { int: mtu }])?;
    }
    for a in &settings.lone_addresses() {
        with_text("addAddress", &a.address().to_string(), Some(a.prefix_len()))?;
    }
    let routed = settings.routed();
    for r in &routed {
        let dst = r.destination();
        with_text(
            "addRoute",
            &dst.address().to_string(),
            Some(dst.prefix_len()),
        )?;
    }
    // Android blocks a version the tunnel has no address or route of,
    // unless told to let it by; a description changes nothing of a
    // version it does not name, as on every other system.
    for (ipv6, family) in [(false, AF_INET), (true, AF_INET6)] {
        if !routed
            .iter()
            .any(|r| r.destination().address().is_ipv6() == ipv6)
        {
            call("allowFamily", returns("I"), &[Value { int: family }])?;
        }
    }
    for s in settings
        .resolvers
        .iter()
        .flat_map(crate::Resolvers::servers)
    {
        with_text("addDnsServer", &s.to_string(), None)?;
    }
    let establish = env.method(class, "establish", "()Landroid/os/ParcelFileDescriptor;")?;
    // Found before the tunnel is established, so that no failure to find
    // them leaves the tunnel's descriptor to the collector.
    let pfd_class = env.find(c"android/os/ParcelFileDescriptor")?;
    let detach = env.method(pfd_class, "detachFd", "()I")?;
    let close = env.method(pfd_class, "close", "()V")?;
    let pfd = env.call(builder, establish, &[])?;
    if pfd.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the system refused the tunnel: the app is not prepared as a VPN, or was revoked",
        ));
    }
    established.store(true, Ordering::Release);
    let fd = match env.call_int(pfd, detach, &[]) {
        Ok(fd) => fd,
        Err(e) => {
            // The tunnel's descriptor is closed now, not when the
            // collector comes to the object that holds it.
            let _ = env.call_void(pfd, close, &[]);
            return Err(e);
        }
    };
    if fd < 0 {
        return Err(io::Error::other(
            "the system gave no descriptor for the tunnel",
        ));
    }
    Ok(fd)
}

/// Waits until the system routes the app's traffic into the tunnel whose
/// descriptor is `fd`.
fn routed_fd(
    env: &Attached,
    service: JObject,
    fd: RawFd,
    addresses: &[Prefix],
    before: Option<&Active>,
) -> io::Result<()> {
    // SAFETY: `fd` is the tunnel's descriptor, which the caller owns; the
    // `File` is never dropped, so it does not close it.
    let file = std::mem::ManuallyDrop::new(unsafe {
        <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd)
    });
    let (name, _) = super::name_index(&file)?;
    routed(env, service, &name, addresses, before)
}

/// The methods of Android's connectivity classes that the wait for a
/// routed tunnel calls.
struct Connectivity {
    active: JMethod,
    capabilities: JMethod,
    link: JMethod,
    has_transport: JMethod,
    interface: JMethod,
    addresses: JMethod,
    shown: JMethod,
    handle: JMethod,
}

impl Connectivity {
    fn find(env: &Attached) -> io::Result<Connectivity> {
        let methods = |class: &std::ffi::CStr, wanted: &[(&str, &str)]| {
            let c = env.find(class)?;
            let found: io::Result<Vec<JMethod>> =
                wanted.iter().map(|(n, s)| env.method(c, n, s)).collect();
            env.drop_local(c);
            found
        };
        let manager = methods(
            c"android/net/ConnectivityManager",
            &[
                ("getActiveNetwork", "()Landroid/net/Network;"),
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
        let caps = methods(
            c"android/net/NetworkCapabilities",
            &[("hasTransport", "(I)Z")],
        )?;
        let link = methods(
            c"android/net/LinkProperties",
            &[
                ("getInterfaceName", "()Ljava/lang/String;"),
                ("getLinkAddresses", "()Ljava/util/List;"),
            ],
        )?;
        let network = methods(c"android/net/Network", &[("getNetworkHandle", "()J")])?;
        let object = methods(c"java/lang/Object", &[("toString", "()Ljava/lang/String;")])?;
        Ok(Connectivity {
            active: manager[0],
            capabilities: manager[1],
            link: manager[2],
            has_transport: caps[0],
            interface: link[0],
            addresses: link[1],
            shown: object[0],
            handle: network[0],
        })
    }
}

/// Adds what reading the active network needs to an error of it.
fn denied(e: &io::Error) -> io::Error {
    io::Error::new(
        e.kind(),
        format!("{e}: reading the app's active network needs the permission ACCESS_NETWORK_STATE"),
    )
}

/// Waits until the system routes the app's traffic into its tunnel: until
/// the app's active network is one of the VPN transport on the interface
/// `name`, the tunnel's own, with each of its `addresses`. Android gives a
/// new tunnel the name of one it has closed, so the name alone does not
/// tell the two apart. Nor do the addresses where a program that was killed
/// starts again: Android still lists the killed one's network, `before`, for
/// a moment, which [`left_behind`] waits for. What is still there after that
/// is taken for the new tunnel's only once it has stayed for [`LEFTOVER`],
/// since Android may give a tunnel the network of
/// the one it follows.
fn routed(
    env: &Attached,
    service: JObject,
    name: &str,
    addresses: &[Prefix],
    before: Option<&Active>,
) -> io::Result<()> {
    let manager = env.connectivity(service)?;
    let result = (|| {
        let methods = Connectivity::find(env)?;
        let began = Instant::now();
        let end = began + ROUTED;
        loop {
            if let Some(now) = active(env, manager, &methods)?
                && now.name == name
                && addresses.iter().all(|a| now.addresses.contains(a))
            {
                let leftover = before.is_some_and(|b| b.handle == now.handle && b.name == now.name);
                if !leftover || began.elapsed() >= LEFTOVER {
                    return Ok(());
                }
            }
            if Instant::now() >= end {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the system did not route the app's traffic into its tunnel",
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })();
    env.drop_local(manager);
    result
}

/// How long a network that was there before a tunnel may outlast the tunnel
/// it was of.
const LEFTOVER: Duration = Duration::from_secs(1);

/// The app's active network, a VPN's.
struct Active {
    handle: i64,
    name: String,
    addresses: Vec<Prefix>,
}

/// Returns the app's active network where it is a VPN's.
fn active(env: &Attached, manager: JObject, methods: &Connectivity) -> io::Result<Option<Active>> {
    let network = env
        .call(manager, methods.active, &[])
        .map_err(|e| denied(&e))?;
    if network.is_null() {
        return Ok(None);
    }
    let found = (|| {
        let caps = env
            .call(manager, methods.capabilities, &[Value { object: network }])
            .map_err(|e| denied(&e))?;
        let vpn = if caps.is_null() {
            Ok(false)
        } else {
            env.call_bool(caps, methods.has_transport, &[Value { int: TRANSPORT_VPN }])
        };
        env.drop_local(caps);
        if !vpn? {
            return Ok(None);
        }
        let link = env
            .call(manager, methods.link, &[Value { object: network }])
            .map_err(|e| denied(&e))?;
        if link.is_null() {
            return Ok(None);
        }
        let shown_name = env.call(link, methods.interface, &[]);
        let list = env.call(link, methods.addresses, &[]);
        env.drop_local(link);
        let (shown_name, list) = (shown_name?, list?);
        let on = env.text(shown_name);
        env.drop_local(shown_name);
        // The list as text: its addresses, each `address/length`.
        let text = if list.is_null() {
            Ok(String::new())
        } else {
            let shown = env.call(list, methods.shown, &[]);
            env.drop_local(list);
            let shown = shown?;
            // Room for every address a description may hold, each at its
            // longest with what Android prints beside it.
            let text = env.text_of(shown, crate::MAX_ENTRIES * 128);
            env.drop_local(shown);
            text
        };
        let text = text?;
        // Read as addresses, since the system's printer and the crate's
        // may write one address two ways.
        let held: Vec<Prefix> = text
            .split(|c: char| c == '[' || c == ']' || c == ',' || c.is_whitespace())
            .filter_map(|t| t.parse().ok())
            .collect();
        Ok(Some(Active {
            handle: env.call_long(network, methods.handle)?,
            name: on?,
            addresses: held,
        }))
    })();
    env.drop_local(network);
    found
}

/// The settings of a `VpnService`'s tunnel, and the descriptor that the
/// device reads and writes.
#[derive(Debug)]
pub(crate) struct Tunnel {
    vm: usize,
    service: usize,
    name: String,
    fd: RawFd,
    /// The settings a change in progress has given so far, which the next
    /// [`Tunnel::commit`] establishes.
    settings: Mutex<Settings>,
    /// The settings the tunnel was last established with. Its lock is
    /// held while the tunnel is established anew, so one change at a time
    /// puts a descriptor in the device's place.
    established: Mutex<Settings>,
    /// Whether the device's number holds a live tunnel: not after one
    /// established anew could not be put in its place, which took the old
    /// one down.
    live: AtomicBool,
    /// Set when the interface goes, before its device closes the number:
    /// nothing is established after.
    closed: AtomicBool,
    /// The index of the interface the tunnel is now, under which the crate
    /// keeps what it holds of it.
    index: std::sync::atomic::AtomicU32,
    /// Whether a tunnel established anew is another interface than the
    /// crate keeps its records under, as where its index could not be
    /// read: the next look at its state moves them.
    unpublished: AtomicBool,
    /// The socket the index of a tunnel established anew is read through,
    /// opened with the tunnel, so that reading it needs no descriptor a
    /// process at its limit may lack at that moment.
    lookup: Option<std::os::fd::OwnedFd>,
}

impl Tunnel {
    pub(crate) fn new(
        vm: usize,
        service: usize,
        name: &str,
        index: u32,
        fd: RawFd,
        established: Settings,
    ) -> Tunnel {
        Tunnel {
            vm,
            service,
            name: name.to_string(),
            fd,
            settings: Mutex::new(established.clone()),
            established: Mutex::new(established),
            live: AtomicBool::new(true),
            closed: AtomicBool::new(false),
            index: std::sync::atomic::AtomicU32::new(index),
            unpublished: AtomicBool::new(false),
            lookup: super::lookup_socket(),
        }
    }

    /// Returns the index of the interface the tunnel is now.
    pub(crate) fn index(&self) -> u32 {
        self.index.load(Ordering::Acquire)
    }

    /// Files what the crate keeps of the tunnel under the index of the
    /// interface it is now, with the hold on its settings, which every
    /// renewal takes, held by the caller: so each move is made in the
    /// order of the renewals, and none of an earlier one comes after a
    /// later one's.
    ///
    /// The index is read through the socket the tunnel keeps, which needs
    /// no new descriptor; where the tunnel could not open one, reading it
    /// takes a descriptor, which a process at its limit may lack for a
    /// moment, so it is tried a few times, for at most [`PUBLISH`].
    ///
    /// # Errors
    ///
    /// Fails where the index cannot be read: the tunnel is marked as one
    /// whose index is not filed, which the next reading of its state tries
    /// again, and fails while it cannot.
    fn publish(&self) -> io::Result<()> {
        // SAFETY: `fd` is the tunnel's descriptor, which the device owns
        // and has not closed while the hold on the settings is held; the
        // `File` is never dropped, so it does not close it.
        let file = std::mem::ManuallyDrop::new(unsafe {
            <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(self.fd)
        });
        let end = crate::deadline(PUBLISH);
        let (name, index) = loop {
            match super::name_index_through(&file, self.lookup.as_ref()) {
                Ok(found) => break found,
                Err(e) if Instant::now() >= end => {
                    self.unpublished.store(true, Ordering::Release);
                    return Err(io::Error::new(
                        e.kind(),
                        format!("reading the index of the tunnel established anew: {e}"),
                    ));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        let old = self.index.swap(index, Ordering::AcqRel);
        if old != index {
            crate::state::moved_from(old, name, index);
        }
        self.unpublished.store(false, Ordering::Release);
        Ok(())
    }

    fn established(&self) -> io::Result<MutexGuard<'_, Settings>> {
        self.established
            .lock()
            .map_err(|_| io::Error::other("the tunnel's settings were poisoned"))
    }

    /// Ends the tunnel's changes: the interface is going, and its device
    /// closes the descriptor's number next. A change in progress on
    /// another thread, such as a route in reserve moving, finishes first,
    /// and none establishes a tunnel after, which would land on a number
    /// that is closed or another descriptor's.
    pub(crate) fn close(&self) {
        let _established = self
            .established
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        // The app may have another tunnel from here on.
        let mut active = ACTIVE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *active == Some(self.fd) {
            *active = None;
        }
    }

    fn settings(&self) -> io::Result<MutexGuard<'_, Settings>> {
        self.settings
            .lock()
            .map_err(|_| io::Error::other("the tunnel's settings were poisoned"))
    }

    pub(crate) fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        self.settings()?.mtu = Some(mtu);
        Ok(())
    }

    pub(crate) fn add_address(&self, address: Prefix, bare: bool) -> io::Result<()> {
        self.settings()?.add_address(address, bare);
        Ok(())
    }

    pub(crate) fn remove_address(&self, address: Prefix) -> io::Result<()> {
        self.settings()?.remove_address(address);
        Ok(())
    }

    pub(crate) fn add_route(&self, route: &Route) -> io::Result<()> {
        check(&Settings {
            routes: vec![*route],
            addresses: vec![Prefix::host(route.destination().address())],
            ..Settings::default()
        })?;
        self.settings()?.add_route(route);
        Ok(())
    }

    pub(crate) fn remove_route(&self, route: &Route) -> io::Result<()> {
        self.settings()?.routes.retain(|r| r != route);
        Ok(())
    }

    /// Returns the settings a change in progress has given so far.
    pub(crate) fn pending(&self) -> Option<Settings> {
        self.settings().ok().map(|s| s.clone())
    }

    /// Puts `settings`, from before a change that failed, back in place of
    /// what the change has given, as [`Settings::put_back`] does, which the
    /// next [`Tunnel::commit`] establishes: under the hold every change of
    /// the settings takes, so no route moved meanwhile is lost.
    pub(crate) fn put_back(&self, settings: Settings) {
        if let Ok(mut s) = self.settings() {
            s.put_back(settings);
        }
    }

    /// Keeps the socket `fd` out of the tunnel, with
    /// `VpnService.protect(int)`: its connections leave by the network the
    /// system would use without the VPN.
    pub(crate) fn protect(&self, fd: i32) -> io::Result<()> {
        let env = Attached::new(self.vm)?;
        let class = env.find(c"android/net/VpnService")?;
        let method = env.method(class, "protect", "(I)Z");
        env.drop_local(class);
        // `protect` takes one int, the socket, of the `VpnService` the app
        // handed over, and returns a boolean.
        let kept = env.call_bool(self.service as JObject, method?, &[Value { int: fd }])?;
        if !kept {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the system did not keep the socket out of the tunnel",
            ));
        }
        Ok(())
    }

    pub(crate) fn set_resolvers(&self, resolvers: Option<&crate::Resolvers>) -> io::Result<()> {
        check(&Settings {
            addresses: vec![
                "10.0.0.1/32"
                    .parse()
                    .map_err(|_| io::Error::other("an address"))?,
            ],
            resolvers: resolvers.cloned(),
            ..Settings::default()
        })?;
        self.settings()?.resolvers = resolvers.cloned();
        Ok(())
    }

    /// Establishes the tunnel anew with `next` and puts the new descriptor
    /// in place of the device's, with `established` the caller's hold on
    /// the settings it was last established with. The device's wakers then
    /// take the number again: closing the tunnel it was took it out of
    /// their `epoll` descriptors, and a runtime that waits on one would
    /// never hear of a packet of the new tunnel.
    ///
    /// Once the system has established the new tunnel, the old one is
    /// down. The new one is therefore put in place before anything else
    /// that can fail, and is the tunnel from then on.
    fn renew(&self, established: &mut Settings, next: Settings) -> io::Result<()> {
        let active = ACTIVE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *active != Some(self.fd) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "another VPN has replaced the tunnel",
            ));
        }
        let replaced = AtomicBool::new(false);
        let fd = match begin(self.vm, self.service, &self.name, &next, &replaced) {
            Ok(fd) => fd,
            Err(e) => {
                // Established, yet without a descriptor to put in place.
                if replaced.load(Ordering::Acquire) {
                    self.live.store(false, Ordering::Release);
                }
                return Err(e);
            }
        };
        // SAFETY: `dup3` takes two descriptors, the new tunnel's and the
        // device's, which it closes first, and a flag; it touches no
        // memory of ours. The device's number is open: the `Device` that
        // owns it is dropped after the interface, since `Tun` and `Tap`
        // declare their interface first, and the interface's drop calls
        // `close`, which waits for this change and stops every later one.
        let r = unsafe { dup3(fd, self.fd, O_CLOEXEC) };
        let e = io::Error::last_os_error();
        // SAFETY: `fd` is the descriptor `begin` handed over, closed
        // once, now that the device's number holds it.
        unsafe { close(fd) };
        if r < 0 {
            self.live.store(false, Ordering::Release);
            return Err(e);
        }
        self.live.store(true, Ordering::Release);
        RENEWALS.fetch_add(1, Ordering::AcqRel);
        crate::sys::waker::renewed(self.fd);
        // An index not filed now is filed by the next reading of the
        // tunnel's state, which fails until it is.
        let _ = self.publish();
        *established = next;
        Ok(())
    }

    /// Establishes the tunnel anew where its settings changed. Where the
    /// system does not say in time that it routes into the new tunnel,
    /// this fails, and the new tunnel stays: it is the only one there is.
    ///
    /// The settings are taken while the tunnel's are held, as
    /// [`Tunnel::route_now`] changes both under that hold: taken before,
    /// they could miss a route that a change on another thread
    /// established meanwhile, and establish the tunnel without it.
    pub(crate) fn commit(&self) -> io::Result<()> {
        let mut established = self.established()?;
        let s = self.settings()?.clone();
        if self.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        // A tunnel that is down is established again, whatever it held.
        if *established == s && self.live.load(Ordering::Acquire) {
            return Ok(());
        }
        let addresses = s.lone_addresses();
        self.renew(&mut established, s)?;
        // The old tunnel's interface was there until now, so the new one has
        // another name.
        await_routed(self.vm, self.service, self.fd, &addresses, None)?;
        // The program reads the new interface's index once this returns.
        if self.unpublished.load(Ordering::Acquire) {
            self.publish()?;
        }
        Ok(())
    }

    /// Adds `route` to the tunnel, or with `false` removes it, and
    /// establishes the tunnel with that change alone, at once: for the
    /// routes the crate moves by itself, a route in reserve or one from an
    /// advertisement, on a thread of its own.
    ///
    /// The tunnel is established from the settings it holds, never from
    /// those a change in progress on another thread has half given, which
    /// that change's own [`Tunnel::commit`] establishes whole; they get the
    /// route too once the tunnel holds it, and not where this fails.
    pub(crate) fn route_now(&self, route: &Route, add: bool) -> io::Result<()> {
        let change = |settings: &mut Settings| {
            if add {
                settings.add_route(route);
            } else {
                settings.routes.retain(|r| r != route);
            }
        };
        if add {
            check(&Settings {
                routes: vec![*route],
                addresses: vec![Prefix::host(route.destination().address())],
                ..Settings::default()
            })?;
        }
        let mut established = self.established()?;
        if self.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut next = established.clone();
        change(&mut next);
        if next != *established || !self.live.load(Ordering::Acquire) {
            let addresses = next.lone_addresses();
            self.renew(&mut established, next)?;
            // The tunnel holds the route from here, whether or not the
            // system says in time that it routes into it: a failure told
            // now would have the caller record the opposite of what the
            // tunnel holds.
            let _ = await_routed(self.vm, self.service, self.fd, &addresses, None);
        }
        change(&mut *self.settings()?);
        Ok(())
    }

    /// Returns what the tunnel holds: Android gives an app no way to read
    /// its tunnel's settings back, so these are the settings the system
    /// took when it established the tunnel.
    pub(crate) fn state(&self) -> io::Result<State> {
        // Held while the descriptor is read: the interface's going waits
        // for it, so the number is still the tunnel's.
        let established = self.established()?;
        // A tunnel established anew is another interface, whose descriptor
        // took the old one's number: each renewal moved what the crate
        // keeps to it, and one whose index could not be read is moved now.
        if !self.closed.load(Ordering::Acquire) && self.unpublished.load(Ordering::Acquire) {
            self.publish()?;
        }
        let moved = None;
        let s = established.clone();
        drop(established);
        Ok(State {
            mtu: s.mtu.unwrap_or(0),
            // A replacement takes the old VPN down even while the app
            // holds its device and the last settings still match.
            up: self.live.load(Ordering::Acquire)
                && *ACTIVE
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    == Some(self.fd),
            mac: None,
            addresses: s.addresses,
            routes: s.routes,
            mtus_differ: false,
            moved,
        })
    }
}

/// How long a renewal tries to read the new tunnel's index.
const PUBLISH: Duration = Duration::from_millis(200);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_in_reserve_is_held_to_what_a_builder_takes() {
        let dst: Prefix = "10.8.0.0/16".parse().unwrap();
        assert!(check_reserve(&[Route::new(dst).reserve()]).is_ok());
        assert_eq!(
            check_reserve(&[Route::new(dst).with_table(100).reserve()])
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        // A route not in reserve is checked where it is given.
        assert!(check_reserve(&[Route::new(dst).with_table(100)]).is_ok());
        // As many routes in reserve as a tunnel holds, and one more.
        let many: Vec<Route> = (0..=crate::reserve::MAX)
            .map(|n| {
                let n = u32::try_from(n).unwrap();
                Route::new(
                    Prefix::new(std::net::Ipv4Addr::from(0x0a00_0000 | (n << 8)).into(), 24)
                        .unwrap(),
                )
                .reserve()
            })
            .collect();
        assert!(check_reserve(&many[..crate::reserve::MAX]).is_ok());
        assert_eq!(
            check_reserve(&many).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn what_a_builder_cannot_hold_is_refused() {
        let ok = Settings {
            mtu: Some(1400),
            addresses: vec!["10.7.0.1/24".parse().unwrap()],
            bare: Vec::new(),
            routes: vec!["0.0.0.0/0".parse().unwrap()],
            resolvers: Some(crate::Resolvers::new(["10.7.0.53".parse().unwrap()])),
        };
        assert!(check(&ok).is_ok());
        let mut split = ok.clone();
        split.resolvers = split.resolvers.map(|r| r.with_domain("corp.example"));
        assert_eq!(
            check(&split).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let mut gw = ok.clone();
        gw.routes.push(
            Route::new("10.8.0.0/16".parse().unwrap())
                .with_gateway("10.7.0.9".parse().unwrap())
                .preferred(),
        );
        assert!(check(&gw).is_ok());
        let mut table = ok.clone();
        table
            .routes
            .push(Route::new("10.8.0.0/16".parse().unwrap()).with_table(5));
        assert_eq!(
            check(&table).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            check(&Settings::default()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(size_of::<Value>(), 8);
    }
}
