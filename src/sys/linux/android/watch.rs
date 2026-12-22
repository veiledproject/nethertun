//! Android: a watch told of each change of the system's networks, as the
//! desktops' watches are told by the kernel. Android lets an app hear of
//! no change through netlink, and tells it through
//! `ConnectivityManager.NetworkCallback` alone, a class to extend. The
//! crate writes that class itself, in a Dalvik executable it builds in
//! memory: `nethertun.RouteWatch`, whose methods are native and bound
//! here. It loads it with `InMemoryDexClassLoader`, Android 8's, registers
//! it for every network, and each call wakes the watches through an
//! `eventfd` of each. Before Android 8 the watch compares instead.
//!
//! The calls safe Rust cannot make are here: the JNI functions, each found
//! by its documented index and typed to its own signature; `eventfd` and
//! `write`; and the native methods the VM calls.

use std::ffi::{c_char, c_int, c_void};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use super::{Attached, Env, JMethod, JObject, Value};

unsafe extern "C" {
    fn eventfd(initial: u32, flags: c_int) -> c_int;
    fn write(fd: c_int, buf: *const c_void, len: usize) -> isize;
}

const EFD_CLOEXEC: c_int = 0o2_000_000;
const EFD_NONBLOCK: c_int = 0o4000;
const NEW_GLOBAL_REF: usize = 21;
const CALL_VOID_METHOD_A: usize = 63;
const REGISTER_NATIVES: usize = 215;
const NEW_DIRECT_BYTE_BUFFER: usize = 229;
/// `NetworkCapabilities.NET_CAPABILITY_NOT_VPN`, which a request has by
/// default and the watch takes away, to hear of VPNs too.
const NOT_VPN: i32 = 15;
/// The most watches told at once.
const MAX_WATCHES: usize = 64;

/// The `eventfd` of each live watch.
static WATCHES: Mutex<Vec<Weak<File>>> = Mutex::new(Vec::new());
/// Whether the callback is registered. A registration that failed is
/// tried again by the next watch, since what made it fail may have
/// passed, such as an app that had not handed over its `VpnService` yet.
static REGISTERED: Mutex<bool> = Mutex::new(false);
/// The class's executable, built once: the VM reads it where it is for
/// as long as the process lives.
static DEX: OnceLock<Vec<u8>> = OnceLock::new();

/// Wakes every live watch.
fn tell() {
    let mut all = WATCHES.lock().unwrap_or_else(PoisonError::into_inner);
    all.retain(|w| w.strong_count() > 0);
    for w in all.iter() {
        if let Some(f) = w.upgrade() {
            let one = 1u64;
            // SAFETY: `write` reads the 8 bytes of `one` and adds them to
            // the `eventfd`'s count; it keeps no pointer.
            let _ = unsafe { write(f.as_raw_fd(), (&raw const one).cast(), 8) };
        }
    }
}

/// `onAvailable(Network)` and `onLost(Network)`.
extern "C" fn one(_env: Env, _this: JObject, _network: JObject) {
    tell();
}

/// `onLinkPropertiesChanged(Network, LinkProperties)` and
/// `onCapabilitiesChanged(Network, NetworkCapabilities)`.
extern "C" fn two(_env: Env, _this: JObject, _network: JObject, _what: JObject) {
    tell();
}

/// Returns an `eventfd` that the callback wakes at each change of the
/// system's networks, registering the callback the first time.
///
/// # Errors
///
/// Fails where the callback could not be registered, as before Android 8.
pub(crate) fn socket() -> io::Result<Arc<File>> {
    {
        let mut registered = REGISTERED.lock().unwrap_or_else(PoisonError::into_inner);
        if !*registered {
            super::system::app()
                .and_then(|(env, context)| env.framed(|| register(&env, context)))
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!("the network callback could not be registered: {e}"),
                    )
                })?;
            *registered = true;
        }
    }
    // SAFETY: `eventfd` takes two integers and returns a new descriptor or
    // -1; it reads and writes no memory of ours.
    let fd = unsafe { eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a descriptor the kernel has just opened for us, that
    // nothing else holds.
    let file = Arc::new(unsafe { File::from_raw_fd(fd) });
    let mut all = WATCHES.lock().unwrap_or_else(PoisonError::into_inner);
    all.retain(|w| w.strong_count() > 0);
    if all.len() >= MAX_WATCHES {
        return Err(io::Error::other("too many watches"));
    }
    all.push(Arc::downgrade(&file));
    Ok(file)
}

/// `JNINativeMethod`.
#[repr(C)]
struct NativeMethod {
    name: *const c_char,
    signature: *const c_char,
    function: *mut c_void,
}

/// The name of the class, as `loadClass` takes it.
const CLASS: &str = "nethertun.RouteWatch";

/// Loads the class, binds its methods, and registers an instance for every
/// network. The caller's frame releases the local references, however
/// this ends.
fn register(env: &Attached, context: JObject) -> io::Result<()> {
    let dex: &'static [u8] = DEX.get_or_init(dex);
    // SAFETY: the pointer is `NewDirectByteBuffer`, of this signature.
    let new_buffer: unsafe extern "C" fn(Env, *mut c_void, i64) -> JObject =
        unsafe { std::mem::transmute(env.function(NEW_DIRECT_BYTE_BUFFER)) };
    // SAFETY: the buffer covers `dex`, which lives as long as the process,
    // and the loader only reads it.
    let buffer = unsafe {
        new_buffer(
            env.env,
            dex.as_ptr().cast_mut().cast(),
            i64::try_from(dex.len()).unwrap_or(0),
        )
    };
    env.thrown("making a buffer of the class")?;
    if buffer.is_null() {
        return Err(io::Error::other("no buffer of the class could be made"));
    }
    let loader_class = env.find(c"dalvik/system/InMemoryDexClassLoader")?;
    let context_class = env.find(c"android/content/Context")?;
    let get_loader = env.method(context_class, "getClassLoader", "()Ljava/lang/ClassLoader;")?;
    let parent = env.call(context, get_loader, &[])?;
    let init = env.method(
        loader_class,
        "<init>",
        "(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V",
    )?;
    let loader = env.new_object(
        loader_class,
        init,
        &[Value { object: buffer }, Value { object: parent }],
    )?;
    let class_loader = env.find(c"java/lang/ClassLoader")?;
    let load = env.method(
        class_loader,
        "loadClass",
        "(Ljava/lang/String;)Ljava/lang/Class;",
    )?;
    let name = env.string(CLASS)?;
    let class = env.call(loader, load, &[Value { object: name }])?;
    if class.is_null() {
        return Err(io::Error::other("the class did not load"));
    }
    let one_arg = c"(Landroid/net/Network;)V";
    let methods = [
        NativeMethod {
            name: c"onAvailable".as_ptr(),
            signature: one_arg.as_ptr(),
            function: one as *mut c_void,
        },
        NativeMethod {
            name: c"onLost".as_ptr(),
            signature: one_arg.as_ptr(),
            function: one as *mut c_void,
        },
        NativeMethod {
            name: c"onLinkPropertiesChanged".as_ptr(),
            signature: c"(Landroid/net/Network;Landroid/net/LinkProperties;)V".as_ptr(),
            function: two as *mut c_void,
        },
        NativeMethod {
            name: c"onCapabilitiesChanged".as_ptr(),
            signature: c"(Landroid/net/Network;Landroid/net/NetworkCapabilities;)V".as_ptr(),
            function: two as *mut c_void,
        },
    ];
    // SAFETY: the pointer is `RegisterNatives`, of this signature.
    let register_natives: unsafe extern "C" fn(Env, JObject, *const NativeMethod, i32) -> i32 =
        unsafe { std::mem::transmute(env.function(REGISTER_NATIVES)) };
    // SAFETY: binds the four native methods of the class to the functions
    // above, whose signatures are those named; the names live as long as
    // the process.
    let r = unsafe { register_natives(env.env, class, methods.as_ptr(), 4) };
    env.thrown("binding the class's methods")?;
    if r != 0 {
        return Err(io::Error::other("the class's methods could not be bound"));
    }
    let callback = listen(env, context, class)?;
    // SAFETY: the pointer is `NewGlobalRef`, of this signature.
    let global: unsafe extern "C" fn(Env, JObject) -> JObject =
        unsafe { std::mem::transmute(env.function(NEW_GLOBAL_REF)) };
    for (object, what) in [
        (callback, "the callback"),
        (loader, "the callback's loader"),
    ] {
        // SAFETY: keeps the object for as long as the process lives, as the
        // system holds the callback.
        let kept = unsafe { global(env.env, object) };
        env.thrown(&format!("keeping {what}"))?;
        if kept.is_null() {
            return Err(io::Error::other(format!("{what} could not be kept")));
        }
    }
    Ok(())
}

/// Makes the callback, an object of `class`, and registers it with the
/// connectivity of `context` for every network, VPNs included.
fn listen(env: &Attached, context: JObject, class: JObject) -> io::Result<JObject> {
    let callback_init = env.method(class, "<init>", "()V")?;
    let callback = env.new_object(class, callback_init, &[])?;
    let builder_class = env.find(c"android/net/NetworkRequest$Builder")?;
    let builder_init = env.method(builder_class, "<init>", "()V")?;
    let builder = env.new_object(builder_class, builder_init, &[])?;
    let remove = env.method(
        builder_class,
        "removeCapability",
        "(I)Landroid/net/NetworkRequest$Builder;",
    )?;
    let _same = env.call(builder, remove, &[Value { int: NOT_VPN }])?;
    let build = env.method(builder_class, "build", "()Landroid/net/NetworkRequest;")?;
    let request = env.call(builder, build, &[])?;
    if request.is_null() {
        return Err(io::Error::other(
            "no request for the networks could be made",
        ));
    }
    let manager = env.connectivity(context)?;
    let manager_class = env.find(c"android/net/ConnectivityManager")?;
    let register = env.method(
        manager_class,
        "registerNetworkCallback",
        "(Landroid/net/NetworkRequest;Landroid/net/ConnectivityManager$NetworkCallback;)V",
    )?;
    // SAFETY: the pointer is `CallVoidMethodA`, of this signature.
    let call_void: unsafe extern "C" fn(Env, JObject, JMethod, *const Value) =
        unsafe { std::mem::transmute(env.function(CALL_VOID_METHOD_A)) };
    let args = [Value { object: request }, Value { object: callback }];
    // SAFETY: `registerNetworkCallback` takes a request and a callback, in
    // that order, and returns nothing.
    unsafe { call_void(env.env, manager, register, args.as_ptr()) };
    env.thrown("registering the network callback")?;
    Ok(callback)
}

/// Appends `n` as an unsigned LEB128.
fn uleb(out: &mut Vec<u8>, mut n: u32) {
    loop {
        let low = u8::try_from(n & 0x7f).unwrap_or(0);
        n >>= 7;
        if n == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

fn put(out: &mut [u8], at: usize, n: u32) {
    out[at..at + 4].copy_from_slice(&n.to_le_bytes());
}

fn align(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn len(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The strings of the class, in the order a Dalvik executable sorts them.
const STRINGS: [&str; 13] = [
    "<init>",
    "Landroid/net/ConnectivityManager$NetworkCallback;",
    "Landroid/net/LinkProperties;",
    "Landroid/net/Network;",
    "Landroid/net/NetworkCapabilities;",
    "Lnethertun/RouteWatch;",
    "V",
    "VL",
    "VLL",
    "onAvailable",
    "onCapabilitiesChanged",
    "onLinkPropertiesChanged",
    "onLost",
];
/// The types, by their strings: the callback, `LinkProperties`, `Network`,
/// `NetworkCapabilities`, the class, `void`.
const TYPES: [u32; 6] = [1, 2, 3, 4, 5, 6];
/// The methods, each its class's type, its prototype and its name's string:
/// the callback's constructor, then the class's constructor and its four
/// methods.
const METHODS: [(u16, u16, u32); 6] = [
    (0, 0, 0),
    (4, 0, 0),
    (4, 1, 9),
    (4, 3, 10),
    (4, 2, 11),
    (4, 1, 12),
];

/// Returns the Dalvik executable of `nethertun.RouteWatch`:
///
/// ```java
/// public final class RouteWatch extends ConnectivityManager.NetworkCallback {
///     public RouteWatch() { super(); }
///     public native void onAvailable(Network n);
///     public native void onCapabilitiesChanged(Network n, NetworkCapabilities c);
///     public native void onLinkPropertiesChanged(Network n, LinkProperties p);
///     public native void onLost(Network n);
/// }
/// ```
///
/// Its parts are laid out as the format of version 035 sets them out,
/// each list sorted as it requires.
pub(crate) fn dex() -> Vec<u8> {
    const HEADER: usize = 0x70;
    let string_ids = HEADER;
    let type_ids = string_ids + 4 * STRINGS.len();
    let proto_ids = type_ids + 4 * TYPES.len();
    let method_ids = proto_ids + 12 * 4;
    let class_defs = method_ids + 8 * METHODS.len();
    let data = class_defs + 32;
    let mut out = vec![0u8; data];
    let parts = data_section(&mut out);
    ids(
        &mut out,
        &parts,
        [string_ids, type_ids, proto_ids, method_ids, class_defs],
    );
    header(
        &mut out,
        &parts,
        [
            string_ids, type_ids, proto_ids, method_ids, class_defs, data,
        ],
    );
    out
}

/// Where the parts of the data section start that the identifiers and
/// the header name: the parameter lists, each string, the class's data and
/// the map.
struct Parts {
    lists: Vec<u32>,
    strings: Vec<u32>,
    class_data: u32,
    map: u32,
}

/// Appends the data section to `out`, whose identifiers it leaves to be
/// filled, and returns where its parts start.
fn data_section(out: &mut Vec<u8>) -> Parts {
    let ids_at = [
        0x70,
        0x70 + 4 * STRINGS.len(),
        0x70 + 4 * STRINGS.len() + 4 * TYPES.len(),
    ];
    // The parameters of the prototypes `(Network)`, `(Network,
    // LinkProperties)` and `(Network, NetworkCapabilities)`.
    let mut lists = Vec::new();
    for params in [&[2u16][..], &[2, 1], &[2, 3]] {
        align(out);
        lists.push(len(out.len()));
        out.extend_from_slice(&len(params.len()).to_le_bytes());
        for p in params {
            out.extend_from_slice(&p.to_le_bytes());
        }
    }
    let first_list = lists[0];
    // The constructor: `invoke-direct {v0}, NetworkCallback.<init>()V`, then
    // `return-void`.
    align(out);
    let code = len(out.len());
    for half in [1u16, 1, 1, 0] {
        out.extend_from_slice(&half.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&4u32.to_le_bytes());
    for unit in [0x1070u16, 0, 0, 0x000e] {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    let first_string = len(out.len());
    let mut strings = Vec::new();
    for s in STRINGS {
        strings.push(len(out.len()));
        uleb(out, len(s.len()));
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }
    let class_data = len(out.len());
    for n in [0, 0, 1, 4] {
        uleb(out, n);
    }
    // The constructor, public, a constructor.
    for n in [1, 0x1_0001, code] {
        uleb(out, n);
    }
    // The four methods, public and native, each by its difference from the
    // one before.
    for diff in [2, 1, 1, 1] {
        for n in [diff, 0x101, 0] {
            uleb(out, n);
        }
    }
    align(out);
    let map = len(out.len());
    let method_ids = ids_at[2] + 12 * 4;
    let items: [(u16, usize, u32); 11] = [
        (0x0000, 1, 0),
        (0x0001, STRINGS.len(), len(ids_at[0])),
        (0x0002, TYPES.len(), len(ids_at[1])),
        (0x0003, 4, len(ids_at[2])),
        (0x0005, METHODS.len(), len(method_ids)),
        (0x0006, 1, len(method_ids + 8 * METHODS.len())),
        (0x1001, 3, first_list),
        (0x2001, 1, code),
        (0x2002, STRINGS.len(), first_string),
        (0x2000, 1, class_data),
        (0x1000, 1, map),
    ];
    out.extend_from_slice(&len(items.len()).to_le_bytes());
    for (kind, count, offset) in items {
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&len(count).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
    }
    Parts {
        lists,
        strings,
        class_data,
        map,
    }
}

/// Fills the identifiers of `out`, whose sections start at `at`: strings,
/// types, prototypes, methods and the class.
fn ids(out: &mut [u8], parts: &Parts, at: [usize; 5]) {
    let [string_ids, type_ids, proto_ids, method_ids, class_defs] = at;
    let Parts {
        lists,
        strings,
        class_data,
        ..
    } = parts;
    let class_data = *class_data;
    for (i, s) in strings.iter().enumerate() {
        put(out, string_ids + 4 * i, *s);
    }
    for (i, t) in TYPES.iter().enumerate() {
        put(out, type_ids + 4 * i, *t);
    }
    // Each prototype: its shorty, its return type, `void`, its parameters.
    for (i, (shorty, params)) in [(6, 0), (7, lists[0]), (8, lists[1]), (8, lists[2])]
        .iter()
        .enumerate()
    {
        let at = proto_ids + 12 * i;
        put(out, at, *shorty);
        put(out, at + 4, 5);
        put(out, at + 8, *params);
    }
    for (i, (class, proto, name)) in METHODS.iter().enumerate() {
        let at = method_ids + 8 * i;
        out[at..at + 2].copy_from_slice(&class.to_le_bytes());
        out[at + 2..at + 4].copy_from_slice(&proto.to_le_bytes());
        put(out, at + 4, *name);
    }
    // The class: public and final, extending the callback, with no source
    // file named.
    for (i, v) in [4, 0x11, 0, 0, u32::MAX, 0, class_data, 0]
        .iter()
        .enumerate()
    {
        put(out, class_defs + 4 * i, *v);
    }
}

/// Fills the header of `out`, whose sections start at `at`, then its
/// signature and checksum.
fn header(out: &mut [u8], parts: &Parts, at: [usize; 6]) {
    const HEADER: usize = 0x70;
    let [
        string_ids,
        type_ids,
        proto_ids,
        method_ids,
        class_defs,
        data,
    ] = at;
    let map = parts.map;
    let size = len(out.len());
    out[..8].copy_from_slice(b"dex\n035\0");
    for (at, v) in [
        (32, size),
        (36, len(HEADER)),
        (40, 0x1234_5678),
        (52, map),
        (56, len(STRINGS.len())),
        (60, len(string_ids)),
        (64, len(TYPES.len())),
        (68, len(type_ids)),
        (72, 4),
        (76, len(proto_ids)),
        (88, len(METHODS.len())),
        (92, len(method_ids)),
        (96, 1),
        (100, len(class_defs)),
        (104, size - len(data)),
        (108, len(data)),
    ] {
        put(out, at, v);
    }
    let signature = sha1(&out[32..]);
    out[12..32].copy_from_slice(&signature);
    let checksum = adler32(&out[12..]);
    put(out, 8, checksum);
}

/// Returns the Adler-32 of `data`, a Dalvik executable's checksum.
fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for byte in data {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

/// Returns the SHA-1 of `data`, a Dalvik executable's signature.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut message = data.to_vec();
    let bits = u64::try_from(data.len()).unwrap_or(0).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bits.to_be_bytes());
    for block in message.as_chunks::<64>().0 {
        let mut words = [0u32; 80];
        for (at, word) in block.as_chunks::<4>().0.iter().enumerate() {
            words[at] = u32::from_be_bytes(*word);
        }
        for at in 16..80 {
            words[at] =
                (words[at - 3] ^ words[at - 8] ^ words[at - 14] ^ words[at - 16]).rotate_left(1);
        }
        let mut v = state;
        for (round, word) in words.iter().enumerate() {
            let (mix, constant) = match round {
                0..=19 => ((v[1] & v[2]) | (!v[1] & v[3]), 0x5a82_7999),
                20..=39 => (v[1] ^ v[2] ^ v[3], 0x6ed9_eba1),
                40..=59 => ((v[1] & v[2]) | (v[1] & v[3]) | (v[2] & v[3]), 0x8f1b_bcdc),
                _ => (v[1] ^ v[2] ^ v[3], 0xca62_c1d6),
            };
            let next = v[0]
                .rotate_left(5)
                .wrapping_add(mix)
                .wrapping_add(v[4])
                .wrapping_add(constant)
                .wrapping_add(*word);
            v = [next, v[0], v[1].rotate_left(30), v[2], v[3]];
        }
        for (into, add) in state.iter_mut().zip(v) {
            *into = into.wrapping_add(add);
        }
    }
    let mut out = [0u8; 20];
    for (at, word) in state.iter().enumerate() {
        out[4 * at..4 * at + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_digests_hold() {
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        let abc = sha1(b"abc");
        assert_eq!(&abc[..4], &[0xa9, 0x99, 0x3e, 0x36]);
        assert_eq!(&abc[16..], &[0x9c, 0xd0, 0xd8, 0x9d]);
    }

    #[test]
    fn the_class_is_laid_out_as_the_format_sets_out() {
        let d = dex();
        assert_eq!(&d[..8], b"dex\n035\0");
        let word = |at: usize| u32::from_le_bytes(d[at..at + 4].try_into().unwrap());
        assert_eq!(word(32) as usize, d.len());
        assert_eq!(word(8), adler32(&d[12..]));
        assert_eq!(&d[12..32], &sha1(&d[32..]));
        // Every string is sorted, and reads back from its offset.
        let mut sorted = STRINGS;
        sorted.sort_unstable();
        assert_eq!(sorted, STRINGS);
        for (i, s) in STRINGS.iter().enumerate() {
            let at = word(0x70 + 4 * i) as usize;
            assert_eq!(usize::from(d[at]), s.len());
            assert_eq!(&d[at + 1..at + 1 + s.len()], s.as_bytes());
        }
        // The map lists its eleven items, the last of which is itself.
        let map = word(52) as usize;
        assert_eq!(word(map), 11);
        assert_eq!(word(map + 4 + 12 * 10 + 8) as usize, map);
    }
}
