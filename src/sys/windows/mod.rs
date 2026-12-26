//! Windows: a Wintun adapter for a TUN interface, and the IP Helper API for
//! its MTU, addresses and routes, in `iphlp`.
//!
//! Wintun (<https://www.wintun.net>) is a driver and a library,
//! `wintun.dll`. The library comes from the program's setup, its own
//! folder or the system's folder. The first load lasts for the process. The
//! calls safe Rust cannot make are here, written by hand: loading the
//! library and finding its functions, and the functions themselves, which
//! create an adapter, start a session on it, and receive and send packets
//! through a ring the driver shares with the process; and the wait on the
//! event the session signals when a packet arrives.
//!
//! The session signals its event only after a receive has found the ring
//! empty, so packets are received until there are none, and only then is
//! the event waited on.
//!
//! An adapter takes the name it is given as its alias, and a GUID made from
//! that name, so that Windows keeps one network profile for it across
//! runs. An adapter goes with the process that made it, with the routes
//! through it. A TAP interface uses `tap-windows6` or is emulated over a
//! Wintun adapter.

// The layouts of the system's structures the crate writes by hand are
// those of a 64-bit build; SetupAPI's, for one, are packed otherwise on
// 32 bits.
#[cfg(not(target_pointer_width = "64"))]
compile_error!("Nethertun builds for 64-bit Windows alone");

use std::ffi::c_void;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::Capability;
use crate::config::{Preference, Prefix, Route};
use crate::device::Kind;
use crate::iface::State;
use crate::route::DefaultRoute;
use crate::rule::Rule;

mod embed;
mod iphlp;
mod ledger;
pub(crate) use ledger::address_owner;
mod nrpt;
pub(crate) mod ovfile;
pub(crate) mod pipe;
mod setup;
mod tap;

type Handle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
    fn FreeLibrary(module: Handle) -> i32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn SetEvent(event: Handle) -> i32;
    fn OpenMutexW(access: u32, inherit: i32, name: *const u16) -> Handle;
    fn GetLastError() -> u32;
}

/// Load from the program's own folder, then from the system's folder.
const LOAD_LIBRARY_SEARCH_APPLICATION_DIR: u32 = 0x0000_0200;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
/// Load a library given by its full path, with what it needs from its own
/// folder and the system's.
const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 0x102;
const INFINITE: u32 = u32::MAX;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_HANDLE_EOF: u32 = 38;
/// The size of a session's ring, which Wintun takes as a power of two from
/// 128 KiB to 64 MiB.
const RING: u32 = 4 << 20;
/// The longest packet Wintun takes, `WINTUN_MAX_IP_PACKET_SIZE`.
const MAX_PACKET: u32 = 0xFFFF;

/// A GUID, as Windows lays it out.
#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

type CreateAdapter = unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> Handle;
type CloseAdapter = unsafe extern "system" fn(Handle);
type GetAdapterLuid = unsafe extern "system" fn(Handle, *mut u64);
type StartSession = unsafe extern "system" fn(Handle, u32) -> Handle;
type EndSession = unsafe extern "system" fn(Handle);
type GetReadWaitEvent = unsafe extern "system" fn(Handle) -> Handle;
type ReceivePacket = unsafe extern "system" fn(Handle, *mut u32) -> *mut u8;
type ReleaseReceivePacket = unsafe extern "system" fn(Handle, *const u8);
type AllocateSendPacket = unsafe extern "system" fn(Handle, u32) -> *mut u8;
type SendPacket = unsafe extern "system" fn(Handle, *const u8);

/// The functions of `wintun.dll` this module calls.
#[derive(Clone, Copy)]
struct Wintun {
    create_adapter: CreateAdapter,
    close_adapter: CloseAdapter,
    adapter_luid: GetAdapterLuid,
    start_session: StartSession,
    end_session: EndSession,
    read_wait_event: GetReadWaitEvent,
    receive: ReceivePacket,
    release: ReleaseReceivePacket,
    allocate: AllocateSendPacket,
    send: SendPacket,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Returns the error of the calling thread's last failure.
fn last_error() -> io::Error {
    // SAFETY: GetLastError reads the calling thread's last error code and
    // takes nothing.
    let code = unsafe { GetLastError() };
    // A code with its highest bit set, as SetupAPI's, keeps its bits.
    io::Error::from_raw_os_error(i32::from_ne_bytes(code.to_ne_bytes()))
}

/// Gives Wintun's cleanup worker time to close its helper's pipes.
///
/// Under emulation Wintun 0.14.1 runs a native helper with inheritable
/// pipe writers. A child started just after create or close can inherit
/// a writer and wait for the same installation mutex the worker holds
/// while it waits for EOF. Wintun offers no join. Its worker opens the
/// mutex for the duration of cleanup and closes it on release.
///
/// Allow for a queued worker before accepting an absent mutex. Never
/// acquire it or keep a handle between probes. Another process can keep
/// the name alive, so bound the wait even when the mutex never goes away.
///
/// The name reaches Wintun's private namespace only while the DLL has it
/// open here. Otherwise it is looked up among the session's own objects,
/// where another process may have made it. Either way the whole effect of
/// a name that is there is this wait of at most a second.
fn settle_wintun() {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    if !cfg!(target_arch = "x86_64") || setup::native_process() {
        return;
    }
    let name = wide(r"Wintun\Wintun-Device-Installation-Mutex");
    let start = std::time::Instant::now();
    // An earlier probe could see a different process release the
    // mutex before our worker even starts.
    std::thread::sleep(Duration::from_millis(50));
    while start.elapsed() < Duration::from_secs(1) {
        // SAFETY: the name is live and NUL-terminated. The handle is
        // non-inheritable and gives no ownership of the mutex.
        let mutex = unsafe { OpenMutexW(SYNCHRONIZE, 0, name.as_ptr()) };
        if mutex.is_null() {
            // The name is gone or this DLL does not expose it to us.
            return;
        }
        ovfile::close(mutex);
        std::thread::sleep(Duration::from_millis(2));
    }
}

impl Wintun {
    /// Closes a live adapter once, after any session on it has ended.
    unsafe fn close(&self, adapter: Handle) {
        // SAFETY: the caller gives up its live adapter without a session.
        unsafe { (self.close_adapter)(adapter) };
        settle_wintun();
    }

    fn load(handed: Option<(std::path::PathBuf, std::fs::File)>) -> io::Result<Wintun> {
        // The library the program handed over, its hash checked again, comes
        // first; otherwise the one beside the program or in the system's
        // folder.
        // The handed library's file stays open, letting no one change it,
        // until it is loaded.
        let (name, flags) = match &handed {
            Some((path, _)) => (
                wide(&path.to_string_lossy()),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            ),
            None => (
                wide("wintun.dll"),
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            ),
        };
        // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the
        // call, the file handle must be null, and the flags limit the search
        // to the library's own path, the program's folder and the system's.
        let library = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), flags) };
        // The error is read before the file is closed, since closing it may
        // set the thread's last error.
        let failed = library.is_null().then(last_error);
        drop(handed);
        if let Some(e) = failed {
            return Err(load_failed(e));
        }
        let find = |symbol: &[u8]| -> io::Result<*const c_void> {
            // SAFETY: `library` is the module just loaded, and `symbol` is a
            // NUL-terminated ASCII name.
            let f = unsafe { GetProcAddress(library, symbol.as_ptr()) };
            if f.is_null() {
                Err(io::Error::other(format!(
                    "wintun.dll lacks {}",
                    String::from_utf8_lossy(&symbol[..symbol.len() - 1])
                )))
            } else {
                Ok(f)
            }
        };
        let found = (|| {
            Ok::<_, io::Error>([
                find(b"WintunCreateAdapter\0")?,
                find(b"WintunCloseAdapter\0")?,
                find(b"WintunGetAdapterLUID\0")?,
                find(b"WintunStartSession\0")?,
                find(b"WintunEndSession\0")?,
                find(b"WintunGetReadWaitEvent\0")?,
                find(b"WintunReceivePacket\0")?,
                find(b"WintunReleaseReceivePacket\0")?,
                find(b"WintunAllocateSendPacket\0")?,
                find(b"WintunSendPacket\0")?,
            ])
        })();
        let f = match found {
            Ok(f) => f,
            Err(e) => {
                // SAFETY: `library` was loaded above and nothing of it is in
                // use.
                unsafe { FreeLibrary(library) };
                return Err(e);
            }
        };
        // SAFETY: each pointer is the address of the Wintun function of that
        // name, whose signature is the one declared for it, as wintun.h
        // gives it.
        let create_adapter = unsafe { std::mem::transmute::<*const c_void, CreateAdapter>(f[0]) };
        // SAFETY: as above.
        let close_adapter = unsafe { std::mem::transmute::<*const c_void, CloseAdapter>(f[1]) };
        // SAFETY: as above.
        let adapter_luid = unsafe { std::mem::transmute::<*const c_void, GetAdapterLuid>(f[2]) };
        // SAFETY: as above.
        let start_session = unsafe { std::mem::transmute::<*const c_void, StartSession>(f[3]) };
        // SAFETY: as above.
        let end_session = unsafe { std::mem::transmute::<*const c_void, EndSession>(f[4]) };
        // SAFETY: as above.
        let read_wait_event =
            unsafe { std::mem::transmute::<*const c_void, GetReadWaitEvent>(f[5]) };
        // SAFETY: as above.
        let receive = unsafe { std::mem::transmute::<*const c_void, ReceivePacket>(f[6]) };
        // SAFETY: as above.
        let release = unsafe { std::mem::transmute::<*const c_void, ReleaseReceivePacket>(f[7]) };
        // SAFETY: as above.
        let allocate = unsafe { std::mem::transmute::<*const c_void, AllocateSendPacket>(f[8]) };
        // SAFETY: as above.
        let send = unsafe { std::mem::transmute::<*const c_void, SendPacket>(f[9]) };
        // Wintun queues work after closing an adapter. Keep this one
        // reference for the process, including between adapters.
        Ok(Wintun {
            create_adapter,
            close_adapter,
            adapter_luid,
            start_session,
            end_session,
            read_wait_event,
            receive,
            release,
            allocate,
            send,
        })
    }
}

/// Returns the error of loading `wintun.dll` that failed with `e`: a
/// library not found is said so, and any other failure, such as an image
/// of another architecture, keeps the system's error and its code.
fn load_failed(e: io::Error) -> io::Error {
    // `ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND`, `ERROR_MOD_NOT_FOUND`.
    if matches!(e.raw_os_error(), Some(2 | 3 | 126)) {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("wintun.dll was not found beside the program or in the system's folder: {e}"),
        )
    } else {
        e
    }
}

/// Returns a GUID made from `name`, the same for the same name: FNV-1a
/// over the name, twice, with the version and variant bits of a GUID set.
///
/// Windows keeps the name it first gave the network of a GUID. The second
/// seed is the crate's own, and another one gives every adapter a GUID, and
/// so a network, that Windows has not seen.
fn guid_of(name: &str) -> Guid {
    let fnv = |seed: u64| {
        name.bytes().fold(seed, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
        })
    };
    let (a, b) = (fnv(0xcbf2_9ce4_8422_2325), fnv(0x6e65_7468_6572_7402));
    let a = a.to_be_bytes();
    let mut data4 = b.to_be_bytes();
    data4[0] = (data4[0] & 0x3f) | 0x80;
    Guid {
        data1: u32::from_be_bytes([a[0], a[1], a[2], a[3]]),
        data2: u16::from_be_bytes([a[4], a[5]]),
        data3: (u16::from_be_bytes([a[6], a[7]]) & 0x0fff) | 0x4000,
        data4,
    }
}

/// Returns the 16 bytes of `g` as Windows lays a GUID out in memory.
fn guid_bytes(g: &Guid) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&g.data1.to_le_bytes());
    b[4..6].copy_from_slice(&g.data2.to_le_bytes());
    b[6..8].copy_from_slice(&g.data3.to_le_bytes());
    b[8..16].copy_from_slice(&g.data4);
    b
}

/// The longest wait for the crate's own adapter that a process left to go.
const SETTLE: Duration = Duration::from_secs(5);

pub(crate) fn supported(capability: Capability) -> bool {
    match capability {
        Capability::CreateNativeTap => setup::driver_available(),
        // `SetInterfaceDnsSettings` stops LLMNR on an interface, but Multicast
        // DNS goes on, whatever its documentation says.
        Capability::DisableLocalNames
        | Capability::UseRoutingRules
        | Capability::ChangeRouteMtus => false,
        Capability::CreateTun
        | Capability::CreateEmulatedTap
        | Capability::ChooseName
        | Capability::SetAddresses
        | Capability::SetMtu
        | Capability::SetMac
        | Capability::HandOverDevice
        | Capability::CleanUpAfterCrash
        | Capability::UndoRun
        | Capability::SetInterfaceForwarding
        | Capability::SetRoutes
        | Capability::RouteAllTraffic
        | Capability::UpdateWhileRunning
        | Capability::CloseInterface
        | Capability::PreferRoutes
        | Capability::ReserveRoutes
        | Capability::PreferNetworks
        | Capability::ScopeRoutes
        | Capability::SetRouteMtus
        | Capability::IgnoreAdvertisements
        | Capability::UseAdvertisedRoutes
        | Capability::SetResolvers
        | Capability::SetDomainResolvers
        | Capability::PreferResolvers
        | Capability::BindSocket
        | Capability::ProtectSocket
        | Capability::ReadInterfaces
        | Capability::ReadAddresses
        | Capability::ReadRoutes
        | Capability::WatchChanges
        | Capability::ReadResolvers
        | Capability::ReadDomainResolvers
        | Capability::ReadForwarding
        | Capability::ChangeRoutes
        | Capability::ChangeAddresses
        | Capability::ChangeResolvers
        | Capability::ChangeDomainResolvers
        | Capability::ChangeForwarding => true,
    }
}

/// The LUIDs of the adapters this process holds, by index, for their
/// interfaces' settings, with a TAP adapter's MAC.
type Adapters = Vec<(u32, u64, Option<[u8; 6]>)>;

static LUIDS: std::sync::Mutex<Adapters> = std::sync::Mutex::new(Vec::new());

/// The TAP adapters open in this process, by their interfaces' indexes, so
/// that an interface reaches its adapter to restart it.
static TAPS: std::sync::Mutex<Vec<(u32, std::sync::Weak<tap::Tap>)>> =
    std::sync::Mutex::new(Vec::new());

/// Returns the TAP adapter of interface `index`, where it is open here.
fn open_tap(index: u32) -> Option<std::sync::Arc<tap::Tap>> {
    TAPS.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(i, _)| *i == index)
        .and_then(|(_, t)| t.upgrade())
}

/// Has the interface of the adapter `luid`, which Windows restarted, given
/// its settings again, on a thread of its own: a read or write that finds
/// the adapter back goes on meanwhile.
fn restarted(luid: u64) -> io::Result<()> {
    let index = LUIDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(_, l, _)| *l == luid)
        .map(|(i, _, _)| *i);
    let Some(index) = index else { return Ok(()) };
    std::thread::Builder::new()
        .name("nethertun-again".to_string())
        .spawn(move || crate::iface::again(index))
        .map(drop)
}

/// Tells the TAP adapter of interface `index` whether it was given its
/// settings again after Windows restarted it.
pub(crate) fn given_again(index: u32, given: bool) {
    if let Some(tap) = open_tap(index) {
        tap.given_again(given);
    }
}

/// Returns the IP versions interface `index` has, `true` for IPv6.
fn families_of(index: u32) -> Vec<bool> {
    [false, true]
        .into_iter()
        .filter(|v6| iphlp::interface_metric(index, *v6).is_ok())
        .collect()
}

fn luid_of(index: u32) -> io::Result<(u64, Option<[u8; 6]>)> {
    let (luid, mac) = LUIDS
        .lock()
        .map_err(|_| io::Error::other("the adapters' LUIDs were poisoned"))?
        .iter()
        .find(|(i, _, _)| *i == index)
        .map(|(_, l, m)| (*l, *m))
        .ok_or_else(|| io::Error::from_raw_os_error(1168))?;
    // Another program can restart the adapter with another MAC.
    let mac = mac.map(|m| open_tap(index).map_or(m, |t| t.mac()));
    Ok((luid, mac))
}

/// Forgets the adapter of interface `index`, which goes, and the routes
/// through it that this process added or took: the system takes them with
/// the adapter, and an adapter made later may get its LUID.
fn forget(index: u32) {
    let luid = LUIDS.lock().ok().and_then(|mut l| {
        let luid = l.iter().find(|(i, _, _)| *i == index).map(|(_, l, _)| *l);
        l.retain(|(i, _, _)| *i != index);
        luid
    });
    if let Some(luid) = luid {
        let mut known = known();
        known.added.retain(|k| k.0 != luid);
        known.lent.retain(|k| k.0 != luid);
        known.shared.retain(|k| k.0 != luid);
        known.prune_tags();
    }
}

/// Makes a Wintun or `tap-windows6` adapter and returns its device, name
/// and index.
pub(crate) fn create(
    config: &crate::Config,
    kind: Kind,
    system: Option<&crate::SystemTunnel>,
) -> io::Result<(Device, String, u32)> {
    let name = config.name.as_str();
    if system.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a system tunnel is not supported on windows",
        ));
    }
    // Wintun takes a name in use by adding a number to it, and a TAP
    // adapter would be renamed to it; either would leave the program with
    // another interface than the one it named. Windows keeps the name, and
    // the index, of an adapter that went without being closed, such as one
    // of a process that was killed, but the IP stack has no interface for
    // it. The crate's own Wintun adapter of a process that ended, known by
    // the GUID the name gives, goes a moment after the process: it is
    // waited for.
    let held = || iphlp::luid_of_alias(name).filter(|l| iphlp::present(*l));
    if let Some(luid) = held() {
        let own = iphlp::guid_of_luid(luid) == Some(guid_bytes(&guid_of(name)));
        let end = std::time::Instant::now() + SETTLE;
        while own && held().is_some() && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        if !own || held().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("an interface named {name} exists"),
            ));
        }
    }
    if kind == Kind::Tap {
        let tag = crate::iface::tag_of(config);
        // A GUID can appear before Windows has finished starting
        // the adapter. Let the first apply set the MAC, like any later
        // change, once the device has opened and the link is connected.
        let tap = tap::Tap::open(name, (tag != crate::iface::UNTAGGED).then_some(tag))?;
        let index = iphlp::index_of(tap.luid)?;
        if let Ok(mut l) = LUIDS.lock() {
            l.push((index, tap.luid, Some(tap.mac())));
        }
        let alias = tap.alias.clone();
        let tap = std::sync::Arc::new(tap);
        if let Ok(mut taps) = TAPS.lock() {
            taps.retain(|(_, t)| t.strong_count() > 0);
            taps.push((index, std::sync::Arc::downgrade(&tap)));
        }
        return Ok((
            Device::Tap(TapDevice {
                tap,
                index,
                forgotten: AtomicBool::new(false),
            }),
            alias,
            index,
        ));
    }
    // Loaded first: a library that is not there is no reason to try again.
    embed::wintun()?;
    let (device, index) = again_while_not_found(|| make_wintun(name, &guid_of(name)))?;
    Ok((Device::Wintun(device), name.to_string(), index))
}

/// Returns a name for a new adapter that no other adapter has: Wintun
/// takes a name in use by renaming the adapter that has it.
fn private_name() -> String {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    format!(
        "nethertun-new-{:x}-{:x}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// Calls `make`, and again, twice at most, where Windows says it cannot find
/// a file: a busy machine can answer so of an adapter it is still adding or
/// has not finished removing. A call that failed left nothing.
fn again_while_not_found<T>(mut make: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    /// `ERROR_FILE_NOT_FOUND`.
    const NOT_FOUND: i32 = 2;
    for _ in 0..2 {
        match make() {
            Err(e) if e.raw_os_error() == Some(NOT_FOUND) => {
                std::thread::sleep(Duration::from_millis(200));
            }
            other => return other,
        }
    }
    make()
}

/// Makes a Wintun adapter named `name`, then starts a session on it, and
/// returns its device and its index.
///
/// Wintun gives an adapter the name asked for by taking it from any
/// adapter that has it, which it renames, so the adapter is made under a
/// name of its own and then renamed by a call that fails where another
/// adapter has the name: an adapter that took the name meanwhile keeps it,
/// and the new one is closed.
fn make_wintun(name: &str, guid: &Guid) -> io::Result<(WintunDevice, u32)> {
    let wintun = embed::wintun()?;
    let private = private_name();
    let wide_name = wide(&private);
    let kind_name = wide("nethertun");
    // SAFETY: the name and the tunnel type are NUL-terminated UTF-16
    // strings, and the GUID a valid struct, all alive for the call.
    let adapter = unsafe { (wintun.create_adapter)(wide_name.as_ptr(), kind_name.as_ptr(), guid) };
    if adapter.is_null() {
        let error = last_error();
        settle_wintun();
        return Err(error);
    }
    settle_wintun();
    let mut luid = 0u64;
    // SAFETY: `adapter` is the adapter just created, and `luid` a live
    // place for its LUID.
    unsafe { (wintun.adapter_luid)(adapter, &raw mut luid) };
    let fail = |e: io::Error| {
        // SAFETY: the adapter was created above, and is closed once.
        unsafe { wintun.close(adapter) };
        Err(e)
    };
    let named = iphlp::index_of(luid).and_then(|index| {
        tap::rename(&private, name).map_err(|e| {
            if iphlp::luid_of_alias(name).is_some_and(|l| l != luid) {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("an interface named {name} exists"),
                )
            } else {
                e
            }
        })?;
        let after = iphlp::alias_of(index);
        if after == name {
            Ok(index)
        } else {
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("an interface named {name} exists: the adapter is named {after}"),
            ))
        }
    });
    let index = match named {
        Ok(i) => i,
        Err(e) => return fail(e),
    };
    // Started once the adapter has its name: the session connects the
    // adapter, and Windows then names the network after it, for good.
    // SAFETY: `adapter` is the adapter just created, and the ring's size is
    // within Wintun's bounds.
    let session = unsafe { (wintun.start_session)(adapter, RING) };
    if session.is_null() {
        return fail(last_error());
    }
    if let Ok(mut l) = LUIDS.lock() {
        l.push((index, luid, None));
    }
    // SAFETY: `session` is the session just started.
    let event = unsafe { (wintun.read_wait_event)(session) };
    Ok((
        WintunDevice {
            wintun,
            adapter,
            session,
            event,
            index,
            held: std::sync::Mutex::new(None),
            nonblocking: AtomicBool::new(false),
            waits: crate::notify::id(),
            closing: AtomicBool::new(false),
            ended: std::sync::RwLock::new(false),
        },
        index,
    ))
}

/// Opens the lock file of `tag`, which one running process at a time
/// holds; `None` where the system keeps none.
pub(crate) fn tag_lock(tag: u8) -> io::Result<Option<std::fs::File>> {
    ledger::lock_file(tag)
}

/// Removes what a run with `tag` left: the adapters of `tap-windows6` it
/// made, and its resolver rules. A Wintun adapter goes with the process that made it, with the
/// routes through it.
pub(crate) fn cleanup(tag: u8) -> io::Result<()> {
    // Whether or not the driver is still in the store: an adapter a run
    // made outlives the package's removal.
    let mut failed = setup::remove_tagged(tag).err();
    if let Err(e) = nrpt::remove_tagged(tag) {
        failed.get_or_insert(e);
    }
    // A route this process could not remove, whose record would be let go of
    // as one's to leave: with it standing, the record is the next run's.
    let standing = !crate::prefer::with_tag(tag).is_empty();
    // What the ledger names, through the interfaces still there. Each
    // line stays in the ledger until what it names is taken back, so that
    // a run killed part way, or a line whose undoing fails, leaves the
    // rest for the next run. Each line is taken back while this process
    // settles alone on the machine, so that no route another process, or
    // this one under another tag, has just added and not yet recorded is
    // taken for the dead run's; the lock is let go between lines, so that a
    // long ledger keeps no other process waiting past its time.
    // Where another process holds the settling past its time, the pass
    // ends there, and the lines left stay for a later run.
    for line in ledger::read(tag)? {
        if standing && !line.starts_with("forwarding ") && ledger::parse_address(&line).is_none() {
            continue;
        }
        let settled = match settling() {
            Ok(s) => s,
            Err(e) => {
                failed.get_or_insert(e);
                break;
            }
        };
        let undone = undo(&line).and_then(|()| ledger::remove(tag, &line));
        drop(settled);
        if let Err(e) = undone {
            failed.get_or_insert(e);
        }
    }
    failed.map_or(Ok(()), Err)
}

/// Takes back what a line of a ledger names, where its interface is still
/// there; a line that cannot be read names nothing. Where the system does
/// not say whether the interface is there, this fails, and the line stays
/// for a later run.
fn undo(line: &str) -> io::Result<()> {
    if line.starts_with("forwarding ") {
        return match ledger::Forwarding::parse(line) {
            Some(f) if iphlp::presence(f.luid)? => {
                let (v4, v6) = iphlp::forwarding(f.luid)?;
                iphlp::set_forwarding(f.luid, f.ipv4.unwrap_or(v4), f.ipv6.unwrap_or(v6), false)
            }
            _ => Ok(()),
        };
    }
    // Put back as the system had it, where the route is still there with
    // the metric the crate gave it last: one changed since is another's.
    if let Some(r) = ledger::parse_raised(line) {
        if !iphlp::presence(r.luid)? {
            return Ok(());
        }
        let index = iphlp::index_of(r.luid)?;
        let dst = r.destination.network();
        // A route this process raised itself, under another tag, is put
        // back by this process in its turn.
        let raising = RAISED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|x| x.dst == dst && x.index == index && x.gateway == r.gateway);
        if raising {
            return Ok(());
        }
        let now = iphlp::routes()?
            .into_iter()
            .find(|e| e.prefix == dst && e.index == index && e.gateway == r.gateway)
            .map(|e| e.metric);
        return if now == Some(r.to) {
            iphlp::set_route_metric(index, dst, r.gateway, r.metric)
        } else {
            Ok(())
        };
    }
    if let Some((luid, address)) = ledger::parse_address(line) {
        return if iphlp::presence(luid)? {
            iphlp::remove_address(luid, address)
        } else {
            Ok(())
        };
    }
    let Some((destination, luid, gateway)) = ledger::parse(line) else {
        return Ok(());
    };
    if !iphlp::presence(luid)? {
        return Ok(());
    }
    let index = iphlp::index_of(luid)?;
    // A route another program holds stays: it is that program's too. So
    // does one this process holds, under another tag than the dead run's.
    let key: Key = (luid, destination.network(), gateway);
    let named = gateway.map_or_else(
        || Route::new(destination),
        |g| Route::new(destination).with_gateway(g),
    );
    if held_by_another(index, destination, gateway)? {
        return Ok(());
    }
    let (added, lent) = {
        let known = known();
        (
            known.added.contains(&key),
            known.lent.contains(&key) && !known.shared.contains(&key),
        )
    };
    // A route this process took for the system's was the dead run's: it is
    // this process's now, to remove when its program lets it go, with a
    // line of its own tag for a run after it.
    // Published at once, as an addition publishes the routes it makes, so
    // that another program that asks for the route shares it rather than
    // take it for the system's, which this one would then remove.
    if lent && !added {
        adopt(key, index, &named)?;
        let dst = destination.network();
        settle_settling(dst, crate::prefer::tag_of(dst))?;
        watch();
        return Ok(());
    }
    if added || claimed(index, &named) {
        return Ok(());
    }
    iphlp::remove_route(index, destination, gateway)
}

/// Takes the route `key`, through interface `index`, which this process
/// took for the system's, as one it added: `named` names it among the
/// program's routes, whose tag its line of the ledger takes.
fn adopt(key: Key, index: u32, named: &Route) -> io::Result<()> {
    let tag = crate::prefer::of_interface(index)
        .into_iter()
        .find(|(r, _)| r.destination().network() == key.1 && r.gateway() == key.2)
        .map_or(crate::iface::UNTAGGED, |(_, t)| t);
    let line = ledger::line(named.destination(), key.0, key.2);
    if tag != crate::iface::UNTAGGED {
        ledger::add(tag, &line)?;
    }
    {
        let mut known = known();
        if !Known::keep(&mut known.added, key) {
            drop(known);
            if tag != crate::iface::UNTAGGED {
                let _ = ledger::remove(tag, &line);
            }
            return Err(io::Error::other(format!(
                "the crate keeps no more routes than {MAX_HELD}"
            )));
        }
        known.lent.retain(|k| *k != key);
    }
    retag(key, None, tag, &line)
}

/// Returns whether the system says the interface of `luid` is gone: one it
/// says nothing of is taken to be there, so that nothing the crate keeps of
/// it is dropped on a failed lookup.
fn gone_for_sure(luid: u64) -> bool {
    matches!(iphlp::presence(luid), Ok(false))
}

/// Takes the program's copy of `wintun.dll` before the first load.
pub(crate) fn use_wintun(dll: &[u8]) -> io::Result<()> {
    embed::use_wintun(dll)
}

/// Installs the `tap-windows6` driver package whose `.inf` is at `inf`.
pub(crate) fn install_tap_driver(inf: &std::path::Path) -> io::Result<()> {
    setup::install(inf)
}

/// A route by the LUID of its interface, which no other interface gets,
/// its destination and its gateway.
type Key = (u64, Prefix, Option<IpAddr>);

/// The routes this process added, and those the system held before the
/// program asked for them, which stay the system's own.
struct Known {
    added: Vec<Key>,
    lent: Vec<Key>,
    /// The tag whose ledger holds the line of each route of `added` and
    /// `lent` that has one: one tag at a time, the last it was asked
    /// with.
    tags: Vec<(Key, u8)>,
    /// Of those taken from the system, the routes another program held
    /// when this one asked for them: this process publishes them as its
    /// own, so the other leaves them while it holds them, and removes them
    /// when it is the last to hold one. Their metrics stay the other's.
    shared: Vec<Key>,
}

static KNOWN: std::sync::Mutex<Known> = std::sync::Mutex::new(Known {
    added: Vec::new(),
    lent: Vec::new(),
    tags: Vec::new(),
    shared: Vec::new(),
});

/// The most routes kept of each.
const MAX_HELD: usize = 4 * crate::MAX_ENTRIES;

impl Known {
    /// Keeps `key` in `list`, and returns whether it is there; where the
    /// list is full, the routes of interfaces that have gone make room
    /// first.
    fn keep(list: &mut Vec<Key>, key: Key) -> bool {
        if list.contains(&key) {
            return true;
        }
        if list.len() >= MAX_HELD {
            list.retain(|(luid, _, _)| !gone_for_sure(*luid));
        }
        if list.len() < MAX_HELD {
            list.push(key);
            return true;
        }
        false
    }

    /// Returns the tag whose ledger holds the line of `key`.
    fn tag_of(&self, key: Key) -> Option<u8> {
        self.tags.iter().find(|(k, _)| *k == key).map(|(_, t)| *t)
    }

    /// Forgets which tag holds the line of each route that is no longer
    /// in `added` or `lent`.
    fn prune_tags(&mut self) {
        let Known {
            added, lent, tags, ..
        } = self;
        tags.retain(|(k, _)| added.contains(k) || lent.contains(k));
    }
}

/// Records that the line of `key`, `line`, is held under `tag` now, where
/// `before` held it: the line of the earlier tag goes, so that the next
/// run with that tag does not take for its own a route this process holds
/// under another, or without one. Where that line cannot be removed, the
/// route stays under the earlier tag, and the line just written under
/// `tag` goes again: one line, under the tag the crate records.
fn retag(key: Key, before: Option<u8>, tag: u8, line: &str) -> io::Result<()> {
    if let Some(old) = before.filter(|b| *b != tag && *b != crate::iface::UNTAGGED)
        && let Err(e) = ledger::remove(old, line)
    {
        if tag != crate::iface::UNTAGGED {
            let _ = ledger::remove(tag, line);
        }
        return Err(e);
    }
    let mut known = known();
    known.tags.retain(|(k, _)| *k != key);
    if tag != crate::iface::UNTAGGED {
        known.tags.push((key, tag));
    }
    Ok(())
}

fn known() -> std::sync::MutexGuard<'static, Known> {
    KNOWN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Returns whether the route to `dst` through interface `index` by
/// `gateway` is one the system held before the program asked for it.
fn lent(index: u32, dst: Prefix, gateway: Option<IpAddr>) -> bool {
    iphlp::luid_of_index(index)
        .is_ok_and(|luid| known().lent.contains(&(luid, dst.network(), gateway)))
}

/// Returns whether another program that runs holds the route to `dst`
/// through interface `index` by `gateway`.
///
/// # Errors
///
/// Fails where the routes the other programs publish could not all be
/// read: a route of theirs is then never taken for none of theirs.
fn held_by_another(index: u32, dst: Prefix, gateway: Option<IpAddr>) -> io::Result<bool> {
    Ok(crate::sys::peers::held_whole(dst.network())?
        .routes
        .iter()
        .any(|h| h.index == index && h.gateway == gateway))
}

/// Takes a route the system holds already as the program's: it stays the
/// system's own, with its metric, in the system's place in the order, and
/// its removal only forgets it. A scoped route and one of a preference are
/// routes by their metrics on Windows, which the crate does not set on a
/// route of the system's, so those fail: a preferred one would read back
/// as preferred while the system's metric might still put another first.
///
/// A refusal changes nothing of the system's and records nothing, so the
/// undoing of the addition, which removes the route asked for, finds no
/// route of this process's there and leaves the system's alone.
fn lend(key: Key, route: &Route, shared: bool, tag: u8) -> io::Result<()> {
    let mut known = known();
    if route.is_scoped() || route.preference().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "the system holds a route to {} through the interface already, and Windows keeps a scoped route or one of a preference by a metric the crate does not set on a route of the system's",
                route.destination()
            ),
        ));
    }
    if !shared && Known::keep(&mut known.lent, key) {
        return Ok(());
    }
    if shared && known.shared.len() < MAX_HELD && Known::keep(&mut known.lent, key) {
        Known::keep(&mut known.shared, key);
        let before = known.tag_of(key);
        drop(known);
        // Kept for a later run, which removes it where no other program
        // holds it then.
        let line = ledger::line(route.destination(), key.0, route.gateway());
        if tag != crate::iface::UNTAGGED {
            ledger::add(tag, &line)?;
        }
        retag(key, before, tag, &line)?;
        return Ok(());
    }
    Err(io::Error::other(format!(
        "the system holds a route to {} through the interface already, and the crate keeps no more routes of the system's",
        route.destination()
    )))
}

/// Returns the program's other routes than `route` through interface
/// `index` that are the same route of the system's: Windows keeps one route
/// to a destination through an interface and gateway, whose metric gives
/// its preference and scope.
fn claims_beside(index: u32, route: &Route) -> Vec<Route> {
    let dst = route.destination().network();
    crate::prefer::of_interface(index)
        .into_iter()
        .map(|(r, _)| r)
        .filter(|r| {
            r.destination().network() == dst
                && r.gateway() == route.gateway()
                && (r.is_scoped() != route.is_scoped() || r.preference() != route.preference())
        })
        .collect()
}

/// Returns whether the program holds a route through interface `index`
/// that is the route of the system's `route` names, by its destination and
/// gateway, whichever its preference and scope.
fn claimed(index: u32, route: &Route) -> bool {
    let dst = route.destination().network();
    crate::prefer::of_interface(index)
        .iter()
        .any(|(r, _)| r.destination().network() == dst && r.gateway() == route.gateway())
}

pub(crate) fn add_route(index: u32, route: &Route, tag: u8) -> io::Result<()> {
    check_route(route)?;
    let _settling = settling()?;
    add_settling(index, route, tag, false)
}

/// Adds the row of `route`, and returns whether it was added, as
/// [`iphlp::add_route`] does.
///
/// Windows takes a route through a gateway beside a direct one to the same
/// destination and interface, but no direct one beside one through a gateway:
/// it says that the direct one is there. The program's own routes in the way
/// go for a moment, and come back after it. One of another's stays, and the
/// addition fails.
fn add_direct_first(luid: u64, index: u32, route: &Route, metric: u32) -> io::Result<bool> {
    let (dst, gateway) = (route.destination(), route.gateway());
    if iphlp::add_route(index, dst, gateway, Some(metric))? {
        return Ok(true);
    }
    let net = dst.network();
    let same: Vec<iphlp::Entry> = iphlp::routes()?
        .into_iter()
        .filter(|e| e.index == index && e.prefix == net)
        .collect();
    if gateway.is_some() || same.is_empty() || same.iter().any(|e| e.gateway.is_none()) {
        return Ok(false);
    }
    if !same
        .iter()
        .all(|e| known().added.contains(&(luid, net, e.gateway)))
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "the system holds a route to {dst} through the interface by a gateway, and Windows takes no direct one after it"
            ),
        ));
    }
    let back = || {
        same.iter()
            .try_for_each(|e| iphlp::add_route(index, dst, e.gateway, Some(e.metric)).map(drop))
    };
    let made = same
        .iter()
        .try_for_each(|e| iphlp::remove_route(index, dst, e.gateway))
        .and_then(|()| iphlp::add_route(index, dst, None, Some(metric)));
    let put = back();
    let made = made?;
    if let Err(e) = put {
        if made {
            // Without the direct one, the others are taken again.
            let _ = iphlp::remove_route(index, dst, None);
            let _ = back();
        }
        return Err(e);
    }
    Ok(made)
}

/// Adds a route as [`add_route`] does, while this thread settles. A route
/// that `replaces` the program's others to its destination takes the place
/// of one of them that is the same route of the system's, with its own
/// metric; otherwise that is refused.
///
/// An addition that fails changes nothing: a route it made goes again, and
/// one of the program's whose metric it changed gets its metric back,
/// before the error returns, so that every caller, the undoing of a
/// description's change included, finds the routes as they were.
fn add_settling(index: u32, route: &Route, tag: u8, replaces: bool) -> io::Result<()> {
    // A replacement takes the place of the program's routes of its own
    // scope alone: a route of the other scope stays, and the one row cannot
    // be both.
    let beside = claims_beside(index, route);
    if beside
        .iter()
        .any(|r| !replaces || r.is_scoped() != route.is_scoped())
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "the program holds a route to {} through the interface and gateway already, of another preference or scope, and Windows keeps one route of the two",
                route.destination()
            ),
        ));
    }
    let luid = iphlp::luid_of_index(index)?;
    let key: Key = (luid, route.destination().network(), route.gateway());
    let line = ledger::line(route.destination(), luid, route.gateway());
    let (own, before) = {
        let known = known();
        (known.added.contains(&key), known.tag_of(key))
    };
    // A route that is there before the crate adds it is the system's: it
    // is neither recorded for a later run to remove nor given a metric.
    let there = iphlp::routes()?
        .into_iter()
        .find(|e| e.index == index && e.prefix == key.1 && e.gateway == key.2);
    if there.is_some() && !own {
        return borrow(key, index, route, tag);
    }
    // The ledger first, so that a run killed between the two leaves a line
    // the next run finds, never a route it does not know.
    if tag != crate::iface::UNTAGGED {
        ledger::add(tag, &line)?;
    }
    // The line of a route this process holds under this tag already is
    // that route's, and stays.
    let unrecord = || {
        if tag != crate::iface::UNTAGGED && (!own || before != Some(tag)) {
            let _ = ledger::remove(tag, &line);
        }
    };
    let metric = match (route.is_scoped(), route.preference()) {
        (true, p) => scoped_metric(p),
        (false, Some(Preference::Reserve)) => RESERVE_METRIC,
        (false, Some(Preference::Preferred)) => 0,
        (false, None) => PLAIN_METRIC,
    };
    let made = match add_direct_first(luid, index, route, metric) {
        Ok(made) => made,
        Err(e) => {
            unrecord();
            return Err(e);
        }
    };
    if !made && !own {
        // The system added it in the moment between.
        unrecord();
        return borrow(key, index, route, tag);
    }
    // The metric of the program's own route of another preference, which
    // this one takes the place of, to give back where the change fails.
    let mut was = None;
    if !made && replaces {
        let old = there.as_ref().map(|e| e.metric);
        if let Err(e) = iphlp::set_route_metric(index, route.destination(), route.gateway(), metric)
        {
            unrecord();
            return Err(e);
        }
        was = old;
    }
    let rest = || -> io::Result<()> {
        // A route this process cannot record it could never remove.
        if !Known::keep(&mut known().added, key) {
            return Err(io::Error::other(format!(
                "the crate keeps no more routes than {MAX_HELD}"
            )));
        }
        settle_settling(route.destination(), tag)?;
        shade_settling(route.destination(), tag)?;
        if route.is_scoped() {
            scope_holds(index, route)?;
        }
        // The route is held under this tag now: the line of the tag it had
        // goes, or the next run with that tag would remove it. This comes
        // last, since nothing after it may fail: the undoing below keeps
        // the line of the tag the route had, and removes only this one's.
        retag(key, before, tag, &line)
    };
    let done = rest();
    if let Err(e) = done {
        if made {
            let _ = iphlp::remove_route(index, route.destination(), route.gateway());
            if !own {
                let mut known = known();
                known.added.retain(|k| *k != key);
                known.prune_tags();
            }
        } else if let Some(m) = was {
            let _ = iphlp::set_route_metric(index, route.destination(), route.gateway(), m);
        }
        if !beside.is_empty() {
            // The refused route of another preference is none of the
            // program's: settled with it, the route it would have replaced
            // would take its metric again. The caller forgets it too, as
            // the program held no such route before.
            crate::prefer::forget(index, route);
        }
        unrecord();
        // What the route raised or shaded comes back as it was, now or by
        // the watch, which takes again a pass that could not finish.
        let _ = settle_settling(route.destination(), tag);
        let _ = shade_settling(route.destination(), tag);
        watch();
        return Err(e);
    }
    watch();
    Ok(())
}

/// Takes the route `key` through interface `index`, which the system holds
/// already, as the program's `route`, tagged `tag`, as [`lend`] does. A
/// route another program holds as its own is shared, and published so that
/// the other leaves it while this one holds it; one another program holds
/// in reserve or scoped is refused, since its metric gives it that place,
/// and the program's route would read back as one it is not.
fn borrow(key: Key, index: u32, route: &Route, tag: u8) -> io::Result<()> {
    let (_, dst, gateway) = key;
    let peers: Vec<u8> = crate::sys::peers::held_whole(dst)?
        .routes
        .iter()
        .filter(|h| h.index == index && h.gateway == gateway)
        .map(|h| h.rank)
        .collect();
    let plain = crate::prefer::rank(None, true);
    if Scoped::now().0.contains(&(dst, index, gateway)) || peers.iter().any(|r| *r != plain) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "another program holds the route to {} through the interface and gateway already, of another preference or scope, and Windows keeps one route of the two",
                route.destination()
            ),
        ));
    }
    let shared = !peers.is_empty();
    lend(key, route, shared, tag)?;
    if shared {
        // Published, so that the other program leaves the route while
        // this one holds it.
        settle_settling(route.destination(), tag)?;
        watch();
    }
    Ok(())
}

/// Fails where the scoped `route` through interface `index` would come
/// before the routes to its destination of the sockets not bound to the
/// interface: Windows compares each route's metric with its interface's,
/// and a scoped route's, from [`SCOPED_METRIC`], comes after another only
/// while that one's is lower. Where no other route to the destination is
/// there, the program's scoped route is the one route, as on every system
/// without a route that covers it.
fn scope_holds(index: u32, route: &Route) -> io::Result<()> {
    let dst = route.destination().network();
    let table: Vec<iphlp::Entry> = compared(iphlp::routes()?)
        .into_iter()
        .filter(|e| e.prefix == dst)
        .collect();
    let Some(own) = table
        .iter()
        .find(|e| e.index == index && e.gateway == route.gateway() && e.scoped)
    else {
        return Ok(());
    };
    let others = table.iter().filter(|e| !e.scoped).map(|e| e.metric).min();
    match others {
        Some(m) if m >= own.metric => Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!(
                "the routes to {dst} have metrics so high that a scoped route, from {SCOPED_METRIC}, would come before them for the sockets not bound to its interface"
            ),
        )),
        _ => Ok(()),
    }
}

/// The route metric of a route scoped to its interface: above every other
/// the crate gives, so that a socket not bound to the interface takes any
/// other route to its destination, and a bound one, whose lookup Windows
/// keeps to its interface, takes it. A preferred one first, then one
/// without a preference, then one in reserve.
const SCOPED_METRIC: u32 = 9500;

/// Returns the route metric of a scoped route of `preference`.
fn scoped_metric(preference: Option<Preference>) -> u32 {
    SCOPED_METRIC
        + match preference {
            Some(Preference::Preferred) => 0,
            None => 1,
            Some(Preference::Reserve) => 2,
        }
}

/// Returns whether a route of the route metric `metric` may be scoped: one
/// of these metrics is scoped only where a program asked for it scoped.
fn is_scoped(metric: u32) -> bool {
    (SCOPED_METRIC..=SCOPED_METRIC + 2).contains(&metric)
}

/// A route of the system's by its destination, interface and gateway.
type Row = (Prefix, u32, Option<IpAddr>);

/// The scoped routes of this process and of the other programs that run,
/// as each publishes them: a route of the system's with a scoped route's
/// metric that none of them asked for scoped, as one an administrator gave
/// that metric, is an ordinary route.
struct Scoped(Vec<Row>);

impl Scoped {
    fn now() -> Scoped {
        let mut rows: Vec<Row> = crate::prefer::all()
            .into_iter()
            .filter(|(_, r, _)| r.is_scoped())
            .map(|(i, r, _)| (r.destination().network(), i, r.gateway()))
            .collect();
        rows.extend(
            crate::sys::peers::published("scoped")
                .iter()
                .filter_map(|l| parse_scoped_peer(l)),
        );
        Scoped(rows)
    }

    /// Returns whether the route `e` of the system's is scoped.
    fn holds(&self, e: &iphlp::Entry) -> bool {
        is_scoped(e.metric) && self.0.contains(&(e.prefix, e.index, e.gateway))
    }
}

/// A scoped route of this process's as a line of what it publishes:
/// `scoped <destination> <index> <gateway>`, `-` for no gateway.
fn scoped_peer_line((dst, index, gateway): Row) -> String {
    let g = gateway.map_or_else(|| "-".to_string(), |g| g.to_string());
    format!("scoped {dst} {index} {g}")
}

/// Reads a line [`scoped_peer_line`] wrote, as another program's.
fn parse_scoped_peer(line: &str) -> Option<Row> {
    let ["scoped", dst, index, gateway] = line.split(' ').collect::<Vec<_>>()[..] else {
        return None;
    };
    Some((
        dst.parse::<Prefix>().ok()?.network(),
        index.parse().ok()?,
        match gateway {
            "-" => None,
            g => Some(g.parse().ok()?),
        },
    ))
}

/// A copy of a route of the system's, to the destination of a scoped
/// route, that keeps the sockets not bound to the scoped route's interface
/// on the way they took before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Shadow {
    dst: Prefix,
    index: u32,
    gateway: Option<IpAddr>,
    /// The tag whose ledger keeps it.
    tag: u8,
}

/// The copies the crate keeps, one for each destination at most.
static SHADOWS: std::sync::Mutex<Vec<Shadow>> = std::sync::Mutex::new(Vec::new());

/// Returns whether `e` is a copy the crate keeps beside a scoped route.
fn is_shadow(e: &iphlp::Entry) -> bool {
    SHADOWS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|s| s.dst == e.prefix && s.index == e.index && s.gateway == e.gateway)
}

/// Keeps the sockets not bound to an interface off the scoped routes to
/// `dst`. Windows takes the longest route to a destination whatever its
/// metric, so where no other route to `dst` is there, the crate adds a
/// copy at `dst` of the route those sockets take otherwise: the longest
/// that covers it, with the lowest metric, through its interface and
/// gateway, and of its metric. It adds none where the route that covers
/// `dst` leaves by the interface of a scoped route, whose bound sockets
/// would take the copy, or where none covers it. The copy goes when the
/// scoped routes go, or another route to `dst` comes.
fn shade(dst: Prefix, tag: u8) -> io::Result<()> {
    let _settling = settling_within(Duration::ZERO)?;
    shade_settling(dst, tag)
}

/// Keeps the sockets not bound to an interface off the scoped routes to
/// `dst` as [`shade`] does, while this thread settles.
fn shade_settling(dst: Prefix, tag: u8) -> io::Result<()> {
    let dst = dst.network();
    let raw = iphlp::routes()?;
    let all: Vec<(iphlp::Entry, u32)> = compared(raw.clone())
        .into_iter()
        .zip(raw.iter().map(|e| e.metric))
        .collect();
    let mut shadows = SHADOWS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let current = shadows.iter().find(|s| s.dst == dst).copied();
    let mine = |e: &iphlp::Entry| {
        current.is_some_and(|c| c.dst == e.prefix && c.index == e.index && c.gateway == e.gateway)
    };
    let scoped: Vec<u32> = all
        .iter()
        .filter(|(e, _)| e.prefix == dst && e.scoped)
        .map(|(e, _)| e.index)
        .collect();
    let other = all
        .iter()
        .any(|(e, _)| e.prefix == dst && !e.scoped && !mine(e));
    let wanted = if scoped.is_empty() || other {
        None
    } else {
        all.iter()
            .filter(|(e, _)| {
                !e.scoped
                    && e.prefix.prefix_len() < dst.prefix_len()
                    && e.prefix.contains(dst.address())
            })
            .max_by_key(|(e, _)| (e.prefix.prefix_len(), std::cmp::Reverse(e.metric)))
            .filter(|(e, _)| !scoped.contains(&e.index))
            .map(|(e, metric)| (e.index, e.gateway, *metric))
    };
    // The copy the crate keeps is there still: the system may take one
    // away, as when a network is refreshed, while the route it copies
    // stays or comes back the same.
    let live = all.iter().any(|(e, _)| mine(e));
    if let (Some(c), Some((index, gateway, metric))) = (current, wanted)
        && c.index == index
        && c.gateway == gateway
    {
        if live {
            return Ok(());
        }
        // Made again, under the line the ledger keeps already; a route of
        // that key that came meanwhile is not the crate's copy.
        if !iphlp::add_route(index, dst, gateway, Some(metric))? {
            shadows.retain(|s| *s != c);
            if c.tag != crate::iface::UNTAGGED {
                ledger::remove(
                    c.tag,
                    &ledger::line(dst, iphlp::luid_of_index(index)?, gateway),
                )?;
            }
        }
        return Ok(());
    }
    if let Some((index, gateway, metric)) = wanted {
        if tag != crate::iface::UNTAGGED {
            ledger::add(
                tag,
                &ledger::line(dst, iphlp::luid_of_index(index)?, gateway),
            )?;
        }
        if iphlp::add_route(index, dst, gateway, Some(metric))? {
            shadows.push(Shadow {
                dst,
                index,
                gateway,
                tag,
            });
        } else if tag != crate::iface::UNTAGGED {
            // A route that came there meanwhile is not the crate's copy.
            ledger::remove(
                tag,
                &ledger::line(dst, iphlp::luid_of_index(index)?, gateway),
            )?;
        }
    }
    if let Some(c) = current {
        if live {
            iphlp::remove_route(c.index, dst, c.gateway)?;
        }
        shadows.retain(|s| *s != c);
        if c.tag != crate::iface::UNTAGGED
            && let Ok(luid) = iphlp::luid_of_index(c.index)
        {
            ledger::remove(c.tag, &ledger::line(dst, luid, c.gateway))?;
        }
    }
    Ok(())
}

/// The metric of a route in reserve: the highest the crate gives but a
/// scoped route's, raised up to [`RESERVE_TOP`] to come after the routes
/// before it.
const RESERVE_METRIC: u32 = 9000;
/// The highest metric of a route in reserve.
const RESERVE_TOP: u32 = SCOPED_METRIC - 1;

/// Returns whether a route of the route metric `metric` is in reserve.
fn is_reserve(metric: u32) -> bool {
    (RESERVE_METRIC..=RESERVE_TOP).contains(&metric)
        || metric == scoped_metric(Some(Preference::Reserve))
}
/// The metric of a route without a preference: above a preferred one's,
/// 0, through the crate's own interfaces, which add none of their own.
const PLAIN_METRIC: u32 = 1;

/// A route of the system's whose metric the crate raised, so that a route
/// of the program's comes before it, to put back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Raised {
    dst: Prefix,
    index: u32,
    gateway: Option<IpAddr>,
    /// The route metric it had.
    metric: u32,
    /// The route metric the crate gave it last.
    to: u32,
    /// The tag whose ledger keeps it.
    tag: u8,
    /// The LUID of its interface, which its line of the ledger names and
    /// which is not found by the index once the interface is gone.
    luid: u64,
}

/// The routes of the system's whose metrics the crate raised.
static RAISED: std::sync::Mutex<Vec<Raised>> = std::sync::Mutex::new(Vec::new());
/// The most raised routes the crate keeps.
const MAX_RAISED: usize = 4096;
/// Serialises settling, which the watch does beside the program's calls,
/// in this process.
static SETTLING: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// The longest wait for another process to end its settling, past which a
/// change of the routes fails rather than go ahead beside it.
const SETTLING_WAIT: Duration = Duration::from_secs(5);

/// Holds the settling of routes, and every change of the routes and of
/// whom they are held by, to one thread of this process and to one process
/// on the machine while it lives: a process that reads the table and the
/// other programs' files, and changes a metric by what it read, never
/// acts on a route another has added and not yet published, or on a claim
/// another is withdrawing.
struct Settling {
    /// The lock of the machine's settling, a file beside the published
    /// routes, which the system lets go of with a process that ends.
    _machine: std::fs::File,
    _process: std::sync::MutexGuard<'static, ()>,
}

/// Waits for the settling of this process, then at most [`SETTLING_WAIT`]
/// for the machine's, and returns them.
///
/// # Errors
///
/// Fails where the machine's lock cannot be taken in that time, or its
/// file cannot be opened: a change made beside another process's could act
/// on a route that process added and has not yet published, so none is
/// made.
fn settling() -> io::Result<Settling> {
    settling_within(SETTLING_WAIT)
}

/// Takes the settling as [`settling`] does, waiting at most `wait` for the
/// machine's.
///
/// The watch takes it with no wait: it holds the settling of this process
/// while it waits for the machine's, so a wait of its own would add to the
/// wait of the program's next change of the routes, which takes the
/// settling of this process first. A pass that finds the machine's taken
/// fails, and the watch takes it again later.
fn settling_within(wait: Duration) -> io::Result<Settling> {
    let process = SETTLING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Ok(Settling {
        _machine: machine_settling(wait)?,
        _process: process,
    })
}

/// Takes the lock of the machine's settling, waiting at most `wait`.
fn machine_settling(wait: Duration) -> io::Result<std::fs::File> {
    let folder = held_folder()?;
    std::fs::create_dir_all(&folder)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(folder.join(".settling"))?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other(
            "the lock of the routes' settling is not a file",
        ));
    }
    let end = std::time::Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "another process held the routes' settling for longer than the crate waits",
                ));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

/// Returns the folder where each process publishes the routes it holds,
/// beside the ledgers, in the crate's folder of Program Files, which only
/// administrators and the system may open.
pub(crate) fn held_folder() -> io::Result<std::path::PathBuf> {
    Ok(embed::own_folder()?.join("held"))
}

/// Returns the route metric that puts a route through an interface of the
/// metric `own` after `bound`, the highest metric compared of the routes
/// before it, where `base` does not already.
fn after(bound: Option<u32>, own: u32, base: u32) -> u32 {
    match bound {
        Some(b) if base.saturating_add(own) <= b => b.saturating_add(1).saturating_sub(own),
        _ => base,
    }
}

/// A route before the system's to one destination: this program's, with
/// its interface, or another program's, with its metric and its
/// interface's together.
enum Before {
    Ours(u32, Route),
    Theirs(u32),
}

/// Sets the metrics of the program's preferred routes to `dst`, then of
/// those without a preference, among other programs' of the same ranks,
/// each program's in the order it came to the destination: each of this
/// program's gets just the metric that puts it after the routes before it.
/// Returns the highest metric, with its interface's, of them all.
fn before_the_system(
    dst: Prefix,
    ours: &[(u32, Route, Option<Preference>)],
    there: &[iphlp::Entry],
    theirs: &dyn Fn(&iphlp::Entry) -> Option<crate::sys::peers::Held>,
    own: &dyn Fn(u32) -> u32,
) -> io::Result<Option<u32>> {
    let mine = crate::sys::peers::since(dst);
    let mut before: Vec<(Rank, Before)> = ours
        .iter()
        .map(|(i, r, p)| ((crate::prefer::rank(*p, true), mine), Before::Ours(*i, *r)))
        .filter(|((rank, _), _)| *rank <= 1)
        .collect();
    before.extend(there.iter().filter_map(|e| {
        theirs(e).filter(|h| h.rank <= 1).map(|h| {
            (
                (h.rank, h.since),
                Before::Theirs(e.metric.saturating_add(own(e.index))),
            )
        })
    }));
    before.sort_by_key(|(rank, _)| *rank);
    let mut bound: Option<u32> = None;
    let taken = |bound: &mut Option<u32>, m: u32| *bound = Some(bound.map_or(m, |b| b.max(m)));
    for (rank, b) in before {
        match b {
            Before::Theirs(m) => taken(&mut bound, m),
            Before::Ours(i, r) => {
                let Some(e) = there
                    .iter()
                    .find(|e| e.index == i && e.gateway == r.gateway())
                else {
                    continue;
                };
                let m = own(i);
                let base = if rank.0 == 0 { 0 } else { PLAIN_METRIC };
                let want = after(bound, m, base);
                if e.metric != want {
                    iphlp::set_route_metric(i, dst, r.gateway(), want)?;
                }
                taken(&mut bound, want.saturating_add(m));
            }
        }
    }
    Ok(bound)
}

/// Sets the metrics of the program's routes in reserve to `dst`, `ours`
/// among the program's routes there, to come after every other route there
/// but the routes in reserve of the programs that came to the destination
/// later: Windows compares each route's metric with its interface's, so two
/// routes in reserve of one metric would come in the order of their
/// interfaces' metrics.
fn after_the_system(
    dst: Prefix,
    ours: &[(u32, Route, Option<Preference>)],
    theirs: &dyn Fn(&iphlp::Entry) -> Option<crate::sys::peers::Held>,
    own: &dyn Fn(u32) -> u32,
) -> io::Result<()> {
    let reserves: Vec<&(u32, Route, Option<Preference>)> = ours
        .iter()
        .filter(|(_, _, p)| *p == Some(Preference::Reserve))
        .collect();
    if reserves.is_empty() {
        return Ok(());
    }
    // Read anew: the settling before this one may have raised routes here.
    let scoped = Scoped::now();
    let there: Vec<iphlp::Entry> = iphlp::routes()?
        .into_iter()
        .filter(|e| e.prefix == dst && !scoped.holds(e) && !is_shadow(e))
        .collect();
    let mine = (
        crate::prefer::rank(Some(Preference::Reserve), true),
        crate::sys::peers::since(dst),
    );
    let reserve = |e: &iphlp::Entry| {
        reserves
            .iter()
            .any(|(i, r, _)| *i == e.index && r.gateway() == e.gateway)
    };
    let bound = there
        .iter()
        .filter(|e| !reserve(e))
        .filter(|e| theirs(e).is_none_or(|h| (h.rank, h.since) < mine))
        .map(|e| e.metric.saturating_add(own(e.index)))
        .max();
    let mut short = Ok(());
    for (i, r, _) in reserves {
        let Some(e) = there
            .iter()
            .find(|e| e.index == *i && e.gateway == r.gateway())
        else {
            continue;
        };
        let (want, fits) = reserve_metric(bound, own(*i));
        if e.metric != want {
            iphlp::set_route_metric(*i, dst, r.gateway(), want)?;
        }
        if !fits && short.is_ok() {
            short = Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                format!(
                    "the routes to {dst} have metrics so high that no metric a route in reserve takes, up to {RESERVE_TOP}, puts one after them"
                ),
            ));
        }
    }
    short
}

/// Returns the route metric of a route in reserve through an interface of
/// the metric `own`, after `bound`, the highest metric compared of the
/// routes before it, and whether it comes after them: a metric past
/// [`RESERVE_TOP`] would be taken for a scoped route's, so the highest is
/// that, which may not be enough.
fn reserve_metric(bound: Option<u32>, own: u32) -> (u32, bool) {
    let want = after(bound, own, RESERVE_METRIC);
    let metric = want.min(RESERVE_TOP);
    (
        metric,
        bound.is_none_or(|b| u64::from(metric) + u64::from(own) > u64::from(b)),
    )
}

/// Settles the routes to `dst` in the order routes are taken on every
/// system: the program's preferred route, its route without a preference,
/// the system's own, then its route in reserve. Windows compares each
/// route's metric together with its interface's, so a route of the
/// program's through an interface of a higher metric than the crate's own
/// may compare above the system's. Where it does, the crate raises the
/// metric of the program's route without a preference, and of each of the
/// system's routes, just enough to come after the routes before them, and
/// puts each system's route back as it was when no route of the program's
/// needs it raised, by a ledger line after a killed run.
fn settle(dst: Prefix, tag: u8) -> io::Result<()> {
    let _settling = settling_within(Duration::ZERO)?;
    settle_settling(dst, tag)
}

/// Settles the routes to `dst` as [`settle`] does, while this thread
/// settles.
fn settle_settling(dst: Prefix, tag: u8) -> io::Result<()> {
    // What a program that ended left raised at other destinations of this
    // process's routes is settled with them, now that it is this one's.
    // Those are not this change's: one that cannot be settled now stays
    // raised, as this process's to put back, and the watch takes it again.
    let mut more = settle_one(dst, tag)?;
    more.sort_by_key(ToString::to_string);
    more.dedup();
    let mut owed = false;
    for d in more {
        owed |= settle_one(d, crate::prefer::tag_of(d)).is_err();
    }
    if owed {
        watch();
    }
    Ok(())
}

/// Takes up the routes of the system's that programs that ended left
/// raised, `orphans`, whose files are gone: this is the one place they
/// are known. Those to `dst` are left to its settling. Each of the others
/// becomes one this process raised, with the metric it had, to put back in
/// its turn, and its destination is returned to be settled: at once where
/// this process holds no route there, and again by the watch where that
/// fails, since the route is recorded nowhere else. A route the system no
/// longer holds is the system's no more. One this process cannot record,
/// where it keeps as many raised routes as it may or its ledger refuses
/// the line, gets its own metric back at once rather than stay raised
/// with no record of it.
/// `boot` names the machine's start, 0 where it cannot be read, with which
/// nothing a program left stands.
fn take_up(
    orphans: &[String],
    dst: Prefix,
    table: &[iphlp::Entry],
    raised: &mut Vec<Raised>,
    boot: u64,
) -> Vec<Prefix> {
    let mut more = Vec::new();
    let stands = |p: &PeerRaised| p.stands(table, boot, &|i| iphlp::luid_of_index(i).ok());
    for p in orphans
        .iter()
        .filter_map(|l| parse_raised_peer(l))
        .filter(|p| stands(p))
    {
        let PeerRaised {
            dst: d,
            index,
            gateway,
            metric,
            to,
            ..
        } = p;
        if d == dst {
            continue;
        }
        // A route this process raised too, which the program that ended
        // raised further: the metric this process keeps as the route's own
        // stays, and the one it has now is the one the program gave it, so
        // that the settling of `d` puts it back rather than take it for the
        // route's own. Where the new line cannot be written, the route gets
        // the metric this process's line names.
        if let Some(r) = raised
            .iter_mut()
            .find(|r| r.dst == d && r.index == index && r.gateway == gateway)
        {
            if r.to != to {
                let old = ledger::raised_line(d, r.luid, r.gateway, r.metric, r.to);
                let next = ledger::raised_line(d, r.luid, r.gateway, r.metric, to);
                if r.tag != crate::iface::UNTAGGED && ledger::add(r.tag, &next).is_err() {
                    let _ = iphlp::set_route_metric(index, d, gateway, r.to);
                    continue;
                }
                r.to = to;
                if r.tag != crate::iface::UNTAGGED {
                    // An old line left behind names a metric the route
                    // no longer has, by which a later cleanup changes
                    // nothing.
                    let _ = ledger::remove(r.tag, &old);
                }
                more.push(d);
            }
            continue;
        }
        let Ok(luid) = iphlp::luid_of_index(index) else {
            continue;
        };
        let tag = crate::prefer::tag_of(d);
        let recorded = raised.len() < MAX_RAISED
            && (tag == crate::iface::UNTAGGED
                || ledger::add(tag, &ledger::raised_line(d, luid, gateway, metric, to)).is_ok());
        if !recorded {
            let _ = iphlp::set_route_metric(index, d, gateway, metric);
            continue;
        }
        raised.push(Raised {
            dst: d,
            index,
            gateway,
            metric,
            to,
            tag,
            luid,
        });
        more.push(d);
    }
    more
}

/// Returns the program's unscoped routes to `dst` in the order of their
/// preference, without those the system held before the program asked
/// for them, which are settled as the system's own.
fn ours_to(dst: Prefix) -> Vec<(u32, Route, Option<Preference>)> {
    crate::prefer::to(&Route::new(dst))
        .into_iter()
        .filter(|(i, r, _)| !lent(*i, dst, r.gateway()))
        .collect()
}

/// Forgets each raised route to `dst` that is not among `there`, the
/// routes the system holds to it: one the system took away is the
/// system's no more. Its line of the ledger goes with it, or the next
/// run's cleanup would give that metric to whichever route has its key
/// then.
fn forget_gone(raised: &mut Vec<Raised>, dst: Prefix, there: &[iphlp::Entry]) -> io::Result<()> {
    let mut unrecorded = Ok(());
    raised.retain(|r| {
        let stays = r.dst != dst
            || there
                .iter()
                .any(|e| e.index == r.index && e.gateway == r.gateway);
        if !stays && r.tag != crate::iface::UNTAGGED {
            let line = ledger::raised_line(r.dst, r.luid, r.gateway, r.metric, r.to);
            if let Err(e) = ledger::remove(r.tag, &line)
                && unrecorded.is_ok()
            {
                unrecorded = Err(e);
            }
        }
        stays
    });
    unrecorded
}

/// Returns the metric the route `e` of the system's had before another
/// program raised it, one that runs or one that ended, as `peers`
/// publish, which this one puts back in its turn. A program that runs
/// raised it still, where its interface is the one the program named;
/// what one that ended left counts only while the route is as it left it,
/// in `table`.
fn raised_before(
    peers: &crate::sys::peers::Peer,
    table: &[iphlp::Entry],
    e: &iphlp::Entry,
    boot: u64,
) -> Option<u32> {
    let of = |p: &PeerRaised| p.dst == e.prefix && p.index == e.index && p.gateway == e.gateway;
    peers
        .extra
        .iter()
        .filter_map(|l| parse_raised_peer(l))
        .find(|p| {
            of(p)
                && ledger::same_boot(p.boot, boot)
                && iphlp::luid_of_index(p.index).ok() == Some(p.luid)
        })
        .or_else(|| {
            peers
                .orphans
                .iter()
                .filter_map(|l| parse_raised_peer(l))
                .find(|p| of(p) && p.stands(table, boot, &|i| iphlp::luid_of_index(i).ok()))
        })
        .map(|p| p.metric)
}

/// Gives the system's route `e` to `dst` the metric `want`, where it had
/// `metric` before any program raised it, `held` its place among the
/// routes this process raised, and records it for `tag`: as raised where
/// it is above its own metric, and no more where it is back.
fn put(
    raised: &mut Vec<Raised>,
    dst: Prefix,
    e: &iphlp::Entry,
    (metric, want): (u32, u32),
    held: Option<usize>,
    tag: u8,
) -> io::Result<()> {
    let luid = iphlp::luid_of_index(e.index)?;
    let set = || {
        if e.metric == want {
            Ok(())
        } else {
            iphlp::set_route_metric(e.index, dst, e.gateway, want)
        }
    };
    match held {
        None if want != metric => {
            // A route that cannot be recorded is not raised.
            if raised.len() >= MAX_RAISED {
                return Ok(());
            }
            // The ledger first, so that a run killed between the two
            // leaves a line the next run finds, never a raised metric
            // it does not know; its metric is not yet the one the line
            // names, so it is left as it is.
            let line = ledger::raised_line(dst, luid, e.gateway, metric, want);
            if tag != crate::iface::UNTAGGED {
                ledger::add(tag, &line)?;
            }
            if let Err(failed) = set() {
                if tag != crate::iface::UNTAGGED {
                    let _ = ledger::remove(tag, &line);
                }
                return Err(failed);
            }
            raised.push(Raised {
                dst,
                index: e.index,
                gateway: e.gateway,
                metric,
                to: want,
                tag,
                luid,
            });
        }
        Some(at) if want == metric => {
            set()?;
            let r = raised.remove(at);
            if r.tag != crate::iface::UNTAGGED {
                ledger::remove(
                    r.tag,
                    &ledger::raised_line(dst, r.luid, r.gateway, r.metric, r.to),
                )?;
            }
        }
        Some(at) if raised[at].to != want => {
            // The line of the new metric first, then the metric, then
            // the old line goes: a run killed between them leaves a line
            // that names the metric the route has.
            let r = raised[at];
            let next = ledger::raised_line(dst, r.luid, r.gateway, r.metric, want);
            if r.tag != crate::iface::UNTAGGED {
                ledger::add(r.tag, &next)?;
            }
            if let Err(failed) = set() {
                if r.tag != crate::iface::UNTAGGED {
                    let _ = ledger::remove(r.tag, &next);
                }
                return Err(failed);
            }
            raised[at].to = want;
            if r.tag != crate::iface::UNTAGGED {
                ledger::remove(
                    r.tag,
                    &ledger::raised_line(dst, r.luid, r.gateway, r.metric, r.to),
                )?;
            }
        }
        _ => set()?,
    }
    Ok(())
}

/// Settles the routes to `dst` as [`settle`] does, while no other thread
/// settles, and returns the other destinations to settle after it.
fn settle_one(dst: Prefix, tag: u8) -> io::Result<Vec<Prefix>> {
    let dst = dst.network();
    let v6 = dst.address().is_ipv6();
    let ours = ours_to(dst);
    let table = iphlp::routes()?;
    let scoped = Scoped::now();
    let there: Vec<iphlp::Entry> = table
        .iter()
        .filter(|e| e.prefix == dst && !scoped.holds(e) && !is_shadow(e))
        .cloned()
        .collect();
    let own = |index: u32| iphlp::interface_metric(index, v6).unwrap_or(0);
    let mut raised = RAISED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // A start that cannot be read names none, and nothing another program
    // published of its raised routes counts then: the files of programs
    // that ended are then left for a later pass, since what they hold could
    // not be taken up.
    let boot = ledger::boot().ok();
    // Other programs' routes here, which this one never changes, and the
    // system's routes they raised. A route this process holds is its own,
    // whoever else lists it.
    let peers = match boot {
        Some(_) => crate::sys::peers::others(dst, "raised"),
        None => crate::sys::peers::Peer {
            routes: crate::sys::peers::held_whole(dst)?.routes,
            ..crate::sys::peers::Peer::default()
        },
    };
    let boot = boot.unwrap_or(0);
    let more = take_up(&peers.orphans, dst, &table, &mut raised, boot);
    // What programs that ended left is taken up first, and settled in its
    // turn: the watch settles every raised route's destination.
    known_whole(&peers)?;
    let is_ours = |e: &iphlp::Entry| {
        ours.iter()
            .any(|(i, r, _)| *i == e.index && r.gateway() == e.gateway)
    };
    let theirs = |e: &iphlp::Entry| {
        if is_ours(e) {
            return None;
        }
        peers
            .routes
            .iter()
            .find(|h| h.index == e.index && h.gateway == e.gateway)
            .copied()
    };
    let bound = before_the_system(dst, &ours, &there, &theirs, &own)?;
    // The system's own routes, each after the programs'.
    for e in there.iter().filter(|e| !is_ours(e) && theirs(e).is_none()) {
        let mut held = raised
            .iter()
            .position(|r| r.dst == dst && r.index == e.index && r.gateway == e.gateway);
        // A metric changed since the crate gave it, by an administrator or
        // the system, is the route's own now: the crate's record of it
        // goes, and the route is settled from what it holds, never put
        // back to what it had before.
        if let Some(at) = held
            && raised[at].to != e.metric
        {
            let r = raised.remove(at);
            held = None;
            if r.tag != crate::iface::UNTAGGED {
                ledger::remove(
                    r.tag,
                    &ledger::raised_line(dst, r.luid, r.gateway, r.metric, r.to),
                )?;
            }
        }
        let metric = held.map_or_else(
            || raised_before(&peers, &table, e, boot).unwrap_or(e.metric),
            |at| raised[at].metric,
        );
        let want = after(bound, own(e.index), metric);
        put(&mut raised, dst, e, (metric, want), held, tag)?;
    }
    after_the_system(dst, &ours, &theirs, &own)?;
    let unrecorded = forget_gone(&mut raised, dst, &there);
    let mut published: Vec<String> = raised.iter().map(|r| raised_peer_line(r, boot)).collect();
    // The scoped routes too, which the other programs tell from routes of
    // a scoped route's metric that no one asked for scoped.
    published.extend(
        crate::prefer::all()
            .into_iter()
            .filter(|(_, r, _)| r.is_scoped())
            .map(|(i, r, _)| scoped_peer_line((r.destination().network(), i, r.gateway()))),
    );
    drop(raised);
    unrecorded?;
    // What other programs read is part of the change: a route they do not
    // see as this one's they would raise, or remove where they share it.
    // What is published already is not written again.
    // A route is published as this one's only while this process holds it
    // on the system: one it added, or took from the system where another
    // program held it. A claim whose addition has not yet made its route,
    // or failed and was undone, is none, nor is a route that stays the
    // system's own.
    let held = {
        let known = known();
        format!(
            "{published:?} {:?} {:?} {:?} {:?}",
            crate::prefer::all(),
            known.added,
            known.lent,
            known.shared
        )
    };
    let mut last = PUBLISHED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if last.as_deref() != Some(held.as_str()) {
        *last = None;
        crate::sys::peers::publish(&published, &|i, r| {
            !iphlp::luid_of_index(i).is_ok_and(|luid| {
                let key: Key = (luid, r.destination().network(), r.gateway());
                let known = known();
                known.added.contains(&key) || known.shared.contains(&key)
            })
        })?;
        *last = Some(held);
    }
    Ok(more)
}

/// Fails where the routes the other programs publish, `peers`, could not
/// all be read: a route of theirs that is not known would be taken for the
/// system's and raised. Settling then waits for a later pass, as the watch
/// takes again one that failed.
fn known_whole(peers: &crate::sys::peers::Peer) -> io::Result<()> {
    if peers.unread {
        return Err(io::Error::other(
            "the routes other programs publish could not all be read",
        ));
    }
    Ok(())
}

/// What this process published last, as [`settle_one`] tells it: its
/// raised and scoped lines, its routes and those it took from the system.
static PUBLISHED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// A raised route of the system's as a line of what this process
/// publishes: `raised <destination> <index> <gateway> <metric> <to>
/// <LUID> <boot>`, with the metric it had and the one the crate gave it,
/// `-` for no gateway, the LUID of its interface in hex and when the
/// machine started, `boot`, 0 where it cannot be read, which no other
/// program then takes for its own start.
fn raised_peer_line(r: &Raised, boot: u64) -> String {
    let g = r.gateway.map_or_else(|| "-".to_string(), |g| g.to_string());
    format!(
        "raised {} {} {g} {} {} {:x} {}",
        r.dst, r.index, r.metric, r.to, r.luid, boot
    )
}

/// A raised route another program publishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerRaised {
    dst: Prefix,
    index: u32,
    gateway: Option<IpAddr>,
    /// The route metric it had.
    metric: u32,
    /// The route metric the program gave it last.
    to: u32,
    luid: u64,
    /// When the machine started, as the program saw it.
    boot: u64,
}

impl PeerRaised {
    /// Returns whether the route of `table` is still as the program left
    /// it, since the machine started at `boot`: its interface the same by
    /// its LUID, and its metric the one the program gave it. Anything else
    /// is a route the system holds anew, which keeps its metric.
    fn stands(
        &self,
        table: &[iphlp::Entry],
        boot: u64,
        luid_of: &dyn Fn(u32) -> Option<u64>,
    ) -> bool {
        ledger::same_boot(self.boot, boot)
            && luid_of(self.index) == Some(self.luid)
            && table.iter().any(|e| {
                e.prefix == self.dst
                    && e.index == self.index
                    && e.gateway == self.gateway
                    && e.metric == self.to
            })
    }
}

/// Reads a line [`raised_peer_line`] wrote, as another program's.
fn parse_raised_peer(line: &str) -> Option<PeerRaised> {
    let ["raised", dst, index, gateway, metric, to, luid, boot] =
        line.split(' ').collect::<Vec<_>>()[..]
    else {
        return None;
    };
    Some(PeerRaised {
        dst: dst.parse::<Prefix>().ok()?.network(),
        index: index.parse().ok()?,
        gateway: match gateway {
            "-" => None,
            g => Some(g.parse().ok()?),
        },
        metric: metric.parse().ok()?,
        to: to.parse().ok()?,
        luid: u64::from_str_radix(luid, 16).ok()?,
        boot: boot.parse().ok()?,
    })
}

/// A route's place among those to one destination: its rank, then when its
/// program came to the destination, with the program's process id.
type Rank = (u8, (u64, u32));

/// Whether the watch of the routes runs.
static WATCHING: AtomicBool = AtomicBool::new(false);
/// The longest the watch waits before it takes again a pass it could not
/// finish.
const MAX_OWED: Duration = Duration::from_secs(32);
/// The most changes the watch takes as one before it settles the routes.
const MAX_CHANGES: u32 = 1024;

/// Watches the routes, addresses and interfaces while the crate holds a
/// route or a raised route of the system's, and settles every destination
/// of them when one changes: so a route of the system's that comes back,
/// as after a lease is renewed, or an interface whose metric changes,
/// still comes in its place in the order, and a raised route is put back
/// when the route before it goes with its interface.
fn watch() {
    if WATCHING.swap(true, Ordering::AcqRel) {
        return;
    }
    let holds = || {
        crate::prefer::holds_any()
            || !RAISED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
            || !SHADOWS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
    };
    let started = std::thread::Builder::new()
        .name("nethertun-routes".to_string())
        .spawn(move || {
            let watched = (|| -> io::Result<()> {
                let watch = Watch::new()?;
                // Everything is settled once as soon as the watch is told of
                // changes: one that came before is seen then. A pass that
                // could not settle everything, as while another process
                // held the settling, is taken again after a wait that
                // doubles while it keeps failing, or at the next change. A
                // reserve no metric puts last is no failure to try again:
                // only a change can fit it.
                let mut first = true;
                let mut owed: Option<Duration> = None;
                let failed =
                    |r: io::Result<()>| r.is_err_and(|e| e.kind() != io::ErrorKind::ResourceBusy);
                while holds() {
                    if let Some(wait) = owed {
                        if watch.changed(wait)? {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    } else if !first {
                        if !watch.changed(Duration::from_secs(1))? {
                            continue;
                        }
                        // The system changes more at once, as when an
                        // interface goes: what comes in a moment counts too.
                        std::thread::sleep(Duration::from_millis(100));
                        // Bounded: changes that never stop coming are
                        // settled all the same.
                        for _ in 0..MAX_CHANGES {
                            if !watch.changed(Duration::ZERO)? {
                                break;
                            }
                        }
                    }
                    first = false;
                    let mut all = crate::prefer::destinations();
                    all.extend(
                        RAISED
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .iter()
                            .map(|r| r.dst),
                    );
                    all.sort_by_key(ToString::to_string);
                    all.dedup();
                    let mut short = false;
                    for dst in all {
                        short |= failed(settle(dst, crate::prefer::tag_of(dst)));
                    }
                    let mut scoped = crate::prefer::scoped_destinations();
                    scoped.extend(
                        SHADOWS
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .iter()
                            .map(|s| s.dst),
                    );
                    scoped.sort_by_key(ToString::to_string);
                    scoped.dedup();
                    for dst in scoped {
                        short |= failed(shade(dst, crate::prefer::tag_of(dst)));
                    }
                    owed = short
                        .then(|| owed.map_or(Duration::from_secs(1), |w| (w * 2).min(MAX_OWED)));
                }
                Ok(())
            })();
            WATCHING.store(false, Ordering::Release);
            // A route the program added while the watch was ending is
            // watched anew; a watch that failed is not retried at once.
            if watched.is_ok() && holds() {
                watch();
            }
        });
    if started.is_err() {
        WATCHING.store(false, Ordering::Release);
    }
}

/// Returns `entries` with the metrics Windows compares: each route's and
/// its interface's together.
fn compared(entries: Vec<iphlp::Entry>) -> Vec<iphlp::Entry> {
    let scoped = Scoped::now();
    let mut known: Vec<((u32, bool), u32)> = Vec::new();
    entries
        .into_iter()
        .map(|mut e| {
            let key = (e.index, e.prefix.address().is_ipv6());
            let own = if let Some((_, m)) = known.iter().find(|(k, _)| *k == key) {
                *m
            } else {
                let m = iphlp::interface_metric(key.0, key.1).unwrap_or(0);
                known.push((key, m));
                m
            };
            e.reserve = is_reserve(e.metric);
            e.scoped = scoped.holds(&e);
            e.metric = e.metric.saturating_add(own);
            e
        })
        .collect()
}

/// Puts `route` through interface `index`, tagged `tag`, in place of every
/// other route to its destination of its scope, and for a scoped route of
/// its interface alone: the routes scoped to other interfaces serve their
/// own sockets. Windows cannot change a route's interface or gateway, so
/// the new route goes in before the old ones go, and the destination is
/// never without one.
pub(crate) fn replace_route(index: u32, route: &Route, tag: u8) -> io::Result<()> {
    check_route(route)?;
    let _settling = settling()?;
    add_settling(index, route, tag, true)?;
    let dst = route.destination().network();
    let mut failed = None;
    // Routes of the other scope stay, as on every system, and so do the
    // copies the crate keeps beside a scoped route.
    let scoped = Scoped::now();
    for e in iphlp::routes()? {
        if e.prefix == dst
            && !(e.index == index && e.gateway == route.gateway())
            && scoped.holds(&e) == route.is_scoped()
            && (!route.is_scoped() || e.index == index)
            && !is_shadow(&e)
        {
            // A route of the program's it takes the place of leaves its
            // line of the ledger once it is gone, or the next run would
            // remove whatever route has its key then.
            let luid = iphlp::luid_of_index(e.index);
            let tagged = luid
                .as_ref()
                .ok()
                .and_then(|l| known().tag_of((*l, dst, e.gateway)));
            let gone = iphlp::remove_route(e.index, dst, e.gateway).and_then(|()| {
                forget_held(e.index, dst, e.gateway);
                match (tagged, luid) {
                    (Some(t), Ok(luid)) => ledger::remove(t, &ledger::line(dst, luid, e.gateway)),
                    _ => Ok(()),
                }
            });
            if let Err(err) = gone {
                failed.get_or_insert(err);
            }
        }
    }
    failed.map_or(Ok(()), Err)
}

/// Forgets that this process added the route, or took it from the system.
fn forget_held(index: u32, dst: Prefix, gateway: Option<IpAddr>) {
    if let Ok(luid) = iphlp::luid_of_index(index) {
        let key: Key = (luid, dst.network(), gateway);
        let mut known = known();
        known.added.retain(|k| *k != key);
        known.lent.retain(|k| *k != key);
        known.shared.retain(|k| *k != key);
        known.prune_tags();
    }
}

/// Forgets the routes this process added or took through interfaces that
/// have gone, with their routes.
fn forget_absent() {
    let mut known = known();
    let Known {
        added,
        lent,
        shared,
        ..
    } = &mut *known;
    for list in [added, lent, shared] {
        list.retain(|(luid, _, _)| !gone_for_sure(*luid));
    }
    known.prune_tags();
}

/// Removes a route [`add_route`] added. Only a route this process added
/// goes from the system, and only where no other program that runs holds
/// it too, or one it took from the system that another program held and
/// this one is the last to hold; any other is the system's, or another's,
/// and stays. So the undoing of an addition the system refused, or of one
/// never tried, takes nothing away, and waits for no other process. A
/// removal waits for another process's settling as long as an addition
/// does, and fails where it ends past that, as any change of the routes:
/// a route this process does not know to be gone it never removes beside
/// another process's change. Such a failure changes nothing: the route
/// stays on the system, with this process's record and line of it, and a
/// later removal takes it. Where the route went and what came after
/// failed, what the route raised of the system's is put back by the
/// watch, at its next pass.
pub(crate) fn remove_route(index: u32, route: &Route, tag: u8) -> io::Result<()> {
    check_route(route)?;
    let (dst, gateway) = (route.destination(), route.gateway());
    let luid = iphlp::luid_of_index(index);
    {
        let _process = SETTLING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Another route of the program's is the same route of the system's,
        // and keeps it, with its line of the ledger. The crate forgets the
        // route it removes before it asks, so any route it still keeps there
        // is another.
        if claimed(index, route) {
            return Ok(());
        }
        // A route of the system's this process never added nor took is not
        // its to remove, and it raised nothing for one.
        if let Ok(luid) = luid {
            let key: Key = (luid, dst.network(), gateway);
            let known = known();
            if !known.added.contains(&key) && !known.lent.contains(&key) {
                return Ok(());
            }
        }
    }
    let _settling = settling()?;
    if claimed(index, route) {
        return Ok(());
    }
    if let Ok(luid) = luid {
        let key: Key = (luid, dst.network(), gateway);
        let (added, lent, shared, recorded) = {
            let known = known();
            (
                known.added.contains(&key),
                known.lent.contains(&key),
                known.shared.contains(&key),
                known.tag_of(key),
            )
        };
        // Two programs that hold the same route hold one route of the
        // system's: it stays while the other lists it, and goes with the
        // last that holds it.
        let others = held_by_another(index, dst, gateway)?;
        if (added || (lent && shared)) && !others {
            iphlp::remove_route(index, dst, gateway)?;
        }
        if added || lent {
            forget_held(index, dst, gateway);
            // The line is under the tag the route was last asked with,
            // whichever its removal names.
            let line = ledger::line(dst, luid, gateway);
            let other = recorded.filter(|r| *r != tag);
            for t in [Some(tag), other].into_iter().flatten() {
                if t != crate::iface::UNTAGGED {
                    ledger::remove(t, &line)?;
                }
            }
        }
    } else {
        forget_absent();
    }
    // What the route came before takes its place again, and the routes this
    // process holds are published anew, without it, so that the other
    // programs see the claim withdrawn.
    settle_settling(dst, tag)?;
    shade_settling(dst, tag)
}

/// Fails for what Windows cannot hold: a route in a table of its own.
fn check_route(route: &Route) -> io::Result<()> {
    if route.table().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a route in a table of its own is not supported on windows",
        ));
    }
    Ok(())
}

/// Returns the route `e` as read back: Windows takes a gateway on the link
/// at any address, so every route of a gateway is on the link, but a route
/// this process added reads as it was asked for, with or without it, so
/// that the route read back names the same route to the crate's records;
/// and the crate's metrics tell a scoped route. A route this process added
/// carries the preference it recorded, which its metric gives on Windows;
/// of any other, only one that another program publishes as in reserve is
/// in reserve, as a route of anyone's may have a metric in that range.
fn held(e: &iphlp::Entry) -> Route {
    let recorded = crate::prefer::of_interface(e.index)
        .into_iter()
        .find(|(r, _)| {
            r.destination().network() == e.prefix
                && r.gateway() == e.gateway
                && r.is_scoped() == e.scoped
        });
    let onlink = recorded
        .as_ref()
        .map_or(e.gateway.is_some(), |(r, _)| r.is_onlink());
    let route = Route::held(e.prefix, e.gateway, Some(e.metric), None, onlink);
    let route = if e.scoped { route.with_scope() } else { route };
    if let Some((r, _)) = recorded {
        return route.held_preference(r.preference());
    }
    let reserve = e.reserve
        && crate::sys::peers::held(e.prefix)
            .iter()
            .any(|h| h.index == e.index && h.gateway == e.gateway && h.rank == 3);
    route.held_preference(reserve.then_some(Preference::Reserve))
}

/// Returns the routes through interface `index` that a program added.
pub(crate) fn routes_of(index: u32, _tag: u8) -> io::Result<Vec<Route>> {
    Ok(compared(iphlp::routes()?)
        .into_iter()
        .filter(|e| {
            // The routes a program added, and those of the system's that
            // stand for routes the program asked for.
            e.index == index
                && (e.protocol == 3 || lent(e.index, e.prefix, e.gateway))
                && !is_shadow(e)
        })
        .map(|e| held(&e))
        .collect())
}

pub(crate) fn system_routes() -> io::Result<Vec<crate::route::SystemRoute>> {
    Ok(compared(iphlp::routes()?)
        .into_iter()
        .filter(|e| !is_shadow(e))
        .map(|e| crate::route::SystemRoute {
            interface: iphlp::alias_of(e.index),
            index: e.index,
            metric: Some(e.metric),
            route: held(&e),
        })
        .collect())
}

/// Sets the resolvers of interface `index` in a rule marked with `tag`, or
/// with `None` removes it: of the interface's description, or given apart
/// from it, which take each other's place, as an interface has one set on
/// every system.
///
/// A removal reaches too the rule this process made for an interface that
/// had the index and is gone, whose rule, unlike its other settings, the
/// system keeps: the rule names the interface by its LUID, which the index
/// no longer gives.
pub(crate) fn set_resolvers_of(
    index: u32,
    resolvers: Option<&crate::Resolvers>,
    tag: u8,
) -> io::Result<()> {
    let luid = iphlp::luid_of_index(index);
    if resolvers.is_none() {
        let gone: Vec<u64> = resolver_rules()
            .iter()
            .filter(|r| r.1 == index && luid.as_ref().ok() != Some(&r.0) && gone_for_sure(r.0))
            .map(|r| r.0)
            .collect();
        let mut failed = None;
        for l in &gone {
            if let Err(e) = set_resolvers_by_luid(*l, index, None, tag) {
                failed.get_or_insert(e);
            }
        }
        if let Some(e) = failed {
            return Err(e);
        }
        if luid.is_err() && !gone.is_empty() {
            return Ok(());
        }
    }
    set_resolvers_by_luid(luid?, index, resolvers, tag)
}

/// Fails where the system would take no resolver rule of this process.
pub(crate) fn check_resolver_policy() -> io::Result<()> {
    nrpt::check_policy()
}

/// Returns whether this process made the resolver rule with `comment`.
fn made_rule(comment: &str) -> bool {
    resolver_rules().iter().any(|(_, _, c, _)| c == comment)
}

/// Returns the resolver rules this process made.
fn resolver_rules() -> std::sync::MutexGuard<'static, Vec<ResolverRule>> {
    RESOLVER_RULES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sets the resolvers of the interface of `luid`, whose index is `index`,
/// as [`set_resolvers_of`] does.
fn set_resolvers_by_luid(
    luid: u64,
    index: u32,
    resolvers: Option<&crate::Resolvers>,
    tag: u8,
) -> io::Result<()> {
    let comment = nrpt::comment(tag, luid);
    let mut made = resolver_rules();
    if resolvers.is_some() && !made.iter().any(|(l, _, _, _)| *l == luid) {
        // A rule that could not be kept could not be replaced or removed
        // later: none is made.
        if made.len() >= MAX_RESOLVER_RULES {
            made.retain(|(l, _, _, _)| !gone_for_sure(*l));
        }
        if made.len() >= MAX_RESOLVER_RULES {
            return Err(io::Error::other(format!(
                "the crate keeps the resolver rules of {MAX_RESOLVER_RULES} interfaces at most"
            )));
        }
    }
    let before = made
        .iter()
        .position(|(l, _, _, _)| *l == luid)
        .map(|at| made.swap_remove(at));
    let changed = nrpt::set(&comment, resolvers).inspect_err(|_| {
        // What the system held is put back as well as it can be: the
        // rule this process had made under the same mark, or none of the
        // new mark where the old rule had another.
        match &before {
            Some((_, _, c, old)) if *c == comment => {
                let _ = nrpt::set(c, Some(old));
            }
            _ => {
                let _ = nrpt::set(&comment, None);
            }
        }
    });
    if let Err(e) = changed {
        made.extend(before);
        return Err(e);
    }
    // The set this one takes the place of, under another tag, goes: an
    // interface has one set, as on every system.
    let gone = match &before {
        Some((_, _, c, _)) if *c != comment => nrpt::set(c, None),
        _ => Ok(()),
    };
    if let Some(r) = resolvers {
        made.push((luid, index, comment, r.clone()));
    }
    gone
}

/// A resolver rule this process made: its interface's LUID and index, its
/// mark and what it holds.
type ResolverRule = (u64, u32, String, crate::Resolvers);

/// The resolver rules this process made, through [`set_resolvers_of`] and
/// an interface's description alike, one for each interface by its LUID:
/// what a later set takes the place of, or puts back where it fails, and
/// what goes with the interface.
static RESOLVER_RULES: std::sync::Mutex<Vec<ResolverRule>> = std::sync::Mutex::new(Vec::new());
/// The most resolver rules kept.
const MAX_RESOLVER_RULES: usize = crate::MAX_ENTRIES;

/// Gives interface `index` an address, and returns whether this call made
/// it, recorded for `tag` where it did: an address the interface held
/// already is another's, which the next run with the tag must not remove.
/// The line is written once the address is there, so a run killed between
/// the two leaves an address behind rather than a line that would take
/// away another's.
pub(crate) fn add_address_of(index: u32, address: Prefix, tag: u8) -> io::Result<bool> {
    let luid = iphlp::luid_of_index(index)?;
    if !iphlp::create_address(luid, address)? {
        return Ok(false);
    }
    if tag != crate::iface::UNTAGGED
        && let Err(e) = ledger::add(tag, &ledger::address_line(luid, address))
    {
        let _ = iphlp::remove_address(luid, address);
        return Err(e);
    }
    Ok(true)
}

/// Takes an address of interface `index` back.
pub(crate) fn remove_address_of(index: u32, address: Prefix, tag: u8) -> io::Result<()> {
    let luid = iphlp::luid_of_index(index)?;
    iphlp::remove_address(luid, address)?;
    if tag != crate::iface::UNTAGGED {
        ledger::remove(tag, &ledger::address_line(luid, address))?;
    }
    Ok(())
}

/// The LUIDs of the interfaces the IP stack has.
fn every_interface() -> io::Result<Vec<u64>> {
    Ok(iphlp::system_interfaces()?
        .into_iter()
        .filter_map(|i| iphlp::luid_of_index(i.index).ok())
        .collect())
}

/// Returns whether every interface forwards IPv4, and IPv6: Windows
/// forwards for each interface alone, and has no setting for the system.
/// An interface without a version counts for neither answer of it, and a
/// version no interface has is not forwarded.
pub(crate) fn system_forwarding() -> io::Result<(bool, bool)> {
    let mut each = Vec::new();
    for luid in every_interface()? {
        each.push(iphlp::forwards(luid)?);
    }
    Ok((
        every(each.iter().map(|(v4, _)| *v4)),
        every(each.iter().map(|(_, v6)| *v6)),
    ))
}

/// Returns whether each interface that has a version forwards it, of what
/// each says, `None` where it has not, and at least one has it.
fn every(mut each: impl Iterator<Item = Option<bool>> + Clone) -> bool {
    each.clone().any(|f| f == Some(true)) && each.all(|f| f != Some(false))
}

/// Sets forwarding for every interface the IP stack has, recording for
/// `tag` what each version that changes did before the first change, so that
/// a later run puts it back. One set back to that is no longer recorded.
/// Where one interface fails, those set before it get back what they had,
/// the last first, so the call changes every interface or none.
pub(crate) fn set_system_forwarding(ipv4: bool, ipv6: bool, tag: u8) -> io::Result<()> {
    type Before = (u64, (bool, bool), Option<ledger::Forwarding>);
    let mut done: Vec<Before> = Vec::new();
    let tagged = tag != crate::iface::UNTAGGED;
    let set = |luid: u64, done: &mut Vec<Before>| -> io::Result<()> {
        let had = iphlp::forwarding(luid)?;
        // An interface without a version forwards none of it, and none is
        // recorded for it.
        let has = iphlp::forwards(luid)?;
        let to = (ipv4 && has.0.is_some(), ipv6 && has.1.is_some());
        if had == to {
            return Ok(());
        }
        let mut recorded = None;
        if tagged {
            recorded = ledger::forwarding(tag, luid)?;
            let now = ledger::Forwarding::changing(recorded.as_ref(), luid, had, to);
            ledger::set_forwarding(tag, luid, Some(&now))?;
        }
        if let Err(e) = iphlp::set_forwarding(luid, ipv4, ipv6, false) {
            if tagged && iphlp::forwarding(luid).is_ok_and(|now| now == had) {
                let _ = ledger::set_forwarding(tag, luid, recorded.as_ref());
            }
            return Err(e);
        }
        done.push((luid, had, recorded));
        if tagged && let Some(f) = ledger::forwarding(tag, luid)? {
            ledger::set_forwarding(tag, luid, f.still_changed(to).as_ref())?;
        }
        Ok(())
    };
    for luid in every_interface()? {
        if let Err(e) = set(luid, &mut done) {
            let mut put = Ok(());
            for (luid, (v4, v6), recorded) in done.into_iter().rev() {
                let back = iphlp::set_forwarding(luid, v4, v6, false).and_then(|()| {
                    if tagged {
                        ledger::set_forwarding(tag, luid, recorded.as_ref())
                    } else {
                        Ok(())
                    }
                });
                if put.is_ok() {
                    put = back;
                }
            }
            return Err(match put {
                Ok(()) => e,
                Err(p) => io::Error::new(
                    e.kind(),
                    format!("{e}, and the interfaces set before it could not all be put back: {p}"),
                ),
            });
        }
    }
    Ok(())
}

/// Returns the name servers the system asks.
pub(crate) fn system_resolvers() -> io::Result<Vec<crate::resolver::SystemResolvers>> {
    nrpt::system()
}

pub(crate) fn system_interfaces() -> io::Result<Vec<crate::system::SystemInterface>> {
    iphlp::system_interfaces()
}

pub(crate) fn system_addresses() -> io::Result<Vec<crate::system::SystemAddress>> {
    Ok(iphlp::all_addresses()?
        .into_iter()
        .map(|(index, address)| crate::system::SystemAddress {
            interface: iphlp::alias_of(index),
            index,
            address,
        })
        .collect())
}

/// Returns the default routes in the order Windows takes them: by version,
/// then by the metric it compares, each route's and its interface's
/// together, which the settling of every process's routes keeps in the
/// order of their preferences.
pub(crate) fn default_routes() -> io::Result<Vec<DefaultRoute>> {
    let mut all: Vec<DefaultRoute> = compared(iphlp::routes()?)
        .into_iter()
        .filter(|e| e.prefix.is_default() && !e.scoped && !is_shadow(e))
        .map(|e| DefaultRoute {
            interface: iphlp::alias_of(e.index),
            index: e.index,
            gateway: e.gateway,
            metric: e.metric,
            ipv6: e.prefix.address().is_ipv6(),
        })
        .collect();
    by_cost(&mut all, &|d| {
        let dst = if d.ipv6 { "::/0" } else { "0.0.0.0/0" };
        dst.parse::<Prefix>().map_or(2, |dst| {
            let route = Route::new(dst);
            let route = match d.gateway {
                Some(g) => route.with_gateway(g),
                None => route,
            };
            crate::prefer::rank_of(d.index, &route)
        })
    });
    Ok(all)
}

/// Sorts default routes by version, then by the metric Windows compares;
/// of two of one metric, by `rank`, the place of each in the order of
/// preferences as this process knows it, then by interface.
fn by_cost(routes: &mut [DefaultRoute], rank: &dyn Fn(&DefaultRoute) -> u8) {
    routes.sort_by_key(|d| (d.ipv6, d.metric, rank(d), d.index));
}

pub(crate) fn rule(_: bool, _: &Rule, _: u8) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "a routing rule is not supported on windows",
    ))
}

pub(crate) fn rules() -> io::Result<Vec<Rule>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "routing rules are not supported on windows",
    ))
}

/// The device of an interface: a Wintun adapter's session, or an adapter
/// of `tap-windows6`.
#[derive(Debug)]
pub(crate) enum Device {
    Wintun(WintunDevice),
    Tap(TapDevice),
    /// The engine's end of a handover's pipe, whose messages the helper
    /// relays to and from its device.
    Relay(OvFile),
}

impl Device {
    pub(crate) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Device::Wintun(w) => w.read(buf),
            Device::Tap(t) => t.tap.read(buf),
            Device::Relay(r) => r.read(buf).map_err(relay_closed),
        }
    }

    /// Reads one packet or frame where one is there, and fails with
    /// `WouldBlock` at once where none is, whatever the device's mode: the
    /// crate's own reads, which judge each packet before the program's
    /// read, never wait past the program's time.
    pub(crate) fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Device::Wintun(w) => w.read_as(buf, true),
            Device::Tap(t) => t.tap.try_read(buf),
            Device::Relay(r) => r.try_read(buf).map_err(relay_closed),
        }
    }

    pub(crate) fn write(&self, packet: &[u8]) -> io::Result<()> {
        match self {
            Device::Wintun(w) => w.write(packet),
            Device::Tap(t) => t.tap.write(packet),
            Device::Relay(r) => r.write(packet).map_err(relay_closed),
        }
    }

    /// Writes one packet or frame where the device takes it at once, and
    /// fails with `WouldBlock` where it has no room, whatever the device's
    /// mode: the crate's own answers to the system never wait.
    pub(crate) fn try_write(&self, packet: &[u8]) -> io::Result<()> {
        match self {
            Device::Wintun(w) => w.write_as(packet, true),
            Device::Tap(t) => t.tap.try_write(packet),
            Device::Relay(r) => r.write_as(packet, true).map_err(relay_closed),
        }
    }

    pub(crate) fn readable(&self, timeout: Duration) -> io::Result<bool> {
        match self {
            Device::Wintun(w) => w.readable(timeout),
            Device::Tap(t) => t.tap.readable(timeout),
            Device::Relay(r) => r.readable(timeout).map_err(relay_closed),
        }
    }

    /// Takes the adapter away while the device still lives, and ends every
    /// read and write that waits on it.
    pub(crate) fn close(&self, _borrowed: bool) -> io::Result<()> {
        match self {
            Device::Wintun(w) => {
                w.end();
                Ok(())
            }
            Device::Tap(t) => t.end(),
            Device::Relay(_) => Ok(()),
        }
    }

    /// Ends the wait of an async task on the device, and wakes it.
    pub(crate) fn forget_waits(&self) {
        match self {
            Device::Wintun(w) => crate::notify::forget(w.waits),
            Device::Tap(t) => t.tap.forget_waits(),
            Device::Relay(r) => r.forget_waits(),
        }
    }

    /// Has `waker` woken once a read will not wait.
    pub(crate) fn register(&self, waker: &std::task::Waker) -> io::Result<()> {
        match self {
            Device::Wintun(w) => w.register(waker),
            Device::Tap(t) => t.tap.register(waker),
            Device::Relay(r) => r.register(waker),
        }
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "the same signature as the systems that can fail here"
    )]
    pub(crate) fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            Device::Wintun(w) => w.nonblocking.store(nonblocking, Ordering::Release),
            Device::Tap(t) => t.tap.set_nonblocking(nonblocking),
            Device::Relay(r) => r.set_nonblocking(nonblocking),
        }
        Ok(())
    }
}

/// Returns the error of the engine's end of a relay: a pipe whose helper's
/// end closed or went, as when the helper stops, is a device gone, which
/// keeps the system's error as its source, so that its code still reads;
/// any other error is as the system gave it.
fn relay_closed(e: io::Error) -> io::Error {
    // `ERROR_BROKEN_PIPE`, `ERROR_NO_DATA` and `ERROR_PIPE_NOT_CONNECTED`.
    match e.raw_os_error() {
        Some(109 | 232 | 233) => io::Error::new(io::ErrorKind::UnexpectedEof, RelayClosed(e)),
        _ => e,
    }
}

/// The helper's end of a relay closed, with the system's error that said so.
#[derive(Debug)]
struct RelayClosed(io::Error);

impl std::fmt::Display for RelayClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the helper's end of the relay is closed ({})", self.0)
    }
}

impl std::error::Error for RelayClosed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// An open `tap-windows6` adapter, and its interface's index.
#[derive(Debug)]
pub(crate) struct TapDevice {
    tap: std::sync::Arc<tap::Tap>,
    index: u32,
    /// Whether the adapter's records went already: a later adapter may get
    /// its index.
    forgotten: AtomicBool,
}

impl TapDevice {
    fn end(&self) -> io::Result<()> {
        self.tap.end()?;
        self.forget();
        Ok(())
    }

    fn forget(&self) {
        if !self.forgotten.swap(true, Ordering::AcqRel) {
            forget(self.index);
            TAPS.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|(i, _)| *i != self.index);
        }
    }
}

impl Drop for TapDevice {
    fn drop(&mut self) {
        self.forget();
    }
}

/// The longest a wait on a session's event lasts before it looks again: a
/// task's wait through [`crate::notify`] may take the event first, which
/// resets as a wait takes it.
const TAKEN: Duration = Duration::from_millis(100);

/// A packet received from a session's ring and not yet released: its
/// address in the ring and its size.
type Received = (*mut u8, u32);

/// A Wintun adapter with a session started on it.
pub(crate) struct WintunDevice {
    wintun: Wintun,
    adapter: Handle,
    session: Handle,
    event: Handle,
    index: u32,
    /// A packet that a look for readiness received, which the next read
    /// returns: only a receive tells whether the ring holds one, and a
    /// read after a look that found one never waits.
    held: std::sync::Mutex<Option<Received>>,
    nonblocking: AtomicBool,
    /// The session's number among the waits of [`crate::notify`].
    waits: u64,
    /// Whether the device is closing, which each wait looks for.
    closing: AtomicBool,
    /// Whether the session has ended. Each call holds the lock for reading
    /// while it uses the session, which ends under the lock for writing.
    ended: std::sync::RwLock<bool>,
}

impl std::fmt::Debug for WintunDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WintunDevice")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

// SAFETY: the handles are Wintun's and the system's, not tied to a thread;
// Wintun allows one thread to receive while another sends on one session,
// a held packet is the session's memory, reached only under its lock, and
// the adapter and session are closed only in `end`, once, under the lock
// that every use of them holds.
unsafe impl Send for WintunDevice {}
// SAFETY: as above: every method takes `&self`. Wintun's receive and send
// may run at once from different threads, and so may several receives,
// each taking a packet of its own from the ring; a received packet is
// released by whichever thread holds it, in any order, which Wintun
// allows, and the one packet the device holds back is reached only under
// its lock. The notifier's thread uses the event too, and `end` has it let go
// before the session ends.
unsafe impl Sync for WintunDevice {}

impl WintunDevice {
    /// Returns a hold on the session, which does not end while it lives, or
    /// fails where it ended or is about to.
    fn session(&self) -> io::Result<std::sync::RwLockReadGuard<'_, bool>> {
        if !self.closing.load(Ordering::Acquire) {
            let ended = self
                .ended
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !*ended {
                return Ok(ended);
            }
        }
        Err(closed())
    }

    /// Fails where the device is closing.
    fn check_open(&self) -> io::Result<()> {
        if self.closing.load(Ordering::Acquire) {
            return Err(closed());
        }
        Ok(())
    }

    /// Ends the session and closes the adapter, once every call that uses
    /// them has returned: a wait looks each [`TAKEN`] whether it is to end.
    fn end(&self) {
        self.closing.store(true, Ordering::Release);
        // The event wakes one wait at once, while its session is there.
        {
            let ended = self
                .ended
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !*ended {
                self.pass_on();
            }
        }
        let mut ended = self
            .ended
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *ended {
            return;
        }
        *ended = true;
        forget(self.index);
        // A wait lets go of the session's event before the session ends.
        crate::notify::forget(self.waits);
        if let Some((packet, _)) = self.held().take() {
            // SAFETY: `packet` came from this session's receive and was
            // never released; the session is still alive.
            unsafe { (self.wintun.release)(self.session, packet) };
        }
        // SAFETY: the session and the adapter were made in `create` and are
        // ended and closed once, here, while nothing else uses them.
        unsafe { (self.wintun.end_session)(self.session) };
        // SAFETY: as above.
        unsafe { self.wintun.close(self.adapter) };
    }

    /// Waits at most `ms` on the session's event. The caller holds the
    /// session, by [`WintunDevice::session`].
    fn wait(&self, ms: u32) -> io::Result<bool> {
        // SAFETY: `event` is the read event of the session, which the caller
        // holds from ending.
        match unsafe { WaitForSingleObject(self.event, ms) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(last_error()),
        }
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Option<Received>> {
        // The lock guards a value that is whole between any two calls.
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Receives a packet from the ring, or `None` where it is empty. The
    /// caller holds the session, by [`WintunDevice::session`].
    fn receive(&self) -> io::Result<Option<Received>> {
        let mut size = 0u32;
        // SAFETY: the caller holds `session` from ending, and `size` is a
        // valid place for the packet's size.
        let packet = unsafe { (self.wintun.receive)(self.session, &raw mut size) };
        if !packet.is_null() {
            return Ok(Some((packet, size)));
        }
        // SAFETY: GetLastError reads this thread's last error code.
        match unsafe { GetLastError() } {
            ERROR_NO_MORE_ITEMS => Ok(None),
            ERROR_HANDLE_EOF => Err(io::ErrorKind::UnexpectedEof.into()),
            code => Err(io::Error::from_raw_os_error(
                i32::try_from(code).unwrap_or(i32::MAX),
            )),
        }
    }

    /// Returns whether a read will not wait: a packet is held for it, now
    /// received where none was, or the ring has failed and the read says
    /// how.
    fn ready(&self) -> bool {
        let mut held = self.held();
        if held.is_some() {
            return true;
        }
        loop {
            return match self.receive() {
                Ok(Some((packet, size))) if size == 0 || size > MAX_PACKET => {
                    // What a read would drop is dropped here, so that a read
                    // after `true` has a packet to give.
                    // SAFETY: `packet` came from this session's receive, and
                    // is released once.
                    unsafe { (self.wintun.release)(self.session, packet) };
                    continue;
                }
                Ok(Some(p)) => {
                    *held = Some(p);
                    true
                }
                Ok(None) => false,
                Err(_) => true,
            };
        }
    }

    pub(crate) fn readable(&self, timeout: Duration) -> io::Result<bool> {
        let _session = self.session()?;
        // In slices: a task's wait may take the event first, and the ring
        // is looked at again after each.
        let end = crate::deadline(timeout);
        let mut took = false;
        loop {
            self.check_open()?;
            if self.ready() {
                if took {
                    self.pass_on();
                }
                return Ok(true);
            }
            let left = end.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Ok(false);
            }
            took |= self.wait(u32::try_from(left.min(TAKEN).as_millis()).unwrap_or(0))?;
        }
    }

    /// Signals the session's event again, after a wait of this thread took
    /// it and found a packet: the event resets as one wait takes it, and an
    /// async task that waits on it beside this thread would otherwise sleep
    /// over the packet this look holds, or those behind the one a read
    /// took. A task woken for nothing looks at the ring and waits again. The
    /// caller holds the session, by its lock.
    fn pass_on(&self) {
        // SAFETY: `event` is the read event of the session, which the caller
        // holds from ending.
        unsafe { SetEvent(self.event) };
    }

    /// Has `waker` woken once a packet arrives. The session signals its
    /// event once a packet comes to a ring a receive found empty, and the
    /// task looks at the ring itself when woken.
    fn register(&self, waker: &std::task::Waker) -> io::Result<()> {
        let _session = self.session()?;
        crate::notify::register(
            self.waits,
            crate::notify::Source::Raw(self.event as usize),
            waker,
            None,
        )
    }

    /// Receives one packet, waiting for one unless the device is
    /// non-blocking.
    pub(crate) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_as(buf, self.nonblocking.load(Ordering::Acquire))
    }

    /// Receives one packet, waiting for one unless `nonblocking`.
    fn read_as(&self, buf: &mut [u8], nonblocking: bool) -> io::Result<usize> {
        let _session = self.session()?;
        let mut took = false;
        loop {
            self.check_open()?;
            let got = {
                let mut held = self.held();
                match held.take() {
                    Some(p) => Some(p),
                    None => self.receive()?,
                }
            };
            if let Some((packet, size)) = got {
                if size == 0 || size > MAX_PACKET {
                    // No packet Wintun takes is of that size: what the
                    // ring holds there is dropped, unread.
                    // SAFETY: `packet` came from this session's receive,
                    // and is released once.
                    unsafe { (self.wintun.release)(self.session, packet) };
                    continue;
                }
                let n = usize::try_from(size).unwrap_or(usize::MAX).min(buf.len());
                // SAFETY: Wintun gives `size` readable bytes at `packet`,
                // valid until the packet is released below, and `n` is at
                // most that.
                let bytes = unsafe { std::slice::from_raw_parts(packet, n) };
                buf[..n].copy_from_slice(bytes);
                // SAFETY: `packet` came from this session's receive, and is
                // released once: it was taken from where it was held.
                unsafe { (self.wintun.release)(self.session, packet) };
                if took {
                    self.pass_on();
                }
                return Ok(n);
            }
            if nonblocking {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            // In slices, receiving again after each: a task's wait may take
            // the event, and this read then finds the packet the next time
            // it looks.
            took |= self.wait(u32::try_from(TAKEN.as_millis()).unwrap_or(INFINITE - 1))?;
        }
    }

    pub(crate) fn write(&self, packet: &[u8]) -> io::Result<()> {
        self.write_as(packet, self.nonblocking.load(Ordering::Acquire))
    }

    /// Sends one packet as [`WintunDevice::write`] does in the mode
    /// `nonblocking` says, whatever the device's.
    pub(crate) fn write_as(&self, packet: &[u8], nonblocking: bool) -> io::Result<()> {
        if !matches!(packet.first().map(|b| b >> 4), Some(4 | 6)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an IPv4 or IPv6 packet",
            ));
        }
        // Wintun takes no packet longer than this, which is checked before
        // the ring is asked for room.
        let size = u32::try_from(packet.len())
            .ok()
            .filter(|n| *n <= MAX_PACKET)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a packet too long"))?;
        // A full ring has room again once the system has taken what it
        // holds: a non-blocking write says so, and a blocking one waits for
        // it, within a bound.
        let _session = self.session()?;
        let end = std::time::Instant::now() + RING_WAIT;
        let out = loop {
            self.check_open()?;
            // SAFETY: `_session` holds the session from ending.
            let out = unsafe { (self.wintun.allocate)(self.session, size) };
            if !out.is_null() {
                break out;
            }
            let e = last_error();
            if let Some(e) = ring_full(e, nonblocking, std::time::Instant::now() >= end) {
                return Err(e);
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        // SAFETY: Wintun gives `size` writable bytes at `out`, which are
        // this call's until the packet is sent.
        let room = unsafe { std::slice::from_raw_parts_mut(out, packet.len()) };
        room.copy_from_slice(packet);
        // SAFETY: `out` came from this session's allocation, and is sent
        // once.
        unsafe { (self.wintun.send)(self.session, out) };
        Ok(())
    }
}

/// The error of a call on an adapter that is closed, or closing.
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "the adapter is closed")
}

/// `ERROR_BUFFER_OVERFLOW`, which Wintun's allocation gives where the ring
/// has no room for the packet.
const ERROR_BUFFER_OVERFLOW: i32 = 111;
/// The longest a blocking write waits for room in a full ring.
const RING_WAIT: Duration = Duration::from_secs(5);

/// Returns the error a write gives where Wintun's allocation failed with
/// `e`, or `None` where it waits for room and tries again: a full ring is
/// `WouldBlock` to a non-blocking write and, once its wait is `over`,
/// `TimedOut` to a blocking one; any other failure is the system's.
fn ring_full(e: io::Error, nonblocking: bool, over: bool) -> Option<io::Error> {
    if e.raw_os_error() != Some(ERROR_BUFFER_OVERFLOW) {
        return Some(e);
    }
    if nonblocking {
        return Some(io::ErrorKind::WouldBlock.into());
    }
    over.then(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "the adapter's ring stayed full for the packet",
        )
    })
}

impl Drop for WintunDevice {
    fn drop(&mut self) {
        self.end();
    }
}

/// The settings of an adapter, through the IP Helper API.
#[derive(Debug)]
pub(crate) struct Interface {
    index: u32,
    luid: u64,
    /// The IP versions the adapter had when it was made, `true` for IPv6.
    families: Vec<bool>,
    /// Whether the interface is going.
    closing: AtomicBool,
    /// Whether its resolver rules went already.
    gone: AtomicBool,
    /// The addresses the interface gave its adapter, which it takes back:
    /// an address the adapter held already is another's.
    made: std::sync::Mutex<Vec<Prefix>>,
    /// Whether a restart of the adapter left the interface's metric to be
    /// cleared again.
    metric_owed: AtomicBool,
    /// The router discovery of each version before the interface turned it
    /// off, which `RouterAdvertisements::System` gives back.
    discovery: std::sync::Mutex<Option<Vec<(u16, u32)>>>,
}

/// The most addresses an interface keeps as its own.
const MAX_ADDRESSES: usize = 4 * crate::MAX_ENTRIES;

/// The interface's resolver rules go with it.
impl Drop for Interface {
    fn drop(&mut self) {
        let _ = self.let_go();
    }
}

impl Interface {
    /// Takes the interface's resolver rules back, once: a later adapter may
    /// get its LUID. Where the system refuses, a later call tries again.
    pub(crate) fn let_go(&self) -> io::Result<()> {
        if self.gone.load(Ordering::Acquire) {
            return Ok(());
        }
        let rule = resolver_rules()
            .iter()
            .find(|(l, _, _, _)| *l == self.luid)
            .map(|(_, _, c, _)| c.clone());
        if let Some(comment) = rule {
            nrpt::set(&comment, None)?;
            resolver_rules().retain(|(l, _, _, _)| *l != self.luid);
        }
        self.gone.store(true, Ordering::Release);
        Ok(())
    }
}

impl Interface {
    pub(crate) fn open(
        _name: &str,
        index: u32,
        kind: Kind,
        _system: Option<&crate::SystemTunnel>,
    ) -> io::Result<Interface> {
        // Windows adds an interface's metric to every route's through it;
        // the crate's own interfaces add none, so that a route's metric
        // means what it means on every other system.
        let luid = luid_of(index)?.0;
        iphlp::clear_metric(luid)?;
        // A new TAP adapter's device opens before the IP stack takes the
        // adapter as connected, and what the device carries until then is
        // dropped or held: that is waited for, as after a restart.
        if kind == Kind::Tap {
            let end = std::time::Instant::now() + SETTLE;
            while !iphlp::link(luid, true)?.1 {
                if std::time::Instant::now() >= end {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the new TAP adapter did not connect",
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        Ok(Interface {
            index,
            luid,
            families: families_of(index),
            closing: AtomicBool::new(false),
            gone: AtomicBool::new(false),
            made: std::sync::Mutex::new(Vec::new()),
            metric_owed: AtomicBool::new(false),
            discovery: std::sync::Mutex::new(None),
        })
    }

    pub(crate) fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        self.settle_metric()?;
        iphlp::set_mtus(luid_of(self.index)?.0, Some(mtu), Some(mtu))
    }

    /// Returns the MTU of IPv4 and of IPv6, `None` for a version the
    /// interface has not.
    pub(crate) fn mtus(&self) -> io::Result<(Option<u32>, Option<u32>)> {
        iphlp::mtus(luid_of(self.index)?.0)
    }

    /// Sets the MTU of each version alone, and leaves one given none.
    pub(crate) fn set_mtus(&self, ipv4: Option<u32>, ipv6: Option<u32>) -> io::Result<()> {
        iphlp::set_mtus(luid_of(self.index)?.0, ipv4, ipv6)
    }

    /// Gives the interface's TAP adapter the MAC `mac`, by restarting it
    /// beneath the program's device, since its driver reads the MAC only
    /// when it starts. Returns whether the adapter was started anew: the
    /// restart clears the addresses and routes the adapter was given, so
    /// `true` says they are to be given again, whichever MAC the adapter
    /// holds then.
    ///
    /// # Errors
    ///
    /// Fails where the adapter keeps what it was given, or where its
    /// device could not be opened again.
    pub(crate) fn set_mac(&self, mac: [u8; 6]) -> io::Result<bool> {
        let (luid, held) = luid_of(self.index)?;
        if held == Some(mac) {
            return Ok(false);
        }
        let tap = open_tap(self.index)
            .ok_or_else(|| io::Error::other("the interface's TAP adapter is not open here"))?;
        let families = families_of(self.index);
        let restarted = tap.restart(mac);
        if let Ok(mut l) = LUIDS.lock()
            && let Some(entry) = l.iter_mut().find(|(i, _, _)| *i == self.index)
        {
            entry.2 = Some(tap.mac());
        }
        restarted?;
        // The new IP interfaces hold none of the old addresses. Record
        // only those the description actually makes on them.
        self.made
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.anew(luid, &families);
        Ok(true)
    }

    /// Waits for the IP interfaces of `families`, `true` for IPv6, of an
    /// adapter that was started anew, and returns whether they came.
    fn anew(&self, luid: u64, families: &[bool]) -> bool {
        if let Some(tap) = open_tap(self.index) {
            tap.settled();
        }
        // The system makes the adapter's IP interfaces anew after the
        // restart, a moment after its device: they are waited for, so that
        // what the adapter is given next has them to go to. They come with
        // the system's metric, which is cleared as `open` cleared it. The
        // IP stack drops what the device carries until it takes the
        // interfaces as connected, a moment later still: that is waited
        // for too. The caller reads the connection state back before
        // accepting the change.
        let end = std::time::Instant::now() + SETTLE;
        let mut cleared = Err(io::ErrorKind::TimedOut.into());
        let mut connected = false;
        loop {
            if families
                .iter()
                .all(|v6| iphlp::interface_metric(self.index, *v6).is_ok())
            {
                if cleared.is_err() {
                    cleared = iphlp::clear_metric(luid);
                }
                connected = iphlp::link(luid, true).is_ok_and(|(_, up)| up);
            }
            if (cleared.is_ok() && connected)
                || std::time::Instant::now() >= end
                || self.closing.load(Ordering::Acquire)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // The adapter was started anew whatever came of its metric, and the
        // caller must learn that: the metric is owed, and the next change
        // of the interface settles it or fails.
        self.metric_owed.store(cleared.is_err(), Ordering::Release);
        cleared.is_ok() && connected
    }

    /// Takes the interface as started anew after Windows restarted its TAP
    /// adapter, and returns whether it is to be given its settings again: a
    /// port of a bridge has no IP of its own, and takes none, and one that a
    /// change of its MAC started anew since has them.
    pub(crate) fn started_anew(&self) -> io::Result<bool> {
        if !open_tap(self.index).is_some_and(|t| t.owes()) {
            return Ok(false);
        }
        let came = self.anew(luid_of(self.index)?.0, &self.families);
        // An address a change of the interface gave it since stays its own.
        let held = iphlp::addresses(self.index).unwrap_or_default();
        self.made
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|a| held.contains(a));
        if came || self.closing.load(Ordering::Acquire) {
            return Ok(came);
        }
        // A version unbound from the adapter since does not come back, and
        // the others are given theirs without it.
        let now = families_of(self.index);
        if now.is_empty() {
            return Ok(false);
        }
        if now != self.families && self.anew(luid_of(self.index)?.0, &now) {
            return Ok(true);
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the adapter did not connect again after windows restarted it",
        ))
    }

    /// Has a wait for a restarted adapter end, since the interface goes.
    pub(crate) fn closing(&self) {
        self.closing.store(true, Ordering::Release);
    }

    /// Clears the interface's metric where a restart left that undone.
    fn settle_metric(&self) -> io::Result<()> {
        if self.metric_owed.load(Ordering::Acquire) {
            iphlp::clear_metric(luid_of(self.index)?.0)?;
            self.metric_owed.store(false, Ordering::Release);
        }
        Ok(())
    }

    /// An adapter carries packets while its session runs, from its creation
    /// to its end.
    #[expect(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "the same signature as the systems that can fail here"
    )]
    pub(crate) fn set_up(&self, _up: bool) -> io::Result<()> {
        Ok(())
    }

    /// Gives the adapter an address; one it holds already stays another's,
    /// which [`Interface::remove_address`] leaves.
    pub(crate) fn add_address(&self, address: Prefix, bare: bool) -> io::Result<()> {
        self.settle_metric()?;
        let mut made = self
            .made
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The description's own route to the network, left as another
        // program took the address, goes first: Windows would make its own
        // of it. The change adds each route that is gone after.
        // Another program's stays, and so does its metric: the check at the
        // end of the change then says that the description has no route of
        // its own there.
        let net = address.network();
        let bare = bare && !self.holds_anothers(net)?;
        if bare {
            iphlp::remove_route(self.index, net, None)?;
        }
        if !iphlp::create_address(self.luid, address)? {
            return Ok(());
        }
        if bare && let Err(e) = self.without_the_systems(address.network()) {
            let _ = iphlp::remove_address(self.luid, address);
            return Err(e);
        }
        crate::system::disown(self.index, address, None);
        if made.contains(&address) {
            return Ok(());
        }
        if made.len() >= MAX_ADDRESSES {
            let _ = iphlp::remove_address(self.luid, address);
            return Err(io::Error::other(format!(
                "the interface keeps {MAX_ADDRESSES} addresses of its own at most"
            )));
        }
        made.push(address);
        Ok(())
    }

    /// Returns whether the adapter has a direct route to `net` that neither
    /// this process nor Windows itself made.
    fn holds_anothers(&self, net: Prefix) -> io::Result<bool> {
        let there = iphlp::routes()?.iter().any(|e| {
            e.index == self.index
                && e.prefix == net
                && e.gateway.is_none()
                && e.protocol == iphlp::PROTO_NETMGMT
        });
        Ok(there && !known().added.contains(&(self.luid, net, None)))
    }

    /// Removes the route to `net` that Windows made with an address of the
    /// interface, since the description orders that route itself.
    fn without_the_systems(&self, net: Prefix) -> io::Result<()> {
        // Windows makes the route as it takes the address, or a moment
        // after where the adapter has only just connected.
        let end = std::time::Instant::now() + Duration::from_secs(1);
        while !iphlp::routes()?
            .iter()
            .any(|e| e.index == self.index && e.prefix == net && e.gateway.is_none())
        {
            if std::time::Instant::now() >= end {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        iphlp::remove_route(self.index, net, None)
    }

    /// Takes back an address the interface gave its adapter; any other
    /// stays.
    pub(crate) fn remove_address(&self, address: Prefix) -> io::Result<()> {
        let mut made = self
            .made
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !made.contains(&address) {
            return Ok(());
        }
        if !crate::system::owned(self.index, address, None) {
            iphlp::remove_address(self.luid, address)?;
        }
        made.retain(|a| *a != address);
        Ok(())
    }

    pub(crate) fn add_route(&self, route: &Route, tag: u8) -> io::Result<()> {
        self.settle_metric()?;
        add_route(self.index, route, tag)
    }

    pub(crate) fn remove_route(&self, route: &Route, tag: u8) -> io::Result<()> {
        remove_route(self.index, route, tag)
    }

    /// Each change took effect as it was made.
    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as the systems that apply a batch"
    )]
    pub(crate) fn commit(&self) -> io::Result<()> {
        Ok(())
    }

    /// Keeps a socket out of the interface, as only a tunnel the system
    /// hands an app does: on a desktop the crate binds the socket to
    /// another interface instead.
    #[expect(clippy::unused_self, reason = "the same signature as the phones")]
    pub(crate) fn protect(&self, _: i64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "keeping a socket out of an interface is not supported on windows; system::bind binds it to another",
        ))
    }

    /// Sets the name servers the system asks while the interface is up, or
    /// with `None` takes back those set, in a rule marked with `tag`: the
    /// same rule [`set_resolvers_of`] sets, which each takes the place of.
    pub(crate) fn set_resolvers(
        &self,
        resolvers: Option<&crate::Resolvers>,
        tag: u8,
    ) -> io::Result<()> {
        set_resolvers_by_luid(self.luid, self.index, resolvers, tag)
    }

    /// Windows takes a router's routes and addresses together or nothing,
    /// so `Ignore` and `RoutesOnly` turn the interface's router discovery
    /// off, and the crate takes the routes of the advertisements the
    /// program writes where they are asked. `System` gives each version
    /// back the discovery it had before, where the interface turned it off:
    /// so a change undone, or asked back, leaves the interface as it found
    /// it.
    pub(crate) fn set_router_advertisements(
        &self,
        mode: crate::RouterAdvertisements,
    ) -> io::Result<()> {
        let mut kept = self
            .discovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match mode {
            crate::RouterAdvertisements::System => {
                if let Some(k) = kept.as_ref() {
                    iphlp::put_discovery(self.luid, k)?;
                    *kept = None;
                }
                Ok(())
            }
            crate::RouterAdvertisements::Ignore
            | crate::RouterAdvertisements::RoutesOnly { .. } => {
                if kept.is_none() {
                    *kept = Some(iphlp::discovery(self.luid)?);
                }
                iphlp::ignore_router_advertisements(self.luid)
            }
        }
    }

    #[expect(
        clippy::unused_self,
        reason = "the system has no such setting for one interface"
    )]
    pub(crate) fn set_local_names(&self, _on: bool) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "lookups of local names on one interface cannot be turned off on {}",
                std::env::consts::OS
            ),
        ))
    }

    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as the systems that have the setting"
    )]
    pub(crate) fn local_names_off(&self) -> io::Result<bool> {
        Ok(false)
    }

    /// Returns whether the resolvers the crate set for the interface are gone
    /// from the system, with nothing of another program's in their place.
    pub(crate) fn resolvers_gone(&self, tag: u8) -> io::Result<bool> {
        let comment = nrpt::comment(tag, self.luid);
        Ok(made_rule(&comment) && nrpt::gone(&comment)?)
    }

    pub(crate) fn set_forwarding(&self, ipv4: bool, ipv6: bool) -> io::Result<()> {
        iphlp::set_forwarding(luid_of(self.index)?.0, ipv4, ipv6, true)
    }

    pub(crate) fn forwarding(&self) -> io::Result<(bool, bool)> {
        iphlp::forwarding(luid_of(self.index)?.0)
    }

    /// Windows has no setting of redirects that overrides an interface's.
    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as Linux"
    )]
    pub(crate) fn accepts_redirects(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub(crate) fn state(&self, tag: u8) -> io::Result<State> {
        let (luid, mac) = luid_of(self.index)?;
        let (mtu, connected) = iphlp::link(luid, mac.is_some())?;
        let (_, v6) = iphlp::mtus(luid)?;
        Ok(State {
            mtu,
            mtus_differ: v6.is_some_and(|m| m != mtu),
            // A Wintun session is up while it runs. A TAP restart can
            // return before the stack reconnects. Let the caller undo
            // the change if the adapter is still down after the wait.
            up: mac.is_none() || connected,
            mac,
            addresses: iphlp::addresses(self.index)?,
            routes: routes_of(self.index, tag)?,
            moved: None,
        })
    }
}

pub(crate) use iphlp::Watch;
pub(crate) use ovfile::OvFile;
pub(crate) use tap::system_folder;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_adapter_not_found_is_made_again_twice_at_most() {
        let tries = |fails: u32, code: i32| {
            let mut n = 0;
            let made = again_while_not_found(|| {
                n += 1;
                if n > fails {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(code))
                }
            });
            (made.is_ok(), n)
        };
        assert_eq!(tries(0, 2), (true, 1));
        assert_eq!(tries(2, 2), (true, 3));
        assert_eq!(tries(3, 2), (false, 3));
        // Any other failure is told at once.
        assert_eq!(tries(1, 5), (false, 1));
    }

    #[test]
    fn a_version_no_interface_has_is_not_forwarded() {
        let of = |each: &[Option<bool>]| every(each.iter().copied());
        assert!(of(&[Some(true), None]));
        assert!(!of(&[Some(true), Some(false)]));
        assert!(!of(&[None, None]) && !of(&[]));
    }

    #[test]
    fn a_name_gives_the_same_guid_every_time() {
        let (a, b) = (guid_of("tun0"), guid_of("tun0"));
        assert_eq!(
            (a.data1, a.data2, a.data3, a.data4),
            (b.data1, b.data2, b.data3, b.data4)
        );
        assert_ne!(guid_of("tun1").data1, a.data1);
        assert_eq!(a.data3 >> 12, 4);
        assert_eq!(a.data4[0] >> 6, 2);
    }

    #[test]
    fn a_ledgers_line_of_no_interface_undoes_nothing() {
        // No interface has the LUID 0, and a line that cannot be read
        // names nothing.
        for line in [
            "",
            "nonsense",
            "route 10.0.0.0/8 0 -",
            "route 10.0.0.0/8 zz -",
            "raised 10.0.0.0/8 0 - 5",
            "address 0 10.0.0.1/8",
            "forwarding 0 1 1",
            "forwarding zz 1 1",
        ] {
            assert!(undo(line).is_ok(), "{line:?}");
        }
    }

    #[test]
    fn what_a_program_that_ended_raised_is_taken_up_where_the_route_is() {
        let dst: Prefix = "10.9.0.0/16".parse().unwrap();
        let boot = 1_000_000;
        let orphans = [
            // Another destination, whose route the system no longer holds.
            format!("raised 10.8.0.0/16 4000000 - 5 9 1 {boot}"),
            // The destination being settled, which its settling takes.
            format!("raised 10.9.0.0/16 4000000 - 5 9 1 {boot}"),
            "nonsense".to_string(),
        ];
        let mut raised = Vec::new();
        let more = take_up(&orphans, dst, &[], &mut raised, boot);
        assert_eq!((more.len(), raised.len()), (0, 0));
    }

    #[test]
    fn what_a_program_that_ended_raised_stands_only_as_it_left_it() {
        let boot = 1_000_000;
        let left =
            parse_raised_peer(&format!("raised 0.0.0.0/0 7 10.0.0.1 5 30 1a {boot}")).unwrap();
        let entry = |metric| iphlp::Entry {
            prefix: "0.0.0.0/0".parse().unwrap(),
            index: 7,
            gateway: Some("10.0.0.1".parse().unwrap()),
            metric,
            protocol: 3,
            reserve: false,
            scoped: false,
        };
        let same = |i: u32| (i == 7).then_some(0x1a);
        assert!(left.stands(&[entry(30)], boot, &same));
        // The system holds the route anew with a metric of its own, as after
        // a restart of the machine.
        assert!(!left.stands(&[entry(25)], boot, &same));
        assert!(!left.stands(&[entry(30)], boot + 3600, &same));
        // Another interface has the index now.
        assert!(!left.stands(&[entry(30)], boot, &|_| Some(0x2b)));
        assert!(!left.stands(&[], boot, &same));
        for bad in [
            "raised 0.0.0.0/0 7 10.0.0.1 5",
            "raised 0.0.0.0/0 7 10.0.0.1 5 30 zz 1",
            "raised 0.0.0.0/0 x 10.0.0.1 5 30 1a 1",
        ] {
            assert!(parse_raised_peer(bad).is_none(), "{bad}");
        }
    }

    #[test]
    #[ignore = "changes the machine: run it in a virtual machine"]
    fn an_adapter_never_takes_the_name_of_another() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            eprintln!("skipped: changes the machine");
            return;
        }
        let first = crate::Tun::create(&crate::Config::new("nt-collide")).unwrap();
        // Past the check of the name, as when another adapter takes it in
        // the moment between: the new adapter fails and the other keeps it.
        let e = make_wintun("nt-collide", &guid_of("nt-collide-other"))
            .map(drop)
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
        assert_eq!(iphlp::alias_of(first.index()), "nt-collide");
        assert!(
            load_failed(io::Error::from_raw_os_error(126))
                .to_string()
                .contains("not found")
        );
        assert_eq!(
            load_failed(io::Error::from_raw_os_error(193)).raw_os_error(),
            Some(193)
        );
    }

    #[test]
    fn a_reserve_that_no_metric_puts_last_says_so() {
        assert_eq!(reserve_metric(None, 0), (RESERVE_METRIC, true));
        assert_eq!(reserve_metric(Some(100), 25), (RESERVE_METRIC, true));
        assert_eq!(reserve_metric(Some(9100), 0), (9101, true));
        assert_eq!(reserve_metric(Some(9498), 0), (RESERVE_TOP, true));
        // A route of the system's of the metric 9499 through an interface
        // of 25 compares as 9524: a route in reserve through an interface of
        // none would need 9525, past the highest a route in reserve takes.
        assert_eq!(reserve_metric(Some(9499 + 25), 0), (RESERVE_TOP, false));
        assert!(!reserve_metric(Some(u32::MAX), 0).1);
        assert!(reserve_metric(Some(9600), 200).1);
    }

    #[test]
    fn defaults_come_in_the_order_windows_compares_them() {
        let d = |index: u32, metric: u32, ipv6: bool| DefaultRoute {
            interface: String::new(),
            index,
            gateway: None,
            metric,
            ipv6,
        };
        // This process's route without a preference, at 1, after another
        // program's preferred one through another interface, at 0, which
        // this process knows nothing of: the metric decides.
        let mut all = [
            d(5, 26, true),
            d(3, 1, false),
            d(4, 0, false),
            d(6, 1, false),
        ];
        by_cost(&mut all, &|r| if r.index == 3 { 1 } else { 2 });
        let order: Vec<u32> = all.iter().map(|r| r.index).collect();
        assert_eq!(order, [4, 3, 6, 5]);
    }

    #[test]
    fn a_full_ring_would_block_or_times_out() {
        let full = || io::Error::from_raw_os_error(ERROR_BUFFER_OVERFLOW);
        assert_eq!(
            ring_full(full(), true, false).map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        assert!(ring_full(full(), false, false).is_none());
        assert_eq!(
            ring_full(full(), false, true).map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        // Any other failure is the system's.
        let other = ring_full(io::Error::from_raw_os_error(8), true, false);
        assert_eq!(other.and_then(|e| e.raw_os_error()), Some(8));
    }

    #[test]
    fn a_replacement_takes_the_place_of_its_own_scope_alone() {
        let _serial = crate::state::serial();
        // An index no interface has: a request the rule lets through fails
        // at the interface's lookup, after the rule, and changes nothing.
        let h =
            Route::new("10.9.6.7/32".parse().unwrap()).with_gateway("10.0.0.1".parse().unwrap());
        crate::prefer::record(70_303, &h, 0);
        let refused = |route: &Route, replaces: bool| {
            add_settling(70_303, route, 0, replaces)
                .is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
        };
        // A scoped route on the plain route's row is refused, replacing or
        // not: the plain one stays, and the row cannot be both.
        assert!(refused(&h.with_scope().preferred(), true));
        assert!(refused(&h.with_scope().preferred(), false));
        // A preferred one of the same scope takes the plain one's place
        // where it replaces it, and is refused beside it otherwise.
        assert!(!refused(&h.preferred(), true));
        assert!(refused(&h.preferred(), false));
        crate::prefer::forget(70_303, &h);
    }

    #[test]
    fn a_closed_relay_is_a_device_gone() {
        for code in [109, 232, 233] {
            let e = relay_closed(io::Error::from_raw_os_error(code));
            assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
            assert!(e.to_string().contains(&code.to_string()), "{e}");
            let e = crate::Error::system("x", e);
            assert_eq!(e.kind(), crate::ErrorKind::Gone);
            assert_eq!(e.raw_os_error(), Some(code));
        }
        // Any other error is as the system gave it.
        assert_eq!(
            relay_closed(io::Error::from_raw_os_error(5)).raw_os_error(),
            Some(5)
        );
    }

    #[test]
    fn a_scoped_routes_metric_alone_scopes_no_route() {
        let dst: Prefix = "0.0.0.0/0".parse().unwrap();
        let g: IpAddr = "10.0.0.1".parse().unwrap();
        let row = |index: u32, metric: u32| iphlp::Entry {
            prefix: dst,
            index,
            gateway: Some(g),
            metric,
            protocol: 3,
            reserve: false,
            scoped: false,
        };
        let scoped = Scoped(vec![(dst, 7, Some(g))]);
        assert!(scoped.holds(&row(7, 9501)));
        // An administrator's route of that metric, which no one scoped.
        assert!(!scoped.holds(&row(8, 9501)));
        assert!(!scoped.holds(&row(7, 25)));
        let line = scoped_peer_line((dst, 7, Some(g)));
        assert_eq!(parse_scoped_peer(&line), Some((dst, 7, Some(g))));
        assert_eq!(
            parse_scoped_peer(&scoped_peer_line((dst, 9, None))),
            Some((dst, 9, None))
        );
        let mut rng = crate::fuzz::Rng::new(0x7363);
        for n in 0..line.len() {
            let _ = parse_scoped_peer(&line[..n]);
        }
        for _ in 0..crate::fuzz::rounds() {
            let _ = parse_scoped_peer(&String::from_utf8_lossy(&crate::fuzz::mutate(
                &mut rng,
                line.as_bytes(),
            )));
        }
        for bad in [
            "scoped",
            "scoped 0.0.0.0/0 x -",
            "scoped 0.0.0.0/0 7 - extra",
        ] {
            assert_eq!(parse_scoped_peer(bad), None, "{bad}");
        }
    }

    #[test]
    fn settling_waits_while_other_programs_routes_are_not_all_known() {
        let mut peers = crate::sys::peers::Peer::default();
        assert!(known_whole(&peers).is_ok());
        peers.unread = true;
        assert!(known_whole(&peers).is_err());
    }

    #[test]
    fn a_route_is_known_once() {
        let key: Key = (7, "10.9.0.0/16".parse().unwrap(), None);
        let mut list = Vec::new();
        Known::keep(&mut list, key);
        Known::keep(&mut list, key);
        assert_eq!(list, [key]);
    }
}
