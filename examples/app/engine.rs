//! The engine of a tunnel app, for a Network Extension on Apple's systems and a
//! `VpnService` on Android: it makes the tunnel, and answers pings to 10.9.0.2,
//! an address behind it. `README.md` beside this file tells how an app loads it.
//!
//! It builds as a library, for example with
//! `cargo build --release --example app --target aarch64-apple-ios`. The files
//! in `apple/` and `android/` call the functions below.

use std::ffi::{c_char, c_int, c_void};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicPtr, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use nethertun::{Config, ErrorKind, Setup, SystemTunnel, Tun};

/// The tunnel, while it is up, and the number of its session. The app names a
/// session in each call, so that one that ends late never ends the next.
static TUNNEL: Mutex<Option<(i64, Arc<Tun>)>> = Mutex::new(None);

/// The number of the last session.
static LAST: AtomicI64 = AtomicI64::new(0);

// The engine, the same on every system.

/// Makes the tunnel that `system` handed the app, and returns its session once
/// the system routes into it.
fn start(system: SystemTunnel) -> nethertun::Result<i64> {
    let mut slot = TUNNEL.lock().unwrap_or_else(PoisonError::into_inner);
    end(slot.take());
    nethertun::setup(&Setup::new().with_system_tunnel(system))?;
    let tunnel = make().inspect_err(|_| end(None))?;
    let session = LAST.fetch_add(1, Ordering::SeqCst) + 1;
    *slot = Some((session, Arc::new(tunnel)));
    Ok(session)
}

fn make() -> nethertun::Result<Tun> {
    // A VPN for all traffic adds the routes 0.0.0.0/0 and ::/0, an IPv6 address
    // and resolvers. The socket to its server then needs `Tun::protect` before
    // it connects: on Android its packets would enter the tunnel they carry.
    let config = Config::new("tun0")
        .with_address("10.9.0.1/24".parse()?)
        .with_mtu(1400);
    Tun::create(&config)
}

/// Carries the packets of `session` until `stop`, or until carrying them
/// fails, and then takes its tunnel down.
fn run(session: i64) -> nethertun::Result<()> {
    let slot = TUNNEL.lock().unwrap_or_else(PoisonError::into_inner);
    let tunnel = match &*slot {
        Some((s, tunnel)) if *s == session => Arc::clone(tunnel),
        // Stopped already.
        _ => return Ok(()),
    };
    drop(slot);
    let ended = carry(&tunnel);
    stop(session);
    ended
}

/// Carries the packets of `tunnel` until it closes. However this returns, `run`
/// takes the tunnel down, so that no traffic enters one that leads nowhere.
fn carry(tunnel: &Tun) -> nethertun::Result<()> {
    let mut packet = vec![0; 65_535];
    loop {
        // A VPN encrypts each packet here and sends it to its server, and a
        // second thread writes what the server sends back.
        let done = tunnel.read(&mut packet).and_then(|n| {
            if answer(&mut packet[..n]) {
                tunnel.write(&packet[..n])?;
            }
            Ok(())
        });
        match done {
            Ok(()) => {}
            // `stop` closed the tunnel.
            Err(e) if e.kind() == ErrorKind::Stopped => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

/// Takes the tunnel of `session` down, which ends its `run`.
fn stop(session: i64) {
    let mut slot = TUNNEL.lock().unwrap_or_else(PoisonError::into_inner);
    if slot.as_ref().is_some_and(|(s, _)| *s == session) {
        end(slot.take());
    }
}

/// Closes `tunnel`, and lets go of the app's provider or service.
fn end(tunnel: Option<(i64, Arc<Tun>)>) {
    if let Some((_, tunnel)) = tunnel
        && let Err(e) = tunnel.close()
    {
        log(&format!("closing the tunnel: {}", why(&e)));
    }
    if let Err(e) = nethertun::setup(&Setup::new().without_system_tunnel()) {
        log(&format!("clearing the setup: {}", why(&e)));
    }
}

/// Returns the kind of `e`, what failed, and each cause beneath it.
fn why(e: &nethertun::Error) -> String {
    let mut text = format!("{:?}: {e}", e.kind());
    let mut cause = std::error::Error::source(e);
    while let Some(c) = cause {
        let _ = write!(text, ": {c}");
        cause = c.source();
    }
    text
}

/// Turns an IPv4 ping to 10.9.0.2 into its answer, and returns whether `p` was
/// one, whole and without IP options.
fn answer(p: &mut [u8]) -> bool {
    if p.len() < 28 || p[0] != 0x45 || p[9] != 1 || p[16..20] != [10, 9, 0, 2] || p[20] != 8 {
        return false;
    }
    // A fragment: more follow, or its offset is not zero.
    if p[6] & 0x3f != 0 || p[7] != 0 {
        return false;
    }
    // The addresses swapped leave the IP checksum as it was. The type goes from
    // 8 to 0, so the checksum of the ping rises by as much (RFC 1624).
    let (source, destination) = p[12..20].split_at_mut(4);
    source.swap_with_slice(destination);
    p[20] = 0;
    let (sum, carry) = u16::from_be_bytes([p[22], p[23]]).overflowing_add(0x0800);
    p[22..24].copy_from_slice(&(sum + u16::from(carry)).to_be_bytes());
    true
}

// What the Network Extension calls, as `apple/Engine.h` declares it.

/// Makes the tunnel of `provider`, and returns its session. Where that fails, it
/// returns 0, and the reason is in `error`, cut to its `size` bytes.
///
/// # Safety
///
/// `provider` is the extension's `NEPacketTunnelProvider`, and `error` points at
/// `size` initialized bytes, at least one, that nothing else uses, both for the
/// length of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_start(
    provider: *mut c_void,
    error: *mut c_char,
    size: usize,
) -> i64 {
    // SAFETY: the provider is valid for the call, as the caller promises; the
    // crate retains it.
    let system = unsafe { SystemTunnel::apple(provider) };
    let e = match start(system) {
        Ok(session) => return session,
        Err(e) => e,
    };
    // SAFETY: `error` holds `size` bytes, as the caller promises.
    let error = unsafe { std::slice::from_raw_parts_mut(error.cast::<u8>(), size) };
    let text = why(&e);
    let n = text.floor_char_boundary(size - 1);
    error[..n].copy_from_slice(&text.as_bytes()[..n]);
    error[n] = 0;
    0
}

/// Carries the packets of `session`, and returns once it has ended: true after
/// `engine_stop`, and false where it failed.
#[unsafe(no_mangle)]
pub extern "C" fn engine_run(session: i64) -> bool {
    run(session)
        .inspect_err(|e| log(&format!("the tunnel ended: {}", why(e))))
        .is_ok()
}

/// Takes the tunnel of `session` down.
#[unsafe(no_mangle)]
pub extern "C" fn engine_stop(session: i64) {
    stop(session);
}

// What `android/TunnelService.java` declares as native. The names hold its
// package and class.

/// The process's Java VM.
static VM: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// Keeps the Java VM, which calls this as it loads the library.
#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnLoad(vm: *mut c_void, _reserved: *mut c_void) -> c_int {
    VM.store(vm, Ordering::SeqCst);
    // JNI_VERSION_1_6
    0x0001_0006
}

/// `TunnelService.start(VpnService)`: makes the service's tunnel, and returns
/// its session. Where that fails, it returns 0, and the reason is in the
/// system's log.
///
/// # Safety
///
/// Called by the Java VM alone.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_org_example_tunnel_TunnelService_start(
    _env: *mut c_void,
    _class: *mut c_void,
    service: *mut c_void,
) -> i64 {
    // SAFETY: the VM lives with the process, and the service is an argument of
    // this call; the crate takes its own reference to it.
    let system = unsafe { SystemTunnel::android(VM.load(Ordering::SeqCst), service) };
    system.and_then(start).unwrap_or_else(|e| {
        log(&format!("the tunnel did not start: {}", why(&e)));
        0
    })
}

/// `TunnelService.run(long)`: carries the packets of `session` until its end.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_example_tunnel_TunnelService_run(
    _env: *mut c_void,
    _class: *mut c_void,
    session: i64,
) {
    if let Err(e) = run(session) {
        log(&format!("the tunnel ended: {}", why(&e)));
    }
}

/// `TunnelService.stop(long)`: takes the tunnel of `session` down.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_example_tunnel_TunnelService_stop(
    _env: *mut c_void,
    _class: *mut c_void,
    session: i64,
) {
    stop(session);
}

/// Writes `text` to the system's log, where `adb logcat -s tunnel` shows it.
#[cfg(target_os = "android")]
fn log(text: &str) {
    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(priority: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }
    let text = std::ffi::CString::new(text).unwrap_or_default();
    // SAFETY: both strings end with zero and live for the call. 6 is
    // `ANDROID_LOG_ERROR`.
    unsafe { __android_log_write(6, c"tunnel".as_ptr(), text.as_ptr()) };
}

/// Writes `text` to the standard error.
#[cfg(not(target_os = "android"))]
fn log(text: &str) {
    eprintln!("{text}");
}
