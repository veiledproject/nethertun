//! The engine of a tunnel app, for a Network Extension on Apple's systems and a
//! `VpnService` on Android: it makes the tunnel, and answers pings to 10.9.0.2,
//! an address behind it. `README.md` beside this file tells how an app loads it.
//!
//! It builds as a library, for example with
//! `cargo build --release --example app --target aarch64-apple-ios`. The files
//! in `apple/` and `android/` call the functions below.

use std::ffi::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use nethertun::{Config, ErrorKind, Setup, SystemTunnel, Tun};

/// The tunnel, while it is up.
static TUNNEL: Mutex<Option<Arc<Tun>>> = Mutex::new(None);

// The engine, the same on every system.

/// Makes the tunnel that `system` handed the app, and returns once the system
/// routes into it.
fn start(system: SystemTunnel) -> nethertun::Result<()> {
    // Held until the tunnel is up, so that a stop meanwhile waits for it.
    let mut tunnel = TUNNEL.lock().unwrap_or_else(PoisonError::into_inner);
    nethertun::setup(&Setup::new().with_system_tunnel(system))?;
    // A VPN for all traffic adds the routes 0.0.0.0/0 and ::/0, an IPv6 address
    // and resolvers. The socket to its server then needs `Tun::protect` before
    // it connects, or its packets enter the tunnel they carry.
    let config = Config::new("tun0")
        .with_address("10.9.0.1/24".parse()?)
        .with_mtu(1400);
    *tunnel = Some(Arc::new(Tun::create(&config)?));
    Ok(())
}

/// Carries the tunnel's packets until `stop`, and then takes the tunnel down.
fn run() -> nethertun::Result<()> {
    let tunnel = TUNNEL
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let Some(tunnel) = tunnel else { return Ok(()) };
    let mut packet = vec![0; 65_535];
    let ended = loop {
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
            Err(e) if e.kind() == ErrorKind::Stopped => break Ok(()),
            Err(e) => break Err(e),
        }
    };
    stop();
    ended
}

/// Takes the tunnel down, which ends `run`.
fn stop() {
    let tunnel = TUNNEL.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(tunnel) = tunnel {
        // The system may have taken it down already.
        let _ = tunnel.close();
    }
}

/// Turns an IPv4 ping to 10.9.0.2 into its answer, and returns whether `p` was
/// one.
fn answer(p: &mut [u8]) -> bool {
    if p.len() < 28 || p[0] != 0x45 || p[9] != 1 || p[16..20] != [10, 9, 0, 2] || p[20] != 8 {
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

/// Makes the tunnel of `provider`, and returns whether it is up. Where it is
/// not, the reason is in `error`, cut to its `size` bytes.
///
/// # Safety
///
/// `provider` is the extension's `NEPacketTunnelProvider`, and `error` points at
/// `size` bytes, at least one, both for the length of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_start(
    provider: *mut c_void,
    error: *mut c_char,
    size: usize,
) -> bool {
    // SAFETY: the provider is valid for the call, as the caller promises; the
    // crate retains it.
    let system = unsafe { SystemTunnel::apple(provider) };
    let Err(e) = start(system) else { return true };
    // SAFETY: `error` holds `size` bytes, as the caller promises.
    let error = unsafe { std::slice::from_raw_parts_mut(error.cast::<u8>(), size) };
    let text = e.to_string();
    let n = text.len().min(size - 1);
    error[..n].copy_from_slice(&text.as_bytes()[..n]);
    error[n] = 0;
    false
}

/// Carries the tunnel's packets, and returns once it has ended: true after
/// `engine_stop`, and false where it failed.
#[unsafe(no_mangle)]
pub extern "C" fn engine_run() -> bool {
    run().is_ok()
}

/// Takes the tunnel down.
#[unsafe(no_mangle)]
pub extern "C" fn engine_stop() {
    stop();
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
/// whether it is up. Where it is not, the reason is in the system's log.
///
/// # Safety
///
/// Called by the Java VM alone.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_org_example_tunnel_TunnelService_start(
    _env: *mut c_void,
    _class: *mut c_void,
    service: *mut c_void,
) -> u8 {
    // SAFETY: the VM lives with the process, and the service is an argument of
    // this call; the crate takes its own reference to it.
    let system = unsafe { SystemTunnel::android(VM.load(Ordering::SeqCst), service) };
    let started = system.and_then(start);
    if let Err(e) = &started {
        log(&format!("the tunnel did not start: {e}"));
    }
    u8::from(started.is_ok())
}

/// `TunnelService.run()`: carries the tunnel's packets until its end.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_example_tunnel_TunnelService_run(
    _env: *mut c_void,
    _class: *mut c_void,
) {
    if let Err(e) = run() {
        log(&format!("the tunnel ended: {e}"));
    }
}

/// `TunnelService.stop()`: takes the tunnel down.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_example_tunnel_TunnelService_stop(
    _env: *mut c_void,
    _class: *mut c_void,
) {
    stop();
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
