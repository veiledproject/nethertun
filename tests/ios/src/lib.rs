//! The library the iOS app's packet tunnel extension links: it runs
//! Nethertun's suite in the extension's process with the provider's
//! tunnel, and hands the extension each record of `tests/suite/host.rs`.

use std::ffi::{CStr, CString, c_char, c_void};

#[path = "../../suite/host.rs"]
mod host;

unsafe extern "C" {
    /// Takes one record, a string that ends with zero and lives for the
    /// call. The extension defines it, in `Tunnel/Provider.swift`.
    fn suite_record(line: *const c_char);
    /// Has the app, a process outside the extension, send a datagram or
    /// look a name up, as `tests/suite/scenarios.rs` asks. The string is as
    /// that of `suite_record`.
    fn suite_ask(what: *const c_char);
    /// Returns how many seconds ago the app last asked for the records.
    #[cfg(target_os = "ios")]
    fn suite_silent() -> f64;
}

/// Hands `line` to the extension.
fn log(_failure: bool, line: &str) {
    let line = CString::new(line).unwrap_or_default();
    // SAFETY: the string ends with zero and lives for the call.
    unsafe { suite_record(line.as_ptr()) };
}

/// Returns how long the app has asked for nothing, as while the phone
/// sleeps.
#[cfg(target_os = "ios")]
fn silent() -> std::time::Duration {
    // SAFETY: takes nothing and returns a number.
    let seconds = unsafe { suite_silent() };
    std::time::Duration::try_from_secs_f64(seconds).unwrap_or_default()
}

/// Hands `what` to the app, through the extension.
fn ask(what: &str) {
    let what = CString::new(what).unwrap_or_default();
    // SAFETY: the string ends with zero and lives for the call.
    unsafe { suite_ask(what.as_ptr()) };
}

/// Gives the crate the folder of the app's group, where the app and the
/// extension meet for a handover by name.
fn share(folder: &CStr) {
    let folder = std::path::Path::new(folder.to_str().unwrap_or_default());
    let _ = nethertun::setup(&nethertun::Setup::new().with_handover_folder(folder));
}

/// Is the engine of the handover `name` in the app's process, and returns
/// whether it carried the tunnel to its end.
///
/// # Safety
///
/// `folder`, the path of the app group's folder, and `name` are strings that
/// end with zero, valid for the length of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn suite_engine(folder: *const c_char, name: *const c_char) -> bool {
    // SAFETY: the string is valid for the call, as the caller promises.
    share(unsafe { CStr::from_ptr(folder) });
    // SAFETY: as above.
    let name = unsafe { CStr::from_ptr(name) };
    let name = name.to_str().unwrap_or_default();
    std::panic::catch_unwind(|| host::engine(name)).is_ok()
}

/// Runs the suite, or with `network` the checks of `tests/suite/network.rs`,
/// as the run `run` with the tunnel of `provider`, and
/// returns once it has ended.
///
/// # Safety
///
/// `provider` is the extension's `NEPacketTunnelProvider`, and `run` and
/// `folder`, the path of the app group's folder, are strings that end with
/// zero; all are valid for the length of the call.
/// The calling thread is one where the system delivers no callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn suite_run(
    provider: *mut c_void,
    run: *const c_char,
    folder: *const c_char,
    network: bool,
) {
    // SAFETY: the string is valid for the call, as the caller promises.
    share(unsafe { CStr::from_ptr(folder) });
    // SAFETY: the string is valid for the call, as the caller promises.
    let run = unsafe { CStr::from_ptr(run) };
    #[cfg(target_os = "ios")]
    let all = if network {
        let _ = host::scenarios::network::SILENT.set(silent);
        host::scenarios::network::ALL
    } else {
        host::scenarios::ALL
    };
    // Those checks are a phone's alone.
    #[cfg(not(target_os = "ios"))]
    let all = if network { &[] } else { host::scenarios::ALL };
    host::run(log, run.to_str().ok(), all, Some(ask), || {
        // SAFETY: the provider is valid for the call, as the caller
        // promises; the crate retains it.
        Ok(unsafe { nethertun::SystemTunnel::apple(provider) })
    });
}
