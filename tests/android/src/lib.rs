//! The library the Android host app loads: it runs Nethertun's suite in
//! the app's process with the app's tunnel, and logs each scenario's result
//! under the tag `nethertun-suite`, in the records of
//! `tests/suite/host.rs`.

use std::ffi::{CString, c_char, c_int, c_void};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[path = "../../suite/host.rs"]
mod host;

type Env = *mut *const *const c_void;
type JObject = *mut c_void;

/// `GetJavaVM` in the JNI function table.
const GET_JAVA_VM: usize = 219;
/// `ANDROID_LOG_INFO` and `ANDROID_LOG_ERROR`.
const INFO: c_int = 4;
const ERROR: c_int = 6;
#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_write(priority: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

/// Logs `line` under the app's tag.
fn log(failure: bool, line: &str) {
    let line = CString::new(line).unwrap_or_default();
    let priority = if failure { ERROR } else { INFO };
    // SAFETY: both strings end with zero and live for the call.
    unsafe { __android_log_write(priority, c"nethertun-suite".as_ptr(), line.as_ptr()) };
}

/// The socket in the app's cache on which its second process listens.
const PEER: &str = "peer.sock";
/// How long the second process may take to start, and to do as asked.
const PEER_WAIT: Duration = Duration::from_secs(20);
/// How long the runner may take to change the device.
const RUNNER_WAIT: Duration = Duration::from_secs(120);

/// The app's cache, which both of its processes name in `TMPDIR`.
fn cache() -> PathBuf {
    std::env::temp_dir()
}

/// Has the app's second process do as `what` says, or for `DO <step>` the
/// runner on the computer change the device, and returns once it is done.
fn ask(what: &str) {
    static STEPS: AtomicUsize = AtomicUsize::new(0);
    if let Some(step) = what.strip_prefix("DO ") {
        // The runner reads the step in the log, and answers with a file.
        let n = STEPS.fetch_add(1, Ordering::SeqCst);
        let run = std::env::var("NETHERTUN_RUN").unwrap_or_default();
        let done = cache().join(format!("done-{n}"));
        let _ = std::fs::remove_file(&done);
        log(false, &format!("{run} DO {n} {step}"));
        let end = Instant::now() + RUNNER_WAIT;
        while !done.exists() {
            assert!(Instant::now() < end, "the runner did not do {step}");
            std::thread::sleep(Duration::from_millis(100));
        }
        return;
    }
    let end = Instant::now() + PEER_WAIT;
    let mut peer = loop {
        match UnixStream::connect(cache().join(PEER)) {
            Ok(peer) => break peer,
            Err(e) => assert!(Instant::now() < end, "no second process: {e}"),
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    peer.set_read_timeout(Some(PEER_WAIT)).unwrap();
    writeln!(peer, "{what}").unwrap();
    let mut said = String::new();
    BufReader::new(peer).read_line(&mut said).unwrap();
    // A killed run ends the second process, and its answer with it.
    let done = if what.starts_with("LEAVE ") {
        ""
    } else {
        "done\n"
    };
    assert_eq!(said, done, "the second process did not do {what}");
}

/// Does in the second process as `what` says: see `ask_with` of
/// `tests/suite/scenarios.rs`.
fn serve_one(what: &str) -> Result<(), Box<dyn std::error::Error>> {
    let words: Vec<&str> = what.splitn(4, ' ').collect();
    match words[..] {
        ["LOOKUP", name] => {
            let name = name.to_string();
            std::thread::spawn(move || {
                let _ = (name, 80).to_socket_addrs();
            });
        }
        ["SEND", to, port, payload] => {
            let (address, interface) = match to.split_once('@') {
                Some((address, interface)) => (address, Some(interface)),
                None => (to, None),
            };
            let to = SocketAddr::new(address.parse()?, port.parse()?);
            let any = if to.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            let socket = UdpSocket::bind(any)?;
            if let Some(name) = interface {
                let all = nethertun::system::interfaces()?;
                let one = all.iter().find(|i| i.name == name);
                nethertun::system::bind(&socket, one.ok_or("no such interface")?.index)?;
            }
            // Where no route leads there, the system says so, and the
            // scenario sees that nothing came.
            let _ = socket.send_to(payload.as_bytes(), to);
        }
        ["LEAVE", test] => {
            let run = std::panic::catch_unwind(|| host::scenarios::leave_in(test));
            return Err(format!("the killed run went on: {run:?}").into());
        }
        ["ENGINE", name] => {
            let name = name.to_string();
            std::thread::spawn(move || host::engine(&name));
        }
        _ => return Err("not a thing to do".into()),
    }
    Ok(())
}

/// Returns the function at `index` of `env`'s table.
///
/// # Safety
///
/// `env` is the calling thread's `JNIEnv`, and `index` is in its table.
unsafe fn function(env: Env, index: usize) -> *const c_void {
    // SAFETY: `env` points at the thread's pointer to its function table,
    // as the caller promises.
    let table = unsafe { *env };
    // SAFETY: `index` is within the table, as the caller promises.
    let slot = unsafe { table.add(index) };
    // SAFETY: `slot` is a function pointer of the table.
    unsafe { *slot }
}

/// Returns the app's tunnel, from its `VpnService`.
///
/// # Safety
///
/// `env` is the calling thread's `JNIEnv`, and `service` a reference to the
/// app's `VpnService` valid on this thread for this call.
unsafe fn tunnel(env: Env, service: JObject) -> Result<nethertun::SystemTunnel, String> {
    // SAFETY: `env` is this thread's `JNIEnv`, whose table holds
    // `GetJavaVM` at this index.
    let entry = unsafe { function(env, GET_JAVA_VM) };
    // SAFETY: the entry is `GetJavaVM`, of this type.
    let get_vm: unsafe extern "C" fn(Env, *mut *mut c_void) -> c_int =
        unsafe { std::mem::transmute(entry) };
    let mut vm: *mut c_void = std::ptr::null_mut();
    // SAFETY: writes the process's JavaVM into `vm`.
    if unsafe { get_vm(env, &raw mut vm) } != 0 || vm.is_null() {
        return Err("the JavaVM could not be found".into());
    }
    // SAFETY: `vm` is the process's JavaVM, and `service` a local reference
    // to the app's VpnService, valid on this thread for this call; the
    // crate takes a global reference of its own.
    unsafe { nethertun::SystemTunnel::android(vm, service) }
        .map_err(|e| format!("the VpnService could not be taken: {e}"))
}

/// `SuitePeer.serve(VpnService)`: serves the scenarios in the app's
/// second process while that lives. The app puts its cache's folder in the
/// environment as `TMPDIR` before it calls the library.
///
/// # Safety
///
/// Called by the Java VM, with the thread's `JNIEnv` and the service.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_nethertun_suite_SuitePeer_serve(
    env: Env,
    _class: JObject,
    service: JObject,
) {
    // The crate reads the system through the app's context. The process makes
    // a tunnel only for a run that is killed.
    // SAFETY: both are the Java VM's arguments of this call.
    let taken = unsafe { tunnel(env, service) };
    if let Err(e) = taken.and_then(|t| host::scenarios::hand_over(t).map_err(|e| e.to_string())) {
        log(true, &format!("- the second process: {e}"));
    }
    let path = cache().join(PEER);
    let _ = std::fs::remove_file(&path);
    let Ok(listener) = UnixListener::bind(&path) else {
        log(true, "- the second process could not listen");
        return;
    };
    for peer in listener.incoming().flatten() {
        let _ = peer.set_read_timeout(Some(PEER_WAIT));
        let mut what = String::new();
        let mut reader = BufReader::new(peer);
        if reader.read_line(&mut what).is_err() {
            continue;
        }
        let said = match serve_one(what.trim_end()) {
            Ok(()) => "done".to_string(),
            Err(e) => format!("{e:?}"),
        };
        let _ = writeln!(reader.get_mut(), "{said}");
    }
}

/// `SuiteService.run(VpnService)`. The app puts the run's name in the
/// environment as `NETHERTUN_RUN` before it calls the library.
///
/// # Safety
///
/// Called by the Java VM, with the thread's `JNIEnv` and the service.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_nethertun_suite_SuiteService_run(
    env: Env,
    _class: JObject,
    service: JObject,
) {
    let run = std::env::var("NETHERTUN_RUN").ok();
    let all = if std::env::var_os("NETHERTUN_NETWORK").is_some() {
        host::scenarios::network::ALL
    } else {
        host::scenarios::ALL
    };
    host::run(log, run.as_deref(), all, Some(ask), || {
        // SAFETY: both are the Java VM's arguments of this call.
        unsafe { tunnel(env, service) }
    });
}
