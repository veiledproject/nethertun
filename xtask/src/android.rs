//! `cargo xtask android`: the crate's tests on an Android device or
//! emulator, through `adb`, in two parts.
//!
//! 1. The unit tests and the suite, built for the device with the NDK's
//!    linker, pushed to it and run as `adb`'s shell user. Outside an app no
//!    tunnel exists, so the scenarios that make an interface skip.
//! 2. The suite again inside the VPN app of `tests/android`, with the
//!    tunnel the system makes for it, where every scenario runs. The app
//!    is built with the SDK's own tools, installed, run, and uninstalled;
//!    it logs each scenario's result to logcat.
//!
//! After the suite it runs the checks of `tests/suite/network.rs` in the app,
//! for which it changes the device's networks, puts it to sleep and wakes
//! it, and leaves it with its networks on and awake.
//!
//! It takes one device at its start, the emulator connected or the device
//! `ANDROID_SERIAL` names, and names it in every later command, so that
//! none reaches another device and each fails once that one has gone. A
//! device that is not an emulator is taken only where `ANDROID_SERIAL`
//! names it, and its user approves the VPN when the app asks; an emulator
//! is given the approval over `adb`.
//! The SDK is `ANDROID_HOME`, and the NDK `ANDROID_NDK_HOME` or the newest
//! in the SDK.
//!
//! The runner gives the app a name for the run, and takes from the
//! device's log only the lines of that run, so that what an earlier run
//! logged counts for nothing. It clears no log. The run passes where each
//! line is one the app writes, in its order, every scenario of
//! `tests/suite.rs` starts once and has one result, none failed and at
//! least one passed whole.

use std::error::Error;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::records::{TAG, Verdict, checks, inventory, messages, run_name, verdict};

/// The app's package.
const PACKAGE: &str = "org.nethertun.suite";
/// How long the app may take to run the suite.
const SUITE: Duration = Duration::from_secs(600);
/// How long the app's process may take to start.
const START: Duration = Duration::from_secs(60);
/// How long one `adb` command may take, but for a test on the device.
const COMMAND: Duration = Duration::from_secs(120);
/// How long one test executable may run on the device.
const TEST_RUN: Duration = Duration::from_secs(900);
/// The most output kept of one command; the rest is read and dropped.
const OUTPUT: u64 = 64 << 20;

/// The SDK's and NDK's folders, and the build tools and platform in use.
struct Sdk {
    adb: Adb,
    tools: PathBuf,
    platform: PathBuf,
    linker: PathBuf,
    target: &'static str,
    abi: &'static str,
    /// Whether the device is an emulator, which takes the VPN's approval
    /// over `adb`.
    emulator: bool,
}

/// Returns whether `name` is a release of a part of the SDK: not a beta, a
/// release candidate, or a platform with an extension, which a newer
/// version's number would otherwise put first.
fn released(name: &str) -> bool {
    !["-beta", "-rc", "-ext"].iter().any(|p| name.contains(p))
}

/// Returns the newest released entry of `dir`, by name, as versions sort.
fn newest(dir: &Path, prefix: &str) -> Result<PathBuf, Box<dyn Error>> {
    let mut all: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(prefix) && released(n))
        })
        .collect();
    all.sort_by_key(|p| version_key(p));
    all.pop()
        .ok_or_else(|| format!("nothing named {prefix}* in {}", dir.display()).into())
}

/// Returns the numbers in a path's last part, for sorting by version.
fn version_key(p: &Path) -> Vec<u64> {
    p.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|n| n.parse().ok())
        .collect()
}

/// What a command did.
struct Ran {
    /// Whether it ended with success.
    ok: bool,
    /// What it wrote, as text.
    out: String,
    /// What it wrote to its standard error, as text.
    err: String,
}

/// Returns a thread's channel that gives what `pipe` carried, at most
/// [`OUTPUT`] bytes of it.
fn drain(pipe: Option<impl Read + Send + 'static>) -> mpsc::Receiver<Vec<u8>> {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = (&mut pipe).take(OUTPUT).read_to_end(&mut kept);
            let _ = std::io::copy(&mut pipe, &mut std::io::sink());
        }
        let _ = send.send(kept);
    });
    receive
}

/// `adb`, bound to one device once [`Adb::device`] has chosen it: every
/// command names that device, so none reaches another that `adb` would
/// take by default, and each fails once that device has gone.
struct Adb {
    path: PathBuf,
    serial: Option<String>,
}

/// The longest device serial taken from `adb`.
const SERIAL: usize = 128;

/// Returns the serial `adb get-serialno` wrote, where it is one.
fn serial_of(out: &str) -> Option<String> {
    let serial = out.trim();
    let fits = !serial.is_empty()
        && serial.len() <= SERIAL
        && serial != "unknown"
        && serial.bytes().all(|b| b.is_ascii_graphic());
    fits.then(|| serial.to_string())
}

impl Adb {
    /// Returns `adb` at `path` bound to the device it takes: the one
    /// `ANDROID_SERIAL` names, or the only one connected.
    fn device(path: PathBuf) -> Result<Adb, Box<dyn Error>> {
        let any = Adb { path, serial: None };
        let asked = any.run(&["get-serialno"], COMMAND)?;
        let serial = serial_of(&asked.out).filter(|_| asked.ok).ok_or(
            "no single Android device: start an emulator, or connect a device and name it with ANDROID_SERIAL",
        )?;
        let adb = Adb {
            path: any.path,
            serial: Some(serial),
        };
        let state = adb.run(&["get-state"], COMMAND)?;
        if !state.ok || state.out.trim() != "device" {
            return Err(format!("the device {} is not ready", adb.name()).into());
        }
        Ok(adb)
    }

    /// Returns the serial of the device, for messages.
    fn name(&self) -> &str {
        self.serial.as_deref().unwrap_or("adb takes")
    }

    /// Runs `adb` with `args` for at most `limit`, and kills it where it
    /// takes longer.
    fn run(&self, args: &[&str], limit: Duration) -> Result<Ran, Box<dyn Error>> {
        let mut command = Command::new(&self.path);
        if let Some(serial) = &self.serial {
            command.args(["-s", serial]);
        }
        let mut child = command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let out = drain(child.stdout.take());
        let err = drain(child.stderr.take());
        let Some(status) = ended(&mut child, limit)? else {
            return Err(format!("adb {} took longer than {limit:?}", args.join(" ")).into());
        };
        // A process that adb started, such as its server, may hold the pipes
        // open after adb itself has ended.
        let text = |r: mpsc::Receiver<Vec<u8>>| {
            let bytes = r.recv_timeout(Duration::from_secs(5)).unwrap_or_default();
            String::from_utf8_lossy(&bytes).replace('\r', "")
        };
        Ok(Ran {
            ok: status.success(),
            out: text(out),
            err: text(err),
        })
    }

    /// Returns the output of `adb` with `args`, as text, and fails where
    /// `adb` does.
    fn out(&self, args: &[&str]) -> Result<String, Box<dyn Error>> {
        let ran = self.run(args, COMMAND)?;
        if ran.ok {
            Ok(ran.out)
        } else {
            Err(format!("adb {} failed: {}", args.join(" "), ran.err.trim()).into())
        }
    }

    /// Runs `adb` with `args`, and fails where it does.
    fn call(&self, args: &[&str]) -> Result<(), Box<dyn Error>> {
        self.out(args).map(drop)
    }
}

/// Waits at most `limit` for `child` to end, and returns how it ended, or
/// kills it and returns `None` where it takes longer.
pub(crate) fn ended(
    child: &mut std::process::Child,
    limit: Duration,
) -> Result<Option<std::process::ExitStatus>, Box<dyn Error>> {
    let end = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn sdk() -> Result<Sdk, Box<dyn Error>> {
    let home = std::env::var_os("ANDROID_HOME")
        .or_else(|| std::env::var_os("ANDROID_SDK_ROOT"))
        .map(PathBuf::from)
        .ok_or("ANDROID_HOME names no Android SDK")?;
    let ndk = match std::env::var_os("ANDROID_NDK_HOME") {
        Some(n) => PathBuf::from(n),
        None => newest(&home.join("ndk"), "")?,
    };
    let path = home.join("platform-tools").join("adb");
    // The server first, which outlives the command that starts it, so its
    // output goes nowhere.
    let mut starting = Command::new(&path)
        .arg("start-server")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    match ended(&mut starting, COMMAND)? {
        Some(status) if status.success() => {}
        Some(_) => return Err("adb start-server failed".into()),
        None => return Err(format!("adb start-server took longer than {COMMAND:?}").into()),
    }
    let adb = Adb::device(path)?;
    let emulator = ["ro.kernel.qemu", "ro.boot.qemu"]
        .iter()
        .map(|p| adb.out(&["shell", "getprop", p]))
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .any(|v| v.trim() == "1");
    if !emulator && std::env::var_os("ANDROID_SERIAL").is_none() {
        return Err("the device adb reaches is not an emulator: name it with ANDROID_SERIAL to run the suite on it, and approve the VPN on it when the app asks".into());
    }
    let abi = adb.out(&["shell", "getprop", "ro.product.cpu.abi"])?;
    let (target, abi, clang) = match abi.trim() {
        "arm64-v8a" => (
            "aarch64-linux-android",
            "arm64-v8a",
            "aarch64-linux-android",
        ),
        "x86_64" => ("x86_64-linux-android", "x86_64", "x86_64-linux-android"),
        other => return Err(format!("a device of the ABI {other:?} is not tested").into()),
    };
    let prebuilt = newest(&ndk.join("toolchains").join("llvm").join("prebuilt"), "")?;
    let linker = newest(&prebuilt.join("bin"), &format!("{clang}2"))?;
    Ok(Sdk {
        adb,
        tools: newest(&home.join("build-tools"), "")?,
        platform: newest(&home.join("platforms"), "android-")?,
        linker,
        target,
        abi,
        emulator,
    })
}

pub(crate) fn run(root: &Path) -> Result<bool, Box<dyn Error>> {
    let sdk = sdk()?;
    let linker_var = format!(
        "CARGO_TARGET_{}_LINKER",
        sdk.target.to_uppercase().replace('-', "_")
    );
    let all = inventory(root)?;
    let mut ok = tests(root, &sdk, &linker_var)?;
    let apk = build(root, &sdk, &linker_var)?;
    ok &= in_app(&sdk, &apk, &all, false)?;
    println!("the checks of the device's networks and its sleep");
    let result = in_app(&sdk, &apk, &checks(root)?, true);
    // The device as it was, wherever a check stopped.
    for command in ["airplane off", "wifi on", "wake"].map(command) {
        sdk.adb.call(&["shell", &command?])?;
    }
    ok &= result?;
    Ok(ok)
}

/// Builds the unit tests and the suite, and runs each on the device.
fn tests(root: &Path, sdk: &Sdk, linker_var: &str) -> Result<bool, Box<dyn Error>> {
    println!(
        "cargo test --target {} --lib --test suite --no-run",
        sdk.target
    );
    let out = Command::new("cargo")
        .args(["test", "--locked", "--target", sdk.target])
        .args([
            "--lib",
            "--test",
            "suite",
            "--no-run",
            "--message-format=json",
        ])
        .env(linker_var, &sdk.linker)
        .current_dir(root)
        .stderr(Stdio::inherit())
        .output()?;
    if !out.status.success() {
        return Ok(false);
    }
    let mut ok = true;
    let mut ran = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some(at) = line.find("\"executable\":\"") else {
            continue;
        };
        let rest = &line[at + 14..];
        let Some(end) = rest.find('"') else {
            continue;
        };
        let bin = PathBuf::from(&rest[..end]);
        let name = bin
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("a test has no name")?
            .to_string();
        let there = format!("/data/local/tmp/{name}");
        sdk.adb.call(&["push", &bin.to_string_lossy(), &there])?;
        println!("{name} on the device");
        let said = sdk.adb.run(
            &[
                "shell",
                &format!("cd /data/local/tmp && ./{name} --test-threads=1; echo exit=$?"),
            ],
            TEST_RUN,
        );
        let removed = sdk.adb.call(&["shell", "rm", "-f", &there]);
        let said = said?;
        print!("{}", said.out);
        ok &= said.ok
            && said
                .out
                .lines()
                .last()
                .is_some_and(|l| l.trim() == "exit=0");
        removed?;
        ran.push(name);
    }
    // The unit tests' executable and the suite's, and no other.
    for want in ["nethertun-", "suite-"] {
        if ran.iter().filter(|n| n.starts_with(want)).count() != 1 {
            return Err(format!("cargo built no single test named {want}*: {ran:?}").into());
        }
    }
    Ok(ok && ran.len() == 2)
}

/// Runs `tool` with `args`, and fails where it does.
fn step(tool: &Path, args: &[&std::ffi::OsStr]) -> Result<(), Box<dyn Error>> {
    let status = Command::new(tool).args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{} failed", tool.display()).into())
    }
}

/// Compiles the Java files in `sources` against `android_jar` into `classes`.
fn javac(sources: &Path, android_jar: &Path, classes: &Path) -> Result<(), Box<dyn Error>> {
    let mut files: Vec<PathBuf> = Vec::new();
    collect(sources, "java", &mut files)?;
    let mut args: Vec<&std::ffi::OsStr> = vec![
        "-nowarn".as_ref(),
        "--release".as_ref(),
        "17".as_ref(),
        "-classpath".as_ref(),
        android_jar.as_os_str(),
        "-d".as_ref(),
        classes.as_os_str(),
    ];
    args.extend(files.iter().map(|p| p.as_os_str()));
    step(Path::new("javac"), &args)
}

/// Builds the app of `tests/android` and returns its signed package.
fn build(root: &Path, sdk: &Sdk, linker_var: &str) -> Result<PathBuf, Box<dyn Error>> {
    let app = root.join("tests").join("android");
    let out = root.join("target").join("android");
    let work = out.join("apk");
    let _ = std::fs::remove_dir_all(&work);
    let lib = work.join("files").join("lib").join(sdk.abi);
    let classes = work.join("classes");
    let dex = work.join("dex");
    for d in [&lib, &classes, &dex] {
        std::fs::create_dir_all(d)?;
    }
    println!("building the suite's app for {}", sdk.target);
    let built = Command::new("cargo")
        .args(["build", "--release", "--target", sdk.target])
        .env(linker_var, &sdk.linker)
        .env("CARGO_TARGET_DIR", out.join("cargo"))
        .current_dir(&app)
        .status()?;
    if !built.success() {
        return Err("the suite's library did not build".into());
    }
    std::fs::copy(
        out.join("cargo")
            .join(sdk.target)
            .join("release")
            .join("libsuite.so"),
        lib.join("libsuite.so"),
    )?;
    let android_jar = sdk.platform.join("android.jar");
    // The Java that developers copy goes in no package: it only has to compile.
    println!("checking the Java of examples/app");
    let starter = root.join("examples").join("app").join("android");
    javac(&starter, &android_jar, &work.join("starter"))?;
    javac(&app.join("java"), &android_jar, &classes)?;
    let mut compiled: Vec<PathBuf> = Vec::new();
    collect(&classes, "class", &mut compiled)?;
    let mut d8: Vec<&std::ffi::OsStr> = vec![
        "--release".as_ref(),
        "--lib".as_ref(),
        android_jar.as_os_str(),
        "--output".as_ref(),
        dex.as_os_str(),
    ];
    d8.extend(compiled.iter().map(|p| p.as_os_str()));
    step(&sdk.tools.join("d8"), &d8)?;
    std::fs::copy(
        dex.join("classes.dex"),
        work.join("files").join("classes.dex"),
    )?;
    let base = work.join("base.apk");
    step(
        &sdk.tools.join("aapt2"),
        &[
            "link".as_ref(),
            "-o".as_ref(),
            base.as_os_str(),
            "-I".as_ref(),
            android_jar.as_os_str(),
            "--manifest".as_ref(),
            app.join("AndroidManifest.xml").as_os_str(),
            "--debug-mode".as_ref(),
        ],
    )?;
    // The code and the library go in beside what aapt2 wrote.
    let zipped = Command::new("zip")
        .args(["-q", "-r"])
        .arg(&base)
        .args(["classes.dex", "lib"])
        .current_dir(work.join("files"))
        .status()?;
    if !zipped.success() {
        return Err("zip failed".into());
    }
    let aligned = work.join("aligned.apk");
    step(
        &sdk.tools.join("zipalign"),
        &[
            "-f".as_ref(),
            "-p".as_ref(),
            "4".as_ref(),
            base.as_os_str(),
            aligned.as_os_str(),
        ],
    )?;
    // A debug key of the build's own, made once.
    let key = out.join("debug.keystore");
    if !key.exists() {
        step(
            Path::new("keytool"),
            &[
                "-genkeypair".as_ref(),
                "-keystore".as_ref(),
                key.as_os_str(),
                "-storepass".as_ref(),
                "android".as_ref(),
                "-keypass".as_ref(),
                "android".as_ref(),
                "-alias".as_ref(),
                "debug".as_ref(),
                "-keyalg".as_ref(),
                "RSA".as_ref(),
                "-keysize".as_ref(),
                "2048".as_ref(),
                "-validity".as_ref(),
                "10000".as_ref(),
                "-dname".as_ref(),
                "CN=Nethertun suite".as_ref(),
            ],
        )?;
    }
    let apk = out.join("suite.apk");
    step(
        &sdk.tools.join("apksigner"),
        &[
            "sign".as_ref(),
            "--ks".as_ref(),
            key.as_os_str(),
            "--ks-pass".as_ref(),
            "pass:android".as_ref(),
            "--key-pass".as_ref(),
            "pass:android".as_ref(),
            "--out".as_ref(),
            apk.as_os_str(),
            aligned.as_os_str(),
        ],
    )?;
    Ok(apk)
}

/// Adds to `found` every file under `dir` whose extension is `ext`.
fn collect(dir: &Path, ext: &str, found: &mut Vec<PathBuf>) -> Result<(), Box<dyn Error>> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect(&path, ext, found)?;
        } else if path.extension().is_some_and(|e| e == ext) {
            found.push(path);
        }
    }
    Ok(())
}

/// Returns the command of the device's shell that takes `step`, one of those
/// `tests/suite/network.rs` asks for. An emulator's shell alone may take a
/// tunnel away, as root.
fn command(step: &str) -> Result<String, Box<dyn Error>> {
    const WAKE: &str = "dumpsys deviceidle unforce; dumpsys battery reset; input keyevent 224";
    Ok(match step {
        // Android leaves Wi-Fi on in airplane mode where it was turned on in
        // that mode before.
        "airplane on" => "cmd connectivity airplane-mode enable; svc wifi disable".into(),
        "airplane off" => "cmd connectivity airplane-mode disable; svc wifi enable".into(),
        "wifi on" => "svc wifi enable".into(),
        "wifi off" => "svc wifi disable".into(),
        "wake" => WAKE.into(),
        "sleep" => format!(
            "dumpsys battery unplug; input keyevent 223; dumpsys deviceidle force-idle deep; sleep 20; {WAKE}"
        ),
        other => match other.split_once(' ') {
            Some((how @ ("take" | "down"), name))
                if (1..16).contains(&name.len())
                    && name.bytes().all(|b| b.is_ascii_alphanumeric()) =>
            {
                if how == "take" {
                    format!("su 0 ip link delete {name}")
                } else {
                    format!("su 0 ip link set {name} down")
                }
            }
            _ => {
                return Err(
                    format!("the app asked for a step the runner does not know: {other}").into(),
                );
            }
        },
    })
}

/// Takes the steps the run `run` asked for in `log` past the first `taken`,
/// and answers each with the file the app waits for.
fn steps(adb: &Adb, log: &str, run: &str, taken: &mut usize) -> Result<(), Box<dyn Error>> {
    let asked = messages(log, run).filter_map(|s| s.strip_prefix("DO "));
    for said in asked.skip(*taken) {
        let (n, step) = said.split_once(' ').ok_or("a step without its number")?;
        if n != taken.to_string() {
            return Err(format!("a step out of order: {said}").into());
        }
        // What the change came to is for the check to see.
        adb.run(&["shell", &command(step)?], COMMAND)?;
        adb.call(&[
            "shell",
            "run-as",
            PACKAGE,
            "touch",
            &format!("cache/done-{n}"),
        ])?;
        *taken += 1;
    }
    Ok(())
}

/// Installs the app, runs the scenarios `all` of the suite in it, or with
/// `network` the checks `all` of the device's networks, prints its results,
/// and uninstalls it.
fn in_app(sdk: &Sdk, apk: &Path, all: &[String], network: bool) -> Result<bool, Box<dyn Error>> {
    sdk.adb.call(&["install", "-r", &apk.to_string_lossy()])?;
    let run = run_name();
    let result = (|| -> Result<Verdict, Box<dyn Error>> {
        // The user's consent to the VPN: an emulator takes it over adb; on
        // a device the user gives it when the app asks.
        if sdk.emulator {
            let given = sdk.adb.run(
                &["shell", "appops", "set", PACKAGE, "ACTIVATE_VPN", "allow"],
                COMMAND,
            )?;
            if !given.ok {
                println!("the emulator took no consent over adb: approve the VPN on it");
            }
        } else {
            println!("approve the VPN on the device when the app asks");
        }
        let started = sdk.adb.out(&[
            "shell",
            "am",
            "start",
            "-n",
            &format!("{PACKAGE}/.SuiteActivity"),
            "--es",
            "run",
            &run,
            "--ez",
            "network",
            if network { "true" } else { "false" },
        ])?;
        if started.contains("Error") {
            return Err(format!("the app did not start: {}", started.trim()).into());
        }
        let filter = format!("{TAG}:I");
        let launched = Instant::now();
        let end = launched + SUITE;
        let mut pid: Option<String> = None;
        let mut taken = 0;
        loop {
            let limit = COMMAND.min(end.saturating_duration_since(Instant::now()) + COMMAND / 4);
            let log = sdk.adb.run(&["logcat", "-d", "-s", &filter], limit)?;
            if !log.ok {
                return Err(format!("adb logcat failed: {}", log.err.trim()).into());
            }
            let found = verdict(&log.out, &run, all);
            if found != Verdict::Running {
                return Ok(found);
            }
            if network {
                steps(&sdk.adb, &log.out, &run, &mut taken)?;
            }
            // The app's process, which must live until the run's end.
            let now = sdk.adb.run(&["shell", "pidof", "-s", PACKAGE], limit)?;
            let now = now.out.trim().to_string();
            match &pid {
                None if !now.is_empty() => pid = Some(now),
                None if launched.elapsed() > START => {
                    return Ok(Verdict::Failed("the app's process did not start".into()));
                }
                Some(p) if *p != now => {
                    let crash = sdk
                        .adb
                        .run(&["logcat", "-d", "-s", "AndroidRuntime:E"], limit)?;
                    let ours = format!("Process: {PACKAGE}, PID: {p}");
                    if let Some(at) = crash.out.find(&ours) {
                        print!("{}", &crash.out[at..]);
                    }
                    return Ok(Verdict::Failed(format!(
                        "the app's process {p} ended before the run did"
                    )));
                }
                _ => {}
            }
            if Instant::now() >= end {
                return Ok(Verdict::Failed(format!(
                    "the run did not end within {SUITE:?}"
                )));
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    })();
    // What the run logged, but for the line before each scenario.
    if let Ok(log) = sdk.adb.out(&["logcat", "-d", "-s", &format!("{TAG}:I")]) {
        for said in messages(&log, &run).filter(|s| !s.starts_with("RUN ") && !s.starts_with("DO "))
        {
            println!("{said}");
        }
    }
    let removed = sdk.adb.call(&["uninstall", PACKAGE]);
    let verdict = result?;
    if let Err(e) = removed {
        eprintln!("the app could not be uninstalled: {e}");
        return Ok(false);
    }
    Ok(verdict.told())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_of_the_sdk_that_is_no_release_is_passed_over() {
        for name in ["android-37.2", "android-36", "37.0.0", "linux-x86_64"] {
            assert!(released(name), "{name}");
        }
        for name in ["android-38.0-beta1", "android-37.2-ext25", "38.0.0-rc1"] {
            assert!(!released(name), "{name}");
        }
    }

    #[test]
    fn a_step_is_one_the_runner_knows() {
        assert_eq!(command("wifi on").unwrap(), "svc wifi enable");
        assert_eq!(command("take tun0").unwrap(), "su 0 ip link delete tun0");
        assert_eq!(command("down tun0").unwrap(), "su 0 ip link set tun0 down");
        for bad in [
            "",
            "reboot",
            "take ",
            "down ",
            "raise tun0",
            "take a;b",
            "take tun0 x",
            "take abcdefghijklmnop",
        ] {
            assert!(command(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_serial_is_one_word() {
        assert_eq!(serial_of("emulator-5554\n"), Some("emulator-5554".into()));
        assert_eq!(
            serial_of("192.168.1.2:5555"),
            Some("192.168.1.2:5555".into())
        );
        for bad in [
            "",
            "\n",
            "unknown",
            "two words",
            "tab\there",
            &"x".repeat(SERIAL + 1),
        ] {
            assert_eq!(serial_of(bad), None, "{bad:?}");
        }
    }

    /// A fake `adb` in a folder of its own, which answers `get-serialno`
    /// with another device each time, as a default target that changes
    /// does, and records every other command.
    #[cfg(unix)]
    struct FakeAdb {
        dir: PathBuf,
    }

    #[cfg(unix)]
    impl FakeAdb {
        fn new() -> FakeAdb {
            let since = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            let dir = std::env::temp_dir().join(format!(
                "nethertun-fake-adb-{}-{}",
                std::process::id(),
                since.as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let script = "#!/bin/sh\n\
                here=$(dirname \"$0\")\n\
                if [ \"$1\" = get-serialno ]; then\n\
                    n=$(cat \"$here/n\" 2>/dev/null || echo 0)\n\
                    echo $((n + 1)) >\"$here/n\"\n\
                    echo \"emulator-555$n\"\n\
                    exit 0\n\
                fi\n\
                echo \"$*\" >>\"$here/calls\"\n\
                if [ \"$3\" = get-state ]; then echo device; fi\n";
            let adb = dir.join("adb");
            // Written by another process: a file this one has open for
            // writing is inherited by a program that another test starts at
            // that moment, and Linux refuses to run it until that closes.
            let written = Command::new("/bin/sh")
                .args(["-c", "printf %s \"$1\" >\"$0\" && chmod 755 \"$0\""])
                .arg(&adb)
                .arg(script)
                .status()
                .unwrap();
            assert!(written.success());
            FakeAdb { dir }
        }

        fn calls(&self) -> String {
            std::fs::read_to_string(self.dir.join("calls")).unwrap_or_default()
        }
    }

    #[cfg(unix)]
    impl Drop for FakeAdb {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[cfg(unix)]
    #[test]
    fn every_command_names_the_device_taken_first() {
        let fake = FakeAdb::new();
        let adb = Adb::device(fake.dir.join("adb")).unwrap();
        assert_eq!(adb.serial.as_deref(), Some("emulator-5550"));
        // The default target changes; the commands keep to the first.
        let other = Adb::device(fake.dir.join("adb")).unwrap();
        assert_eq!(other.serial.as_deref(), Some("emulator-5551"));
        adb.call(&["install", "-r", "suite.apk"]).unwrap();
        adb.run(&["shell", "appops", "set"], COMMAND).unwrap();
        adb.call(&["uninstall", PACKAGE]).unwrap();
        let calls = fake.calls();
        let lines: Vec<&str> = calls.lines().collect();
        assert_eq!(lines.len(), 5, "{calls}");
        for line in &lines[2..] {
            assert!(line.starts_with("-s emulator-5550 "), "{calls}");
        }
    }
}
