//! `cargo xtask ios`: the suite on an iPhone or iPad, inside the VPN app of
//! `tests/ios`, whose packet tunnel extension gets the tunnel the system
//! makes for it.
//!
//! The app is built with Xcode, signed for the development team
//! `NETHERTUN_IOS_TEAM` names, installed on the device whose UDID
//! `NETHERTUN_IOS_DEVICE` holds, launched, and uninstalled. No device is
//! ever taken unnamed. Xcode registers the device and the app's identifiers
//! with that team, and the user allows the VPN on the device when the app
//! asks. `NETHERTUN_IOS_BUNDLE_ID` names the app where another team already
//! holds its own identifier, which no two teams can share.
//!
//! The app prints each record of the suite to its standard output, which
//! `devicectl` passes on. The run passes as `records.rs` says.
//!
//! `cargo xtask ios --build` builds the app unsigned, for a device, and
//! runs nothing: it needs no team and no device. `--network` runs the
//! checks of `tests/suite/network.rs` in place of the suite, which ask the
//! device's user to change its networks and to lock it, and fetches their
//! records from a file at the end. `--keep` leaves the
//! app installed and its VPN allowed, so that the next run asks for nothing.

use std::error::Error;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use crate::records::{TAG, Verdict, checks, inventory, messages, run_name, verdict};

/// A system the app builds for.
pub(crate) struct System {
    /// The Rust target of its library.
    target: &'static str,
    /// The folder of the build in `target/`.
    out: &'static str,
    /// The variable that names the oldest system to the compiler, and that
    /// system, as the app's Xcode project says.
    oldest: (&'static str, &'static str),
    /// Xcode's name for any device of the system.
    any: &'static str,
    /// The folder of the app among Xcode's products.
    products: &'static str,
    /// The extension in the app.
    extension: &'static str,
    /// Xcode's name for its SDK.
    sdk: &'static str,
    /// The target of its Swift, with the oldest system.
    swift: &'static str,
}

/// An iPhone or iPad.
const PHONE: System = System {
    target: "aarch64-apple-ios",
    out: "ios",
    oldest: ("IPHONEOS_DEPLOYMENT_TARGET", "16.0"),
    any: "generic/platform=iOS",
    products: "Release-iphoneos",
    extension: "PlugIns/Tunnel.appex",
    sdk: "iphoneos",
    swift: "arm64-apple-ios16.0",
};

/// A Mac with Apple silicon.
pub(crate) const MAC: System = System {
    target: "aarch64-apple-darwin",
    out: "macos-app",
    oldest: ("MACOSX_DEPLOYMENT_TARGET", "13.0"),
    any: "generic/platform=macOS",
    products: "Release",
    extension: "Contents/PlugIns/Tunnel.appex",
    sdk: "macosx",
    swift: "arm64-apple-macos13.0",
};

/// The app's identifier, where `NETHERTUN_IOS_BUNDLE_ID` names no other.
const BUNDLE_ID: &str = "org.nethertun.suite";
/// How long the app may take, the user's consent to the VPN included.
pub(crate) const RUN: Duration = Duration::from_secs(900);
/// The most the app's output may hold.
const OUTPUT: u64 = 16 << 20;

/// Returns the variable `name` where it holds letters, digits, dots and
/// hyphens alone, as each of the names here does.
fn named(name: &str) -> Result<Option<String>, Box<dyn Error>> {
    let Some(value) = std::env::var_os(name) else {
        return Ok(None);
    };
    let value = value.into_string().unwrap_or_default();
    if plain(&value) {
        Ok(Some(value))
    } else {
        Err(format!("{name} is not a name of letters, digits, dots and hyphens").into())
    }
}

/// Returns the development team that signs the app, and the app's identifier.
pub(crate) fn signer() -> Result<(String, String), Box<dyn Error>> {
    let team = named("NETHERTUN_IOS_TEAM")?.ok_or(
        "NETHERTUN_IOS_TEAM names no development team: give its ID, ten letters and digits",
    )?;
    let bundle = named("NETHERTUN_IOS_BUNDLE_ID")?.unwrap_or_else(|| BUNDLE_ID.into());
    Ok((team, bundle))
}

/// Returns whether `value` can only be a name, never an option.
fn plain(value: &str) -> bool {
    value.starts_with(|c: char| c.is_ascii_alphanumeric())
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Runs the command: the build alone with `--build`, and otherwise the
/// suite on the device too.
pub(crate) fn run(root: &Path, options: &[String]) -> Result<bool, Box<dyn Error>> {
    let has = |name: &str| options.iter().any(|o| o == name);
    if let Some(other) = options
        .iter()
        .find(|o| !["--build", "--network", "--keep"].contains(&o.as_str()))
    {
        return Err(format!("no option {other}: there are --build, --network and --keep").into());
    }
    if has("--build") {
        let app = build(root, &PHONE, None)?;
        println!("built {}", app.display());
        return Ok(true);
    }
    let device = named("NETHERTUN_IOS_DEVICE")?
        .ok_or("NETHERTUN_IOS_DEVICE names no device: give its UDID, which Xcode shows as the device's identifier, or build alone with `cargo xtask ios --build`")?;
    let (team, bundle) = signer()?;
    let mode = Mode {
        network: has("--network"),
        keep: has("--keep"),
    };
    let all = if mode.network {
        checks(root)?
    } else {
        inventory(root)?
    };
    let app = build(
        root,
        &PHONE,
        Some(&Signing {
            device: Some(&device),
            team: &team,
            bundle: &bundle,
        }),
    )?;
    on_device(&device, &bundle, &app, &all, &mode)
}

/// What the app runs, and whether it stays.
struct Mode {
    network: bool,
    keep: bool,
}

/// Whom the app is signed for, and as what.
pub(crate) struct Signing<'a> {
    /// The device to register and build for, or `None` for every device the
    /// team has registered.
    pub(crate) device: Option<&'a str>,
    pub(crate) team: &'a str,
    pub(crate) bundle: &'a str,
}

/// Builds the library and the app around it for `system`, signed or not, and
/// returns the app.
pub(crate) fn build(
    root: &Path,
    system: &System,
    signing: Option<&Signing>,
) -> Result<PathBuf, Box<dyn Error>> {
    let source = root.join("tests").join("ios");
    let out = root.join("target").join(system.out);
    starter(root, system)?;
    println!("building the suite's app for {}", system.target);
    let built = Command::new("cargo")
        .args(["build", "--release", "--target", system.target])
        .env("CARGO_TARGET_DIR", out.join("cargo"))
        .env(system.oldest.0, system.oldest.1)
        .current_dir(&source)
        .status()?;
    if !built.success() {
        return Err("the suite's library did not build".into());
    }
    let library = out.join("cargo").join(system.target).join("release");
    let products = out.join("xcode");
    let app = products
        .join("Build")
        .join("Products")
        .join(system.products)
        .join("Suite.app");
    // Xcode links again only what it sees changed, which the library is not.
    if app.exists() {
        std::fs::remove_dir_all(&app)?;
    }
    let mut xcode = Command::new("xcodebuild");
    xcode
        .arg("-quiet")
        .arg("-project")
        .arg(source.join("Suite.xcodeproj"))
        .args(["-scheme", "Suite", "-configuration", "Release"])
        .arg("-derivedDataPath")
        .arg(&products);
    match signing {
        Some(s) => match s.device {
            Some(device) => xcode
                .args(["-destination", &format!("platform=iOS,id={device}")])
                .arg("-allowProvisioningDeviceRegistration"),
            None => xcode.args(["-destination", system.any]),
        }
        .arg("-allowProvisioningUpdates")
        .arg(format!("DEVELOPMENT_TEAM={}", s.team))
        .arg(format!("SUITE_BUNDLE_ID={}", s.bundle)),
        None => xcode
            .args(["-destination", system.any])
            .arg("CODE_SIGNING_ALLOWED=NO"),
    };
    let built = xcode
        .arg("ARCHS=arm64")
        .arg(format!("SUITE_LIBRARY={}", library.display()))
        .arg("build")
        .status()?;
    if !built.success() {
        return Err("Xcode did not build the suite's app".into());
    }
    if !app.join(system.extension).exists() {
        return Err(format!("{} holds no packet tunnel extension", app.display()).into());
    }
    Ok(app)
}

/// Checks that the Swift of `examples/app`, which developers copy, compiles for
/// `system`.
fn starter(root: &Path, system: &System) -> Result<(), Box<dyn Error>> {
    let folder = root.join("examples").join("app").join("apple");
    println!("checking the Swift of examples/app for {}", system.swift);
    for (file, header) in [("Provider.swift", true), ("TunnelApp.swift", false)] {
        let mut swift = Command::new("xcrun");
        swift
            .args(["--sdk", system.sdk, "swiftc", "-typecheck"])
            .args(["-parse-as-library", "-warnings-as-errors"])
            .args(["-target", system.swift]);
        if header {
            swift
                .arg("-import-objc-header")
                .arg(folder.join("Engine.h"));
        }
        if !swift.arg(folder.join(file)).status()?.success() {
            return Err(format!("{file} of examples/app does not compile").into());
        }
    }
    Ok(())
}

/// Returns `devicectl device` with `verb`, for the device `device`.
fn devicectl(verb: &[&str], device: &str) -> Command {
    let mut command = Command::new("xcrun");
    command
        .args(["devicectl", "device"])
        .args(verb)
        .args(["--device", device]);
    command
}

/// Installs the app, runs the suite of the scenarios `all` in it, printing
/// its records as they come, and uninstalls it.
fn on_device(
    device: &str,
    bundle: &str,
    app: &Path,
    all: &[String],
    mode: &Mode,
) -> Result<bool, Box<dyn Error>> {
    let installed = devicectl(&["install", "app"], device)
        .arg(app)
        .stdout(Stdio::null())
        .status()?;
    if !installed.success() {
        return Err("the app could not be installed".into());
    }
    println!("unlock the device, and allow the VPN on it when the app asks");
    let run = run_name();
    let mut launch = devicectl(&["process", "launch"], device);
    if !mode.network {
        launch.arg("--console");
    }
    launch
        .args(["--terminate-existing", bundle, &run])
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    if mode.network {
        launch.arg("network");
    }
    if mode.keep {
        launch.arg("keep");
    }
    let result = if mode.network {
        fetched(launch, device, bundle, &run, all)
    } else {
        follow(launch, &run, all, RUN)
    };
    if mode.keep {
        return Ok(result?.told());
    }
    let removed = devicectl(&["uninstall", "app"], device)
        .arg(bundle)
        .stdout(Stdio::null())
        .status();
    let verdict = result?;
    if !removed?.success() {
        eprintln!("the app could not be uninstalled");
        return Ok(false);
    }
    Ok(verdict.told())
}

/// Runs `launch`, then fetches the file of the app's output from the device
/// until the run `run` in it has ended, and returns its verdict: a change
/// of the device's networks ends a connection that follows the app.
fn fetched(
    mut launch: Command,
    device: &str,
    bundle: &str,
    run: &str,
    all: &[String],
) -> Result<Verdict, Box<dyn Error>> {
    if !launch.stdout(Stdio::null()).status()?.success() {
        return Err("the app could not be launched".into());
    }
    println!("the device's screen says what to do");
    let records = std::env::temp_dir().join(format!("nethertun-{run}.txt"));
    let end = Instant::now() + RUN;
    while Instant::now() < end {
        std::thread::sleep(Duration::from_secs(3));
        // It fails while the device has no connection, and is tried again.
        devicectl(&["copy", "from"], device)
            .args(["--domain-type", "appDataContainer"])
            .args(["--domain-identifier", bundle])
            .args(["--source", "Documents/records.txt", "--destination"])
            .arg(&records)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        let said = std::fs::read(&records).unwrap_or_default();
        let said = String::from_utf8_lossy(&said);
        if [" DONE ", " ABORT "]
            .iter()
            .any(|e| said.contains(&format!("{run}{e}")))
        {
            break;
        }
    }
    let mut print = Command::new("cat");
    print.arg(&records).stdout(Stdio::piped());
    let result = follow(print, run, all, RUN);
    let _ = std::fs::remove_file(&records);
    result
}

/// Runs `launch`, whose output is the app's, for at most `limit`, prints
/// what the run `run` says but for the line before each scenario, and
/// returns its verdict.
pub(crate) fn follow(
    mut launch: Command,
    run: &str,
    all: &[String],
    limit: Duration,
) -> Result<Verdict, Box<dyn Error>> {
    let end = Instant::now() + limit;
    let mut child = launch.spawn()?;
    let (send, lines) = mpsc::channel();
    if let Some(out) = child.stdout.take() {
        std::thread::spawn(move || {
            for line in BufReader::new(out.take(OUTPUT)).split(b'\n') {
                let Ok(line) = line else { break };
                if send
                    .send(String::from_utf8_lossy(&line).trim_end().to_string())
                    .is_err()
                {
                    break;
                }
            }
        });
    }
    let mut log = String::new();
    let late = loop {
        match lines.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok(line) => {
                if line.contains(&format!("{TAG}: ")) {
                    for said in messages(&line, run).filter(|s| !s.starts_with("RUN ")) {
                        println!("{said}");
                    }
                } else if !line.is_empty() {
                    println!("{line}");
                }
                log.push_str(&line);
                log.push('\n');
            }
            Err(RecvTimeoutError::Disconnected) => break false,
            Err(RecvTimeoutError::Timeout) => break true,
        }
    };
    if late {
        child.kill()?;
    }
    child.wait()?;
    Ok(match verdict(&log, run, all) {
        Verdict::Running if late => {
            Verdict::Failed(format!("the run did not end within {limit:?}"))
        }
        Verdict::Running => Verdict::Failed("the app ended before the run did".into()),
        found => found,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_never_an_option() {
        for name in ["00008110-000A088A1A80801C", "ABCDE12345", BUNDLE_ID] {
            assert!(plain(name), "{name}");
        }
        for name in ["", "-allow", "a b", "id=1,x", "a/b"] {
            assert!(!plain(name), "{name}");
        }
        assert!(plain(&"a".repeat(128)));
        assert!(!plain(&"a".repeat(129)));
    }

    #[cfg(unix)]
    fn said(script: &str, limit: Duration) -> Verdict {
        let mut shell = Command::new("sh");
        shell.args(["-c", script]).stdout(Stdio::piped());
        follow(shell, "r1", &["a".to_string()], limit).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn the_apps_output_gives_the_verdict() {
        let start =
            "echo Launched; echo 'nethertun-suite: r1 START 1'; echo 'nethertun-suite: r1 RUN a'";
        let long = Duration::from_secs(20);
        let passed = format!(
            "{start}; echo 'nethertun-suite: r1 PASS a'; echo 'nethertun-suite: r1 DONE passed 1 partial 0 skipped 0 failed 0'"
        );
        assert_eq!(
            said(&passed, long),
            Verdict::Passed {
                passed: 1,
                partial: 0,
                skipped: 0
            }
        );
        // The app that dies mid-run, and the one that never ends.
        assert!(matches!(said(start, long), Verdict::Failed(why) if why.contains("ended before")));
        let hung = format!("{start}; exec sleep 30");
        assert!(matches!(
            said(&hung, Duration::from_millis(500)),
            Verdict::Failed(why) if why.contains("did not end")
        ));
    }
}
