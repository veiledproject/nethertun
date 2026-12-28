//! The repository's checks, run as `cargo xtask <command>`:
//!
//! - `quick` checks the formatting, runs clippy and the unit tests, in
//!   seconds, for use between two edits; `quick <area>` runs only the unit
//!   tests with that in their names, or lints for the system it names;
//! - `ci` checks the formatting, runs clippy with every warning denied,
//!   for this system and for every target of [`TARGETS`] and [`NEWER`], and for the
//!   libraries of the apps of `tests/android` and `tests/ios`, runs the tests,
//!   builds the documentation of each with its warnings denied, and builds
//!   the crate with the oldest supported Rust for each, and checks that the
//!   README's table of features is the one `table` writes; it fails where a
//!   target is not installed, and `ci --host` checks this system alone;
//! - `targets` installs the oldest supported Rust and the targets `ci`
//!   checks, for it and for the current Rust;
//! - `mingw` builds and links the crate's tests for Windows with
//!   MinGW-w64 in a container, so that every function the crate takes
//!   from the system's libraries is found;
//! - `linux` runs clippy and every test, those against real interfaces
//!   included, and the examples, on Linux in a container that may make
//!   interfaces and has no network; then the resolver, network namespace
//!   and service tests and the test of the README's table again in a
//!   container whose first process is systemd, with systemd-resolved;
//!   `linux <test>` runs only the tests with that in their names, in the
//!   first container;
//! - `android` runs the unit tests and the suite on the Android device or
//!   emulator `adb` reaches, then the suite again inside the VPN app of
//!   `tests/android`, with the tunnel the system makes for it, and there
//!   the checks of a change of network, of sleep and of a tunnel taken away;
//! - `ios` runs the suite on an iPhone or iPad inside the VPN app of
//!   `tests/ios`; `ios --build` builds that app unsigned, and
//!   `ios --network` runs the checks of a change of network and of sleep;
//! - `macos` runs the suite inside a signed Network Extension on a Mac, by
//!   the same app; `macos --build` builds it unsigned;
//! - `table` writes the README's table of features by platform, from the
//!   rows and notes in `table.rs`;
//! - `rehearse` packages the crate as crates.io would take it, then runs
//!   the package's unit tests and builds its documentation outside the repository and builds a program
//!   that depends on it;
//! - `gate <tag>` refuses a release unless the tag is `v` and the version,
//!   the changelog's entry is dated, and the crate may be published;
//! - `notes` prints the changelog's entry for the version, the release's
//!   notes.

mod android;
mod ios;
mod macos;
mod quick;
mod records;
mod release;
#[cfg(test)]
mod skill;
mod table;

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// The image of the Linux checks, built from `xtask/linux`.
const LINUX_IMAGE: &str = "nethertun-linux";

/// How cargo builds in every container: in its volume, with no network, and
/// without the debug data and incremental state that take most of a volume's
/// room. A panic still names its line.
const BUILD: [&str; 8] = [
    "-e",
    "CARGO_TARGET_DIR=/target",
    "-e",
    "CARGO_NET_OFFLINE=true",
    "-e",
    "CARGO_INCREMENTAL=0",
    "-e",
    "CARGO_PROFILE_DEV_DEBUG=0",
];

/// The image of the resolver test, built from `xtask/systemd`.
const SYSTEMD_IMAGE: &str = "nethertun-systemd";

/// How long systemd may take to start in the container.
const SYSTEMD_START: std::time::Duration = std::time::Duration::from_secs(60);

/// The image of the Windows build, built from `xtask/mingw`.
const MINGW_IMAGE: &str = "nethertun-mingw";

/// The targets `ci` checks besides this system's: one for each system the
/// crate builds for, each of which must be installed for the current and
/// the oldest supported Rust.
const TARGETS: &[&str] = &[
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-gnu",
    "aarch64-linux-android",
    "aarch64-apple-ios",
    // A system the crate does not serve, where every type and function
    // still builds and fails with `Unsupported`.
    "x86_64-unknown-freebsd",
];

/// The targets `ci` checks with the current Rust alone, since the oldest
/// supported one has no standard library for them.
const NEWER: &[&str] = &["aarch64-apple-tvos", "aarch64-apple-visionos"];

/// The library of each test app, a phone's or a Mac's, a crate of its own in `tests/`
/// outside the workspace, and the target `ci` lints it for, one of
/// [`TARGETS`].
const APPS: [(&str, &str); 3] = [
    ("android", "aarch64-linux-android"),
    ("ios", "aarch64-apple-ios"),
    ("ios", "aarch64-apple-darwin"),
];

fn main() -> ExitCode {
    let command = std::env::args().nth(1);
    let result = match command.as_deref() {
        Some("quick") => quick::run(&root(), std::env::args().nth(2).as_deref()),
        Some("ci") => ci(
            &root(),
            std::env::args().nth(2).as_deref() == Some("--host"),
        ),
        Some("targets") => targets(&root()),
        Some("linux") => match std::env::args().nth(2) {
            Some(test) => linux_only(&root(), &test),
            None => linux(&root()),
        },
        Some("mingw") => mingw(&root()),
        Some("android") => android::run(&root()),
        Some("ios") => ios::run(&root(), &std::env::args().skip(2).collect::<Vec<_>>()),
        Some("macos") => macos::run(&root(), &std::env::args().skip(2).collect::<Vec<_>>()),
        Some("table") => table::write(&root().join("README.md")),
        Some("rehearse") => release::rehearse(&root()),
        Some("gate") => release::gate(&root(), std::env::args().nth(2).as_deref()),
        Some("notes") => release::notes(&root()),
        _ => {
            eprintln!(
                "usage: cargo xtask <command>\n\n\
                 commands:\n  \
                 quick   Check the formatting, lints and unit tests, or those of one area, in seconds\n  \
                 ci      Check the formatting, lints, tests, documentation and oldest Rust\n  \
                 targets Install the oldest Rust and the targets that ci checks\n  \
                 linux   Lint and test on Linux, real interfaces included, in a container, or one test by its name\n  \
                 mingw   Build and link the tests for Windows in a container\n  \
                 android Test on an Android device or emulator, in a VPN app too\n  \
                 ios     Test on an iPhone, in a VPN app; --build builds the app alone\n  \
                 macos   Test in a signed Network Extension on a Mac; --build builds the app alone
  \
                 table   Write the README's table of features by platform\n  \
                 rehearse  Package the crate, then test and build against the package\n  \
                 gate <tag>  Refuse a release that is not ready\n  \
                 notes   Print the changelog's entry for the version"
            );
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Returns the Docker volume that holds the Linux checks' build:
/// `NETHERTUN_LINUX_VOLUME`, so that two checkouts can run at once, or
/// `nethertun-linux-target`.
fn volume() -> String {
    std::env::var("NETHERTUN_LINUX_VOLUME")
        .unwrap_or_else(|_| String::from("nethertun-linux-target"))
}

/// Returns the repository's root, the folder above this crate's.
fn root() -> PathBuf {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    here.parent().map_or(here.clone(), Path::to_path_buf)
}

/// Runs `cargo` with `args` in `root`, and returns whether it succeeded.
fn cargo(root: &Path, args: &[&str]) -> Result<bool, Box<dyn Error>> {
    println!("cargo {}", args.join(" "));
    Ok(Command::new("cargo")
        .args(args)
        .current_dir(root)
        .status()?
        .success())
}

/// Returns the targets installed for `toolchain`, or the one in use.
fn installed(root: &Path, toolchain: Option<&str>) -> Vec<String> {
    let mut args = vec!["target", "list", "--installed"];
    if let Some(t) = toolchain {
        args.extend(["--toolchain", t]);
    }
    Command::new("rustup")
        .args(args)
        .current_dir(root)
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Returns the `rust-version` of the crate's manifest.
fn oldest(root: &Path) -> Result<String, Box<dyn Error>> {
    let manifest = std::fs::read_to_string(root.join("Cargo.toml"))?;
    manifest
        .lines()
        .find_map(|l| l.strip_prefix("rust-version = \""))
        .and_then(|l| l.strip_suffix('"'))
        .map(str::to_string)
        .ok_or_else(|| "Cargo.toml names no rust-version".into())
}

/// Returns the targets of [`TARGETS`], and for the current toolchain, which is
/// `None`, of [`NEWER`], that `toolchain` does not have, and says how to add them.
fn missing(root: &Path, toolchain: Option<&str>) -> Vec<&'static str> {
    let here = installed(root, toolchain);
    let newer = if toolchain.is_none() { NEWER } else { &[] };
    let missing: Vec<&str> = TARGETS
        .iter()
        .chain(newer)
        .copied()
        .filter(|t| !here.iter().any(|i| i == t))
        .collect();
    if !missing.is_empty() {
        let plus = toolchain
            .map(|t| format!(" --toolchain {t}"))
            .unwrap_or_default();
        eprintln!(
            "not installed: {}; add them with `cargo xtask targets` or `rustup target add{plus} {}`, or check this system alone with `cargo xtask ci --host`",
            missing.join(", "),
            missing.join(" ")
        );
    }
    missing
}

/// Installs the oldest supported Rust, every target of [`TARGETS`] for it and
/// for the current one, and those of [`NEWER`] for the current one.
fn targets(root: &Path) -> Result<bool, Box<dyn Error>> {
    let oldest = oldest(root)?;
    let rustup = |args: &[&str], targets: &[&str]| -> Result<bool, Box<dyn Error>> {
        println!("rustup {}", args.join(" "));
        Ok(Command::new("rustup")
            .args(args)
            .args(targets)
            .current_dir(root)
            .status()?
            .success())
    };
    println!("rustup toolchain install {oldest} --profile minimal");
    let installed = Command::new("rustup")
        .args(["toolchain", "install", &oldest, "--profile", "minimal"])
        .args(["--no-self-update"])
        .current_dir(root)
        .status()?
        .success();
    Ok(installed
        && rustup(&["target", "add"], &[TARGETS, NEWER].concat())?
        && rustup(&["target", "add", "--toolchain", &oldest], TARGETS)?)
}

fn ci(root: &Path, host: bool) -> Result<bool, Box<dyn Error>> {
    let deny = ["--", "--deny", "warnings"];
    let oldest = oldest(root)?;
    if !host && !(missing(root, None).is_empty() & missing(root, Some(&oldest)).is_empty()) {
        return Ok(false);
    }
    let apps = APPS.map(|(name, target)| {
        let manifest = root.join("tests").join(name).join("Cargo.toml");
        (manifest.to_string_lossy().into_owned(), target)
    });
    let mut ok = cargo(root, &["fmt", "--all", "--check"])?;
    for (manifest, _) in &apps {
        ok &= cargo(root, &["fmt", "--manifest-path", manifest, "--check"])?;
    }
    let mut clippy = vec!["clippy", "--workspace", "--all-targets", "--locked"];
    clippy.extend(deny);
    ok &= cargo(root, &clippy)?;
    let here = if host {
        Vec::new()
    } else {
        installed(root, None)
    };
    for target in TARGETS.iter().chain(NEWER) {
        if here.iter().any(|t| t == target) {
            let mut args = vec![
                "clippy",
                "--lib",
                "--tests",
                "--examples",
                "--locked",
                "--target",
                target,
            ];
            args.extend(deny);
            ok &= cargo(root, &args)?;
        }
    }
    // The apps' libraries, with the crate's lints; they have no lock file.
    for (manifest, target) in &apps {
        if here.iter().any(|t| t == target) {
            let mut args = vec!["clippy", "--manifest-path", manifest, "--target", target];
            args.extend(deny);
            ok &= cargo(root, &args)?;
        }
    }
    ok &= cargo(root, &["test", "--workspace", "--locked"])?;
    ok &= table::check(&root.join("README.md"))?;
    // The documentation of each system, as docs.rs builds it.
    let mut docs: Vec<Option<&str>> = vec![None];
    docs.extend(
        TARGETS
            .iter()
            .chain(NEWER)
            .filter(|t| here.iter().any(|i| i == *t))
            .map(|t| Some(*t)),
    );
    for target in docs {
        let mut args = vec!["doc", "--no-deps", "--locked", "-p", "nethertun"];
        if let Some(t) = target {
            args.extend(["--target", t]);
        }
        println!("RUSTDOCFLAGS=--deny warnings cargo {}", args.join(" "));
        ok &= Command::new("cargo")
            .args(&args)
            .env("RUSTDOCFLAGS", "--deny warnings")
            .current_dir(root)
            .status()?
            .success();
    }
    // The oldest supported Rust, for this system and each other one.
    let toolchain = format!("+{oldest}");
    ok &= cargo(root, &[&toolchain, "check", "--lib", "--locked"])?;
    if !host {
        for target in TARGETS {
            ok &= cargo(
                root,
                &[&toolchain, "check", "--lib", "--locked", "--target", target],
            )?;
        }
    }
    Ok(ok)
}

/// Fails unless `name` can be a part of a test's name: letters, digits, `_`
/// and `:`.
fn test_name(name: &str) -> Result<(), Box<dyn Error>> {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | ':');
    if name.is_empty() || !name.chars().all(plain) {
        return Err(format!("`{name}` is no part of a test's name").into());
    }
    Ok(())
}

/// Runs clippy and every test, the ignored ones against real interfaces
/// included, in the container of [`in_linux`], then the tests that need one
/// of the other two containers.
fn linux(root: &Path) -> Result<bool, Box<dyn Error>> {
    let script = "cargo clippy --lib --tests --examples --locked -- --deny warnings \
        && cargo test --lib --tests --locked -- --include-ignored --test-threads=1 \
        && sh xtask/linux/examples.sh";
    Ok(in_linux(root, &["sh", "-c", script])? && ordinary(root)? && resolved(root)?)
}

/// Runs the tests with `test` in their names in the container of
/// [`in_linux`], and fails where there is none. What needs one of the other
/// containers skips itself, as it does in the whole run.
fn linux_only(root: &Path, test: &str) -> Result<bool, Box<dyn Error>> {
    test_name(test)?;
    let script = "cargo test -q --lib --tests --locked -- --list --include-ignored \"$1\" \
        | grep -q ': test$' || { echo \"no test has $1 in its name\" >&2; exit 1; }
        cargo test -q --lib --tests --locked -- --include-ignored --test-threads=1 \"$1\"";
    in_linux(root, &["sh", "-c", script, "sh", test])
}

/// Runs `command` in a Linux container of the image in `xtask/linux`: with
/// the right to make interfaces (`NET_ADMIN` and `/dev/net/tun`), no
/// network, the checkout mounted read-only, and the build in a Docker
/// volume of its own. `NETHERTUN_CONTAINER` tells the tests that change the
/// machine that they run where they may. They run one at a time, since
/// several change the default routes that others read.
fn in_linux(root: &Path, command: &[&str]) -> Result<bool, Box<dyn Error>> {
    let built = Command::new("docker")
        .args(["build", "-q", "-t", LINUX_IMAGE])
        .arg(root.join("xtask").join("linux"))
        .status()?;
    if !built.success() {
        return Ok(false);
    }
    let status = Command::new("docker")
        .args(["run", "--rm", "--init", "--network", "none"])
        .args(["--cap-add", "NET_ADMIN", "--device", "/dev/net/tun"])
        // The interfaces' kernel settings, in `/proc/sys`, writable within
        // the container's own network namespace.
        .args(["--security-opt", "systempaths=unconfined"])
        // Where the machine has AppArmor, as Ubuntu does, Docker's profile
        // refuses those writes too. Elsewhere this changes nothing.
        .args(["--security-opt", "apparmor=unconfined"])
        // A container starts with IPv6 off; the tests need it.
        .args(["--sysctl", "net.ipv6.conf.all.disable_ipv6=0"])
        .args(["--sysctl", "net.ipv6.conf.default.disable_ipv6=0"])
        .args(["-v", &format!("{}:/src:ro", root.display())])
        .args(["-v", &format!("{}:/target", volume())])
        .args(BUILD)
        .args(["-e", "NETHERTUN_CONTAINER=1"])
        .args(["-w", "/src", LINUX_IMAGE])
        .args(command)
        .status()?;
    Ok(status.success())
}

/// Runs the tests of an ordinary container, whose `/proc/sys` is
/// read-only, as Docker makes one that may make interfaces.
fn ordinary(root: &Path) -> Result<bool, Box<dyn Error>> {
    let status = Command::new("docker")
        .args(["run", "--rm", "--init", "--network", "none"])
        .args(["--cap-add", "NET_ADMIN", "--device", "/dev/net/tun"])
        .args(["-v", &format!("{}:/src:ro", root.display())])
        .args(["-v", &format!("{}:/target", volume())])
        .args(BUILD)
        .args(["-e", "NETHERTUN_READ_ONLY_SETTINGS=1"])
        .args(["-w", "/src", LINUX_IMAGE])
        .args(["cargo", "test", "--locked", "--test", "linux", "--"])
        .args([
            "an_ordinary_container",
            "--include-ignored",
            "--test-threads=1",
        ])
        .status()?;
    Ok(status.success())
}

/// Runs the resolver tests, those that make network namespaces, and the
/// test of the README's table, which finds domain resolvers supported here
/// alone, in a container of the
/// image in `xtask/systemd` whose first process is systemd, with
/// systemd-resolved: started in the background with the checkout and the
/// Linux checks' build volume, the tests run in it with `docker exec`, and
/// the container removed whatever the result. systemd in a container needs it privileged, with a cgroup
/// namespace of its own; it has no network.
fn resolved(root: &Path) -> Result<bool, Box<dyn Error>> {
    let built = Command::new("docker")
        .args(["build", "-q", "-t", SYSTEMD_IMAGE])
        .arg(root.join("xtask").join("systemd"))
        .status()?;
    if !built.success() {
        return Ok(false);
    }
    let name = format!("nethertun-systemd-{}", std::process::id());
    let started = Command::new("docker")
        .args(["run", "-d", "--rm", "--name", &name])
        .args(["--privileged", "--cgroupns=private", "--network", "none"])
        .args(["--tmpfs", "/run", "--tmpfs", "/run/lock"])
        .args(["-v", &format!("{}:/src:ro", root.display())])
        .args(["-v", &format!("{}:/target", volume())])
        .args(BUILD)
        .arg(SYSTEMD_IMAGE)
        .stdout(std::process::Stdio::null())
        .status()?;
    if !started.success() {
        return Ok(false);
    }
    let ran = (|| -> Result<bool, Box<dyn Error>> {
        // Once it has started, systemd says "running", or "degraded" where
        // a unit failed; the test fails itself where it needs one.
        let until = std::time::Instant::now() + SYSTEMD_START;
        loop {
            let booted = Command::new("docker")
                .args(["exec", &name, "timeout"])
                .arg(SYSTEMD_START.as_secs().to_string())
                .args(["systemctl", "is-system-running", "--wait"])
                .output()?;
            let state = String::from_utf8_lossy(&booted.stdout);
            if matches!(state.trim(), "running" | "degraded") {
                break;
            }
            if std::time::Instant::now() >= until {
                eprintln!("systemd did not start in the container: {}", state.trim());
                return Ok(false);
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let status = Command::new("docker")
            .args(["exec", "-w", "/src", "-e", "NETHERTUN_CONTAINER=1"])
            .args(["-e", "NETHERTUN_RESOLVED=1", &name])
            .args([
                "cargo", "test", "--locked", "--test", "suite", "--test", "linux",
            ])
            .args([
                "--",
                "resolvers",
                "another_network_namespace",
                "a_service_that",
                "local_names",
                "a_stopped_systemd",
                "a_mac_written_over",
                "the_readme_table_tells_what_is_supported",
            ])
            .args(["--include-ignored", "--test-threads=1"])
            .status()?;
        Ok(status.success())
    })();
    let removed = Command::new("docker")
        .args(["rm", "-f", &name])
        .stdout(std::process::Stdio::null())
        .status();
    let ran = ran?;
    if !removed?.success() {
        return Err(format!("the container {name} could not be removed").into());
    }
    Ok(ran)
}

/// Builds and links the crate's tests for Windows, with MinGW-w64, in a
/// container of the image in `xtask/mingw`, with no network, the checkout
/// mounted read-only and the build in a Docker volume of its own. The
/// tests cannot run there: Wintun needs Windows itself.
fn mingw(root: &Path) -> Result<bool, Box<dyn Error>> {
    let built = Command::new("docker")
        .args(["build", "-q", "-t", MINGW_IMAGE])
        .arg(root.join("xtask").join("mingw"))
        .status()?;
    if !built.success() {
        return Ok(false);
    }
    let script = "cargo test --lib --tests --locked --target x86_64-pc-windows-gnu --no-run";
    let status = Command::new("docker")
        .args(["run", "--rm", "--init", "--network", "none"])
        .args(["-v", &format!("{}:/src:ro", root.display())])
        .args(["-v", "nethertun-mingw-target:/target"])
        .args(BUILD)
        .args(["-w", "/src", MINGW_IMAGE, "sh", "-c", script])
        .status()?;
    Ok(status.success())
}
