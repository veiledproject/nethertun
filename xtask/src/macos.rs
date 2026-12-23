//! `cargo xtask macos`: the suite inside a signed Network Extension on a Mac,
//! by the same app of `tests/ios` that runs it on an iPhone.
//!
//! macOS runs a packet tunnel extension only where a development team signed
//! it for the Mac: `NETHERTUN_IOS_TEAM` names the team, which registered the
//! Mac, and `NETHERTUN_IOS_BUNDLE_ID` the app, as `ios.rs` says of both. The
//! user of the Mac allows the VPN when the app first asks.
//!
//! The run changes the network of the Mac it runs on, so it needs
//! `NETHERTUN_MACOS_LAUNCH`, the program that launches the app: the script
//! `xtask/macos/launch.sh` does it on this Mac, and another can take the app
//! to a virtual machine. The program is given the app's path, the run's name
//! and, with `--keep`, `keep`, and prints what the app says until it ends.
//!
//! `cargo xtask macos --build` builds the app unsigned, and runs nothing.

use std::error::Error;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::ios::{self, MAC};
use crate::records::{inventory, run_name};

/// Runs the command: the build alone with `--build`, and otherwise the suite
/// in the app that `NETHERTUN_MACOS_LAUNCH` launches.
pub(crate) fn run(root: &Path, options: &[String]) -> Result<bool, Box<dyn Error>> {
    let has = |name: &str| options.iter().any(|o| o == name);
    if let Some(other) = options
        .iter()
        .find(|o| !["--build", "--keep"].contains(&o.as_str()))
    {
        return Err(format!("no option {other}: there are --build and --keep").into());
    }
    if has("--build") {
        let app = ios::build(root, &MAC, None)?;
        println!("built {}", app.display());
        return Ok(true);
    }
    let launcher = std::env::var_os("NETHERTUN_MACOS_LAUNCH").ok_or(
        "NETHERTUN_MACOS_LAUNCH names no program to launch the app: the run changes the network of the Mac it runs on, which xtask/macos/launch.sh does on this one; or build alone with `cargo xtask macos --build`",
    )?;
    let (team, bundle) = ios::signer()?;
    let all = inventory(root)?;
    let signing = ios::Signing {
        device: None,
        team: &team,
        bundle: &bundle,
    };
    let app = ios::build(root, &MAC, Some(&signing))?;
    println!("allow the VPN on the Mac when the app asks");
    let run = run_name();
    let mut launch = Command::new(launcher);
    launch
        .arg(&app)
        .arg(&run)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    if has("--keep") {
        launch.arg("keep");
    }
    Ok(ios::follow(launch, &run, &all, ios::RUN)?.told())
}
