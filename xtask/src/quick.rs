//! The check for the time between two edits: the formatting, clippy and the
//! unit tests, in seconds. It prints one line for each step, and a step's
//! output only where it fails.
//!
//! It replaces no other check. The randomised tests run [`ROUNDS`] rounds
//! in place of their usual number, unless `NETHERTUN_FUZZ_ROUNDS` says
//! otherwise, and nothing is documented or built with the oldest Rust.

use std::error::Error;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

/// The rounds of each randomised test here.
const ROUNDS: &str = "1000";

/// The systems whose name stands for their target of clippy.
const SYSTEMS: [(&str, &str); 7] = [
    ("linux", "x86_64-unknown-linux-gnu"),
    ("macos", "aarch64-apple-darwin"),
    ("windows", "x86_64-pc-windows-gnu"),
    ("android", "aarch64-linux-android"),
    ("ios", "aarch64-apple-ios"),
    ("tvos", "aarch64-apple-tvos"),
    ("visionos", "aarch64-apple-visionos"),
];

/// What an argument of `quick` asks for.
#[derive(Debug, PartialEq, Eq)]
struct Scope<'a> {
    /// The other system to lint for, besides this one.
    target: Option<&'static str>,
    /// The part of a unit test's name that chooses it.
    filter: Option<&'a str>,
}

/// Returns what `area` asks for on `host`, a system as `std::env::consts::OS`
/// names it: every unit test with no area or a system's name, and otherwise
/// the tests with `area` in their names.
fn scope<'a>(area: Option<&'a str>, host: &str) -> Scope<'a> {
    let Some(area) = area else {
        return Scope {
            target: None,
            filter: None,
        };
    };
    match SYSTEMS.iter().find(|(name, _)| *name == area) {
        Some((name, target)) => Scope {
            target: (*name != host).then_some(*target),
            filter: None,
        },
        None => Scope {
            target: None,
            filter: Some(area),
        },
    }
}

/// Runs the check for `area`: a module such as `resolver`, a part of a
/// test's name, or a system, whose code is then linted too.
pub(crate) fn run(root: &Path, area: Option<&str>) -> Result<bool, Box<dyn Error>> {
    if let Some(a) = area {
        crate::test_name(a)?;
    }
    let scope = scope(area, std::env::consts::OS);
    let deny = ["--", "--deny", "warnings"];
    step(root, &["fmt", "--all", "--check"])?;
    let lint = ["clippy", "-q", "--workspace", "--all-targets", "--locked"];
    step(root, &[&lint[..], &deny].concat())?;
    if let Some(target) = scope.target {
        let lint = ["clippy", "-q", "--lib", "--tests", "--locked", "--target"];
        step(root, &[&lint[..], &[target], &deny].concat())?;
    }
    let mut test = vec!["test", "--locked", "--lib"];
    if let Some(filter) = scope.filter {
        test.extend(["--", filter]);
    }
    let out = step(root, &test)?;
    let result = out.lines().find(|l| l.starts_with("test result:"));
    println!("{}", result.unwrap_or("no result"));
    if scope.filter.is_some() && result.is_none_or(|r| r.contains(" 0 passed")) {
        return Err(format!(
            "no unit test that runs here has `{}` in its name",
            area.unwrap_or_default()
        )
        .into());
    }
    Ok(true)
}

/// Runs `cargo` with `args`, says how long it took, and returns its
/// output. Fails with that output where the command does.
fn step(root: &Path, args: &[&str]) -> Result<String, Box<dyn Error>> {
    let began = Instant::now();
    let mut command = Command::new("cargo");
    if std::env::var_os("NETHERTUN_FUZZ_ROUNDS").is_none() {
        command.env("NETHERTUN_FUZZ_ROUNDS", ROUNDS);
    }
    let ran = command.args(args).current_dir(root).output()?;
    let out = String::from_utf8_lossy(&ran.stdout).into_owned();
    let line = args.join(" ");
    if !ran.status.success() {
        let err = String::from_utf8_lossy(&ran.stderr);
        return Err(format!("cargo {line} failed:\n{out}{err}").into());
    }
    println!("{:>5.1} s  cargo {line}", began.elapsed().as_secs_f32());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_area_is_a_system_or_a_part_of_a_name() {
        let of = |area, host| {
            let s = scope(area, host);
            (s.target, s.filter)
        };
        assert_eq!(of(None, "macos"), (None, None));
        assert_eq!(of(Some("resolver"), "macos"), (None, Some("resolver")));
        assert_eq!(of(Some("macos"), "macos"), (None, None));
        assert_eq!(
            of(Some("windows"), "macos"),
            (Some("x86_64-pc-windows-gnu"), None)
        );
    }

    #[test]
    fn ci_checks_every_systems_target_too() {
        for (_, target) in SYSTEMS {
            assert!(
                crate::TARGETS.contains(&target) || crate::NEWER.contains(&target),
                "{target}"
            );
        }
    }
}
