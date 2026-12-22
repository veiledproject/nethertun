//! The release's checks: a rehearsal of what crates.io would take, a gate
//! that refuses a release that is not ready, and its notes.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Returns the crate's version, from its manifest.
fn version(root: &Path) -> Result<String, Box<dyn Error>> {
    let manifest = std::fs::read_to_string(root.join("Cargo.toml"))?;
    manifest
        .lines()
        .find_map(|l| l.strip_prefix("version = \""))
        .and_then(|l| l.strip_suffix('"'))
        .map(str::to_string)
        .ok_or_else(|| "Cargo.toml names no version".into())
}

/// Returns the changelog's entry for `version`: its heading and the lines
/// up to the next entry's.
fn entry(root: &Path, version: &str) -> Result<(String, String), Box<dyn Error>> {
    let changelog = std::fs::read_to_string(root.join("CHANGELOG.md"))?;
    let heading = format!("## [{version}]");
    let mut lines = changelog.lines().skip_while(|l| !l.starts_with(&heading));
    let first = lines
        .next()
        .ok_or_else(|| format!("CHANGELOG.md has no entry for {version}"))?
        .to_string();
    let body: Vec<&str> = lines.take_while(|l| !l.starts_with("## [")).collect();
    Ok((first, body.join("\n").trim().to_string()))
}

/// The package here uses Cargo's default or an explicit `true`. Refuse
/// any other publishing instruction, including an empty registry list
/// and a setting inherited from the workspace.
fn publishable(manifest: &str) -> bool {
    // Keep the manifest's simple [package] form. In particular,
    // unrelated metadata may use the same key.
    let mut package = false;
    let mut found = false;
    for line in manifest.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.starts_with('[') {
            let table = line.replace([' ', '\t', '"', '\''], "");
            if table == "[package.publish]" || table.contains('\\') {
                return false;
            }
            package = table == "[package]";
            found |= package;
        } else if package && let Some((key, value)) = line.split_once('=') {
            let key = key.replace([' ', '\t', '"', '\''], "");
            if key.contains('\\')
                || key.starts_with("publish.")
                || (key == "publish" && value.trim() != "true")
            {
                return false;
            }
        }
    }
    found
}

/// Accepts a calendar date written as YYYY-MM-DD.
fn dated(date: &str) -> bool {
    if date.len() != 10
        || !date.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
    {
        return false;
    }
    let year = date[..4].parse::<u32>().unwrap_or_default();
    let m = &date[5..7];
    let d = &date[8..];
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let last = match m {
        "02" if leap => 29,
        "02" => 28,
        "04" | "06" | "09" | "11" => 30,
        "01" | "03" | "05" | "07" | "08" | "10" | "12" => 31,
        _ => return false,
    };
    year != 0 && (1..=last).contains(&d.parse::<u32>().unwrap_or_default())
}

/// Refuses a release of tag `tag` unless the tag is `v` and the version,
/// the changelog's entry for it is dated, and the crate may be published.
pub(crate) fn gate(root: &Path, tag: Option<&str>) -> Result<bool, Box<dyn Error>> {
    let version = version(root)?;
    let mut ok = true;
    let want = format!("v{version}");
    if tag != Some(want.as_str()) {
        eprintln!("gate: the tag is {tag:?}, not {want}");
        ok = false;
    }
    let (heading, _) = entry(root, &version)?;
    if !heading
        .strip_prefix(&format!("## [{version}] - "))
        .is_some_and(dated)
    {
        eprintln!("gate: the changelog's entry is not dated: {heading}");
        ok = false;
    }
    let manifest = std::fs::read_to_string(root.join("Cargo.toml"))?;
    if !publishable(&manifest) {
        eprintln!("gate: omit publish in Cargo.toml or set it to true");
        ok = false;
    }
    if ok {
        println!("gate: {want} may be released");
    }
    Ok(ok)
}

/// Prints the changelog's entry for the crate's version, the release's
/// notes.
pub(crate) fn notes(root: &Path) -> Result<bool, Box<dyn Error>> {
    let (_, body) = entry(root, &version(root)?)?;
    println!("{body}");
    Ok(true)
}

/// Packages the crate as crates.io would take it, unpacks it outside the
/// repository, where Cargo takes it for a crate of its own, tests and
/// documents it there with the repository's lock file, and builds a small
/// program that depends on it.
pub(crate) fn rehearse(root: &Path) -> Result<bool, Box<dyn Error>> {
    let version = version(root)?;
    let work = std::env::temp_dir().join(format!("nethertun-rehearsal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let result = rehearse_in(root, &work, &version);
    let _ = std::fs::remove_dir_all(&work);
    result
}

fn rehearse_in(root: &Path, work: &Path, version: &str) -> Result<bool, Box<dyn Error>> {
    let target = work.join("target");
    let run = |dir: &Path, args: &[&str], docs: bool| -> Result<bool, Box<dyn Error>> {
        println!("cargo {} (in {})", args.join(" "), dir.display());
        let mut c = Command::new("cargo");
        c.args(args)
            .current_dir(dir)
            .env("CARGO_TARGET_DIR", &target);
        if docs {
            c.env("RUSTDOCFLAGS", "--deny warnings");
        }
        Ok(c.status()?.success())
    };
    if !run(root, &["package", "--locked", "-p", "nethertun"], false)? {
        return Ok(false);
    }
    let packed: PathBuf = target
        .join("package")
        .join(format!("nethertun-{version}.crate"));
    let unpacked = work.join("unpacked");
    std::fs::create_dir_all(&unpacked)?;
    println!("tar xzf {}", packed.display());
    if !Command::new("tar")
        .arg("xzf")
        .arg(&packed)
        .current_dir(&unpacked)
        .status()?
        .success()
    {
        return Ok(false);
    }
    let krate = unpacked.join(format!("nethertun-{version}"));
    std::fs::copy(root.join("Cargo.lock"), krate.join("Cargo.lock"))?;
    let mut ok = run(&krate, &["test", "--lib", "--locked"], false)?;
    ok &= run(&krate, &["doc", "--no-deps", "--locked"], true)?;
    // A program of its own, as a user's would be.
    let program = work.join("program");
    std::fs::create_dir_all(program.join("src"))?;
    std::fs::write(
        program.join("Cargo.toml"),
        format!(
            "[package]\nname = \"rehearsal\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\n\
             [dependencies]\nnethertun = {{ path = {:?} }}\n\n[workspace]\n",
            krate.display().to_string()
        ),
    )?;
    std::fs::write(
        program.join("src").join("main.rs"),
        "fn main() {\n    for c in nethertun::Capability::ALL {\n        \
         println!(\"{c:?}: {}\", nethertun::supported(*c));\n    }\n}\n",
    )?;
    ok &= run(&program, &["build"], false)?;
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gate_requires_permission_to_publish() {
        assert!(publishable("[package]\n# publish = false"));
        assert!(publishable("[package]\npublish = true # ready"));
        assert!(publishable(
            "[package]\n[package.metadata.docs]\npublish = false"
        ));
        for setting in [
            "publish=false",
            "publish = false # pending",
            "publish = []",
            "'publish' = false",
            "publish.workspace = true",
            "[package.publish]\nworkspace = true\n[workspace]\npackage = { publish = false }",
        ] {
            assert!(!publishable(&format!("[package]\n{setting}")), "{setting}");
        }
    }

    #[test]
    fn the_gate_requires_a_calendar_date() {
        assert!(dated("2000-02-29"));
        assert!(dated("2026-12-21"));
        for date in [
            "1900-02-29",
            "2026-02-31",
            "2026-04-31",
            "2026-00-01",
            "2026-01-00",
            "2026-1-01",
            "unreleased",
        ] {
            assert!(!dated(date), "{date}");
        }
    }
}
