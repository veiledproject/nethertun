//! What the phones' test apps and `tests/tunnel.rs` share: running every
//! scenario with the tunnel the system gave the app, and the records that
//! say how each went. The library of each app includes this file by its path.
//!
//! Every line it logs starts with the run's name, which the runner gives
//! the app, so that the runner reads this run's results alone, and holds
//! one record:
//!
//! - `<run> START <n>`: the suite has `n` scenarios;
//! - `<run> RUN <name>` before each scenario;
//! - `<run> PASS <name>`, `<run> PARTIAL <name>: <why>`,
//!   `<run> SKIP <name>: <why>` or `<run> FAIL <name>: <what>`, once for
//!   each scenario: a scenario that passed in part names each part it left
//!   untested, and one that tested nothing of what it names is skipped;
//! - `<run> DO <n> <step>` within a check of `tests/suite/network.rs` on
//!   Android: the step the runner takes on the device over `adb`;
//! - `<run> DONE passed <p> partial <q> skipped <s> failed <f>` at the end;
//! - `<run> ABORT <why>` where the suite could not run at all.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[path = "scenarios.rs"]
pub(crate) mod scenarios;

pub(crate) use scenarios::engine;

/// The longest run name the runner gives.
const RUN_NAME: usize = 64;
/// The most bytes of a reason or a failure one record holds.
const REASON: usize = 1000;

/// Writes one line of the app's log; the first argument says whether it
/// tells of a failure.
pub(crate) type Log = fn(bool, &str);

/// Writes `text` as one line, after the run's name `run`: a record that
/// spans lines, such as a panic's message, is joined into one.
fn record(log: Log, failure: bool, run: &str, text: &str) {
    let one: Vec<&str> = text.lines().map(str::trim).collect();
    log(
        failure,
        &format!("{run} {}", one.join(" ")).replace('\0', " "),
    );
}

/// Returns `text` within [`REASON`] bytes, cut at a character's start.
fn bounded(text: &str) -> &str {
    let mut end = text.len().min(REASON);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Returns whether `run` is a name the runner gives.
fn named(run: &str) -> bool {
    !run.is_empty()
        && run.len() <= RUN_NAME
        && run.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Whether a suite has started in this process: it runs once, since the
/// crate is set up once, with the first service's tunnel.
static STARTED: AtomicBool = AtomicBool::new(false);

/// What the last panic said, for the scenario that failed.
static SAID: Mutex<String> = Mutex::new(String::new());

/// Returns what the last panic said.
fn said() -> String {
    SAID.lock().map_or_else(|_| String::new(), |s| s.clone())
}

/// Runs each of `all`, by its name, once in this process with the tunnel that `tunnel`
/// returns, as the run `run`, and writes each record with `log`. `ask` has
/// another process of the device send traffic, where the scenarios run in an
/// extension whose own leaves outside the tunnel.
pub(crate) fn run(
    log: Log,
    run: Option<&str>,
    all: &[(&str, fn())],
    ask: Option<fn(&str)>,
    tunnel: impl FnOnce() -> Result<nethertun::SystemTunnel, String>,
) {
    let Some(run) = run.filter(|r| named(r)) else {
        record(log, true, "-", "ABORT the app gave no run name");
        return;
    };
    if STARTED.swap(true, Ordering::SeqCst) {
        record(
            log,
            true,
            run,
            "ABORT a suite has already run in this process",
        );
        return;
    }
    let tunnel = match tunnel() {
        Ok(tunnel) => tunnel,
        Err(e) => {
            record(log, true, run, &format!("ABORT {e}"));
            return;
        }
    };
    if let Some(ask) = ask {
        scenarios::ask_with(ask);
    }
    std::panic::set_hook(Box::new(|info| {
        if let Ok(mut said) = SAID.lock() {
            *said = info.to_string();
        }
    }));
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        scenarios::hand_over(tunnel)
    })) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            record(log, true, run, &format!("ABORT the setup failed: {e}"));
            return;
        }
        Err(_) => {
            let said = said();
            record(log, true, run, &format!("ABORT the setup panicked: {said}"));
            return;
        }
    }
    let (mut passed, mut partial, mut skipped, mut failed) = (0, 0, 0, 0);
    record(log, false, run, &format!("START {}", all.len()));
    for (name, scenario) in all {
        record(log, false, run, &format!("RUN {name}"));
        let result = std::panic::catch_unwind(scenario);
        let untested = scenarios::untested();
        let why = untested.reasons.join("; ");
        let why = bounded(&why);
        match result {
            Ok(()) if untested.whole => {
                skipped += 1;
                record(log, false, run, &format!("SKIP {name}: {why}"));
            }
            Ok(()) if !untested.reasons.is_empty() => {
                partial += 1;
                record(log, false, run, &format!("PARTIAL {name}: {why}"));
            }
            Ok(()) => {
                passed += 1;
                record(log, false, run, &format!("PASS {name}"));
            }
            Err(_) => {
                failed += 1;
                let said = said();
                let said = bounded(&said);
                record(log, true, run, &format!("FAIL {name}: {said}"));
            }
        }
    }
    record(
        log,
        false,
        run,
        &format!("DONE passed {passed} partial {partial} skipped {skipped} failed {failed}"),
    );
}
