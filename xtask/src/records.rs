//! The records of a run of the suite in a phone's test app, which
//! `tests/suite/host.rs` writes: which lines are a run's, and what they say
//! of it.

use std::collections::HashMap;
use std::error::Error;
use std::path::Path;

/// The tag before every record: logcat's on Android, and the one the iOS
/// app prints.
pub(crate) const TAG: &str = "nethertun-suite";

/// What the app's log says of a run.
#[derive(Debug, PartialEq)]
pub(crate) enum Verdict {
    /// The run has not ended.
    Running,
    /// Every scenario passed, passed in part, or was skipped, and at least
    /// one passed.
    Passed {
        passed: usize,
        partial: usize,
        skipped: usize,
    },
    /// The run failed, or could not run, for the reason given.
    Failed(String),
}

impl Verdict {
    /// Prints how the run in the app ended, and returns whether it passed.
    pub(crate) fn told(&self) -> bool {
        match self {
            Verdict::Passed {
                passed,
                partial,
                skipped,
            } => {
                println!(
                    "the app: {passed} scenarios passed, {partial} passed in part, {skipped} skipped"
                );
                true
            }
            Verdict::Failed(why) => {
                eprintln!("the app: {why}");
                false
            }
            Verdict::Running => false,
        }
    }
}

/// Returns the scenarios the suite runs, by the tests of `tests/suite.rs`,
/// which its test `every_scenario_runs_on_the_phones` holds to those the
/// app runs.
pub(crate) fn inventory(root: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let suite = std::fs::read_to_string(root.join("tests").join("suite.rs"))?;
    let names: Vec<String> = suite
        .lines()
        .filter_map(|l| {
            // The tests of the capabilities are the names a macro is given.
            l.strip_prefix("    ")
                .filter(|n| n.starts_with("capability_"))
                .or_else(|| l.strip_prefix("fn ")?.strip_suffix("() {"))
        })
        .filter(|n| {
            *n != "every_scenario_runs_on_the_phones" && *n != "every_capability_has_a_test"
        })
        .map(str::to_string)
        .collect();
    if names.is_empty() {
        return Err("tests/suite.rs names no scenario".into());
    }
    Ok(names)
}

/// Returns the names of the checks of `tests/suite/network.rs`, as its
/// list gives them.
pub(crate) fn checks(root: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let source = root.join("tests").join("suite").join("network.rs");
    let source = std::fs::read_to_string(source)?;
    let list = source
        .split_once("ALL: &[(&str, fn())] = &[")
        .and_then(|(_, rest)| rest.split_once("];"))
        .ok_or("tests/suite/network.rs holds no list of checks")?
        .0;
    Ok(list
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect())
}

/// Returns the messages of the run `run` in `log`, the output of
/// `logcat` for the app's tag or of the iOS app, without the run's name.
pub(crate) fn messages<'a>(log: &'a str, run: &'a str) -> impl Iterator<Item = &'a str> {
    let tag = format!("{TAG}: ");
    log.lines().filter_map(move |line| {
        let (_, said) = line.split_once(tag.as_str())?;
        said.strip_prefix(run)?.strip_prefix(' ')
    })
}

/// Returns the counts of a run's last line, `passed <p> partial <q>
/// skipped <s> failed <f>`, and `None` where it is not that line.
fn summary(rest: &str) -> Option<[usize; 4]> {
    let words: Vec<&str> = rest.split(' ').collect();
    let [p, pn, q, qn, s, sn, f, fnum] = words[..] else {
        return None;
    };
    if [p, q, s, f] != ["passed", "partial", "skipped", "failed"] {
        return None;
    }
    let number = |n: &str| {
        (!n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit()))
            .then(|| n.parse().ok())
            .flatten()
    };
    Some([number(pn)?, number(qn)?, number(sn)?, number(fnum)?])
}

/// Returns what `log` says of the run `run` of the suite whose scenarios
/// are `all`. Every line of the run must be one the app writes, in its
/// order: one first line that gives the number of `all`; for each of `all`
/// and for nothing else, the line that starts it and then its one result,
/// with no other scenario's line between; a reason with each result that
/// is not a whole pass; and one last line, after the last result, whose
/// counts match those results. The run has passed where it did so, no
/// scenario failed and at least one passed whole: a run of partial passes
/// and skips alone tested no scenario all through.
pub(crate) fn verdict(log: &str, run: &str, all: &[String]) -> Verdict {
    let mut started = false;
    let mut results: HashMap<&str, &str> = HashMap::new();
    // The scenario started and not yet given its result.
    let mut running: Option<&str> = None;
    let mut done = None;
    for said in messages(log, run) {
        if done.is_some() {
            return Verdict::Failed(format!("a line after the run's last: {said}"));
        }
        let (word, rest) = said.split_once(' ').unwrap_or((said, ""));
        if word == "ABORT" {
            return Verdict::Failed(format!("the suite did not run: {rest}"));
        }
        if word == "START" {
            if started || !results.is_empty() {
                return Verdict::Failed(format!("a first line out of place: {said}"));
            }
            if rest != all.len().to_string() {
                return Verdict::Failed(format!(
                    "the app runs {rest} scenarios, and the suite has {}",
                    all.len()
                ));
            }
            started = true;
            continue;
        }
        if !started {
            return Verdict::Failed(format!("a line before the run's first: {said}"));
        }
        if word == "DO" {
            if running.is_none() {
                return Verdict::Failed(format!("a step outside a check: {said}"));
            }
            continue;
        }
        let name = match word {
            "RUN" | "PASS" => rest,
            "PARTIAL" | "SKIP" | "FAIL" => match rest.split_once(": ") {
                Some((name, why)) if !why.trim().is_empty() => name,
                _ => return Verdict::Failed(format!("a result without its reason: {said}")),
            },
            "DONE" => {
                if let Some(name) = running {
                    return Verdict::Failed(format!("{name} has no result before: {said}"));
                }
                let Some(counts) = summary(rest) else {
                    return Verdict::Failed(format!("a last line out of form: {said}"));
                };
                done = Some(counts);
                continue;
            }
            _ => return Verdict::Failed(format!("a line the app does not write: {said}")),
        };
        if !all.iter().any(|n| n == name) {
            return Verdict::Failed(format!("a scenario the suite does not have: {said}"));
        }
        if word == "RUN" {
            if let Some(before) = running {
                return Verdict::Failed(format!("{before} has no result before: {said}"));
            }
            if results.contains_key(name) {
                return Verdict::Failed(format!("{name} runs twice"));
            }
            running = Some(name);
            continue;
        }
        if running != Some(name) {
            return Verdict::Failed(format!("a result of a scenario not running: {said}"));
        }
        running = None;
        if results.insert(name, word).is_some() {
            return Verdict::Failed(format!("{name} has two results"));
        }
    }
    let Some(done) = done else {
        return Verdict::Running;
    };
    let count = |word: &str| results.values().filter(|w| **w == word).count();
    let counts = [
        count("PASS"),
        count("PARTIAL"),
        count("SKIP"),
        count("FAIL"),
    ];
    if results.len() != all.len() || done != counts {
        return Verdict::Failed(format!(
            "the run's summary {done:?} does not match its {} results of {} scenarios",
            results.len(),
            all.len()
        ));
    }
    let [passed, partial, skipped, failed] = counts;
    if failed > 0 {
        return Verdict::Failed(format!("{failed} scenarios failed"));
    }
    if passed == 0 {
        return Verdict::Failed("no scenario passed whole".into());
    }
    Verdict::Passed {
        passed,
        partial,
        skipped,
    }
}

/// Returns a name for this run, which no earlier one had.
pub(crate) fn run_name() -> String {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("r{}-{}", std::process::id(), since.as_nanos())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns `lines` as logcat writes them for the app's tag.
    fn log(lines: &[&str]) -> String {
        lines
            .iter()
            .map(|l| format!("12-21 10:00:00.000  1234  1250 I {TAG}: {l}\n"))
            .collect()
    }

    /// Returns the scenarios `names`, as [`inventory`] does.
    fn all(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_string()).collect()
    }

    #[test]
    fn the_checks_of_the_network_are_read() {
        let all = checks(&crate::root()).unwrap();
        assert!(
            all.iter().any(|c| c == "a_tunnel_outlives_sleep"),
            "{all:?}"
        );
    }

    #[test]
    fn the_inventory_is_the_suites() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let all = inventory(&root).unwrap();
        assert!(all.iter().any(|n| n == "packets_cross_a_tun_interface"));
        assert!(!all.iter().any(|n| n == "every_scenario_runs_on_the_phones"));
    }

    #[test]
    fn an_earlier_runs_success_counts_for_nothing() {
        let ab = all(&["a", "b"]);
        let log = log(&[
            "r1 START 2",
            "r1 RUN a",
            "r1 PASS a",
            "r1 RUN b",
            "r1 PASS b",
            "r1 DONE passed 2 partial 0 skipped 0 failed 0",
            "r2 START 2",
            "r2 RUN a",
            "r2 PASS a",
        ]);
        assert_eq!(verdict(&log, "r2", &ab), Verdict::Running);
        let more = format!(
            "{log}{}",
            self::log(&["r2 RUN b", "r2 FAIL b: no packet came"])
        );
        assert_eq!(verdict(&more, "r2", &ab), Verdict::Running);
        let done = format!(
            "{more}{}",
            self::log(&["r2 DONE passed 1 partial 0 skipped 0 failed 1"])
        );
        assert_eq!(
            verdict(&done, "r2", &ab),
            Verdict::Failed("1 scenarios failed".into())
        );
        assert_eq!(
            verdict(&done, "r1", &ab),
            Verdict::Passed {
                passed: 2,
                partial: 0,
                skipped: 0
            }
        );
    }

    #[test]
    fn a_run_is_whole_or_it_fails() {
        let abc = all(&["a", "b", "c"]);
        let ab = all(&["a", "b"]);
        let missing = log(&[
            "r START 3",
            "r RUN a",
            "r PASS a",
            "r RUN b",
            "r SKIP b: one tunnel",
            "r DONE passed 1 partial 0 skipped 1 failed 0",
        ]);
        assert!(matches!(verdict(&missing, "r", &abc), Verdict::Failed(_)));
        let miscounted = log(&[
            "r START 2",
            "r RUN a",
            "r PASS a",
            "r RUN b",
            "r SKIP b: one tunnel",
            "r DONE passed 2 partial 0 skipped 0 failed 0",
        ]);
        assert!(matches!(verdict(&miscounted, "r", &ab), Verdict::Failed(_)));
        let twice = log(&["r START 2", "r RUN a", "r PASS a", "r PASS a"]);
        assert!(matches!(verdict(&twice, "r", &ab), Verdict::Failed(_)));
        let whole = log(&[
            "r START 3",
            "r RUN a",
            "r PASS a",
            "r RUN b",
            "r PARTIAL b: a part; another",
            "r RUN c",
            "r SKIP c: one tunnel",
            "r DONE passed 1 partial 1 skipped 1 failed 0",
        ]);
        assert_eq!(
            verdict(&whole, "r", &abc),
            Verdict::Passed {
                passed: 1,
                partial: 1,
                skipped: 1
            }
        );
    }

    #[test]
    fn a_run_of_other_scenarios_fails() {
        let ab = all(&["a", "b"]);
        // Another inventory of as many scenarios.
        let other = log(&[
            "r START 2",
            "r RUN a",
            "r PASS a",
            "r RUN z",
            "r PASS z",
            "r DONE passed 2 partial 0 skipped 0 failed 0",
        ]);
        assert!(matches!(verdict(&other, "r", &ab), Verdict::Failed(_)));
        // Another number of scenarios than the suite has.
        let fewer = log(&["r START 1", "r RUN a", "r PASS a"]);
        assert!(matches!(verdict(&fewer, "r", &ab), Verdict::Failed(_)));
        // Nothing passed: every scenario skipped.
        let none = log(&[
            "r START 2",
            "r RUN a",
            "r SKIP a: no",
            "r RUN b",
            "r SKIP b: no",
            "r DONE passed 0 partial 0 skipped 2 failed 0",
        ]);
        assert_eq!(
            verdict(&none, "r", &ab),
            Verdict::Failed("no scenario passed whole".into())
        );
    }

    #[test]
    fn a_run_passes_whole_somewhere() {
        // Partial passes alone tested no scenario all through.
        let partial = log(&[
            "r START 1",
            "r RUN a",
            "r PARTIAL a: one tunnel",
            "r DONE passed 0 partial 1 skipped 0 failed 0",
        ]);
        assert_eq!(
            verdict(&partial, "r", &all(&["a"])),
            Verdict::Failed("no scenario passed whole".into())
        );
    }

    #[test]
    fn each_scenario_starts_once_and_then_ends() {
        let ab = all(&["a", "b"]);
        let bad: &[&[&str]] = &[
            // A scenario started twice, before its result and after it.
            &["r START 2", "r RUN a", "r RUN a"],
            &["r START 2", "r RUN a", "r PASS a", "r RUN a"],
            // A result of a scenario never started, or of another than the
            // one running.
            &["r START 2", "r PASS a"],
            &["r START 2", "r RUN a", "r PARTIAL b: a part"],
            &["r START 2", "r RUN a", "r PASS a", "r SKIP a: no"],
            // A scenario started while another runs, and a last line while
            // one runs.
            &["r START 2", "r RUN a", "r RUN b"],
            &[
                "r START 2",
                "r RUN a",
                "r PASS a",
                "r RUN b",
                "r DONE passed 1 partial 0 skipped 0 failed 0",
            ],
            // Two starts of one scenario, a partial pass of the other and a
            // skip of the first, with matching counts.
            &[
                "r START 2",
                "r RUN a",
                "r RUN a",
                "r PARTIAL b: a part",
                "r SKIP a: no",
                "r DONE passed 0 partial 1 skipped 1 failed 0",
            ],
        ];
        for lines in bad {
            assert!(
                matches!(verdict(&log(lines), "r", &ab), Verdict::Failed(_)),
                "{lines:?}"
            );
        }
        // A scenario that runs still has its result to come.
        let running = log(&["r START 2", "r RUN a", "r PASS a", "r RUN b"]);
        assert_eq!(verdict(&running, "r", &ab), Verdict::Running);
        // In any order of the scenarios.
        let reordered = log(&[
            "r START 2",
            "r RUN b",
            "r PASS b",
            "r RUN a",
            "r SKIP a: one tunnel",
            "r DONE passed 1 partial 0 skipped 1 failed 0",
        ]);
        assert!(matches!(
            verdict(&reordered, "r", &ab),
            Verdict::Passed { .. }
        ));
    }

    #[test]
    fn a_line_out_of_form_fails() {
        let a = all(&["a"]);
        let bad: &[&[&str]] = &[
            // Labels that are not the app's, or numbers that are not.
            &[
                "r START 1",
                "r RUN a",
                "r PASS a",
                "r DONE failed 0 passed 1 skipped 0 partial 0",
            ],
            &[
                "r START 1",
                "r RUN a",
                "r PASS a",
                "r DONE passed 1 partial 0 skipped 0",
            ],
            &[
                "r START 1",
                "r RUN a",
                "r PASS a",
                "r DONE passed 1 partial 0 skipped 0 failed 0 more",
            ],
            &[
                "r START 1",
                "r RUN a",
                "r PASS a",
                "r DONE passed +1 partial 0 skipped 0 failed 0",
            ],
            &[
                "r START 1",
                "r RUN a",
                "r PASS a",
                "r DONE passed one partial 0 skipped 0 failed 0",
            ],
            &["r START x", "r RUN a", "r PASS a"],
            &["r START 01", "r RUN a", "r PASS a"],
            // A result without its reason, or with an empty name.
            &["r START 1", "r RUN a", "r SKIP a"],
            &["r START 1", "r RUN a", "r SKIP a: "],
            &["r START 1", "r RUN a", "r PASS "],
            &["r START 1", "r RUN a", "r PASS a: why"],
            // A word the app does not write, a line before the first and
            // after the last, and a second first line.
            &["r START 1", "r RUN a", "r UNTESTED a: a part"],
            &["r PASS a", "r START 1"],
            &[
                "r START 1",
                "r RUN a",
                "r PASS a",
                "r DONE passed 1 partial 0 skipped 0 failed 0",
                "r RUN a",
                "r PASS a",
            ],
            &["r START 1", "r START 1"],
            &["r START 1", "r RUN z"],
        ];
        for lines in bad {
            assert!(
                matches!(verdict(&log(lines), "r", &a), Verdict::Failed(_)),
                "{lines:?}"
            );
        }
        let good = log(&[
            "r START 1",
            "r RUN a",
            "r PASS a",
            "r DONE passed 1 partial 0 skipped 0 failed 0",
        ]);
        assert!(matches!(verdict(&good, "r", &a), Verdict::Passed { .. }));
    }

    #[test]
    fn a_cut_log_never_passes() {
        let a = all(&["a"]);
        let whole = log(&[
            "r START 1",
            "r RUN a",
            "r PASS a",
            "r DONE passed 1 partial 0 skipped 0 failed 0",
        ]);
        // Every cut short of the last line's end.
        for cut in 0..whole.trim_end().len() {
            let part = &whole[..cut];
            assert!(
                !matches!(verdict(part, "r", &a), Verdict::Passed { .. }),
                "{part:?}"
            );
        }
    }

    #[test]
    fn an_aborted_run_fails_at_once() {
        let a = all(&["a"]);
        let log = log(&["r ABORT the VPN was not allowed"]);
        assert!(matches!(verdict(&log, "r", &a), Verdict::Failed(_)));
        // A run whose name begins another's is not that run.
        assert_eq!(verdict(&log, "r1", &a), Verdict::Running);
    }
}
