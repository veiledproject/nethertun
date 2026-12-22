//! Running one of the system's programs, with a bound on what it writes.

use std::io::{self, Read};
use std::process::{Child, Command, Output, Stdio};

/// The most bytes kept of a program's output, and of its error output. A
/// program that writes more output fails; more error output is read and
/// dropped.
pub(crate) const MAX_OUTPUT: usize = 16 << 20;

/// Runs `command` with no input, and returns its status and what it wrote.
///
/// # Errors
///
/// Fails where the program cannot be started or waited for, or writes
/// more than [`MAX_OUTPUT`] bytes of output.
pub(crate) fn output(command: &mut Command) -> io::Result<Output> {
    let child = settled(command)?
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| not_started(command, e))?;
    collect(child, MAX_OUTPUT)
}

/// Returns `command` set to start in the system's own folder, `/`, or on
/// Windows the system folder the system names, rather than the program's
/// working folder, which Windows searches for a library a system program
/// does not find in its own folders. The folder is never read from the
/// environment, which the program or its parent sets.
///
/// On Windows the environment is [`environment`]'s alone, in place of the
/// program's. The user's own part of that comes from an account's
/// registry, which a process without the program's rights may write, and
/// it can name code to run, such as the folders of `PATH`. Elsewhere the
/// environment stays the program's.
///
/// # Errors
///
/// Fails on Windows where the system does not name its folder.
#[cfg_attr(
    not(windows),
    expect(clippy::unnecessary_wraps, reason = "fails on Windows")
)]
fn settled(command: &mut Command) -> io::Result<&mut Command> {
    #[cfg(windows)]
    {
        let folder = super::system_folder()?;
        command.env_clear().envs(environment(&folder));
        Ok(command.current_dir(folder))
    }
    #[cfg(not(windows))]
    Ok(command.current_dir("/"))
}

/// Returns the environment of the system's programs on Windows: the drive
/// and the folder that hold `system`, the system folder the system names,
/// and folders in it.
#[cfg(windows)]
fn environment(system: &std::path::Path) -> [(&'static str, std::path::PathBuf); 6] {
    let root = system.parent().unwrap_or(system);
    let drive = system
        .components()
        .next()
        .map_or(system, |c| std::path::Path::new(c.as_os_str()));
    let temporary = root.join("Temp");
    [
        ("SystemDrive", drive.to_path_buf()),
        ("SystemRoot", root.to_path_buf()),
        ("windir", root.to_path_buf()),
        ("PATH", system.to_path_buf()),
        ("TEMP", temporary.clone()),
        ("TMP", temporary),
    ]
}

/// Returns the error of a program that could not be started: one of the
/// system's own, not what the program was asked about, so a missing
/// program never reads as an interface that has gone. The system's error
/// stays its source, with its code, and its kind where it is not
/// [`io::ErrorKind::NotFound`].
fn not_started(command: &Command, e: io::Error) -> io::Error {
    let kind = match e.kind() {
        io::ErrorKind::NotFound => io::ErrorKind::Other,
        kind => kind,
    };
    io::Error::new(
        kind,
        NotStarted {
            program: command.get_program().to_string_lossy().into_owned(),
            source: e,
        },
    )
}

/// A program that could not be started, and the system's reason.
#[derive(Debug)]
struct NotStarted {
    program: String,
    source: io::Error,
}

impl std::fmt::Display for NotStarted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} could not be started", self.program)
    }
}

impl std::error::Error for NotStarted {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Runs `command` with `input` on its standard input, and returns its
/// status and what it wrote, as [`output`] does.
///
/// # Errors
///
/// As [`output`], and where the input cannot be written, or is not taken
/// within [`DEADLINE`].
#[cfg(target_os = "macos")]
pub(crate) fn output_with(command: &mut Command, input: &[u8]) -> io::Result<Output> {
    output_with_within(command, input, DEADLINE)
}

/// Runs `command` with `input` as [`output_with`] does, writing the input
/// and collecting the output within one `deadline`.
#[cfg(target_os = "macos")]
fn output_with_within(
    command: &mut Command,
    input: &[u8],
    deadline: std::time::Duration,
) -> io::Result<Output> {
    use std::io::Write;
    let end = std::time::Instant::now() + deadline;
    let mut child = settled(command)?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| not_started(command, e))?;
    // The input is written beside the reading, so that a program that
    // writes before it has read all of it cannot block both.
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("a program started without its input"));
    };
    // A program that ends before it read its input leaves the pipe with no
    // reader: the write fails, and raises no signal, which would end a
    // process whose `main` is not Rust's and leaves the signal at its
    // default.
    #[cfg(target_os = "macos")]
    if let Err(e) = no_sigpipe(&stdin) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    let input = input.to_vec();
    let writer = match spawn(move || stdin.write_all(&input)) {
        Ok(w) => w,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    let out = collect_within(child, MAX_OUTPUT, deadline)?;
    // A process the program started may hold its input open, unread, after
    // it ended: the writer has what is left of the deadline, and is left
    // behind past it, as the readers are.
    while !writer.is_finished() {
        if std::time::Instant::now() >= end {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "a program's input stayed unread after it ended",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    writer
        .join()
        .map_err(|_| io::Error::other("writing a program's input failed"))??;
    Ok(out)
}

/// Has a write to `pipe` with no reader fail with `EPIPE` alone, raising
/// no `SIGPIPE`.
#[cfg(target_os = "macos")]
fn no_sigpipe(pipe: &std::process::ChildStdin) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }
    /// `F_SETNOSIGPIPE` of macOS.
    const F_SETNOSIGPIPE: i32 = 73;
    // SAFETY: `fcntl` with `F_SETNOSIGPIPE` takes the descriptor, open for
    // the call, and an integer, and touches no memory of ours.
    if unsafe { fcntl(pipe.as_raw_fd(), F_SETNOSIGPIPE, 1i32) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Starts `f` on a thread of its own, failing where the system refuses
/// one, as [`std::thread::spawn`] would panic.
fn spawn<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> io::Result<std::thread::JoinHandle<T>> {
    refused_here()?;
    std::thread::Builder::new()
        .name("nethertun-command".to_string())
        .spawn(f)
}

#[cfg(test)]
thread_local! {
    /// How many threads this thread starts before the next is refused, as
    /// a system at its limit of tasks refuses it, once.
    static REFUSE_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Refuses a thread where a test asked; never outside the crate's own
/// tests.
#[cfg(test)]
fn refused_here() -> io::Result<()> {
    match REFUSE_AFTER.get() {
        Some(0) => {
            REFUSE_AFTER.set(None);
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "refused, as the test asked",
            ))
        }
        Some(n) => {
            REFUSE_AFTER.set(Some(n - 1));
            Ok(())
        }
        None => Ok(()),
    }
}

#[cfg(not(test))]
#[expect(clippy::unnecessary_wraps, reason = "fails in the crate's own tests")]
fn refused_here() -> io::Result<()> {
    Ok(())
}

/// The longest a system program may run before it is killed.
pub(crate) const DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// Reads what `child`, started with piped output and error output, writes,
/// at most `max` bytes of each, and waits for it, at most [`DEADLINE`]. A
/// child that writes more output than that, or runs longer, is killed.
pub(crate) fn collect(child: Child, max: usize) -> io::Result<Output> {
    collect_within(child, max, DEADLINE)
}

/// Collects as [`collect`] does, waiting at most `deadline`.
fn collect_within(
    mut child: Child,
    max: usize,
    deadline: std::time::Duration,
) -> io::Result<Output> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let (Some(mut stdout), Some(mut stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("a program started without its pipes"));
    };
    let limit = u64::try_from(max).unwrap_or(u64::MAX);
    // Each pipe is read on a thread of its own, so that neither fills while
    // the other is read and the wait below keeps its deadline; what passes
    // the bound of the error output is dropped.
    // A thread the system refuses fails the call, the child killed and
    // waited for: the pipes close with it, and a reader started ends.
    let refused = |child: &mut Child, e: io::Error| {
        let _ = child.kill();
        let _ = child.wait();
        e
    };
    let errors = spawn(move || {
        let mut kept = Vec::new();
        let _ = (&mut stderr).take(limit).read_to_end(&mut kept);
        let _ = io::copy(&mut stderr, &mut io::sink());
        kept
    })
    .map_err(|e| refused(&mut child, e))?;
    let over = Arc::new(AtomicBool::new(false));
    let told = Arc::clone(&over);
    let output = spawn(move || {
        let mut out = Vec::new();
        let read = (&mut stdout)
            .take(limit.saturating_add(1))
            .read_to_end(&mut out);
        if out.len() > max || read.is_err() {
            told.store(true, Ordering::Release);
        }
        (out, read.map(drop))
    })
    .map_err(|e| refused(&mut child, e))?;
    let end = std::time::Instant::now() + deadline;
    let status = loop {
        let exited = match child.try_wait() {
            Ok(exited) => exited,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        if let Some(status) = exited {
            break status;
        }
        let late = std::time::Instant::now() >= end;
        if late || over.load(Ordering::Acquire) {
            // The readers end when the pipes close, which a child the
            // program started may hold open: they are not waited for.
            let _ = child.kill();
            let _ = child.wait();
            return Err(if late {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("a program ran longer than {} ms", deadline.as_millis()),
                )
            } else {
                io::Error::other(format!("a program wrote more than {max} bytes"))
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    // A process the program started may still hold its pipes open after it
    // ended: the readers have what is left of the deadline, and are left
    // behind past it.
    while !(output.is_finished() && errors.is_finished()) {
        if std::time::Instant::now() >= end {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "a program's output stayed open after it ended",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let (out, read) = output
        .join()
        .map_err(|_| io::Error::other("reading a program's output failed"))?;
    let stderr = errors.join().unwrap_or_default();
    read?;
    if out.len() > max {
        return Err(io::Error::other(format!(
            "a program wrote more than {max} bytes"
        )));
    }
    Ok(Output {
        status,
        stdout: out,
        stderr,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_program_starts_in_the_systems_own_folder() {
        let out = output(Command::new("/bin/pwd").current_dir(std::env::temp_dir())).unwrap();
        assert_eq!(out.stdout, b"/\n");
    }

    #[test]
    fn output_past_the_bound_fails() {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "printf 0123456789; printf err >&2"]);
        let child = c
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = collect(child, 10).unwrap();
        assert_eq!(out.stdout, b"0123456789");
        assert_eq!(out.stderr, b"err");
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "printf 0123456789x"]);
        let child = c
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        assert!(collect(child, 10).is_err());
    }

    #[test]
    fn a_missing_program_is_not_a_gone_interface() {
        let missing = "/nonexistent/nethertun-no-such-program";
        let failed = [
            Some(output(&mut Command::new(missing)).unwrap_err()),
            #[cfg(target_os = "macos")]
            Some(output_with(&mut Command::new(missing), b"x").unwrap_err()),
        ];
        for e in failed.into_iter().flatten() {
            assert_eq!(e.kind(), io::ErrorKind::Other, "{e}");
            assert!(e.to_string().contains(missing), "{e}");
            assert_ne!(
                crate::Error::system("running it", e).kind(),
                crate::ErrorKind::Gone
            );
        }
    }

    #[test]
    fn a_program_the_system_refuses_to_start_keeps_its_code_and_kind() {
        use std::os::unix::fs::PermissionsExt;
        // A file that may not be run.
        let path = std::env::temp_dir().join(format!("nethertun-no-exec-{}", std::process::id()));
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let e = output(&mut Command::new(&path)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        let e = crate::Error::system("running it", e);
        assert_eq!(e.kind(), crate::ErrorKind::PermissionDenied);
        // EACCES, the same on Linux, macOS and Android.
        assert_eq!(e.raw_os_error(), Some(13));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_refused_thread_fails_the_call_and_ends_the_program() {
        for n in 0..2 {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", "exec sleep 30"]);
            REFUSE_AFTER.set(Some(n));
            let started = std::time::Instant::now();
            let e = output(&mut c).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{n}: {e}");
            // The program was killed, not waited out.
            assert!(started.elapsed() < std::time::Duration::from_secs(10));
        }
        REFUSE_AFTER.set(None);
    }

    #[test]
    fn a_program_past_its_deadline_is_killed() {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "exec sleep 30"]);
        let child = c
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let started = std::time::Instant::now();
        let e = collect_within(child, 10, std::time::Duration::from_millis(200)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn input_held_unread_after_the_program_ends_is_not_waited_for() {
        // The program ends at once; the process it starts holds its input
        // open, unread, for two seconds, and more input than a pipe holds
        // is written.
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "sleep 2 <&0 >/dev/null 2>&1 & exit 0"]);
        let started = std::time::Instant::now();
        let e = output_with_within(
            &mut c,
            &vec![b'x'; 1 << 20],
            std::time::Duration::from_millis(300),
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(started.elapsed() < std::time::Duration::from_millis(1500));
        // Input a program reads goes through.
        let mut c = Command::new("/bin/cat");
        let out =
            output_with_within(&mut c, b"through", std::time::Duration::from_secs(10)).unwrap();
        assert_eq!(out.stdout, b"through");
    }

    #[test]
    fn output_held_open_after_the_program_ends_is_not_waited_for() {
        // The program ends at once; the process it starts holds its output
        // open for a second.
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "sleep 1 & exit 0"]);
        let child = c
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let started = std::time::Instant::now();
        let e = collect_within(child, 10, std::time::Duration::from_millis(200)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < std::time::Duration::from_millis(900));
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn a_program_gets_the_systems_environment_alone() {
        // `cmd` lists its environment, and adds a few names of its own.
        let folder = crate::sys::system_folder().unwrap();
        let mut c = Command::new(folder.join("cmd.exe"));
        let out = output(c.args(["/d", "/c", "set"]).env("COR_PROFILER_PATH", "x")).unwrap();
        assert!(out.status.success());
        let said = String::from_utf8_lossy(&out.stdout).to_lowercase();
        let held = |name: &str| {
            said.lines()
                .find_map(|l| l.strip_prefix(&format!("{name}=")).map(str::to_string))
        };
        // The account's own variables, there for this process.
        for name in ["USERPROFILE", "LOCALAPPDATA"] {
            assert!(std::env::var_os(name).is_some(), "{name}");
            assert_eq!(held(&name.to_lowercase()), None, "{said}");
        }
        assert_eq!(held("cor_profiler_path"), None, "{said}");
        let folder = folder.to_string_lossy().to_lowercase();
        assert_eq!(held("path"), Some(folder), "{said}");
        for name in ["SystemDrive", "SystemRoot"] {
            let own = std::env::var(name).unwrap().to_lowercase();
            assert_eq!(held(&name.to_lowercase()), Some(own), "{said}");
        }
    }
}
