//! The named pipe of a handover on Windows, where Wintun lets no session be
//! handed to another process: the helper creates the pipe in message mode,
//! open to one account alone, and relays each packet or frame of its device
//! as one message; the engine reads and writes the messages as its device.
//!
//! The pipe is the helper's own: it is created as the first instance of
//! its name, so a pipe another process made first is refused, and it
//! refuses clients on other machines. Its security descriptor gives the
//! account, found by its name, the rights to read and write the pipe, and
//! nobody else any. The descriptor names the administrators as the pipe's
//! owner, which only an elevated administrator or the system may do, and
//! the engine opens only a pipe with that owner or the system's: any
//! account may make a pipe of a free name, but not with such an owner.
//!
//! The calls safe Rust cannot make are here, written by hand: the account's
//! lookup and its SID as text, the security descriptor made from its text,
//! the pipe's creation, connection and mode, and its owner.

use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::ovfile::{
    Handle, OvFile, cancel, close, ended, event, last_error, overlapped, wait, wait_done,
};

#[link(name = "advapi32")]
unsafe extern "system" {
    fn LookupAccountNameW(
        system: *const u16,
        name: *const u16,
        sid: *mut u8,
        sid_len: *mut u32,
        domain: *mut u16,
        domain_len: *mut u32,
        kind: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *const u8, text: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        len: *mut u32,
    ) -> i32;
    fn GetSecurityInfo(
        handle: Handle,
        kind: u32,
        information: u32,
        owner: *mut *mut u8,
        group: *mut *mut u8,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        descriptor: *mut *mut c_void,
    ) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open: u32,
        mode: u32,
        instances: u32,
        out_len: u32,
        in_len: u32,
        timeout: u32,
        security: *const SecurityAttributes,
    ) -> Handle;
    fn ConnectNamedPipe(pipe: Handle, overlapped: *mut super::ovfile::Overlapped) -> i32;
    fn DisconnectNamedPipe(pipe: Handle) -> i32;
    fn WaitNamedPipeW(name: *const u16, ms: u32) -> i32;
    fn SetNamedPipeHandleState(
        pipe: Handle,
        mode: *const u32,
        count: *const u32,
        timeout: *const u32,
    ) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
}

/// `SECURITY_ATTRIBUTES`.
#[repr(C)]
struct SecurityAttributes {
    len: u32,
    descriptor: *mut c_void,
    inherit: i32,
}

const PIPE_ACCESS_DUPLEX: u32 = 0x3;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
/// `CreateFileW`'s flag that its other flags name the client's security
/// quality of service, and the level that lets a server identify the
/// client but not act as it.
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_TYPE_MESSAGE: u32 = 0x4;
const PIPE_READMODE_MESSAGE: u32 = 0x2;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x8;
/// What the engine asks of the pipe, and all the account is given:
/// `FILE_GENERIC_READ`, which reads the pipe and its owner, with
/// `FILE_WRITE_DATA`, and `FILE_WRITE_ATTRIBUTES`, which setting the read
/// mode takes. `FILE_GENERIC_WRITE` is not asked whole: it holds
/// `FILE_CREATE_PIPE_INSTANCE`, the right to serve the pipe.
const CLIENT_ACCESS: u32 = 0x0012_0089 | 0x2 | 0x100;
/// `SE_KERNEL_OBJECT` and `OWNER_SECURITY_INFORMATION`.
const SE_KERNEL_OBJECT: u32 = 6;
const OWNER_SECURITY_INFORMATION: u32 = 1;
/// The most clients that left early that one wait for a client passes
/// over.
const MAX_LEFT: u32 = 64;
/// `SidTypeUser`: the SID of one account, not of a group.
const SID_TYPE_USER: u32 = 1;
/// The administrators' group, and the owners a helper's pipe may have:
/// that group and the system's own account.
const ADMINISTRATORS: &str = "S-1-5-32-544";
const HELPER_OWNERS: [&str; 2] = [ADMINISTRATORS, "S-1-5-18"];
/// The SIDs that name one account though Windows calls their kind a
/// well-known group: the system's, the local service's and the network
/// service's, and with the prefix each service's own.
const SERVICE_ACCOUNTS: [&str; 3] = ["S-1-5-18", "S-1-5-19", "S-1-5-20"];
const SERVICE_PREFIX: &str = "S-1-5-80-";
const OPEN_EXISTING: u32 = 3;
const SDDL_REVISION_1: u32 = 1;
const ERROR_IO_PENDING: u32 = 997;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_FILE_NOT_FOUND: u32 = 2;
/// `ERROR_INVALID_OWNER`: the process may not name the owner it asked for.
const ERROR_INVALID_OWNER: i32 = 1307;
/// `ERROR_ACCESS_DENIED`: what creating the first instance of a pipe
/// answers where a pipe of the name exists.
const ERROR_ACCESS_DENIED: i32 = 5;
/// `ERROR_NO_DATA`: what waiting for a client answers where one opened the
/// pipe and closed it before the wait.
const ERROR_NO_DATA: u32 = 232;

/// Returns the error of creating the helper's pipe that failed with `e`,
/// naming the cause where the system's code does not.
fn creating(e: io::Error) -> io::Error {
    match e.raw_os_error() {
        Some(ERROR_INVALID_OWNER) => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "only an elevated administrator or the system may own a helper's pipe",
        ),
        // The pipe is asked for as the first of its name, so that one
        // another process made is never served.
        Some(ERROR_ACCESS_DENIED) => io::Error::new(
            io::ErrorKind::AddrInUse,
            "a pipe of this name exists already, made by another process: any account can take a free name, and the helper cannot listen there until that process ends",
        ),
        _ => e,
    }
}
/// The size of a pipe's buffers: one packet or frame of the largest.
const BUFFER: u32 = 65_536;
/// How often a wait for the engine looks whether the handover was stopped.
const STOP_POLL: Duration = Duration::from_millis(200);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Returns the pipe's name for a handover's path: the path itself where it
/// is one of a pipe, `\\.\pipe\…`, and otherwise the pipe of the path's
/// file name, `\\.\pipe\nethertun-<name>`.
pub(crate) fn name_of(path: &Path) -> String {
    let text = path.to_string_lossy();
    if text.starts_with(r"\\.\pipe\") {
        return text.into_owned();
    }
    let file = path
        .file_name()
        .map_or_else(|| "handover".into(), |f| f.to_string_lossy().into_owned());
    let file: String = file
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(200)
        .collect();
    format!(r"\\.\pipe\nethertun-{file}")
}

/// Returns the SID at `sid` as text.
///
/// # Safety
///
/// `sid` must point to a valid SID, alive for the call.
unsafe fn sid_text(sid: *const u8) -> io::Result<String> {
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: reads the SID, valid as the caller promises, and allocates
    // its text, which is freed below.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut text) } == 0 || text.is_null() {
        return Err(last_error());
    }
    let mut len = 0;
    while len < 256 {
        // SAFETY: the text the system allocated ends with zero, and `len` is
        // not past it, since the loop stops there.
        let at = unsafe { text.add(len) };
        // SAFETY: `at` is a unit of the text.
        if unsafe { *at } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: the first `len` units of the text are written and alive.
    let out = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    // SAFETY: the text was allocated by the system for this call, freed once.
    unsafe { LocalFree(text.cast()) };
    if !out.starts_with("S-") || !out.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(io::Error::other("a SID could not be read"));
    }
    Ok(out)
}

/// Returns whether a SID of `kind`, whose text is `sid`, names one account:
/// a user, or a service's account. A group such as `Users` would open the
/// pipe to every member, and so would `S-1-5-80-0`, all services.
fn one_account(kind: u32, sid: &str) -> bool {
    kind == SID_TYPE_USER || SERVICE_ACCOUNTS.contains(&sid) || one_service(sid)
}

/// Returns whether `sid` is the SID of one service: the prefix and the five
/// numbers Windows makes from the service's name.
fn one_service(sid: &str) -> bool {
    sid.strip_prefix(SERVICE_PREFIX).is_some_and(|rest| {
        let parts: Vec<&str> = rest.split('-').collect();
        parts.len() == 5
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 10 && p.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Returns the SID of the account `name`, as text.
fn sid_of(name: &str) -> io::Result<String> {
    // A SID's numbers are 32-bit: the buffer is aligned for them.
    #[repr(C, align(4))]
    struct Sid([u8; 68]);
    let account = wide(name);
    let mut sid = Sid([0; 68]);
    let mut sid_len = 68u32;
    let mut domain = [0u16; 256];
    let mut domain_len = 256u32;
    let mut kind = 0u32;
    // SAFETY: writes the account's SID, at most `sid_len` bytes, into `sid`,
    // and its domain, at most `domain_len` units, into `domain`.
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            account.as_ptr(),
            sid.0.as_mut_ptr(),
            &raw mut sid_len,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut kind,
        )
    };
    if ok == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no account {name}"),
        ));
    }
    // SAFETY: `sid` holds the SID the lookup just wrote.
    let text = unsafe { sid_text(sid.0.as_ptr()) }?;
    if !one_account(kind, &text) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} is not one account"),
        ));
    }
    Ok(text)
}

/// Returns the SID of the owner of the object `handle`, of the kind
/// `kind`, as text: empty where it has none.
pub(crate) fn owner_of(handle: Handle, kind: u32) -> io::Result<String> {
    let mut owner: *mut u8 = std::ptr::null_mut();
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    // SAFETY: writes a pointer to the owner's SID into `owner`, and the
    // descriptor that holds it, which the system allocates and is freed
    // below, into `descriptor`.
    let r = unsafe {
        GetSecurityInfo(
            handle,
            kind,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(r).unwrap_or(i32::MAX),
        ));
    }
    let text = if owner.is_null() {
        Ok(String::new())
    } else {
        // SAFETY: `owner` points to the owner's SID in the descriptor,
        // which is alive until it is freed below.
        unsafe { sid_text(owner) }
    };
    if !descriptor.is_null() {
        // SAFETY: the descriptor was allocated by the system for this call,
        // and nothing of it is read after; freed once.
        unsafe { LocalFree(descriptor) };
    }
    text
}

/// Fails unless the owner of the pipe `pipe` is the administrators' group
/// or the system's account, the owners a helper gives its pipe.
fn check_owner(pipe: Handle) -> io::Result<()> {
    let text = owner_of(pipe, SE_KERNEL_OBJECT);
    if HELPER_OWNERS.contains(&text?.as_str()) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the pipe is not the helper's: its owner is neither the administrators nor the system",
        ))
    }
}

/// A helper's pipe, for one account.
#[derive(Debug)]
pub(crate) struct Listener {
    pipe: Handle,
}

// SAFETY: the handle is the system's, not tied to a thread, and closed
// only in `drop`.
unsafe impl Send for Listener {}
// SAFETY: as above; the system takes calls on one handle from any thread,
// and each call of `accept` waits with an event and an `OVERLAPPED` of its
// own, so the calls share nothing but the handle.
unsafe impl Sync for Listener {}

impl Listener {
    /// Creates the pipe of `path`, open to the account `account` alone and
    /// owned by the administrators.
    ///
    /// # Errors
    ///
    /// Fails where the account is not found or is a group, where the pipe
    /// exists, and where the process is neither an elevated administrator's
    /// nor the system's, which may not name the administrators as an owner.
    pub(crate) fn new(path: &Path, account: &str) -> io::Result<Listener> {
        let sid = sid_of(account)?;
        // The owner tells the engine that the pipe is a helper's. Protected:
        // inherits nothing; the account alone, with a client's rights.
        // `BA` is the administrators' group in a descriptor's text.
        let sddl = wide(&format!("O:BAD:P(A;;{CLIENT_ACCESS:#x};;;{sid})"));
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        // SAFETY: reads the descriptor's text, ended with zero, and
        // allocates the descriptor, which is freed below.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(last_error());
        }
        let attributes = SecurityAttributes {
            len: u32::try_from(size_of::<SecurityAttributes>()).unwrap_or(24),
            descriptor,
            inherit: 0,
        };
        let name = wide(&name_of(path));
        // SAFETY: reads the name, ended with zero, and the attributes, alive
        // for the call; returns the pipe or `INVALID_HANDLE_VALUE`.
        let pipe = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BUFFER,
                BUFFER,
                0,
                &raw const attributes,
            )
        };
        let created = if pipe as isize == -1 {
            Err(creating(last_error()))
        } else {
            Ok(Listener { pipe })
        };
        // SAFETY: the descriptor was allocated above, and the pipe keeps its
        // own copy; freed once.
        unsafe { LocalFree(descriptor) };
        created
    }

    /// Waits at most `timeout` for the engine to connect, and returns the
    /// pipe as its file, which the listener keeps. Fails with
    /// `Interrupted` once `stop` is set.
    ///
    /// The file uses the listener's handle and does not close it: drop the
    /// file before the listener, or its pending read would go on through a
    /// closed handle. The relay, its one caller, drops it at the end of the
    /// service, before the listener's turn ends.
    pub(crate) fn accept(&self, timeout: Duration, stop: &AtomicBool) -> io::Result<OvFile> {
        let end = crate::deadline(timeout);
        // A client that opened the pipe and left before this wait, as an
        // engine that came early and gave up, leaves the pipe closing: it
        // is disconnected, and the wait starts again for the time left.
        for _ in 0..MAX_LEFT {
            match self.accept_once(end, stop) {
                Err(e) if e.raw_os_error() == i32::try_from(ERROR_NO_DATA).ok() => {
                    self.disconnect();
                }
                other => return other,
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "every process that came left before the pipe was served",
        ))
    }

    /// Waits until `end` for a client, once, and looks at `stop` at least
    /// every [`STOP_POLL`].
    fn accept_once(&self, end: Instant, stop: &AtomicBool) -> io::Result<OvFile> {
        // The event closes as this returns, once the wait has ended.
        let e = event()?;
        let mut ov = overlapped(e.get());
        // SAFETY: starts waiting for a client on the pipe, signalling the
        // event of `ov`, which stays alive until the wait ends below.
        let ok = unsafe { ConnectNamedPipe(self.pipe, &raw mut *ov) };
        let result = if ok != 0 {
            Ok(())
        } else {
            // SAFETY: reads this thread's last error.
            match unsafe { GetLastError() } {
                ERROR_PIPE_CONNECTED => Ok(()),
                ERROR_IO_PENDING => loop {
                    let left = end.saturating_duration_since(Instant::now());
                    let ended = if stop.load(Ordering::Acquire) {
                        Some(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "the handover was stopped before an engine came",
                        ))
                    } else {
                        let ms = u32::try_from(left.min(STOP_POLL).as_millis()).unwrap_or(0);
                        match wait(e.get(), ms) {
                            Ok(true) => match wait_done(self.pipe, &mut ov) {
                                Ok(_) => break Ok(()),
                                // One that goes on is cancelled below, as
                                // after a wait that fails.
                                Err(failed) if !ended(&ov) => Some(failed),
                                Err(failed) => break Err(failed),
                            },
                            Ok(false) if left.is_zero() => Some(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "no process of the account came in time",
                            )),
                            Ok(false) => None,
                            Err(failed) => Some(failed),
                        }
                    };
                    if let Some(failed) = ended {
                        // The connection is cancelled and waited for before
                        // `ov`, which the system writes to, is freed; a
                        // client that came meanwhile is let go.
                        if !cancel(self.pipe, &mut ov) {
                            // The system may still write them: leaked.
                            std::mem::forget(ov);
                            let _ = e.take();
                            self.disconnect();
                            return Err(failed);
                        }
                        self.disconnect();
                        break Err(failed);
                    }
                },
                code => Err(io::Error::from_raw_os_error(
                    i32::try_from(code).unwrap_or(i32::MAX),
                )),
            }
        };
        result?;
        // A client the file cannot serve is let go, so the pipe takes
        // another.
        OvFile::new(self.pipe, false).inspect_err(|_| self.disconnect())
    }

    /// Ends the connection, so that the pipe takes another.
    pub(crate) fn disconnect(&self) {
        // SAFETY: disconnects the pipe's client, if any.
        unsafe { DisconnectNamedPipe(self.pipe) };
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        close(self.pipe);
    }
}

/// Connects to the helper's pipe of `path`, waiting until `end`, and
/// returns it as the engine's file.
///
/// # Errors
///
/// Fails with `PermissionDenied`, before anything is read from the pipe,
/// where its owner is neither the administrators nor the system: any
/// account may make a pipe of a free name, but only a helper one with such
/// an owner. Fails with `TimedOut` where the pipe stayed busy with another
/// engine until `end`, and with `NotFound` where no helper made it.
pub(crate) fn connect(path: &Path, end: Instant) -> io::Result<OvFile> {
    let name = wide(&name_of(path));
    loop {
        // SAFETY: reads the name, ended with zero, and opens the pipe, or
        // returns `INVALID_HANDLE_VALUE`.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                CLIENT_ACCESS,
                0,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                // A server that made the name first learns who connects, but
                // may not act as the engine.
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };
        if h as isize != -1 {
            if let Err(e) = check_owner(h) {
                close(h);
                return Err(e);
            }
            let mode = PIPE_READMODE_MESSAGE;
            // SAFETY: sets the pipe's read mode from `mode`, alive for the
            // call.
            if unsafe {
                SetNamedPipeHandleState(h, &raw const mode, std::ptr::null(), std::ptr::null())
            } == 0
            {
                let e = last_error();
                close(h);
                return Err(e);
            }
            // The file closes the pipe where it fails.
            return OvFile::new(h, true);
        }
        // SAFETY: reads this thread's last error.
        let code = unsafe { GetLastError() };
        let left = end.saturating_duration_since(Instant::now());
        if let Some(e) = not_connected(code, left.is_zero()) {
            return Err(e);
        }
        if code == ERROR_PIPE_BUSY {
            // At least 1: 0 asks for the pipe's default wait, which may be
            // longer than the time left.
            let ms = u32::try_from(left.as_millis())
                .unwrap_or(u32::MAX - 1)
                .clamp(1, u32::MAX - 1);
            // SAFETY: waits for an instance of the named pipe to be free.
            unsafe { WaitNamedPipeW(name.as_ptr(), ms) };
        } else {
            std::thread::sleep(left.min(Duration::from_millis(50)));
        }
    }
}

/// Returns the error a connection that failed with the system's `code`
/// gives, or `None` where it is tried again: a pipe that is busy or not
/// there yet is waited for, and once the wait is `over` a busy one has
/// timed out, and one not there is not found.
fn not_connected(code: u32, over: bool) -> Option<io::Error> {
    let again = code == ERROR_PIPE_BUSY || code == ERROR_FILE_NOT_FOUND;
    if again && !over {
        return None;
    }
    Some(if code == ERROR_PIPE_BUSY {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "the helper's pipe stayed busy with another engine",
        )
    } else {
        io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_busy_pipe_times_out_and_a_missing_one_is_not_found() {
        assert!(not_connected(ERROR_PIPE_BUSY, false).is_none());
        assert!(not_connected(ERROR_FILE_NOT_FOUND, false).is_none());
        assert_eq!(
            not_connected(ERROR_PIPE_BUSY, true).map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert_eq!(
            not_connected(ERROR_FILE_NOT_FOUND, true).map(|e| e.kind()),
            Some(io::ErrorKind::NotFound)
        );
        // Any other failure ends the wait at once.
        assert_eq!(
            not_connected(5, false).and_then(|e| e.raw_os_error()),
            Some(ERROR_ACCESS_DENIED)
        );
    }

    #[test]
    fn a_path_gives_a_pipes_name() {
        assert_eq!(name_of(Path::new(r"\\.\pipe\mine")), r"\\.\pipe\mine");
        assert_eq!(
            name_of(Path::new(r"C:\run\engine.sock")),
            r"\\.\pipe\nethertun-engine.sock"
        );
        assert_eq!(name_of(Path::new("a/b c;d")), r"\\.\pipe\nethertun-bcd");
        assert_eq!(size_of::<SecurityAttributes>(), 24);
    }

    #[test]
    fn only_one_account_is_let_in() {
        assert!(one_account(SID_TYPE_USER, "S-1-5-21-1-2-3-1001"));
        // `Users`, an alias, and `Everyone`, a well-known group.
        assert!(!one_account(4, "S-1-5-32-545"));
        assert!(!one_account(5, "S-1-1-0"));
        assert!(one_account(5, "S-1-5-18"));
        assert!(one_account(5, "S-1-5-19"));
        assert!(one_account(5, "S-1-5-80-1-2-3-4-5"));
        // All services, and what is not a service's SID.
        assert!(!one_account(5, "S-1-5-80-0"));
        assert!(!one_account(5, "S-1-5-80-1-2-3-4"));
        assert!(!one_account(5, "S-1-5-80-1-2-3-4-5-6"));
        assert!(!one_account(5, "S-1-5-80-1-2-3-4-x"));
        assert!(!one_account(5, "S-1-5-80-1-2--4-5"));
        assert_eq!(CLIENT_ACCESS, 0x0012_018b);
    }

    #[test]
    fn a_name_another_process_took_is_said_so() {
        let taken = creating(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED));
        assert_eq!(taken.kind(), io::ErrorKind::AddrInUse);
        assert!(taken.to_string().contains("another process"));
        let owner = creating(io::Error::from_raw_os_error(ERROR_INVALID_OWNER));
        assert_eq!(owner.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            creating(io::Error::from_raw_os_error(87)).raw_os_error(),
            Some(87)
        );
    }

    /// Returns a pipe of `name` as a helper's, but with the default owner
    /// and access, which a test's account may give, with a client connected
    /// to it: the listener, the client's file and the server's.
    fn pair(name: &str) -> (Listener, OvFile, OvFile) {
        let name = wide(&name_of(Path::new(name)));
        // SAFETY: reads the name, ended with zero; returns the pipe or
        // `INVALID_HANDLE_VALUE`.
        let pipe = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BUFFER,
                BUFFER,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(pipe as isize, -1);
        let listener = Listener { pipe };
        // SAFETY: reads the name, ended with zero, and opens the pipe, or
        // returns `INVALID_HANDLE_VALUE`.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                CLIENT_ACCESS,
                0,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(h as isize, -1);
        let mode = PIPE_READMODE_MESSAGE;
        // SAFETY: sets the pipe's read mode from `mode`, alive for the call.
        let set = unsafe {
            SetNamedPipeHandleState(h, &raw const mode, std::ptr::null(), std::ptr::null())
        };
        assert_ne!(set, 0);
        let client = OvFile::new(h, true).unwrap();
        let server = listener
            .accept(Duration::from_secs(5), &AtomicBool::new(false))
            .unwrap();
        (listener, client, server)
    }

    struct Panics;

    impl std::task::Wake for Panics {
        fn wake(self: std::sync::Arc<Self>) {
            panic!("a waker that panics");
        }
    }

    #[test]
    fn a_waker_that_panics_leaves_no_read_pending() {
        let (_listener, client, server) = pair("nethertun-test-panicking-waker");
        let waker = std::task::Waker::from(std::sync::Arc::new(Panics));
        // A read starts and waits on the idle pipe, and a task waits on the
        // file, until a time that does not come.
        assert!(!client.readable(Duration::ZERO).unwrap());
        crate::notify::register(
            client.waits(),
            crate::notify::Source::At(Instant::now() + Duration::from_secs(3600)),
            &waker,
            None,
        )
        .unwrap();
        // Dropping the file wakes the task, which panics; the read is
        // ended, and the pipe closed, all the same.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(client)));
        let mut closed = false;
        for _ in 0..100 {
            if server.write(&[1; 16]).is_err() {
                closed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(closed, "the client's end is still open");
    }

    #[test]
    fn a_read_signalled_before_it_ends_waits_for_its_frame() {
        let (_listener, client, server) = pair("nethertun-test-early-signal");
        // A read starts and waits on the idle pipe; its event is set while
        // it goes on.
        assert!(!client.readable(Duration::ZERO).unwrap());
        client.signal_read();
        let start = Instant::now();
        assert!(!client.readable(Duration::from_millis(300)).unwrap());
        assert!(
            start.elapsed() >= Duration::from_millis(250),
            "the wait ended at once, after {:?}",
            start.elapsed()
        );
        // A blocking read waits for the frame, rather than turn on an event
        // that stays set.
        client.signal_read();
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let mut buf = [0u8; 16];
                let n = client.read(&mut buf).unwrap();
                buf[..n].to_vec()
            });
            std::thread::sleep(Duration::from_millis(100));
            server.write(b"frame").unwrap();
            assert_eq!(reader.join().unwrap(), b"frame");
        });
    }

    #[test]
    fn a_write_signalled_before_it_ends_keeps_its_frame() {
        let (_listener, client, server) = pair("nethertun-test-early-write");
        client.set_nonblocking(true);
        // Frames go until the pipe is full and the system holds the last.
        let mut sent = 0u8;
        while client.write(&vec![sent; 60_000]).is_ok() {
            sent += 1;
            assert!(sent < 16, "every write went through");
        }
        // The write's event is set while the system still holds it, as an
        // earlier write's late event would set it: the next write fails at
        // once, more than once, and takes neither the held write's buffer
        // nor its place. One that waits keeps to its own time.
        for wait in [None, None, Some(Duration::from_millis(300))] {
            client.signal_write();
            let start = Instant::now();
            let other = vec![0xee; 60_000];
            let e = match wait {
                None => client.write(&other),
                Some(wait) => client.write_within(&other, wait),
            }
            .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
            let took = start.elapsed();
            assert!(took < Duration::from_secs(1), "{took:?}");
            assert!(
                wait.is_none_or(|w| took + Duration::from_millis(50) >= w),
                "{took:?}"
            );
        }
        let mut buf = vec![0u8; 65_536];
        for i in 0..sent {
            assert!(server.readable(Duration::from_secs(5)).unwrap());
            let n = server.read(&mut buf).unwrap();
            assert_eq!((n, &buf[..n]), (60_000, &vec![i; 60_000][..]));
        }
        // The held write has ended, and the next one goes.
        client.write(b"next").unwrap();
        assert!(server.readable(Duration::from_secs(5)).unwrap());
        let n = server.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"next");
    }

    #[test]
    fn the_wait_for_an_operation_to_end_is_bounded() {
        let (_listener, client, server) = pair("nethertun-test-no-end");
        assert!(!client.readable(Duration::ZERO).unwrap());
        // Nothing ends the read, though its event says so.
        client.signal_read();
        let start = Instant::now();
        let e = client.wait_read_done().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(start.elapsed() < Duration::from_secs(10));
        // The read goes on, and takes its frame.
        server.write(b"frame").unwrap();
        let mut buf = [0u8; 16];
        let n = client.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"frame");
    }

    #[test]
    fn a_nonblocking_write_never_waits() {
        let (_listener, client, server) = pair("nethertun-test-nonblocking-write");
        client.set_nonblocking(true);
        // The server reads nothing, so its buffer fills and a write stays
        // pending; the next fails at once rather than wait.
        let mut frame = vec![0u8; 60_000];
        let mut sent = Vec::new();
        let mut blocked = false;
        for i in 0..16u8 {
            frame.fill(i);
            let start = Instant::now();
            match client.write(&frame) {
                Ok(()) => sent.push(i),
                Err(e) => {
                    assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
                    assert!(start.elapsed() < Duration::from_secs(1));
                    blocked = true;
                    break;
                }
            }
        }
        assert!(blocked, "every write went through");
        // What was taken arrives whole, though the caller's buffer changed
        // after each write returned.
        let mut buf = vec![0u8; 65_536];
        for i in &sent {
            assert!(server.readable(Duration::from_secs(5)).unwrap());
            let n = server.read(&mut buf).unwrap();
            assert_eq!(n, 60_000);
            assert!(buf[..n].iter().all(|b| b == i), "frame {i}");
        }
        // With the pipe read, writes go through again.
        let end = Instant::now() + Duration::from_secs(5);
        while client.write(&frame).is_err() {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_stop_ends_the_wait_for_an_engine() {
        let name = wide(&name_of(Path::new("nethertun-test-stop")));
        // SAFETY: as in `pair`.
        let pipe = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BUFFER,
                BUFFER,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(pipe as isize, -1);
        let listener = Listener { pipe };
        let stop = AtomicBool::new(false);
        let start = Instant::now();
        let e = std::thread::scope(|s| {
            let waiting = s.spawn(|| listener.accept(Duration::from_secs(30), &stop));
            std::thread::sleep(Duration::from_millis(300));
            stop.store(true, Ordering::Release);
            waiting.join().unwrap().unwrap_err()
        });
        assert_eq!(e.kind(), io::ErrorKind::Interrupted, "{e}");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_client_that_left_early_does_not_stop_the_next() {
        let path = Path::new(r"\\.\pipe\nethertun-test-left-early");
        let name = wide(&name_of(path));
        // A pipe as the helper's, but with the default owner and access,
        // which this test's account may give.
        // SAFETY: reads the name, ended with zero; returns the pipe or
        // `INVALID_HANDLE_VALUE`.
        let pipe = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BUFFER,
                BUFFER,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(pipe as isize, -1);
        let listener = Listener { pipe };
        let open = || {
            // SAFETY: reads the name, ended with zero, and opens the pipe,
            // or returns `INVALID_HANDLE_VALUE`.
            unsafe {
                CreateFileW(
                    name.as_ptr(),
                    CLIENT_ACCESS,
                    0,
                    std::ptr::null_mut(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    std::ptr::null_mut(),
                )
            }
        };
        // An engine comes before the helper serves, and gives up.
        let early = open();
        assert_ne!(early as isize, -1);
        close(early);
        // The next is served all the same, within the wait.
        let client = std::thread::spawn({
            let name = name.clone();
            move || {
                for _ in 0..100 {
                    // SAFETY: as `open` above.
                    let h = unsafe {
                        CreateFileW(
                            name.as_ptr(),
                            CLIENT_ACCESS,
                            0,
                            std::ptr::null_mut(),
                            OPEN_EXISTING,
                            FILE_FLAG_OVERLAPPED,
                            std::ptr::null_mut(),
                        )
                    };
                    if h as isize != -1 {
                        return OvFile::new(h, true).is_ok();
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                false
            }
        });
        let served = listener.accept(Duration::from_secs(5), &AtomicBool::new(false));
        assert!(served.is_ok(), "{:?}", served.err());
        assert!(client.join().unwrap());
        // A wait without bound overflows no deadline.
        drop(served);
        listener.disconnect();
        assert!(connect(Path::new(r"\\.\pipe\nethertun-test-none"), Instant::now()).is_err());
        let _ = crate::deadline(Duration::MAX);
    }
}
