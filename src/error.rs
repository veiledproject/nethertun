//! The crate's errors, the same on every system.

use std::borrow::Cow;
use std::fmt;
use std::io;

/// Marks an operation that failed before it changed anything or that
/// the backend already undid. Its caller restores only its own records.
#[derive(Debug)]
pub(crate) struct TakenBack(pub(crate) io::Error);

impl fmt::Display for TakenBack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for TakenBack {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

/// Returns whether `e` is a [`TakenBack`].
pub(crate) fn taken_back(e: &io::Error) -> bool {
    matches!(e.get_ref(), Some(r) if r.is::<TakenBack>())
}

/// Returns the system's error a [`TakenBack`] holds, with its code, or `e`
/// where it is none.
pub(crate) fn untaken(e: io::Error) -> io::Error {
    if !taken_back(&e) {
        return e;
    }
    let Some(inner) = e.into_inner() else {
        return io::Error::other("the system's side took a change back");
    };
    match inner.downcast::<TakenBack>() {
        Ok(taken) => taken.0,
        Err(other) => io::Error::other(other),
    }
}

/// What went wrong, the same on every system.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The system cannot do this. [`crate::supported`] says so beforehand
    /// for a capability; where the arguments or what the system holds
    /// decide, as for a combination a tunnel cannot hold, the capability's
    /// documentation says so.
    Unsupported,
    /// The process may not do this, such as make an interface without the
    /// system's administrator rights.
    PermissionDenied,
    /// The description or an argument is wrong, such as an address that
    /// does not fit its prefix or an MTU out of range.
    InvalidInput,
    /// Another interface already has the name asked for, or another
    /// helper listens under the handover's name or at its path. An app holds one
    /// tunnel, on Android and in an Apple packet tunnel, and a second gets this
    /// whatever its name.
    NameInUse,
    /// The interface, its device, or something else named is not there,
    /// such as an account, a file or a helper.
    Gone,
    /// The system refused a change, such as a route or an address that is
    /// there already or that it cannot reach, or the description breaks a
    /// rule the crate holds every system to, such as a gateway outside the
    /// interface's networks.
    Refused,
    /// After a change, the system does not hold what was set.
    Mismatch,
    /// A non-blocking device has nothing to read, or no room to write.
    WouldBlock,
    /// What was waited for did not come in time, such as the other side of
    /// a handover or the system's answer.
    TimedOut,
    /// The program stopped it: [`crate::Tun::close`] closed the interface, or
    /// [`crate::Handover::stop`] ended a send.
    Stopped,
    /// A failure no other kind names, such as an error of the system's
    /// device or a lock a panic poisoned; the message says what went wrong,
    /// and the source, where there is one, what the system reported.
    Other,
}

/// An error of the crate: its kind, what was being done, and what the
/// system reported, where it did.
///
/// Its `Display` says what was being done, and its
/// [`source`](std::error::Error::source) is the system's error, so a report
/// that walks the chain names each once.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    message: Cow<'static, str>,
    source: Option<io::Error>,
}

/// The crate's result.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Returns an error of `kind` with `message`, such as for a program that
    /// stands in for the crate behind an interface of its own in its tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::{Error, ErrorKind};
    ///
    /// let e = Error::new(ErrorKind::Gone, "the interface tun0 is gone");
    /// assert_eq!(e.kind(), ErrorKind::Gone);
    /// assert_eq!(e.to_string(), "the interface tun0 is gone");
    /// ```
    pub fn new(kind: ErrorKind, message: impl Into<Cow<'static, str>>) -> Error {
        Error {
            kind,
            message: message.into(),
            source: None,
        }
    }

    /// Returns the error of a system call that failed while doing `what`,
    /// with its kind read from what the system reported.
    pub(crate) fn system(what: impl Into<Cow<'static, str>>, e: io::Error) -> Error {
        Error {
            kind: kind_of(&e),
            message: what.into(),
            source: Some(e),
        }
    }

    /// Returns this error of a change that failed, saying that undoing the
    /// change failed too with `undo`, so the system may hold part of it.
    pub(crate) fn and_not_undone(mut self, undo: &Error) -> Error {
        self.message = format!(
            "{}; undoing the change failed too, so part of it may remain: {undo}",
            self.message
        )
        .into();
        self
    }

    /// Returns an error of making an interface, `what`, from what the
    /// system reported: there alone, a name in use or a device busy is
    /// [`ErrorKind::NameInUse`].
    pub(crate) fn making(what: impl Into<Cow<'static, str>>, e: io::Error) -> Error {
        #[cfg(unix)]
        let taken = matches!(e.raw_os_error(), Some(17 | 16));
        #[cfg(not(unix))]
        let taken = false;
        let taken = taken || e.kind() == io::ErrorKind::AlreadyExists;
        let mut error = Error::system(what, e);
        if taken {
            error.kind = ErrorKind::NameInUse;
        }
        error
    }

    /// Returns the error of a device's read or write that failed doing
    /// `what`: a reset is what a relay's socket gives once its other end
    /// closed, as macOS's datagram socket says, and the device is gone, as
    /// an empty read of one says on Linux. A reset from any other call is
    /// no such thing, and keeps the kind [`Error::system`] gives it.
    pub(crate) fn device(what: impl Into<Cow<'static, str>>, e: io::Error) -> Error {
        let reset = e.kind() == io::ErrorKind::ConnectionReset;
        let mut error = Error::system(what, e);
        if reset {
            error.kind = ErrorKind::Gone;
        }
        error
    }

    /// Returns an error of listening for a handover, `what`, from what the
    /// system reported: there, an address in use is another helper
    /// listening under the name, [`ErrorKind::NameInUse`].
    #[cfg_attr(
        not(any(target_os = "android", windows, test)),
        expect(dead_code, reason = "a lock tells a helper at a path apart elsewhere")
    )]
    pub(crate) fn listening(what: impl Into<Cow<'static, str>>, e: io::Error) -> Error {
        let taken = e.kind() == io::ErrorKind::AddrInUse;
        let mut error = Error::system(what, e);
        if taken {
            error.kind = ErrorKind::NameInUse;
        }
        error
    }

    /// Returns what went wrong.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use nethertun::{Config, ErrorKind, Tun};
    ///
    /// match Tun::create(&Config::new("tun0")) {
    ///     Err(e) if e.kind() == ErrorKind::PermissionDenied => eprintln!("needs root: {e}"),
    ///     other => drop(other),
    /// }
    /// ```
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the system's error code, where the system reported one: an
    /// `errno` on Unix, a Windows error code on Windows, also where the
    /// crate's own context, such as a system program that could not be
    /// started, wraps it.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use nethertun::{Config, Tun};
    ///
    /// if let Err(e) = Tun::create(&Config::new("tun0")) {
    ///     eprintln!("{e} (system code {:?})", e.raw_os_error());
    /// }
    /// ```
    pub fn raw_os_error(&self) -> Option<i32> {
        let e = self.source.as_ref()?;
        e.raw_os_error().or_else(|| {
            e.get_ref()?
                .source()?
                .downcast_ref::<io::Error>()?
                .raw_os_error()
        })
    }
}

/// Reads an error's kind from what the system reported.
fn kind_of(e: &io::Error) -> ErrorKind {
    #[cfg(unix)]
    {
        // The codes are POSIX's, the same on Linux, macOS, Android and iOS:
        // ENODEV, ENXIO and EBADF.
        if let Some(19 | 6 | 9) = e.raw_os_error() {
            return ErrorKind::Gone;
        }
    }
    // EBADFD: what a TUN or TAP device answers once its interface went from
    // under it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if e.raw_os_error() == Some(77) {
        return ErrorKind::Gone;
    }
    match e.kind() {
        io::ErrorKind::Unsupported => ErrorKind::Unsupported,
        io::ErrorKind::PermissionDenied => ErrorKind::PermissionDenied,
        io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
        io::ErrorKind::NotFound | io::ErrorKind::UnexpectedEof => ErrorKind::Gone,
        io::ErrorKind::WouldBlock => ErrorKind::WouldBlock,
        io::ErrorKind::TimedOut => ErrorKind::TimedOut,
        // The system turned the change down: what was asked is there
        // already, busy, or not reachable from here.
        io::ErrorKind::AlreadyExists
        | io::ErrorKind::ResourceBusy
        | io::ErrorKind::AddrInUse
        | io::ErrorKind::AddrNotAvailable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::ConnectionRefused => ErrorKind::Refused,
        _ => ErrorKind::Other,
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        let kind = match e.kind {
            ErrorKind::Unsupported => io::ErrorKind::Unsupported,
            ErrorKind::PermissionDenied => io::ErrorKind::PermissionDenied,
            ErrorKind::InvalidInput => io::ErrorKind::InvalidInput,
            ErrorKind::NameInUse => io::ErrorKind::AlreadyExists,
            ErrorKind::Gone => io::ErrorKind::NotFound,
            ErrorKind::WouldBlock => io::ErrorKind::WouldBlock,
            ErrorKind::TimedOut => io::ErrorKind::TimedOut,
            ErrorKind::Refused | ErrorKind::Mismatch | ErrorKind::Stopped | ErrorKind::Other => {
                io::ErrorKind::Other
            }
        };
        io::Error::new(kind, e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_systems_errors_get_the_crates_kinds() {
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(
            Error::system("making tun0", denied).kind(),
            ErrorKind::PermissionDenied
        );
        let e = Error::new(ErrorKind::Unsupported, "TAP is not supported here");
        assert_eq!(e.kind(), ErrorKind::Unsupported);
        let io: io::Error = e.into();
        assert_eq!(io.kind(), io::ErrorKind::Unsupported);
    }

    #[cfg(unix)]
    #[test]
    fn a_taken_name_and_a_gone_device_are_told_apart() {
        let taken = || io::Error::from_raw_os_error(17);
        assert_eq!(Error::making("x", taken()).kind(), ErrorKind::NameInUse);
        // Elsewhere, something there already is a refusal.
        assert_eq!(Error::system("x", taken()).kind(), ErrorKind::Refused);
        let gone = io::Error::from_raw_os_error(19);
        assert_eq!(Error::system("x", gone).kind(), ErrorKind::Gone);
        // A relay's socket whose other end closed, as macOS says it, and
        // a reset from any other call, which is no device gone.
        let reset = || io::Error::from(io::ErrorKind::ConnectionReset);
        assert_eq!(Error::device("x", reset()).kind(), ErrorKind::Gone);
        assert_eq!(Error::system("x", reset()).kind(), ErrorKind::Other);
        // A failure the system does not tell as a refusal is no refusal.
        let io_error = io::Error::from_raw_os_error(5);
        assert_eq!(Error::system("x", io_error).kind(), ErrorKind::Other);
    }

    #[test]
    fn a_name_another_helper_listens_under_is_in_use() {
        let taken = || io::Error::from(io::ErrorKind::AddrInUse);
        assert_eq!(Error::listening("x", taken()).kind(), ErrorKind::NameInUse);
        assert_eq!(Error::system("x", taken()).kind(), ErrorKind::Refused);
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(
            Error::listening("x", denied).kind(),
            ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn a_chain_names_the_systems_error_once() {
        use std::error::Error as _;
        let e = Error::system("making nt0", io::Error::other("the system's text"));
        assert_eq!(e.to_string(), "making nt0");
        assert_eq!(e.source().unwrap().to_string(), "the system's text");
        assert_eq!(Error::new(ErrorKind::Gone, "x").raw_os_error(), None);
        #[cfg(unix)]
        assert_eq!(
            Error::system("x", io::Error::from_raw_os_error(1)).raw_os_error(),
            Some(1)
        );
    }
}
