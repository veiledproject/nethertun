//! Handing a device from one process to another: the documentation is on
//! [`Handover`], and each system's half is its `sys::handover`.

use std::path::Path;
use std::time::Duration;

use crate::device::Device;
use crate::error::{Error, ErrorKind, Result};
use crate::{Capability, supported};

/// Hands an interface's device to a process without the system's rights.
///
/// A helper with the rights makes the interface, and an engine without them
/// reads and writes its packets. This is the helper's end.
///
/// 1. The helper makes the interface, and listens under a name that only one
///    account may open, with [`Handover::listen`].
/// 2. The engine, a process of that account, calls [`Handover::receive`] with
///    the same name, and gets a [`Device`] that behaves as the helper's did.
/// 3. The helper's [`Handover::send`] returns when the engine closes its
///    device, so call it on a thread of its own. The interface's settings
///    stay with the helper.
///
/// The same code runs on every system that supports
/// [`Capability::HandOverDevice`]. Elsewhere every call fails with
/// [`ErrorKind::Unsupported`].
///
/// # Who may take part
///
/// The account named is one account, not a group. The engine takes a device
/// only from a helper it can trust:
///
/// | System | The helper runs as |
/// |--------|--------------------|
/// | Linux, macOS outside an app's sandbox | root |
/// | Windows | an elevated administrator, or the system |
/// | Android | the app's own user, or the system's account |
/// | iOS, tvOS, visionOS, and an app's sandbox on macOS | the app's own user, with the folder of the app group given to [`crate::Setup::with_handover_folder`] in both processes |
///
/// On iOS every app runs as the user `mobile`, which is the account to name:
/// the group's folder is what keeps other apps out. On macOS name the user who
/// runs the app. An app there without a sandbox meets its extension at a path in
/// that folder, with [`Handover::listen_at`] and [`Handover::receive_at`].
///
/// # A helper without root
///
/// On Linux, and on macOS outside an app's sandbox, a helper without root names its own account, since it
/// can give its socket to no other, and the engine runs as that account too.
/// They meet at a path, with [`Handover::listen_at`] and
/// [`Handover::receive_at`], in a folder of the helper's own made with mode
/// 0700. Both calls refuse a folder that others may write, so `/tmp` does
/// not serve.
///
/// # The descriptor or a relay
///
/// On Linux the device's descriptor itself passes to the engine. Where the
/// crate does work in the device, and on every other system, the helper
/// relays the packets instead, behind the same calls. The
/// [reference](mod@crate::reference#handing-a-device-on) says when, and what
/// differs: which side ends the interface, and what a later change of the
/// description reaches.
///
/// # Examples
///
/// ```no_run
/// use std::time::Duration;
///
/// use nethertun::{Config, Handover, Tun};
///
/// // The helper, a process with the system's rights. A relaying `send`
/// // returns when the engine closes its device, and the interface lives
/// // as long.
/// fn helper() -> nethertun::Result<()> {
///     let tun = Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?))?;
///     let handover = Handover::listen("tun0", "engine")?;
///     handover.send(tun.device(), Duration::from_secs(30))
/// }
///
/// // The engine, another process, running as the account `engine`.
/// fn engine() -> nethertun::Result<()> {
///     let device = Handover::receive("tun0", Duration::from_secs(30))?;
///     let mut packet = vec![0; 65_535];
///     let n = device.read(&mut packet)?;
///     device.write(&packet[..n])
/// }
/// # let _ = (helper, engine);
/// ```
#[derive(Debug)]
pub struct Handover {
    listener: crate::sys::handover::Listener,
    /// Set by [`Handover::stop`]: a send ends as soon as it can.
    stopped: std::sync::atomic::AtomicBool,
    /// Held while a send runs: one at a time, on every system.
    sending: std::sync::Mutex<()>,
}

/// Returns the error of a system where [`Capability::HandOverDevice`] is not
/// supported.
pub(crate) fn unsupported() -> Error {
    Error::new(
        ErrorKind::Unsupported,
        format!(
            "handing a device to another process is not supported on {}",
            std::env::consts::OS
        ),
    )
}

impl Handover {
    /// Listens under `name` for a process of the account `account`, which
    /// alone may open it.
    ///
    /// - **The name** is 1 to 64 letters, digits, dots, dashes and underscores,
    ///   and does not start with a dot.
    /// - **The account** is a name, or on Linux, macOS and Android a user id,
    ///   which is taken as it is. On Android the processes of one app share its
    ///   user, which the app names by its id.
    /// - **A socket left under the name** by an earlier run that ended is
    ///   replaced. One a helper still listens at is not.
    ///
    /// # Errors
    ///
    /// Fails where the account is unknown or the system refuses, and with:
    ///
    /// - [`ErrorKind::InvalidInput`] for a name that is not valid;
    /// - [`ErrorKind::NameInUse`] where another helper listens under the name, or
    ///   on Android and Windows, where any process may take a name, another
    ///   process holds it;
    /// - [`ErrorKind::PermissionDenied`] on iOS, tvOS and visionOS, and in an
    ///   app's sandbox on macOS, where [`crate::setup`] was given no folder;
    /// - [`ErrorKind::Unsupported`] where [`Capability::HandOverDevice`] is not
    ///   supported.
    ///
    /// It fails too where the process may not listen there, as a helper without
    /// the system's account on Linux and macOS may not: that one listens with
    /// [`Handover::listen_at`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    ///
    /// use nethertun::{Config, Handover, Tun};
    ///
    /// # fn main() -> nethertun::Result<()> {
    /// let tun = Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?))?;
    /// let handover = Handover::listen("tun0", "engine")?;
    /// handover.send(tun.device(), Duration::from_secs(30))?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn listen(name: &str, account: &str) -> Result<Handover> {
        if !supported(Capability::HandOverDevice) {
            return Err(unsupported());
        }
        check(name)?;
        let listener = crate::sys::handover::Listener::named(name, account)?;
        Ok(Handover {
            listener,
            stopped: std::sync::atomic::AtomicBool::new(false),
            sending: std::sync::Mutex::new(()),
        })
    }

    /// Listens at `path` for a process of the account `account`, which alone
    /// may open it: for a helper that has no place under a name, as one without
    /// the system's account on Linux and macOS.
    ///
    /// A helper without the system's account names its own account, and a path
    /// in a folder of its own. The account is given as [`Handover::listen`]
    /// takes it.
    ///
    /// - **Keep the folders above it safe.** Only the path's own folder is
    ///   checked. Put it where no other account may change any folder above it,
    ///   since one who may rename such a folder can put another socket in the
    ///   helper's place.
    /// - **What is at the path.** A socket left there by an earlier run that ended
    ///   is replaced. One a helper still listens at, and anything else, is not.
    /// - **A lock file.** On Linux and macOS the helper holds a lock while it
    ///   listens, in a file beside the socket named for it with a dot before and
    ///   `.lock` after, which stays when it is done.
    /// - **On Windows** the path names the pipe `\\.\pipe\nethertun-` and its file
    ///   name, up to 200 characters of it, so two paths with one file name name
    ///   one pipe. The folder is not looked at.
    ///
    /// # Errors
    ///
    /// Fails where the account is unknown or the path cannot be used, and with:
    ///
    /// - [`ErrorKind::NameInUse`] where another helper listens at the path, or on
    ///   Windows, another process holds the pipe it names;
    /// - [`ErrorKind::InvalidInput`], but on Windows, whose pipes are in no
    ///   folder, where the path's folder belongs to another account, or its group
    ///   or others may write it, but for the group of an app's own folder on
    ///   Android, and where a helper without the system's account
    ///   names another account than its own or a folder that is not its own;
    /// - [`ErrorKind::Unsupported`] where [`Capability::HandOverDevice`] is not
    ///   supported.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    ///
    /// use nethertun::{Config, Handover, Tun};
    ///
    /// # fn main() -> nethertun::Result<()> {
    /// let tun = Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?))?;
    /// // A helper running as the account `vpn`, in a folder of its own that
    /// // no one else may write; the engine runs as `vpn` too.
    /// let handover = Handover::listen_at("/home/vpn/run/tun0.sock", "vpn")?;
    /// handover.send(tun.device(), Duration::from_secs(30))?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn listen_at(path: impl AsRef<Path>, account: &str) -> Result<Handover> {
        if !supported(Capability::HandOverDevice) {
            return Err(unsupported());
        }
        let listener = crate::sys::handover::Listener::new(path.as_ref(), account)?;
        Ok(Handover {
            listener,
            stopped: std::sync::atomic::AtomicBool::new(false),
            sending: std::sync::Mutex::new(()),
        })
    }

    /// Waits at most `timeout` for the account's process, sends it `device`,
    /// and returns once the engine closes its device, on every system.
    ///
    /// Call it on a thread of its own, and drop the interface once it returns.
    /// [`Handover::stop`] ends it sooner. A process of another account that
    /// connects is refused.
    ///
    /// **Let the engine alone read the device meanwhile**, or the packets split
    /// between the two. What the engine holds depends on the system:
    ///
    /// - **On Linux**, the device's own descriptor. The engine keeps it after a
    ///   stop, and shares the open file with the helper: whether it blocks, as
    ///   [`Device::set_nonblocking`] sets it, is one setting for both.
    /// - **On other systems**, and on Linux for an emulated TAP interface or a
    ///   device that ignores advertisements or takes routes alone from them, one
    ///   end of a relay. A
    ///   full device can lose a packet. The relay ends with the send, and the
    ///   engine's reads then fail with [`ErrorKind::Gone`].
    ///
    /// # Errors
    ///
    /// Fails where the device cannot be handed on, and with:
    ///
    /// - [`ErrorKind::TimedOut`] where no process of the account comes in time;
    /// - [`ErrorKind::Refused`] where another send of this handover runs, on
    ///   another thread;
    /// - [`ErrorKind::Stopped`] where the handover was stopped before a process
    ///   came or before this call;
    /// - [`ErrorKind::Unsupported`] where [`Capability::HandOverDevice`] is not
    ///   supported.
    ///
    /// A relay also fails where the system refuses its thread, whose engine then
    /// finds its device closed, or refuses to carry a packet or frame for its
    /// length, as one does whose largest socket buffer an administrator lowered
    /// below it.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    ///
    /// use nethertun::{Config, Handover, Tun};
    ///
    /// # fn main() -> nethertun::Result<()> {
    /// let tun = Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?))?;
    /// let handover = Handover::listen("tun0", "engine")?;
    /// // Returns when the engine closes its device; the interface goes after.
    /// handover.send(tun.device(), Duration::from_secs(30))?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn send(&self, device: &Device, timeout: Duration) -> Result<()> {
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return Err(Error::new(
                ErrorKind::Stopped,
                "the handover was stopped before an engine came",
            ));
        }
        let _sending = match self.sending.try_lock() {
            Ok(guard) => guard,
            // The lock guards nothing that a panic leaves broken.
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                return Err(Error::new(
                    ErrorKind::Refused,
                    "another send of this handover runs: one at a time",
                ));
            }
        };
        self.listener.send(device, timeout, &self.stopped)
    }

    /// Ends the handover for good: a [`Handover::send`] in progress, from
    /// another thread, returns as soon as it can, and every later one fails
    /// at once with [`ErrorKind::Stopped`], before it accepts an engine. To
    /// hand a device over again, drop this handover and listen anew.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    ///
    /// use nethertun::{Config, Handover, Tun};
    ///
    /// # fn main() -> nethertun::Result<()> {
    /// let tun = Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?))?;
    /// let handover = Handover::listen("tun0", "engine")?;
    /// std::thread::scope(|s| {
    ///     let sending = s.spawn(|| handover.send(tun.device(), Duration::from_secs(30)));
    ///     // Later, such as when the program is told to stop:
    ///     handover.stop();
    ///     // The send ends: with `Ok` where it relayed until the stop, and
    ///     // with an error where the stop came before an engine, or the
    ///     // relay failed, which the program still reports.
    ///     if let Err(e) = sending.join().expect("the sending thread panicked") {
    ///         eprintln!("the handover ended: {e}");
    ///     }
    /// });
    /// # Ok(())
    /// # }
    /// ```
    pub fn stop(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Connects to the helper listening under `name`, and receives the device
    /// it sends, waiting at most `timeout` in all, for the connection too.
    ///
    /// The helper must listen first.
    ///
    /// # Errors
    ///
    /// Fails where no helper listens, where what comes is not a device the crate
    /// knows, and with:
    ///
    /// - [`ErrorKind::InvalidInput`] for a name that is not valid;
    /// - [`ErrorKind::TimedOut`] where nothing comes in time;
    /// - [`ErrorKind::PermissionDenied`] where the process listening there is not
    ///   one a helper may be, or on iOS, tvOS and visionOS, and in an app's
    ///   sandbox on macOS, where [`crate::setup`] was given no folder;
    /// - [`ErrorKind::Unsupported`] where [`Capability::HandOverDevice`] is not
    ///   supported.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    ///
    /// use nethertun::Handover;
    ///
    /// # fn main() -> nethertun::Result<()> {
    /// let device = Handover::receive("tun0", Duration::from_secs(30))?;
    /// let mut packet = vec![0; 65_535];
    /// let n = device.read(&mut packet)?;
    /// device.write(&packet[..n])?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn receive(name: &str, timeout: Duration) -> Result<Device> {
        if !supported(Capability::HandOverDevice) {
            return Err(unsupported());
        }
        check(name)?;
        crate::sys::handover::receive_named(name, timeout)
    }

    /// Connects to a helper listening at `path`, as [`Handover::listen_at`]
    /// listens, and receives the device it sends, waiting at most `timeout`
    /// in all, for the connection too.
    ///
    /// The helper must listen first.
    ///
    /// # Errors
    ///
    /// Fails where no helper listens, where what comes is not a device the crate
    /// knows, and with:
    ///
    /// - [`ErrorKind::TimedOut`] where nothing comes in time;
    /// - [`ErrorKind::InvalidInput`] where the path's folder, on every system but
    ///   Windows, belongs to neither the system's account nor this
    ///   process's, or its group or others may write it, as
    ///   [`Handover::listen_at`] refuses it;
    /// - [`ErrorKind::PermissionDenied`] where the process listening at `path` is
    ///   not one a helper may be;
    /// - [`ErrorKind::Unsupported`] where [`Capability::HandOverDevice`] is not
    ///   supported.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    ///
    /// use nethertun::Handover;
    ///
    /// # fn main() -> nethertun::Result<()> {
    /// let device = Handover::receive_at("/home/vpn/run/tun0.sock", Duration::from_secs(30))?;
    /// # let _ = device;
    /// # Ok(())
    /// # }
    /// ```
    pub fn receive_at(path: impl AsRef<Path>, timeout: Duration) -> Result<Device> {
        if !supported(Capability::HandOverDevice) {
            return Err(unsupported());
        }
        crate::sys::handover::receive(path.as_ref(), timeout)
    }
}

/// Fails with [`ErrorKind::InvalidInput`] where `name` is not a handover's
/// name: 1 to [`crate::MAX_HANDOVER_NAME`] letters, digits, dots, dashes and underscores,
/// not starting with a dot, so that it is one file name on every system.
fn check(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name.len() <= crate::MAX_HANDOVER_NAME
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if valid {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidInput,
            format!(
                "{name:?} is not a handover's name: 1 to {} letters, digits, dots, dashes and underscores, not starting with a dot",
                crate::MAX_HANDOVER_NAME
            ),
        ))
    }
}

/// What every system's handover shares: the message beside a device, and
/// the relay of packets or frames through a channel to the engine.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos",
    windows
))]
pub(crate) mod wire {
    use std::time::Duration;

    use crate::device::{Device, Kind, MAX_FRAME};
    use crate::error::{Error, ErrorKind, Result};

    /// The version of the message beside a device.
    const VERSION: u8 = 1;
    /// How the system made a device that a helper relays, rather than
    /// hands on.
    pub(crate) const RELAYED: u8 = 3;
    /// How often a relay looks whether its other direction has ended.
    pub(crate) const RELAY_POLL: Duration = Duration::from_millis(200);

    /// Returns the message beside a device of `kind`, made as `flavor`
    /// says.
    pub(crate) fn hello(kind: Kind, flavor: u8) -> [u8; 3] {
        let kind = match kind {
            Kind::Tun => 0,
            Kind::Tap => 1,
        };
        [VERSION, kind, flavor]
    }

    /// Reads the message beside a device: its kind and how it was made.
    pub(crate) fn read_hello(message: &[u8]) -> Result<(Kind, u8)> {
        let [version, kind, flavor] = message[..] else {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "the helper sent a message of another form",
            ));
        };
        if version != VERSION {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "the helper sent a message of another version",
            ));
        }
        let kind = match kind {
            0 => Kind::Tun,
            1 => Kind::Tap,
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "the helper named no kind of device",
                ));
            }
        };
        Ok((kind, flavor))
    }

    /// The helper's end of a relay: a named pipe on Windows, a datagram
    /// socket elsewhere, each message one packet or frame. A write waits a
    /// bounded time for room, and then fails with
    /// [`std::io::ErrorKind::WouldBlock`] or
    /// [`std::io::ErrorKind::TimedOut`].
    pub(crate) trait Channel: Sync {
        fn readable(&self, timeout: Duration) -> std::io::Result<bool>;
        fn read(&self, buf: &mut [u8]) -> std::io::Result<usize>;
        fn write(&self, packet: &[u8]) -> std::io::Result<()>;
    }

    /// Relays packets or frames between `device` and the engine's end, each
    /// one message, until the engine closes its end, either side fails, or
    /// `stop` is set. A closed end ends the relay as it should; a device
    /// that is gone ends it with its error, and a packet the device or the
    /// engine's end refuses is dropped, as a network drops one.
    ///
    /// Neither direction waits longer than [`RELAY_POLL`] at a time without
    /// looking at `stop` and at the other's end: a wait for the device
    /// returns once a packet it handles itself gives nothing to read, and
    /// a write to an engine that reads nothing is tried again.
    pub(crate) fn relay(
        device: &Device,
        pipe: &impl Channel,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let done = AtomicBool::new(false);
        // The interface may close while the engine reads or sends nothing, or
        // sends without a pause: neither direction waits for the other to
        // see it.
        let over =
            || done.load(Ordering::Acquire) || stop.load(Ordering::Acquire) || device.is_closed();
        std::thread::scope(|scope| {
            let up = spawn_relay(scope, || -> Result<()> {
                let mut buf = vec![0u8; MAX_FRAME];
                while !over() {
                    // The read never waits past the look: a packet another
                    // reader took first leaves it nothing, and the relay
                    // looks at `stop` again.
                    let n = match device.relay_read(&mut buf, RELAY_POLL) {
                        Ok(Some(n)) => n,
                        Ok(None) => continue,
                        Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                        Err(e) => return Err(e),
                    };
                    if !deliver(pipe, &buf[..n], &over)? {
                        break;
                    }
                }
                Ok(())
            })?;
            // One byte more than the longest frame: a message that fills it
            // was longer than any frame, and was cut.
            let mut buf = vec![0u8; MAX_FRAME + 1];
            let down = loop {
                if stop.load(Ordering::Acquire) || device.is_closed() || up.is_finished() {
                    break Ok(());
                }
                match pipe.readable(RELAY_POLL) {
                    Ok(false) => {}
                    Ok(true) => match pipe.read(&mut buf) {
                        // Too long to be a frame: dropped whole, never
                        // passed on cut.
                        Ok(n) if n > MAX_FRAME => {}
                        Ok(n) => {
                            if let Err(e) = device.write_packet(&buf[..n], true)
                                && e.kind() == ErrorKind::Gone
                            {
                                break Err(e);
                            }
                        }
                        // The engine closed its end.
                        Err(_) => break Ok(()),
                    },
                    Err(_) => break Ok(()),
                }
            };
            done.store(true, Ordering::Release);
            let up = up.join().unwrap_or_else(|_| {
                Err(Error::new(
                    ErrorKind::Other,
                    "the relay's thread to the engine panicked",
                ))
            });
            if device.is_closed() {
                return Err(crate::device::stopped());
            }
            down.and(up)
        })
    }

    /// `ENOBUFS`, which a send to a full datagram socket fails with on
    /// macOS.
    const ENOBUFS: i32 = if cfg!(target_vendor = "apple") {
        55
    } else {
        105
    };
    /// `EMSGSIZE`, which a send of a message longer than a socket's buffer
    /// fails with.
    const EMSGSIZE: i32 = if cfg!(target_vendor = "apple") {
        40
    } else {
        90
    };
    /// How long a write to an engine whose socket was full waits before it
    /// is tried again.
    const FULL_WAIT: Duration = Duration::from_millis(1);

    /// Starts the relay's thread to the engine in `scope`.
    ///
    /// # Errors
    ///
    /// Fails where the system refuses the thread: the relay then ends
    /// before it begins, and the engine's end closes.
    fn spawn_relay<'scope, 'env, T: Send + 'scope>(
        scope: &'scope std::thread::Scope<'scope, 'env>,
        f: impl FnOnce() -> T + Send + 'scope,
    ) -> Result<std::thread::ScopedJoinHandle<'scope, T>> {
        #[cfg(test)]
        if REFUSE.take() {
            return Err(Error::system(
                "starting the relay",
                std::io::Error::other("refused for the test"),
            ));
        }
        std::thread::Builder::new()
            .name(String::from("nethertun relay"))
            .spawn_scoped(scope, f)
            .map_err(|e| Error::system("starting the relay", e))
    }

    #[cfg(test)]
    thread_local! {
        /// Whether the next relay's thread on this thread is refused, as a
        /// system out of threads refuses it.
        pub(crate) static REFUSE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Writes `packet` to the engine's end, whose writes wait at most
    /// [`RELAY_POLL`] each, trying again while the engine reads nothing and
    /// `over` is false. Returns whether the relay goes on: a packet the end
    /// refuses is dropped, and any other failure is the engine's end
    /// closed.
    ///
    /// # Errors
    ///
    /// Fails where the system refuses the packet for its length: its limit
    /// on a socket's buffer is below what the device carries.
    fn deliver(pipe: &impl Channel, packet: &[u8], over: &dyn Fn() -> bool) -> Result<bool> {
        loop {
            match pipe.write(packet) {
                Ok(()) => return Ok(true),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if over() {
                        return Ok(false);
                    }
                }
                // A full datagram socket on macOS fails at once rather than
                // wait for the engine to read: the engine is behind, not
                // gone, and the write is tried again a moment later.
                Err(e) if e.raw_os_error() == Some(ENOBUFS) => {
                    if over() {
                        return Ok(false);
                    }
                    std::thread::sleep(FULL_WAIT);
                }
                Err(e) if cfg!(unix) && e.raw_os_error() == Some(EMSGSIZE) => {
                    return Err(Error::system(
                        format!(
                            "relaying {} bytes to the engine, more than the system's largest socket buffer takes",
                            packet.len()
                        ),
                        e,
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => return Ok(true),
                Err(_) => return Ok(false),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A channel whose first writes fail as a full datagram socket on
        /// macOS does, and that keeps what it takes.
        struct Full {
            refusals: std::sync::Mutex<usize>,
            took: std::sync::Mutex<Vec<Vec<u8>>>,
        }

        impl Channel for Full {
            fn readable(&self, _: Duration) -> std::io::Result<bool> {
                Ok(false)
            }

            fn read(&self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::WouldBlock.into())
            }

            fn write(&self, packet: &[u8]) -> std::io::Result<()> {
                let mut refusals = self.refusals.lock().unwrap();
                if *refusals > 0 {
                    *refusals -= 1;
                    return Err(std::io::Error::from_raw_os_error(ENOBUFS));
                }
                self.took.lock().unwrap().push(packet.to_vec());
                Ok(())
            }
        }

        #[test]
        fn an_engine_behind_is_written_to_again_and_not_taken_as_gone() {
            let full = Full {
                refusals: std::sync::Mutex::new(3),
                took: std::sync::Mutex::new(Vec::new()),
            };
            assert!(deliver(&full, b"packet", &|| false).unwrap());
            assert_eq!(full.took.lock().unwrap().as_slice(), [b"packet".to_vec()]);
            // A stop ends the wait for room.
            *full.refusals.lock().unwrap() = usize::MAX;
            assert!(!deliver(&full, b"packet", &|| true).unwrap());
        }

        #[test]
        fn a_hello_is_read_back_and_a_wrong_one_is_refused() {
            for kind in [Kind::Tun, Kind::Tap] {
                assert_eq!(read_hello(&hello(kind, RELAYED)).unwrap(), (kind, RELAYED));
            }
            for bad in [
                &[][..],
                &[VERSION, 0],
                &[VERSION, 0, 0, 0],
                &[VERSION + 1, 0, 0],
                &[VERSION, 2, 0],
            ] {
                let e = read_hello(bad).unwrap_err();
                assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_stopped_handover_refuses_every_later_send_at_once() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("nethertun-stopped-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let me = crate::sys::fdpass::euid().to_string();
        let handover = Handover::listen_at(dir.join("s.sock"), &me).unwrap();
        let (inner, _system) = crate::device::tests::over_pair(crate::Kind::Tun);
        let device = Device::new(inner, crate::Kind::Tun);
        handover.stop();
        for _ in 0..2 {
            let start = std::time::Instant::now();
            let e = handover.send(&device, Duration::from_secs(5)).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Stopped, "{e}");
            assert!(start.elapsed() < Duration::from_secs(1));
        }
        drop(handover);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        windows
    ))]
    #[test]
    fn a_message_beside_a_device_is_read_whole_or_refused() {
        let hello = wire::hello(crate::Kind::Tap, wire::RELAYED);
        assert_eq!(
            wire::read_hello(&hello).unwrap(),
            (crate::Kind::Tap, wire::RELAYED)
        );
        // Cut at every length, longer, and each byte changed.
        for n in 0..hello.len() {
            assert!(wire::read_hello(&hello[..n]).is_err());
        }
        assert!(wire::read_hello(&[hello.as_slice(), &[0]].concat()).is_err());
        for at in 0..2 {
            for b in 0..=u8::MAX {
                let mut m = hello;
                m[at] = b;
                if m != hello {
                    let r = wire::read_hello(&m);
                    assert!(at == 1 && b == 0 && r.is_ok() || r.is_err(), "{m:?}");
                }
            }
        }
    }

    #[test]
    fn a_name_is_one_file_name_on_every_system() {
        for good in [
            "nt0",
            "a",
            "engine.sock",
            "my_vpn-2",
            &"x".repeat(crate::MAX_HANDOVER_NAME),
        ] {
            assert!(check(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            ".hidden",
            "a/b",
            r"a\b",
            "a b",
            "..",
            "ä",
            "a\0b",
            &"x".repeat(crate::MAX_HANDOVER_NAME + 1),
        ] {
            assert_eq!(
                check(bad).unwrap_err().kind(),
                ErrorKind::InvalidInput,
                "{bad:?}"
            );
        }
    }
}
