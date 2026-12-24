//! The one step a program takes for the system it runs on: what the
//! system needs that the program carries, given once at the start.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::error::{Error, Result};
use crate::sys;
use crate::tunnel::{Handed, SystemTunnel};

/// The tunnel the last call of [`setup`] gave, where it applies on this
/// system.
static TUNNEL: Mutex<Option<SystemTunnel>> = Mutex::new(None);

/// The folder of the handovers by name that a call of [`setup`] gave last.
static HANDOVER_FOLDER: Mutex<Option<PathBuf>> = Mutex::new(None);

/// What a program gives the crate for the system it runs on, once, before
/// it makes an interface.
///
/// Every part exists on every system, so the same code builds everywhere.
/// Each takes effect where it applies and is ignored elsewhere, and a
/// program gives only the parts it has. A desktop program that ships
/// `wintun.dll` beside itself needs no setup at all.
///
/// # Examples
///
/// ```no_run
/// use nethertun::{Config, Setup, Tun};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // A program that carries Wintun in its binary, as with
/// // `include_bytes!("wintun.dll")`, gives it here; Windows takes it, and
/// // every other system ignores it.
/// # let wintun: &[u8] = &[];
/// nethertun::setup(&Setup::new().with_wintun(wintun))?;
/// let tun = Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?))?;
/// # let _ = tun;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Default)]
pub struct Setup<'a> {
    wintun: Option<&'a [u8]>,
    tunnel: Tunnel,
    handover_folder: Option<&'a Path>,
}

/// What a [`Setup`] does with the tunnel the system handed the app.
#[derive(Clone, Debug, Default)]
enum Tunnel {
    /// Leaves it as an earlier setup gave it.
    #[default]
    Keep,
    Give(SystemTunnel),
    /// Takes it away: the interfaces made from then on are the system's own.
    Clear,
}

impl<'a> Setup<'a> {
    /// Returns a setup that gives nothing.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::Setup;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// nethertun::setup(&Setup::new())?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new() -> Setup<'a> {
        Setup::default()
    }

    /// Gives the crate `dll`, a `wintun.dll` the program carries in its own
    /// binary, such as with `include_bytes!`, rather than one beside the
    /// program.
    ///
    /// Windows makes TUN interfaces with Wintun. A program that gives no library
    /// here uses the `wintun.dll` beside it or in the system's folder. Every
    /// other system ignores it.
    ///
    /// - **Only from your own build.** The crate installs and loads what it is
    ///   given with an administrator's rights, so never take `dll` from a file
    ///   another account may write, such as one in the working directory.
    /// - **Before the first interface.** Call [`setup`] before the first TUN or
    ///   emulated TAP interface.
    /// - **Where it goes.** As an administrator, [`setup`] writes the library to a
    ///   folder of Program Files that only administrators may write, named after
    ///   its SHA-256. The crate checks its hash before loading it by that path
    ///   alone.
    /// - **One copy for the process.** Windows keeps the first library loaded.
    ///   Giving the same bytes again succeeds. Switching to another copy, even
    ///   from a DLL beside the program, fails with
    ///   [`crate::ErrorKind::Refused`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use nethertun::Setup;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// // The library comes from the program's own build, carried in its
    /// // binary, never from a file another account may write.
    /// # const WINTUN: &[u8] = &[];
    /// # /*
    /// const WINTUN: &[u8] = include_bytes!("../dist/wintun.dll");
    /// # */
    /// nethertun::setup(&Setup::new().with_wintun(WINTUN))?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_wintun(mut self, dll: &'a [u8]) -> Setup<'a> {
        self.wintun = Some(dll);
        self
    }

    /// Gives the crate the tunnel the system handed the app: on Android the
    /// app's `VpnService`, and on Apple's phones, tablets, TVs and headsets, and
    /// in a Network Extension on macOS, its `NEPacketTunnelProvider`.
    ///
    /// The interfaces the program makes from then on are that tunnel: the crate
    /// builds the system's own settings from each description and takes the
    /// tunnel's device. A tunnel of another system is ignored.
    ///
    /// - **Give it an address.** Android establishes no tunnel without one, and
    ///   a packet tunnel takes routes of an IP version only beside an address of
    ///   that version. A description without one fails with
    ///   [`crate::ErrorKind::InvalidInput`] there.
    /// - **Give it before any other call.** In an app's Network Extension on
    ///   macOS, what [`crate::supported`] answers and where a [`crate::Tag`] is
    ///   kept follow from it.
    /// - **On Android** the crate also reads the system's interfaces and routes,
    ///   and binds sockets, through the app's context, which it takes from the
    ///   service.
    /// - **How long it is kept.** The setup keeps the tunnel, and with it the
    ///   crate's own reference to what the system handed the app, until a later
    ///   [`setup`] replaces or clears it.
    /// - **Its descriptor**, which the device duplicates, is made non-blocking
    ///   for every holder, as [`crate::Device::set_nonblocking`] says.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::ffi::c_void;
    ///
    /// use nethertun::{Setup, SystemTunnel};
    ///
    /// /// Called from the app's `VpnService` through JNI, with the VM from
    /// /// `GetJavaVM` and the service's `this`.
    /// ///
    /// /// # Safety
    /// ///
    /// /// `java_vm` must be the process's `JavaVM *`, valid while the
    /// /// process lives, and `service` a JNI reference to the app's
    /// /// `VpnService`, valid on this thread for the length of the call: a
    /// /// global reference, or a local one of the JNI call the thread is
    /// /// in.
    /// unsafe fn start(java_vm: *mut c_void, service: *mut c_void) -> nethertun::Result<()> {
    ///     // SAFETY: the VM lives with the process and the service is
    ///     // valid for the call, as the caller promises; the crate takes its
    ///     // own reference to the service.
    ///     let tunnel = unsafe { SystemTunnel::android(java_vm, service) }?;
    ///     nethertun::setup(&Setup::new().with_system_tunnel(tunnel))
    /// }
    /// # let _ = start;
    /// ```
    #[must_use]
    pub fn with_system_tunnel(mut self, tunnel: SystemTunnel) -> Setup<'a> {
        self.tunnel = Tunnel::Give(tunnel);
        self
    }

    /// Takes away the tunnel an earlier [`setup`] gave: the interfaces the
    /// program makes from then on are the system's own, as on a desktop,
    /// and on Android, iOS, tvOS and visionOS, where an app makes no other, fail with
    /// [`crate::ErrorKind::PermissionDenied`]. Interfaces already made keep
    /// their tunnel.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::Setup;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// // A program that ran inside a Network Extension, once it no longer
    /// // does.
    /// nethertun::setup(&Setup::new().without_system_tunnel())?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn without_system_tunnel(mut self) -> Setup<'a> {
        self.tunnel = Tunnel::Clear;
        self
    }

    /// Gives the crate `folder`, where [`crate::Handover::listen`] and
    /// [`crate::Handover::receive`] meet by name on iOS, tvOS and visionOS, and
    /// in an app's sandbox on macOS: the folder of an app group, which an app and
    /// its extension alone share.
    ///
    /// Every other program ignores it, and meets where [`crate::Handover`] says.
    ///
    /// - **The same in both processes.** Give the path that
    ///   `containerURL(forSecurityApplicationGroupIdentifier:)` returns, or a
    ///   folder in it whose path is at most 86 bytes long, as a socket's path
    ///   may hold no more with the name.
    /// - **No folder that others reach.** Every app on iOS runs as one user,
    ///   `mobile`, so it is the group's folder that keeps other apps out.
    /// - **Listen in the packet tunnel provider, and receive in the app.** A
    ///   listening helper holds a file lock in the folder, and iOS ends an app
    ///   that it suspends while the app holds one in a group's folder.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::path::Path;
    ///
    /// use nethertun::{Handover, Setup};
    ///
    /// /// Called from the app with the path of its app group's folder.
    /// fn engine(group: &Path) -> nethertun::Result<nethertun::Device> {
    ///     nethertun::setup(&Setup::new().with_handover_folder(group))?;
    ///     Handover::receive("tun0", std::time::Duration::from_secs(30))
    /// }
    /// # let _ = engine;
    /// ```
    #[must_use]
    pub fn with_handover_folder(mut self, folder: &'a (impl AsRef<Path> + ?Sized)) -> Setup<'a> {
        self.handover_folder = Some(folder.as_ref());
        self
    }
}

impl fmt::Debug for Setup<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Setup")
            .field("wintun", &self.wintun.map(<[u8]>::len))
            .field("tunnel", &self.tunnel)
            .field("handover_folder", &self.handover_folder)
            .finish()
    }
}

/// Sets up the crate for the system it runs on, as the [`Setup`] describes.
///
/// Call it once at the start, before the program makes an interface or, on
/// Android, reads the system's routes. What it sets is the process's: the
/// application calls it, never a library that uses the crate inside one.
///
/// A later call replaces the tunnel an earlier one gave, as when Android
/// starts the app's `VpnService` anew in the same process, or takes it away
/// with [`Setup::without_system_tunnel`]. Interfaces already made keep
/// theirs. What the `Setup` does not give stays as it was.
///
/// # Errors
///
/// - **On Windows**, the library may be invalid, the process may lack
///   permission to write its folder, or a different copy may already be
///   loaded.
/// - **On Android**, the app's `VpnService` may give no context. The tunnel
///   stays as it was, so the call can be made again.
///
/// # Examples
///
/// ```no_run
/// use nethertun::Setup;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let wintun: &[u8] = &[];
/// nethertun::setup(&Setup::new().with_wintun(wintun))?;
/// # Ok(())
/// # }
/// ```
pub fn setup(setup: &Setup<'_>) -> Result<()> {
    if let Some(dll) = setup.wintun {
        sys::use_wintun(dll).map_err(|e| Error::system("taking the program's wintun.dll", e))?;
    }
    let mut held = TUNNEL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let given = next(setup.tunnel.clone(), held.clone());
    // Without the app's context the crate cannot reach the system's
    // services on Android: the setup fails, and changes nothing.
    #[cfg(target_os = "android")]
    if let Some(Handed::Android { vm, service }) = given.as_ref().map(|t| t.0)
        && let Err(e) = sys::remember(vm, service)
    {
        drop(held);
        drop(given);
        return Err(Error::system(
            "taking the app's context from its VpnService",
            e,
        ));
    }
    // The tunnel this replaces, and the reference it holds, go once the
    // lock is let go: releasing a provider may reach the system.
    let replaced = std::mem::replace(&mut *held, given);
    if let Some(folder) = setup.handover_folder {
        *HANDOVER_FOLDER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(folder.to_path_buf());
    }
    drop(held);
    drop(replaced);
    Ok(())
}

/// Returns the tunnel the crate holds after `change`, where it held `now`.
fn next(change: Tunnel, now: Option<SystemTunnel>) -> Option<SystemTunnel> {
    match change {
        Tunnel::Give(tunnel) if applies(&tunnel) => Some(tunnel),
        Tunnel::Keep | Tunnel::Give(_) => now,
        Tunnel::Clear => None,
    }
}

/// Returns the tunnel [`setup`] gave, where it gave one this system takes:
/// a copy that keeps what the system handed the app alive for as long as
/// the caller holds it, whatever a later setup does.
pub(crate) fn tunnel() -> Option<SystemTunnel> {
    TUNNEL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Returns the folder of the handovers by name that [`setup`] gave.
#[cfg(any(
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos",
    target_os = "macos"
))]
pub(crate) fn handover_folder() -> Option<PathBuf> {
    HANDOVER_FOLDER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Returns whether this system takes `tunnel`.
fn applies(tunnel: &SystemTunnel) -> bool {
    match tunnel.0 {
        Handed::Android { .. } => cfg!(target_os = "android"),
        Handed::Apple { .. } => cfg!(any(
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "macos"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_systems_tunnel_is_ignored() {
        let android = SystemTunnel::unheld(Handed::Android { vm: 1, service: 2 });
        let apple = SystemTunnel::unheld(Handed::Apple {
            provider: 3,
            remote: std::net::IpAddr::from([127, 0, 0, 1]),
        });
        assert_eq!(applies(&android), cfg!(target_os = "android"));
        assert_eq!(
            applies(&apple),
            cfg!(any(
                target_os = "ios",
                target_os = "tvos",
                target_os = "visionos",
                target_os = "macos"
            ))
        );
    }

    #[test]
    fn a_tunnel_given_is_taken_away_again() {
        let apple = SystemTunnel::unheld(Handed::Apple {
            provider: 3,
            remote: std::net::IpAddr::from([127, 0, 0, 1]),
        });
        // Tested on the decision alone: the crate's other tests make
        // interfaces, which a tunnel held by the process would change.
        let apple_here = cfg!(any(
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "macos"
        ));
        let held = next(Tunnel::Give(apple), None);
        assert_eq!(held.is_some(), apple_here);
        assert_eq!(next(Tunnel::Keep, held.clone()).is_some(), apple_here);
        let android = SystemTunnel::unheld(Handed::Android { vm: 1, service: 2 });
        assert_eq!(
            next(Tunnel::Give(android), held.clone()).is_some(),
            apple_here || cfg!(target_os = "android")
        );
        assert!(next(Tunnel::Clear, held).is_none());
    }

    #[test]
    fn a_library_shows_as_its_length() {
        let shown = format!("{:?}", Setup::new().with_wintun(&[0; 7]));
        assert!(shown.contains("Some(7)"), "{shown}");
    }
}
