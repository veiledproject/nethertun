//! The tunnel a system hands a VPN app: on Android, the app's
//! `VpnService`; on iOS, and in a Network Extension on macOS, the app's
//! `NEPacketTunnelProvider`. Where a program has one, it gives it to
//! [`crate::setup`], and [`crate::Tun::create`] then builds the system's own
//! settings from each description and takes the tunnel's device; the rest
//! of the crate is the same.

use std::ffi::c_void;
use std::net::IpAddr;
use std::sync::Arc;

use crate::error::Result;

/// What the system handed the app, as the raw values the system's calls
/// take. A [`SystemTunnel`] holds a reference of its own to the object
/// beside them, so they stay valid for as long as any copy of it lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Handed {
    /// Android: the process's `JavaVM` and a global reference to the app's
    /// `VpnService`, which the crate made itself.
    Android { vm: usize, service: usize },
    /// Apple's systems: the app's `NEPacketTunnelProvider`, which the
    /// crate retains, and the address its settings name as the tunnel's
    /// remote end.
    Apple { provider: usize, remote: IpAddr },
}

/// The crate's own reference to the object the system handed the app: a
/// JNI global reference on Android, a retain of the provider on Apple's
/// systems. It is released when the last copy of the [`SystemTunnel`] that
/// holds it goes, and with it the last interface made from it, the setup
/// that holds it, and every change in progress on any thread.
#[derive(Debug)]
struct Held(Option<Handed>);

impl Drop for Held {
    fn drop(&mut self) {
        match self.0 {
            #[cfg(target_os = "android")]
            Some(Handed::Android { vm, service }) => crate::sys::release_service(vm, service),
            #[cfg(any(
                target_os = "ios",
                target_os = "tvos",
                target_os = "visionos",
                target_os = "macos"
            ))]
            // SAFETY: `SystemTunnel::apple` retained the provider for this
            // `Held` alone, which releases it once, here.
            Some(Handed::Apple { provider, .. }) => unsafe {
                crate::sys::release_provider(provider);
            },
            _ => {}
        }
    }
}

/// The tunnel a system hands a VPN app, for [`crate::Setup::with_system_tunnel`].
///
/// It holds a reference of its own to what the system handed the app, so
/// the app's own may go once it is made: the crate keeps the object alive
/// while a copy of the `SystemTunnel`, an interface made from it or a
/// change in progress needs it, and releases it after the last.
///
/// # Examples
///
/// An Android app's native code, called from its `VpnService` through JNI:
///
/// ```no_run
/// use std::ffi::c_void;
///
/// use nethertun::{Config, Setup, SystemTunnel, Tun};
///
/// /// Makes the app's tunnel. The JNI method of the app's `VpnService`
/// /// calls it with the VM it gets from `GetJavaVM` and the service's
/// /// `this`; the rest of the program stays on the safe side.
/// ///
/// /// # Safety
/// ///
/// /// `java_vm` must be the process's `JavaVM *`, valid while the process
/// /// lives, and `service` a JNI reference to the app's `VpnService`,
/// /// valid on this thread for the length of the call: a global
/// /// reference, or a local one of the JNI call the thread is in.
/// unsafe fn start(
///     java_vm: *mut c_void,
///     service: *mut c_void,
/// ) -> Result<Tun, Box<dyn std::error::Error>> {
///     // SAFETY: the VM lives with the process and the service is valid
///     // for the call, as the caller promises; the crate takes its own
///     // global reference to the service.
///     let tunnel = unsafe { SystemTunnel::android(java_vm, service) }?;
///     nethertun::setup(&Setup::new().with_system_tunnel(tunnel))?;
///     // From here on, the code is the same on every system.
///     let config = Config::new("tun0")
///         .with_address("10.9.0.2/32".parse()?)
///         .with_route("0.0.0.0/0".parse()?);
///     Ok(Tun::create(&config)?)
/// }
/// ```
#[derive(Clone, Debug)]
pub struct SystemTunnel(pub(crate) Handed, Arc<Held>);

impl PartialEq for SystemTunnel {
    fn eq(&self, other: &SystemTunnel) -> bool {
        self.0 == other.0
    }
}

impl Eq for SystemTunnel {}

impl SystemTunnel {
    /// Returns the tunnel of an Android app's `VpnService`.
    ///
    /// The crate takes a JNI global reference of its own to the service,
    /// which it deletes once the last copy of the tunnel and the last
    /// interface made from it are gone. Given to [`crate::setup`], it lends
    /// the crate the app's context, through which the crate reads the
    /// system's interfaces, in [`crate::system`], and routes, in
    /// [`crate::route`], and binds sockets with [`crate::system::bind`]; so
    /// the app needs the permission
    /// `ACCESS_NETWORK_STATE`. Every other system ignores the tunnel, and
    /// takes no reference.
    ///
    /// # Errors
    ///
    /// On Android, fails where the thread cannot attach to the Java VM, or
    /// the VM makes no global reference.
    ///
    /// # Safety
    ///
    /// `java_vm` must be the process's `JavaVM *`, valid while the process
    /// lives, and `vpn_service` a JNI reference to the app's
    /// `android.net.VpnService`, valid on the calling thread for the length
    /// of the call: a global reference, or a local one of the JNI call the
    /// thread is in.
    pub unsafe fn android(java_vm: *mut c_void, vpn_service: *mut c_void) -> Result<SystemTunnel> {
        let vm = java_vm as usize;
        #[cfg(target_os = "android")]
        let service = crate::sys::hold_service(vm, vpn_service as usize).map_err(|e| {
            crate::error::Error::system("taking a reference to the app's VpnService", e)
        })?;
        #[cfg(not(target_os = "android"))]
        let service = vpn_service as usize;
        let handed = Handed::Android { vm, service };
        let held = cfg!(target_os = "android").then_some(handed);
        Ok(SystemTunnel(handed, Arc::new(Held(held))))
    }

    /// Returns the tunnel of an `NEPacketTunnelProvider`, on iOS, iPadOS, tvOS
    /// from 17 and visionOS, or in a Network Extension on macOS.
    ///
    /// The crate retains the provider, and releases it once the last copy
    /// of the tunnel and the last interface made from it are gone. The
    /// settings name `127.0.0.1` as the tunnel's remote end, which the
    /// system shows to the user; set another with
    /// [`SystemTunnel::with_remote`]. Android, Linux and Windows ignore the
    /// tunnel, and retain nothing.
    ///
    /// [`crate::Tun::create`], [`crate::Tun::apply`], [`crate::Tun::close`] and
    /// dropping the interface hand the provider its settings, and wait up to five
    /// seconds for its completion handler to run. Make those calls on a
    /// thread or dispatch queue of the program's own, never on one where
    /// the system may deliver that handler, which could not run while the
    /// call waits.
    ///
    /// # Safety
    ///
    /// `provider` must be a valid `NEPacketTunnelProvider *` for the length
    /// of the call.
    pub unsafe fn apple(provider: *mut c_void) -> SystemTunnel {
        let provider = provider as usize;
        #[cfg(any(
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "macos"
        ))]
        // SAFETY: the provider is live for the call, as the caller promises.
        unsafe {
            crate::sys::retain_provider(provider);
        }
        let handed = Handed::Apple {
            provider,
            remote: IpAddr::from([127, 0, 0, 1]),
        };
        let held = cfg!(any(
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "macos"
        ))
        .then_some(handed);
        SystemTunnel(handed, Arc::new(Held(held)))
    }

    /// Names `remote` as the tunnel's remote end in an Apple tunnel's
    /// settings; an Android tunnel has no such setting, and ignores it.
    #[must_use]
    pub fn with_remote(self, remote: IpAddr) -> SystemTunnel {
        match self.0 {
            Handed::Apple { provider, .. } => {
                SystemTunnel(Handed::Apple { provider, remote }, self.1)
            }
            Handed::Android { .. } => self,
        }
    }

    /// Returns a tunnel that holds nothing, for the crate's tests of what
    /// it decides alone.
    #[cfg(test)]
    pub(crate) fn unheld(handed: Handed) -> SystemTunnel {
        SystemTunnel(handed, Arc::new(Held(None)))
    }
}
