//! TAP interfaces, which carry Ethernet frames.

use crate::config::{Config, TapMode};
use crate::device::Kind;
use crate::error::Result;
use crate::iface::{Interface, Owned};

/// A TAP interface, which carries Ethernet frames between the system and the
/// program.
///
/// The program reads the frames the system sends to the interface, and the
/// system receives those the program writes.
///
/// It is the system's own TAP interface, or one the crate emulates over a TUN
/// interface, as [`Config::with_tap_mode`] chooses: see [`TapMode`].
///
/// The interface goes when the `Tap` drops or is closed, with its addresses
/// and the routes through it. On Linux a process that gave up the right to
/// remove it leaves it to the last holder of its device, such as an engine that
/// took the descriptor through a [`crate::Handover`]: see the
/// [reference](mod@crate::reference#closing).
#[derive(Debug)]
pub struct Tap {
    interface: Owned,
}

impl Tap {
    /// Makes a TAP interface as `config` describes, and brings it up.
    ///
    /// # Errors
    ///
    /// Fails, and leaves nothing it made behind, where the system refuses a setting,
    /// and with:
    ///
    /// - [`crate::ErrorKind::InvalidInput`] where the description is wrong;
    /// - [`crate::ErrorKind::PermissionDenied`] where the process may not make
    ///   interfaces;
    /// - [`crate::ErrorKind::NameInUse`] where the name is taken, or the
    ///   app's one tunnel is an interface already, on Android and in an Apple
    ///   packet tunnel: change that one with [`crate::Tun::apply`], or close it
    ///   first;
    /// - [`crate::ErrorKind::Mismatch`] where the system does not hold a setting
    ///   afterwards;
    /// - [`crate::ErrorKind::Unsupported`] where the description asks what
    ///   [`crate::supported`] says the system cannot do.
    pub fn create(config: &Config) -> Result<Tap> {
        Interface::create(config, Kind::Tap).map(|interface| Tap { interface })
    }

    /// Returns the interface's MAC, the source of the system's frames and
    /// the destination of the program's: the one described, or the one the
    /// system or the crate gave where the description names none.
    ///
    /// # Errors
    ///
    /// Fails where the system does not say, and with
    /// [`crate::ErrorKind::Gone`] where the interface is gone.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use nethertun::{Config, Tap};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let tap = Tap::create(&Config::new("tap0").with_address("10.8.0.1/24".parse()?))?;
    /// println!("{} is {:02x?}", tap.name(), tap.mac()?);
    /// # Ok(())
    /// # }
    /// ```
    pub fn mac(&self) -> Result<[u8; 6]> {
        self.interface.mac()
    }

    /// Returns how the interface was made: [`TapMode::Native`] or
    /// [`TapMode::Emulated`], never [`TapMode::Auto`].
    pub fn mode(&self) -> TapMode {
        if self.interface.emulated() {
            TapMode::Emulated
        } else {
            TapMode::Native
        }
    }

    /// Returns whether the system answers ARP on the interface for the
    /// interface's own IPv4 addresses alone, and asks from them alone, so that
    /// the TAP interface's network learns no other address of the machine.
    ///
    /// - **On Linux**, a native one: `true` where the kernel's `arp_ignore` and
    ///   `arp_announce` say so. The crate sets both for the interface. It is
    ///   `false` where the system refused that, as with the read-only
    ///   `/proc/sys` of an ordinary container.
    /// - **Elsewhere, and for an emulated one**, always `true`.
    ///
    /// # Errors
    ///
    /// Fails where the system does not say, with [`crate::ErrorKind::Gone`]
    /// where the interface is gone, and with [`crate::ErrorKind::Stopped`] once
    /// it is closed.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use nethertun::{Config, Tap};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let tap = Tap::create(&Config::new("tap0").with_address("10.8.0.1/24".parse()?))?;
    /// if !tap.answers_only_for_itself()? {
    ///     eprintln!("the network behind {} can learn the machine's other addresses", tap.name());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn answers_only_for_itself(&self) -> Result<bool> {
        self.interface.answers_only_for_itself()
    }
}

interface_handle!(Tap, "Ethernet frame");
