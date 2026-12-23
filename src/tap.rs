//! TAP interfaces, which carry Ethernet frames.

use crate::config::{Config, TapMode};
use crate::device::{Device, Kind};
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
    device: Device,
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
    /// - [`crate::ErrorKind::NameInUse`] where the name is taken;
    /// - [`crate::ErrorKind::Mismatch`] where the system does not hold a setting
    ///   afterwards;
    /// - [`crate::ErrorKind::Unsupported`] where the description asks what
    ///   [`crate::supported`] says the system cannot do.
    pub fn create(config: &Config) -> Result<Tap> {
        let (interface, device) = Interface::create(config, Kind::Tap)?;
        Ok(Tap { interface, device })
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
}

interface_handle!(Tap, "Ethernet frame");
