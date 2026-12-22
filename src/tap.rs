//! TAP interfaces, which carry Ethernet frames.

use crate::config::{Config, TapMode};
use crate::device::{Device, Kind};
use crate::error::Result;
use crate::iface::{Interface, Owned};

/// A TAP interface: one the system sends Ethernet frames to, which the program
/// reads, and from which the system receives the frames the program writes.
///
/// It is the system's own TAP interface, or one the crate emulates over a TUN
/// interface, as [`Config::with_tap_mode`] chooses: see [`TapMode`].
///
/// The interface goes when the `Tap` drops, with its addresses and the
/// routes through it, unless something else holds it, such as an engine
/// that took its descriptor through a [`crate::Handover`] on Linux, as
/// [the crate's front page](crate#rights-and-lifetime) says.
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
    /// Fails where the description is wrong, the process may not make
    /// interfaces, the name is taken, or the system refuses a setting or
    /// does not hold it afterwards, and with [`crate::ErrorKind::Unsupported`]
    /// where the description asks what [`crate::supported`] says the system
    /// cannot do. Nothing made is left behind.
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
