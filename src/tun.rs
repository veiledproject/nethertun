//! TUN interfaces, which carry IP packets.

use crate::config::Config;
use crate::device::{Device, Kind};
use crate::error::Result;
use crate::iface::{Interface, Owned};

/// A TUN interface, which carries IP packets between the system and the
/// program.
///
/// The program reads the packets the system sends to the interface, and the
/// system receives those the program writes.
///
/// The interface goes when the `Tun` drops or is closed, with its addresses
/// and the routes through it. On Linux a process that gave up the right to
/// remove it leaves it to the last holder of its device, such as an engine that
/// took the descriptor through a [`crate::Handover`]: see the
/// [reference](mod@crate::reference#closing).
#[derive(Debug)]
pub struct Tun {
    interface: Owned,
    device: Device,
}

impl Tun {
    /// Makes a TUN interface as `config` describes, and brings it up.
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
    pub fn create(config: &Config) -> Result<Tun> {
        let (interface, device) = Interface::create(config, Kind::Tun)?;
        Ok(Tun { interface, device })
    }
}

interface_handle!(Tun, "IP packet");
