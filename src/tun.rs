//! TUN interfaces, which carry IP packets.

use crate::config::Config;
use crate::device::{Device, Kind};
use crate::error::Result;
use crate::iface::{Interface, Owned};

/// A TUN interface: one the system sends IP packets to, which the program
/// reads, and from which the system receives the packets the program
/// writes.
///
/// The interface goes when the `Tun` drops, with its addresses and the
/// routes through it, unless something else holds it, as [the crate's front
/// page](crate#rights-and-lifetime) says.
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
    /// Fails where the description is wrong, the process may not make
    /// interfaces, the name is taken, or the system refuses a setting or
    /// does not hold it afterwards, and with [`crate::ErrorKind::Unsupported`]
    /// where the description asks what [`crate::supported`] says the system
    /// cannot do. Nothing made is left behind.
    pub fn create(config: &Config) -> Result<Tun> {
        let (interface, device) = Interface::create(config, Kind::Tun)?;
        Ok(Tun { interface, device })
    }
}

interface_handle!(Tun, "IP packet");
