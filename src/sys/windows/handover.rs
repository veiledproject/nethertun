//! The handover on Windows: Wintun lets no session be handed on, so the
//! helper listens on a named pipe that only the engine's account may open,
//! and relays each packet or frame through it. The engine takes a relay
//! only from a pipe whose owner shows it to be a helper's.

use std::path::Path;
use std::time::Duration;

use crate::device::Device;
use crate::error::{Error, ErrorKind, Result};
use crate::handover::wire::{self, Channel, RELAYED};
use crate::sys::OvFile;

/// The helper's named pipe.
#[derive(Debug)]
pub(crate) struct Listener {
    pipe: crate::sys::pipe::Listener,
    /// Held while one engine is served: the pipe has one instance, and the
    /// end of one connection would cut another short.
    serving: std::sync::Mutex<()>,
}

impl Listener {
    /// Listens for the handover `name`: the pipe `\\.\pipe\nethertun-` and
    /// the name, as a path of that file name gives.
    pub(crate) fn named(name: &str, account: &str) -> Result<Listener> {
        Listener::new(Path::new(name), account)
    }

    pub(crate) fn new(path: &Path, account: &str) -> Result<Listener> {
        let shown = path.display().to_string();
        let pipe = crate::sys::pipe::Listener::new(path, account)
            .map_err(|e| Error::listening(format!("listening at {shown} for {account}"), e))?;
        Ok(Listener {
            pipe,
            serving: std::sync::Mutex::new(()),
        })
    }

    pub(crate) fn send(
        &self,
        device: &Device,
        timeout: Duration,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<()> {
        let _serving = match self.serving.try_lock() {
            Ok(guard) => guard,
            // The lock guards nothing that a panic leaves broken.
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                return Err(Error::new(
                    ErrorKind::Refused,
                    "the helper is serving an engine through this pipe",
                ));
            }
        };
        let pipe = self.pipe.accept(timeout, stop).map_err(|e| {
            if e.kind() == std::io::ErrorKind::Interrupted {
                Error::new(
                    ErrorKind::Stopped,
                    "the handover was stopped before an engine came",
                )
            } else {
                Error::system("waiting for the engine", e)
            }
        })?;
        let relayed = pipe
            .write(&wire::hello(device.kind(), RELAYED))
            .map_err(|e| Error::system("sending the device", e))
            .and_then(|()| wire::relay(device, &pipe, stop));
        drop(pipe);
        self.pipe.disconnect();
        relayed
    }
}

/// Connects to the helper of the handover `name`, and receives its device.
pub(crate) fn receive_named(name: &str, timeout: Duration) -> Result<Device> {
    receive(Path::new(name), timeout)
}

pub(crate) fn receive(path: &Path, timeout: Duration) -> Result<Device> {
    let shown = path.display().to_string();
    // One deadline for the whole handover: the connection and the message
    // beside the device take what is left of it in turn.
    let end = crate::deadline(timeout);
    let pipe = crate::sys::pipe::connect(path, end)
        .map_err(|e| Error::system(format!("connecting to {shown}"), e))?;
    let ready = pipe
        .readable(end.saturating_duration_since(std::time::Instant::now()))
        .map_err(|e| Error::system("receiving the device", e))?;
    if !ready {
        return Err(Error::new(
            ErrorKind::TimedOut,
            "the helper sent nothing in time",
        ));
    }
    let mut hello = [0u8; 16];
    let n = pipe
        .read(&mut hello)
        .map_err(|e| Error::system("receiving the device", e))?;
    let (kind, flavor) = wire::read_hello(&hello[..n])?;
    if flavor != RELAYED {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "the helper sent a device that is not relayed",
        ));
    }
    Ok(Device::new(crate::sys::Device::Relay(pipe), kind))
}

impl Channel for OvFile {
    fn readable(&self, timeout: Duration) -> std::io::Result<bool> {
        OvFile::readable(self, timeout)
    }

    fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        OvFile::read(self, buf)
    }

    /// Waits at most [`wire::RELAY_POLL`] at a time, so that the relay
    /// sees a stop while the engine reads nothing.
    fn write(&self, packet: &[u8]) -> std::io::Result<()> {
        OvFile::write_within(self, packet, wire::RELAY_POLL)
    }
}
