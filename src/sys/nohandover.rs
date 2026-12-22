//! The handover of a system that has none: [`Capability::HandOverDevice`] is
//! not supported, so no listener is ever made.
//!
//! [`Capability::HandOverDevice`]: crate::Capability::HandOverDevice

use std::path::Path;
use std::time::Duration;

use crate::device::Device;
use crate::error::Result;

/// No listener: a type with no values.
#[derive(Debug)]
pub(crate) enum Listener {}

impl Listener {
    pub(crate) fn named(_: &str, _: &str) -> Result<Listener> {
        Err(crate::handover::unsupported())
    }

    pub(crate) fn new(_: &Path, _: &str) -> Result<Listener> {
        Err(crate::handover::unsupported())
    }

    pub(crate) fn send(
        &self,
        _: &Device,
        _: Duration,
        _: &std::sync::atomic::AtomicBool,
    ) -> Result<()> {
        match *self {}
    }
}

pub(crate) fn receive_named(_: &str, _: Duration) -> Result<Device> {
    Err(crate::handover::unsupported())
}

pub(crate) fn receive(_: &Path, _: Duration) -> Result<Device> {
    Err(crate::handover::unsupported())
}
