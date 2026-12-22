//! The waker of a system whose devices have no descriptor to wait on, as
//! Windows': there is none, and a read looks for an emulated TAP
//! interface's frames at short intervals instead.

use std::io;
use std::time::Duration;

/// No waker: a type with no values.
#[derive(Debug)]
pub(crate) enum Waker {}

impl Waker {
    /// Returns no waker, as the device has no descriptor.
    pub(crate) fn for_device(_: &super::Device) -> Option<Waker> {
        None
    }

    pub(crate) fn wake(&self) {
        match *self {}
    }

    pub(crate) fn clear(&self) {
        match *self {}
    }

    pub(crate) fn wait(&self, _: Duration) -> io::Result<bool> {
        match *self {}
    }

    #[cfg_attr(
        windows,
        expect(dead_code, reason = "a Windows device registers itself")
    )]
    pub(crate) fn ready(&self) -> io::Result<()> {
        match *self {}
    }
}
