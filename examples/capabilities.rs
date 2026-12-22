//! Prints what this system supports. Every call exists on every system;
//! one that needs what a system lacks fails with `ErrorKind::Unsupported`,
//! and `supported` says so beforehand.
//!
//! Needs no rights: `cargo run --example capabilities`

use nethertun::{Capability, supported};

fn main() {
    for capability in Capability::ALL {
        let mark = if supported(*capability) { "yes" } else { "no " };
        println!("{mark}  {capability:?}");
    }
}
