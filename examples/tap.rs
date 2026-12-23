//! Makes a TAP interface and prints each Ethernet frame the system sends
//! through it for a minute. A TAP interface is the system's own where it
//! has one, and one Nethertun runs over a TUN interface elsewhere, which
//! carries IPv4 and IPv6 and answers ARP and neighbour discovery itself.
//!
//! On macOS and Windows a native interface outlives a run that was killed. The
//! tag lets the next run remove it.
//!
//! Makes an interface, so run it as root, or as an administrator on
//! Windows: `cargo run --example tap`

use std::time::{Duration, Instant};

use nethertun::{Config, Tag, Tap};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // No MAC is asked for: the interface gets one of its own.
    let config = Config::new("tap0")
        .with_tag(Tag::new(205)?)
        .with_address("10.8.0.1/24".parse()?);
    let tap = Tap::create(&config)?;
    println!(
        "{} is up, {:?}, {:02x?}",
        tap.name(),
        tap.mode(),
        tap.mac()?
    );
    let mut frame = vec![0; 65_535];
    let end = Instant::now() + Duration::from_secs(60);
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        if !tap.readable(left)? {
            break;
        }
        let n = tap.read(&mut frame)?;
        if n < 14 {
            continue;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let source = &frame[6..12];
        println!("{n} bytes from {source:02x?}, EtherType {ethertype:#06x}");
    }
    Ok(())
}
