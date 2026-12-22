//! Splits a program in two: a helper with the system's rights makes the
//! interface and hands its device to an engine that runs as an account of
//! its own, which alone may take it and reads and writes the packets with
//! no rights of its own. Both find each other by a name, and the crate picks
//! where each system listens for it. The engine reads one packet and
//! exits. Send a packet to 10.11.0.2 while it waits.
//!
//! Start the helper as root (an administrator on Windows), naming the
//! engine's account, then within a minute the engine as that account:
//!
//!     cargo run --example handover -- helper <account>
//!     cargo run --example handover -- engine

use std::time::Duration;

use nethertun::{Config, Handover, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("helper") => {
            let account = args.get(2).ok_or("name the engine's account")?;
            let tun = Tun::create(&Config::new("tun0").with_address("10.11.0.1/24".parse()?))?;
            let handover = Handover::listen("example", account)?;
            println!("{} is up; waiting for the engine", tun.name());
            // `send` returns once the engine closes its device, on every
            // system; the interface goes with `tun` after it.
            handover.send(tun.device(), Duration::from_secs(60))?;
            println!("the engine closed its device");
        }
        Some("engine") => {
            let device = Handover::receive("example", Duration::from_secs(60))?;
            let mut packet = vec![0; 65_535];
            if !device.readable(Duration::from_secs(60))? {
                return Err("no packet arrived in one minute".into());
            }
            let n = device.read(&mut packet)?;
            println!("the engine read {n} bytes");
        }
        _ => return Err("run it as `helper <account>` or `engine`".into()),
    }
    Ok(())
}
