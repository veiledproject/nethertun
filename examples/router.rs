//! A router's interface: the system forwards packets between it and the
//! others, and takes from the router advertisements the program writes
//! into it the routes they name, and nothing else of them: no address and
//! no default route. The example sets the interface up and prints whether the
//! system forwards; it writes no advertisement.
//!
//! Makes an interface, so run it as root, or as an administrator on
//! Windows: `cargo run --example router`

use std::time::Duration;

use nethertun::{Capability, Config, Forwarding, RouterAdvertisements, Tun, supported};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Config::new("tun0")
        .with_address("10.17.0.1/24".parse()?)
        .with_address("fd00:17::1/64".parse()?)
        .with_router_advertisements(RouterAdvertisements::RoutesOnly { shortest: 48 });
    // Where the system forwards for all interfaces at once, the program
    // sets it for the system with `system::set_forwarding` instead.
    if supported(Capability::SetInterfaceForwarding) {
        config = config.with_forwarding(Forwarding::new(true, true));
    }
    let tun = Tun::create(&config)?;
    println!("{} forwards: {:?}", tun.name(), tun.forwarding());
    // Each advertisement read from the far end of the link, written here,
    // gives the routes it names to prefixes of 48 bits or longer.
    std::thread::sleep(Duration::from_secs(60));
    Ok(())
}
