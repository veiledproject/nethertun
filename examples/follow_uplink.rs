//! Follows the machine's uplink: prints the default routes each time the
//! system's routes, addresses or interfaces change, as a program does that
//! chooses for itself which way to reach its server.
//!
//! Reads only, and needs no rights: `cargo run --example follow_uplink`

use std::time::Duration;

use nethertun::route;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let watch = route::Watch::new()?;
    loop {
        // In the order the system takes them.
        for d in route::defaults()? {
            let version = if d.ipv6 { "IPv6" } else { "IPv4" };
            match d.gateway {
                Some(g) => println!(
                    "{version}: via {g} on {} (metric {})",
                    d.interface, d.metric
                ),
                None => println!("{version}: on {} (metric {})", d.interface, d.metric),
            }
        }
        println!("--");
        while !watch.changed(Duration::from_secs(60))? {}
    }
}
