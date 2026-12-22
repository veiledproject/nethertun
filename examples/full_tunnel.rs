//! Takes the machine's default-routed traffic into a tunnel, as a VPN
//! client does: preferred default routes through the interface, which every
//! system takes over its own default routes, and the tunnel's resolvers in
//! place of the system's. The socket that carries the tunnel to its server
//! stays on the uplink. The example runs for three seconds and drops
//! the interface to restore the routes and resolvers. Let it finish.
//!
//! A route more specific than a default, such as the one to the local
//! network, still takes its traffic its own way. Keeping all traffic in the
//! tunnel, as a guard against leaks, is the program's to enforce, with
//! routes of its own or the system's firewall.
//!
//! The tag lets the next run remove what a run that was killed left. The
//! description is the same on every system; a phone's VPN app gives
//! `nethertun::setup` the tunnel the system handed it, once at its start.
//!
//! Changes the machine's routes, so run it as root, or as an administrator
//! on Windows, on a machine you can lose the network of:
//! `cargo run --example full_tunnel`

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use nethertun::{Config, Resolvers, Route, Tag, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::new("tun0")
        .with_tag(Tag::new(201)?)
        .with_address("10.9.0.2/24".parse()?)
        .with_address("fd00:9::2/64".parse()?)
        .with_route(Route::new("0.0.0.0/0".parse()?).preferred())
        .with_route(Route::new("::/0".parse()?).preferred())
        .with_resolvers(Resolvers::new(["10.9.0.1".parse()?]).preferred());
    let tun = Tun::create(&config)?;
    // The tunnel's own traffic to its server, here 192.0.2.10, leaves by
    // the uplink, whatever the routes through the tunnel say.
    let uplink = UdpSocket::bind("0.0.0.0:0")?;
    tun.protect(&uplink)?;
    uplink.connect("192.0.2.10:51820")?;
    println!("the default routes go through {}", tun.name());
    let mut packet = vec![0; 65_535];
    let end = Instant::now() + Duration::from_secs(3);
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        if !tun.readable(left)? {
            break;
        }
        let n = tun.read(&mut packet)?;
        // A real client would seal the packet and send it to the server.
        println!("{n} bytes into the tunnel");
    }
    Ok(())
}
