//! Routes through the machine's uplink, as a program does that reaches its
//! own server around everything else: a host route to the server through
//! the first default route's interface and gateway, a socket bound to that
//! interface, and resolvers for one domain on it, each tagged so that the
//! next run removes what a killed one left. Each is taken back when the
//! program ends, on an error too.
//!
//! For desktops, since an app on a phone may change no other interface. The
//! resolvers are set where the system takes them for some domains alone.
//!
//! Changes the machine's routes and resolvers, so run it as root, or as an
//! administrator on Windows, and press Enter to end it:
//! `cargo run --example uplink_route`

use std::net::UdpSocket;

use nethertun::{Capability, Resolvers, Tag, resolver, route, supported, system};

/// Runs a step of cleanup when dropped, whichever way the program ends.
struct Finally<F: FnMut()>(F);

impl<F: FnMut()> Drop for Finally<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tag = Some(Tag::new(202)?);
    let uplink = route::defaults()?
        .into_iter()
        .find(|d| !d.ipv6)
        .ok_or("the machine has no IPv4 default route")?;
    let server = uplink.route_to("192.0.2.10/32".parse()?);
    route::add(uplink.index, &server, tag)?;
    let _route = Finally(|| {
        if let Err(e) = route::remove(uplink.index, &server, tag) {
            eprintln!("{e}");
        }
    });
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    system::bind(&socket, uplink.index)?;
    socket.connect("192.0.2.10:51820")?;
    let _names = if supported(Capability::ChangeDomainResolvers) {
        let names = Resolvers::new(["192.0.2.53".parse()?]).with_domain("server.example");
        resolver::set(uplink.index, &names, tag)?;
        Some(Finally(|| {
            if let Err(e) = resolver::remove(uplink.index, tag) {
                eprintln!("{e}");
            }
        }))
    } else {
        None
    };
    println!("192.0.2.10 goes through {} until Enter", uplink.interface);
    std::io::stdin().read_line(&mut String::new())?;
    Ok(())
}
