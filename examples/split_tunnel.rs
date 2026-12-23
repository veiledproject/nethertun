//! Sends some networks, and the names under one domain, through a tunnel,
//! and leaves everything else as it was. Where the system cannot hold
//! resolvers for some domains alone, the program asks beforehand and makes
//! its own choice.
//!
//! It holds the tunnel for a minute. The tag lets the next run remove what one
//! that was killed left: on Windows, the resolvers for the domain.
//!
//! Makes an interface, so run it as root, or as an administrator on
//! Windows: `cargo run --example split_tunnel`

use std::time::Duration;

use nethertun::{Capability, Config, Resolvers, Route, Tag, Tun, supported};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Config::new("tun0")
        // A number of the program's own, which no other program uses.
        .with_tag(Tag::new(204)?)
        .with_address("10.10.0.2/24".parse()?)
        .with_route(Route::new("10.20.0.0/16".parse()?))
        .with_route(Route::new("172.20.0.0/14".parse()?).with_mtu(1280));
    if supported(Capability::SetDomainResolvers) {
        config = config
            .with_resolvers(Resolvers::new(["10.20.0.53".parse()?]).with_domain("corp.example"));
    } else {
        println!("names under corp.example stay with the system's resolvers here");
    }
    let tun = Tun::create(&config)?;
    for r in nethertun::route::list()? {
        if r.index == tun.index() {
            println!("{} holds {:?}", tun.name(), r.route);
        }
    }
    std::thread::sleep(Duration::from_secs(60));
    Ok(())
}
