//! Keeps a way ready. The program's preferred route through the main
//! tunnel comes first on every system, and its route in reserve through a
//! backup tunnel is taken only while no other route to the destination is
//! there, the system's own included, whatever metrics each system
//! compares.
//!
//! Makes two interfaces, so run it as root, or as an administrator on
//! Windows: `cargo run --example failover`

use std::time::Duration;

use nethertun::{Config, Route, Tun, route};

/// Returns the interfaces the system holds a route to `office` through.
fn through(office: &Route) -> nethertun::Result<Vec<String>> {
    Ok(route::list()?
        .into_iter()
        .filter(|r| r.route.destination() == office.destination())
        .map(|r| format!("{} ({:?})", r.interface, r.route.preference()))
        .collect())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let office = Route::new("10.30.0.0/16".parse()?);
    let main = Tun::create(
        &Config::new("tun0")
            .with_address("10.12.0.2/24".parse()?)
            .with_route(office.preferred()),
    )?;
    let backup = Tun::create(
        &Config::new("tun1")
            .with_address("10.13.0.2/24".parse()?)
            .with_route(office.reserve()),
    )?;
    println!("routes to the office: {:?}", through(&office)?);
    drop(main);
    println!("once the main tunnel goes: {:?}", through(&office)?);
    std::thread::sleep(Duration::from_secs(60));
    drop(backup);
    Ok(())
}
