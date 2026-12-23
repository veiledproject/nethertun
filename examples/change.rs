//! Changes a running interface while another thread reads its packets:
//! `apply` takes a new description, does only what differs, and leaves the
//! interface as it was where a step fails. With the description the interface
//! holds, it puts right what another program changed. `close` then ends the
//! reader. The errors mean the same on every system, so the program decides by
//! their kind.
//!
//! Makes an interface, so run it as root, or as an administrator on
//! Windows: `cargo run --example change`

use nethertun::{Config, ErrorKind, Route, Tun, system};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let first = Config::new("tun0").with_address("10.14.0.2/24".parse()?);
    let tun = Tun::create(&first)?;
    // The MTU the system gave the interface, to put back at the end.
    let system_mtu = system::interfaces()?
        .into_iter()
        .find(|i| i.index == tun.index())
        .ok_or("the interface is not listed")?
        .mtu;
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut packet = vec![0; 65_535];
            loop {
                match tun.read(&mut packet) {
                    Ok(n) => println!("read {n} bytes"),
                    // The interface was closed.
                    Err(e) if e.kind() == ErrorKind::Stopped => break,
                    // The device is gone, or failed.
                    Err(e) => break eprintln!("{e}"),
                }
            }
        });
        let changed = change(&tun, system_mtu);
        // Ends the reader, which would wait for a packet for ever.
        tun.close()?;
        changed
    })
}

fn change(tun: &Tun, system_mtu: u32) -> Result<(), Box<dyn std::error::Error>> {
    // A new MTU and route, from the description the interface holds.
    let office = Route::new("10.15.0.0/16".parse()?);
    let second = tun.config().with_mtu(1280).with_route(office);
    tun.apply(&second)?;
    println!("{} holds {:?}", tun.name(), tun.config());
    // A gateway outside the interface's networks is refused, and the
    // interface keeps what it held.
    let far = second
        .clone()
        .with_route(Route::new("10.16.0.0/16".parse()?).with_gateway("192.0.2.1".parse()?));
    match tun.apply(&far) {
        Err(e) if e.kind() == ErrorKind::Refused => println!("refused: {e}"),
        other => other?,
    }
    // Whatever another program changed of the interface is put right.
    tun.apply(&tun.config())?;
    // The route goes again, and the MTU goes back to the system's.
    tun.apply(&tun.config().without_route(office).with_mtu(system_mtu))?;
    Ok(())
}
