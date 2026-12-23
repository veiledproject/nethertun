//! Undoes everything a program set up, in one call, while a thread still reads
//! from the interface: for a program that ends on a signal or with
//! `std::process::exit`, which drop nothing. `Tag::undo` takes back the
//! interfaces, routes, addresses, DNS servers, rules and forwarding set up
//! with the tag.
//!
//! The example waits three seconds in place of a signal. A real program waits
//! for one, such as Ctrl-C, on a thread, and calls `undo` there.
//!
//! Makes an interface, so run it as root, or as an administrator on
//! Windows: `cargo run --example shut_down`

use std::time::Duration;

use nethertun::{Config, ErrorKind, Tag, Tun, route};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tag = Tag::new(206)?;
    let config = Config::new("tun0")
        .with_tag(tag)
        .with_address("10.16.0.2/24".parse()?)
        .with_route("10.17.0.0/16".parse()?);
    let tun = Tun::create(&config)?;
    println!("{} is up", tun.name());
    let reader = std::thread::spawn(move || {
        let mut packet = vec![0; 65_535];
        loop {
            match tun.read(&mut packet) {
                Ok(n) => println!("read {n} bytes"),
                Err(e) => break e.kind(),
            }
        }
    });
    std::thread::sleep(Duration::from_secs(3));
    // The thread holds the interface still, and nobody told it to stop.
    tag.undo()?;
    let left = route::list()?
        .iter()
        .any(|r| r.route.destination().to_string() == "10.17.0.0/16");
    println!("the route is there: {left}");
    let ended = reader.join().map_err(|_| "the reader panicked")?;
    println!("the reader was told: {}", ended == ErrorKind::Stopped);
    // Here the program could call `std::process::exit`.
    Ok(())
}
