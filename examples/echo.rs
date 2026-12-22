//! Makes a TUN interface with the address 10.7.0.1/24 and answers pings to
//! 10.7.0.2, an address behind it: run `ping 10.7.0.2` beside it. The
//! program reads and writes one IP packet per call.
//!
//! Makes an interface, so run it as root, or as an administrator on
//! Windows: `cargo run --example echo`

use std::time::Duration;

use nethertun::{Config, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tun = Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?))?;
    println!("{} is up, index {}", tun.name(), tun.index());
    let mut packet = vec![0; 65_535];
    loop {
        if !tun.readable(Duration::from_secs(1))? {
            continue;
        }
        let n = tun.read(&mut packet)?;
        let p = &mut packet[..n];
        // An IPv4 packet of ICMP whose header has no options, carrying an
        // echo request to 10.7.0.2.
        if n < 28 || p[0] != 0x45 || p[9] != 1 || p[16..20] != [10, 7, 0, 2] || p[20] != 8 {
            continue;
        }
        // The answer goes back with the addresses swapped, which leaves
        // the IP checksum as it was, and the type 0 of an echo reply,
        // whose checksum rises by the 8 taken away (RFC 1624).
        let (src, dst) = p[12..20].split_at_mut(4);
        src.swap_with_slice(dst);
        p[20] = 0;
        let sum = u32::from(u16::from_be_bytes([p[22], p[23]])) + 0x0800;
        let sum = u16::try_from((sum & 0xffff) + (sum >> 16))?;
        p[22..24].copy_from_slice(&sum.to_be_bytes());
        tun.write(p)?;
    }
}
