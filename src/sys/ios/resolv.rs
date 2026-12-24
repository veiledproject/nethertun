//! The name servers an iOS app's system asks, through the resolver
//! library's own state: `res_ninit` fills it from the system's settings,
//! and `res_getservers` gives its servers. iOS shows an app no servers by
//! interface, so they are the system's, tied to none.
//!
//! The calls safe Rust cannot make are here: the library's three
//! functions, with a state and a list of addresses larger than the
//! library writes.

use std::ffi::c_int;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[link(name = "resolv")]
unsafe extern "C" {
    fn res_9_ninit(state: *mut u64) -> c_int;
    fn res_9_getservers(state: *mut u64, set: *mut u64, count: c_int) -> c_int;
    fn res_9_ndestroy(state: *mut u64);
}

/// The words of the state: `struct __res_state` takes about 600 bytes,
/// and these are 8 KiB.
const STATE_WORDS: usize = 1024;
/// `union res_9_sockaddr_union`: 128 bytes each.
const ADDRESS: usize = 128;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 30;

/// The sizes of a `struct sockaddr_in` and a `struct sockaddr_in6`.
const SOCKADDR_IN: usize = 16;
const SOCKADDR_IN6: usize = 28;

/// Reads the address of one `union res_9_sockaddr_union`, a `struct
/// sockaddr_in` or `sockaddr_in6`, which starts with its length and family.
/// The address is read only within the length it gives, which must hold
/// the whole structure of its family, and within the slot.
fn address(a: &[u8]) -> Option<IpAddr> {
    let len = usize::from(*a.first()?);
    let a = a.get(..len)?;
    match *a.get(1)? {
        AF_INET if len >= SOCKADDR_IN => Some(IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(a.get(4..8)?).ok()?,
        ))),
        AF_INET6 if len >= SOCKADDR_IN6 => Some(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(a.get(8..24)?).ok()?,
        ))),
        _ => None,
    }
}

/// Returns the servers the system asks, in order.
pub(crate) fn servers() -> io::Result<Vec<IpAddr>> {
    given().map(|(_, servers)| servers)
}

/// Returns how many servers the library gave, at most the crate's bound,
/// and those of them read.
fn given() -> io::Result<(usize, Vec<IpAddr>)> {
    let mut state = vec![0u64; STATE_WORDS];
    // SAFETY: `res_ninit` fills the state, which is zeroed and larger than
    // `struct __res_state`, and touches nothing else of ours.
    if unsafe { res_9_ninit(state.as_mut_ptr()) } != 0 {
        // Not destroyed: the library does not say what a failed start
        // left set, and destroying a state it did not set up would close
        // the descriptor its zeroed socket field names.
        return Err(io::Error::other(
            "the resolver library could not read the system's settings",
        ));
    }
    // Words, so that each union, which holds 8-byte fields, is aligned.
    let mut list = vec![0u64; ADDRESS / 8 * crate::MAX_SERVERS];
    let count = c_int::try_from(crate::MAX_SERVERS).unwrap_or(0);
    // SAFETY: writes at most `count` addresses of 128 bytes into `list`,
    // which holds that many, 8-aligned, from the state `res_ninit` filled.
    let n = unsafe { res_9_getservers(state.as_mut_ptr(), list.as_mut_ptr(), count) };
    // SAFETY: frees what `res_ninit` allocated for the state, once.
    unsafe { res_9_ndestroy(state.as_mut_ptr()) };
    let bytes: Vec<u8> = list.iter().flat_map(|w| w.to_ne_bytes()).collect();
    read(&bytes, n)
}

/// Reads the `n` addresses the library says it wrote into `list`.
///
/// # Errors
///
/// Fails where `list` holds not as many, or one of them cannot be read.
fn read(list: &[u8], n: c_int) -> io::Result<(usize, Vec<IpAddr>)> {
    let bad = |what: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the resolver library {what}"),
        )
    };
    let n = usize::try_from(n)
        .ok()
        .filter(|n| *n <= list.len() / ADDRESS)
        .ok_or_else(|| bad("gave a count of servers it cannot have"))?;
    let servers = list
        .chunks(ADDRESS)
        .take(n)
        .map(|a| address(a).ok_or_else(|| bad("gave a server that cannot be read")))
        .collect::<io::Result<_>>()?;
    Ok((n, servers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_that_cannot_be_read_is_told() {
        let mut list = vec![0u8; 2 * ADDRESS];
        list[..8].copy_from_slice(&[16, AF_INET, 0, 53, 10, 7, 0, 53]);
        assert_eq!(read(&list, 1).unwrap().1.len(), 1);
        assert_eq!(read(&list, 0).unwrap().1.len(), 0);
        // The second slot holds nothing, there is no third, and no count is
        // negative.
        for n in [2, 3, -1, c_int::MAX] {
            assert!(read(&list, n).is_err(), "{n}");
        }
    }

    #[test]
    fn the_librarys_addresses_are_read() {
        let mut v4 = [0u8; ADDRESS];
        v4[..8].copy_from_slice(&[16, AF_INET, 0, 53, 10, 0, 0, 1]);
        assert_eq!(address(&v4), Some(IpAddr::from([10, 0, 0, 1])));
        let mut v6 = [0u8; ADDRESS];
        v6[0] = 28;
        v6[1] = AF_INET6;
        v6[8..24].copy_from_slice(&"fd00::53".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(address(&v6), Some("fd00::53".parse().unwrap()));
        assert_eq!(address(&[0; ADDRESS]), None);
        // Storage cut short, at every length.
        for (whole, size) in [(&v4, SOCKADDR_IN), (&v6, SOCKADDR_IN6)] {
            for n in 0..size {
                assert_eq!(address(&whole[..n]), None, "{n}");
            }
            assert!(address(&whole[..size]).is_some());
            // A family the crate does not know, in a slot long enough.
            let mut other = *whole;
            other[1] = 1;
            assert_eq!(address(&other), None);
        }
        // A length that does not hold its family's structure, whatever
        // the slot holds past it, none included.
        for len in [0, 1, 2, 8, 24, 27] {
            let mut short = v6;
            short[0] = len;
            assert_eq!(address(&short), None, "{len}");
        }
        for len in [0, 1, 8, 15] {
            let mut short = v4;
            short[0] = len;
            assert_eq!(address(&short), None, "{len}");
        }
        // A length past the slot.
        let mut long = v4;
        long[0] = 255;
        assert_eq!(address(&long), None);
    }

    #[test]
    fn the_systems_servers_are_read() {
        // Every server the library gives is read, however many the machine
        // has, none included: one left out would say the library writes
        // lengths this crate refuses.
        let (n, servers) = given().unwrap();
        assert_eq!(servers.len(), n, "{servers:?}");
    }
}
