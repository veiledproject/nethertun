//! Each system's side of the crate, behind one internal
//! API: making a device, setting an interface, reading back what the
//! system holds, its default routes, and Linux's rules.
//!
//! Every function here returns the system's own `io::Error`; the crate's
//! public types give it a kind and say what was being done. The
//! handover's halves are the exception: each of their steps says what
//! failed in the crate's own error.

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use linux::*;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos",
    target_os = "android"
))]
pub(crate) mod handed;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
pub(crate) mod apple;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub(crate) use macos::*;

#[cfg(any(target_os = "ios", target_os = "tvos", target_os = "visionos"))]
mod ios;
#[cfg(any(target_os = "ios", target_os = "tvos", target_os = "visionos"))]
pub(crate) use ios::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::*;

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos",
    windows
)))]
mod unsupported;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos",
    windows
)))]
pub(crate) use unsupported::*;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
pub(crate) mod wait;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod command;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
pub(crate) mod fdpass;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
pub(crate) mod handover;
#[cfg(windows)]
#[path = "windows/handover.rs"]
pub(crate) mod handover;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos",
    windows
)))]
#[path = "nohandover.rs"]
pub(crate) mod handover;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod ledger;

#[cfg(any(target_os = "macos", windows))]
pub(crate) mod peers;

pub(crate) mod bind;

pub(crate) mod notify;

/// Whether the system keeps a route's MTU with the route, so that the
/// crate gives it on: Linux, which holds every packet to it, and macOS,
/// which holds TCP to it.
pub(crate) const KEEPS_ROUTE_MTUS: bool = cfg!(any(target_os = "linux", target_os = "macos"));

/// Whether [`default_routes`] gives the routes in the order the system
/// takes them, every process's preferences included: Linux, where the
/// tables and rules of every process's routes show it, and Windows, where
/// the metrics every process settles show it. Elsewhere the crate orders
/// them by the preferences it recorded.
pub(crate) const ORDERS_DEFAULTS: bool = cfg!(any(target_os = "linux", windows));

/// Returns the default routes a socket kept out of an interface may take,
/// in the order it takes them: those of [`default_routes`], as
/// [`crate::route::order`] sorts them, and on macOS those scoped to an
/// interface too, which a socket bound to it takes. macOS takes its one
/// unscoped default route of a version first, whichever process's it is,
/// and the scoped ones, which wait behind it, after.
pub(crate) fn uplinks() -> std::io::Result<Vec<crate::route::DefaultRoute>> {
    #[cfg(target_os = "macos")]
    let all = apple::table::defaults(true)?;
    #[cfg(not(target_os = "macos"))]
    let all = default_routes()?;
    Ok(in_order_taken(all))
}

/// Sorts default routes as [`uplinks`] gives them.
fn in_order_taken(mut all: Vec<crate::route::DefaultRoute>) -> Vec<crate::route::DefaultRoute> {
    crate::route::order(&mut all);
    // Stable: the scoped ones keep the order of preference among them.
    if cfg!(target_os = "macos") {
        all.sort_by_key(|d| (d.ipv6, d.metric));
    }
    all
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use crate::route::DefaultRoute;
    use crate::{Prefix, Route};

    #[test]
    fn the_unscoped_default_comes_before_a_waiting_one_of_this_process() {
        let _serial = crate::state::serial();
        // Interfaces no machine has, so that nothing settles them.
        let (waiting, active) = (60_007, 60_008);
        let default = Route::new(Prefix::new([0, 0, 0, 0].into(), 0).unwrap());
        crate::prefer::record(waiting, &default, crate::iface::UNTAGGED);
        let route = |index: u32, metric| DefaultRoute {
            interface: index.to_string(),
            index,
            gateway: None,
            metric,
            ipv6: false,
        };
        // This process's plain default waits scoped behind another
        // process's, which the system takes.
        let all = super::in_order_taken(vec![route(waiting, 1), route(active, 0)]);
        crate::prefer::forget(waiting, &default);
        let order: Vec<u32> = all.iter().map(|d| d.index).collect();
        assert_eq!(order, [active, waiting]);
    }
}

#[cfg(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
pub(crate) mod poll;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
pub(crate) mod waker;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
)))]
#[path = "nowaker.rs"]
pub(crate) mod waker;

/// Looks for an address another tag can take back. Only the fixed set
/// of tag numbers supplies file names. Read one file at a time, never
/// moving a long file aside as the tag's own cleanup would.
#[cfg(any(target_os = "macos", windows))]
fn other_ledger(
    except: u8,
    limit: u64,
    mut open: impl FnMut(&str) -> std::io::Result<std::fs::File>,
    mut find: impl FnMut(&[u8]) -> std::io::Result<Option<crate::Prefix>>,
) -> std::io::Result<Option<(crate::Prefix, u8)>> {
    use std::io::{self, Read};

    let mut bytes = Vec::new();
    for tag in u8::MIN..=u8::MAX {
        if tag == except || crate::Tag::new(tag).is_err() {
            continue;
        }
        let file = match open(&format!("tag-{tag}")) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("tag-{tag} is not a file"),
            ));
        }
        bytes.clear();
        file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the ledger of tag {tag} exceeds {limit} bytes"),
            ));
        }
        if let Some(address) = find(&bytes)? {
            return Ok(Some((address, tag)));
        }
    }
    Ok(None)
}

#[cfg(all(test, any(target_os = "macos", windows)))]
#[test]
fn checking_other_tags_leaves_an_oversized_file_alone() {
    use std::{fs, io};
    let dir = std::env::temp_dir().join(format!("nethertun-record-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let file = dir.join("tag-201");
    let bytes = b"one\ntwo\n";
    fs::write(&file, bytes).unwrap();
    let check = |tag, limit| {
        other_ledger(
            tag,
            limit,
            |name| fs::File::open(dir.join(name)),
            |read| {
                assert_eq!(read, bytes);
                Ok(Some("10.0.0.1/24".parse().unwrap()))
            },
        )
    };
    assert_eq!(check(201, 7).unwrap(), None);
    assert_eq!(
        check(202, 7).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read(&file).unwrap(), bytes);
    assert_eq!(
        check(202, 8).unwrap(),
        Some(("10.0.0.1/24".parse().unwrap(), 201))
    );
    fs::remove_file(file).unwrap();
    fs::remove_dir(dir).unwrap();
}
