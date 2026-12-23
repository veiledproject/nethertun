//! The IP Helper API of Windows (`iphlpapi.dll`, part of the system): an
//! interface's MTU, its addresses, routes, and the notification of their
//! changes.
//!
//! Each row the API takes or gives is held here as bytes of its documented
//! size, with each field at its documented offset, so that the crate makes
//! no assumption about Rust's layout of a struct; `Initialize…` fills each
//! row with the system's defaults first. Every table the system gives is
//! read within its own count, and the count within a bound.

use std::ffi::c_void;
use std::io;
use std::net::IpAddr;

use crate::config::Prefix;

type Handle = *mut c_void;

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn ConvertInterfaceLuidToIndex(luid: *const u64, index: *mut u32) -> u32;
    fn ConvertInterfaceIndexToLuid(index: u32, luid: *mut u64) -> u32;
    fn ConvertInterfaceLuidToAlias(luid: *const u64, alias: *mut u16, len: usize) -> u32;
    fn ConvertInterfaceAliasToLuid(alias: *const u16, luid: *mut u64) -> u32;
    fn ConvertInterfaceLuidToGuid(luid: *const u64, guid: *mut [u8; 16]) -> u32;
    fn InitializeIpInterfaceEntry(row: *mut u8);
    fn GetIpInterfaceEntry(row: *mut u8) -> u32;
    fn SetIpInterfaceEntry(row: *mut u8) -> u32;
    fn InitializeUnicastIpAddressEntry(row: *mut u8);
    fn CreateUnicastIpAddressEntry(row: *const u8) -> u32;
    fn DeleteUnicastIpAddressEntry(row: *const u8) -> u32;
    fn GetUnicastIpAddressTable(family: u16, table: *mut *mut u8) -> u32;
    fn GetIfTable2(table: *mut *mut u8) -> u32;
    fn InitializeIpForwardEntry(row: *mut u8);
    fn CreateIpForwardEntry2(row: *const u8) -> u32;
    fn DeleteIpForwardEntry2(row: *const u8) -> u32;
    fn GetIpForwardTable2(family: u16, table: *mut *mut u8) -> u32;
    fn GetIpForwardEntry2(row: *mut u8) -> u32;
    fn SetIpForwardEntry2(row: *const u8) -> u32;
    fn FreeMibTable(table: *mut c_void);
    fn NotifyRouteChange2(
        family: u16,
        callback: extern "system" fn(*mut c_void, *mut u8, u32),
        context: *mut c_void,
        initial: u8,
        handle: *mut Handle,
    ) -> u32;
    fn NotifyUnicastIpAddressChange(
        family: u16,
        callback: extern "system" fn(*mut c_void, *mut u8, u32),
        context: *mut c_void,
        initial: u8,
        handle: *mut Handle,
    ) -> u32;
    fn NotifyIpInterfaceChange(
        family: u16,
        callback: extern "system" fn(*mut c_void, *mut u8, u32),
        context: *mut c_void,
        initial: u8,
        handle: *mut Handle,
    ) -> u32;
    fn CancelMibChangeNotify2(handle: Handle) -> u32;
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        adapters: *mut c_void,
        size: *mut u32,
    ) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateEventW(attributes: *mut c_void, manual: i32, initial: i32, name: *const u16)
    -> Handle;
    fn SetEvent(event: Handle) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn GetLastError() -> u32;
}

const AF_UNSPEC: u16 = 0;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const NO_ERROR: u32 = 0;
/// `ERROR_OBJECT_ALREADY_EXISTS`: a route or address that is there.
const ALREADY: u32 = 5010;
/// `ERROR_NOT_FOUND`: a route or address that is gone.
const NOT_FOUND: u32 = 1168;
/// `MIB_IPPROTO_NETMGMT`: a route an administrator or program added.
pub(crate) const PROTO_NETMGMT: u32 = 3;
/// `IpDadStatePreferred`: the state asked for a new address. Since Windows
/// 10 the system then takes it as optimistic: usable at once while the
/// check for a duplicate goes on beside it, which may still find one.
/// The crate reads back that the address is there, not how that check
/// ends.
const DAD_PREFERRED: u32 = 4;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 0x102;
/// The most rows of a table read.
const MAX_ROWS: usize = 1 << 20;

/// The size of `MIB_IPFORWARD_ROW2`, and its fields' offsets.
const ROUTE_ROW: usize = 104;
const ROUTE_LUID: usize = 0;
const ROUTE_INDEX: usize = 8;
const ROUTE_PREFIX: usize = 12;
const ROUTE_PREFIX_LEN: usize = 40;
const ROUTE_NEXT_HOP: usize = 44;
const ROUTE_METRIC: usize = 84;
const ROUTE_PROTOCOL: usize = 88;
/// The size of `MIB_UNICASTIPADDRESS_ROW`, and its fields' offsets.
const ADDRESS_ROW: usize = 80;
const ADDRESS_ADDRESS: usize = 0;
const ADDRESS_LUID: usize = 32;
const ADDRESS_INDEX: usize = 40;
const ADDRESS_PREFIX_LEN: usize = 60;
const ADDRESS_DAD: usize = 64;
/// The size of `MIB_IPINTERFACE_ROW`, and its fields' offsets.
const INTERFACE_ROW: usize = 168;
const INTERFACE_FAMILY: usize = 0;
const INTERFACE_LUID: usize = 8;
const INTERFACE_SITE_PREFIX: usize = 144;
const INTERFACE_MTU: usize = 152;
const INTERFACE_CONNECTED: usize = 156;
/// The offset of the first row of a `MIB_…_TABLE2`, after its count and
/// the padding to the rows' alignment.
const TABLE_ROWS: usize = 8;

/// A row: bytes of a documented size, aligned as the system's rows are.
#[derive(Clone)]
#[repr(C, align(8))]
struct Row<const N: usize>([u8; N]);

impl<const N: usize> Row<N> {
    fn new() -> Row<N> {
        Row([0; N])
    }

    fn put(&mut self, at: usize, bytes: &[u8]) {
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn u32_at(&self, at: usize) -> u32 {
        u32::from_le_bytes([self.0[at], self.0[at + 1], self.0[at + 2], self.0[at + 3]])
    }
}

/// The error of an interface, or a version of it, that the system says is
/// not there.
fn gone() -> io::Error {
    io::Error::from_raw_os_error(i32::try_from(NOT_FOUND).unwrap_or(i32::MAX))
}

fn check(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(
            i32::try_from(code).unwrap_or(i32::MAX),
        ))
    }
}

/// Returns `SOCKADDR_INET` of an address: its family, then the address of
/// a `sockaddr_in` or `sockaddr_in6`, 28 bytes in all.
fn sockaddr(address: IpAddr) -> [u8; 28] {
    let mut s = [0u8; 28];
    match address {
        IpAddr::V4(a) => {
            s[0..2].copy_from_slice(&AF_INET.to_le_bytes());
            s[4..8].copy_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            s[0..2].copy_from_slice(&AF_INET6.to_le_bytes());
            s[8..24].copy_from_slice(&a.octets());
        }
    }
    s
}

/// Reads a `SOCKADDR_INET`.
fn read_sockaddr(s: &[u8]) -> Option<IpAddr> {
    match u16::from_le_bytes([*s.first()?, *s.get(1)?]) {
        AF_INET => Some(IpAddr::from(<[u8; 4]>::try_from(s.get(4..8)?).ok()?)),
        AF_INET6 => Some(IpAddr::from(<[u8; 16]>::try_from(s.get(8..24)?).ok()?)),
        _ => None,
    }
}

/// Returns the index of the interface whose LUID is `luid`.
pub(crate) fn index_of(luid: u64) -> io::Result<u32> {
    let mut index = 0u32;
    // SAFETY: the function reads one LUID at the first pointer and writes
    // one index at the second, both live for the call.
    check(unsafe { ConvertInterfaceLuidToIndex(&raw const luid, &raw mut index) })?;
    Ok(index)
}

/// Returns the LUID of the interface whose index is `index`.
pub(crate) fn luid_of_index(index: u32) -> io::Result<u64> {
    let mut luid = 0u64;
    // SAFETY: the function writes one LUID at the pointer, live for the
    // call.
    check(unsafe { ConvertInterfaceIndexToLuid(index, &raw mut luid) })?;
    Ok(luid)
}

/// Returns the LUID of the interface named `alias`, where there is one.
/// Windows also finds an interface whose name only starts with `alias`, so
/// the name found is read back and held to `alias`, in either case.
pub(crate) fn luid_of_alias(alias: &str) -> Option<u64> {
    let name: Vec<u16> = alias.encode_utf16().chain(std::iter::once(0)).collect();
    let mut luid = 0u64;
    // SAFETY: the function reads a name ended with zero at the first
    // pointer and writes one LUID at the second, both live for the call.
    let r = unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &raw mut luid) };
    if r != NO_ERROR {
        return None;
    }
    let mut found = [0u16; 257];
    // SAFETY: reads one LUID and writes at most `found.len()` units of the
    // interface's name.
    let r =
        unsafe { ConvertInterfaceLuidToAlias(&raw const luid, found.as_mut_ptr(), found.len()) };
    let end = found.iter().position(|c| *c == 0).unwrap_or(found.len());
    (r == NO_ERROR && String::from_utf16_lossy(&found[..end]).eq_ignore_ascii_case(alias))
        .then_some(luid)
}

/// Returns the GUID of the interface whose LUID is `luid`, as its 16 bytes
/// lie in memory.
pub(crate) fn guid_of_luid(luid: u64) -> Option<[u8; 16]> {
    // A GUID's first field is 32-bit: the buffer is aligned for it.
    #[repr(C, align(4))]
    struct Guid([u8; 16]);
    let mut guid = Guid([0; 16]);
    // SAFETY: the function reads one LUID and writes one GUID, 16 bytes,
    // into a buffer aligned as a GUID is, both live for the call.
    let r = unsafe { ConvertInterfaceLuidToGuid(&raw const luid, &raw mut guid.0) };
    (r == NO_ERROR).then_some(guid.0)
}

/// Returns whether the IP stack has an interface for `luid`, of either
/// version: one whose adapter is gone has none, though the system keeps
/// its name and index. A lookup that fails otherwise counts as none, so
/// this serves only where that is harmless; [`presence`] tells the two
/// apart.
pub(crate) fn present(luid: u64) -> bool {
    presence(luid).unwrap_or(false)
}

/// Returns whether the IP stack has an interface for `luid`, of either
/// version, as [`present`] does.
///
/// # Errors
///
/// Fails where neither version's row could be read and the system did not
/// say the interface is gone: what the crate keeps of it then stays.
pub(crate) fn presence(luid: u64) -> io::Result<bool> {
    // One version read is enough; the interface is gone only where the
    // system says so of both.
    match (row_if_any(luid, AF_INET), row_if_any(luid, AF_INET6)) {
        (Ok(Some(_)), _) | (_, Ok(Some(_))) => Ok(true),
        (Ok(None), Ok(None)) => Ok(false),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}

/// Returns whether `code` says the interface, or its row of a version, is
/// not there: `ERROR_FILE_NOT_FOUND` for an interface the machine has not,
/// `ERROR_NOT_FOUND` for one without the version, and
/// `ERROR_INVALID_PARAMETER` for a LUID no interface can have, such as 0,
/// which the same call answers the same way every time.
fn absent(code: Option<i32>) -> bool {
    matches!(code, Some(2 | 87 | 1168))
}

/// Reads the interface row of `luid` for `family`, or `None` where the
/// system says the interface has none of that version.
fn row_if_any(luid: u64, family: u16) -> io::Result<Option<Row<INTERFACE_ROW>>> {
    match interface_row(luid, family) {
        Ok(row) => Ok(Some(row)),
        Err(e) if absent(e.raw_os_error()) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Reads the interface row of `luid` for `family`.
fn interface_row(luid: u64, family: u16) -> io::Result<Row<INTERFACE_ROW>> {
    let mut row = Row::<INTERFACE_ROW>::new();
    // SAFETY: the function fills one `MIB_IPINTERFACE_ROW` at the pointer,
    // `row`'s bytes of that size, live and writable for the call.
    unsafe { InitializeIpInterfaceEntry(row.0.as_mut_ptr()) };
    row.put(INTERFACE_FAMILY, &family.to_le_bytes());
    row.put(INTERFACE_LUID, &luid.to_le_bytes());
    // SAFETY: as above; the function reads the family and the LUID set
    // here and writes the rest of the row.
    check(unsafe { GetIpInterfaceEntry(row.0.as_mut_ptr()) })?;
    Ok(row)
}

/// Sets the MTU of interface `luid` for each version given one, or for
/// neither.
pub(crate) fn set_mtus(luid: u64, ipv4: Option<u32>, ipv6: Option<u32>) -> io::Result<()> {
    set_rows(luid, false, &[MTU], None, &|family, row| {
        if let Some(mtu) = if family == AF_INET { ipv4 } else { ipv6 } {
            row.put(INTERFACE_MTU, &mtu.to_le_bytes());
        }
    })
}

/// Returns the MTU of interface `luid` for IPv4 and for IPv6, `None` for a
/// version it has not.
pub(crate) fn mtus(luid: u64) -> io::Result<(Option<u32>, Option<u32>)> {
    let of = |family| -> io::Result<Option<u32>> {
        Ok(row_if_any(luid, family)?.map(|r| r.u32_at(INTERFACE_MTU)))
    };
    Ok((of(AF_INET)?, of(AF_INET6)?))
}

/// A field of `MIB_IPINTERFACE_ROW`, by its offset and length.
type Field = (usize, usize);
const MTU: Field = (INTERFACE_MTU, 4);
const FORWARDING: Field = (INTERFACE_FORWARDING, 1);
const DISCOVERY: Field = (INTERFACE_ROUTER_DISCOVERY, 4);
const AUTOMATIC_METRIC: Field = (INTERFACE_AUTOMATIC_METRIC, 1);
const METRIC: Field = (INTERFACE_METRIC, 4);

/// Changes `fields` of each version's row of interface `luid`, with
/// `change`, which sets them in the row of a version, and reads `checked`
/// back where one is named. An interface without IPv6 has no row of it,
/// and is left; one without IPv4 is gone, but where `either` says a
/// version the interface has not is left alike.
///
/// Windows sets each version's row alone, so a change can fail after the
/// first version took it: each version written then gets back what it had
/// of `fields`, the last first, and the call changes every version or
/// none.
///
/// # Errors
///
/// Fails where a row cannot be read or written, or does not hold what was
/// set; where what was written before cannot be put back either, the error
/// says so.
fn set_rows(
    luid: u64,
    either: bool,
    fields: &[Field],
    checked: Option<Field>,
    change: &dyn Fn(u16, &mut Row<INTERFACE_ROW>),
) -> io::Result<()> {
    let mut rows = Vec::with_capacity(2);
    for family in [AF_INET, AF_INET6] {
        match row_if_any(luid, family)? {
            Some(row) => rows.push((family, row)),
            None if family == AF_INET6 || either => {}
            None => return Err(gone()),
        }
    }
    let mut written: Vec<(u16, &Row<INTERFACE_ROW>)> = Vec::with_capacity(2);
    for (family, old) in &rows {
        let mut row = old.clone();
        change(*family, &mut row);
        if let Err(e) = write_row(&mut row, *family) {
            return Err(undone(e, put_fields(luid, &written, fields)));
        }
        written.push((*family, old));
        if let Some((at, len)) = checked {
            let held = interface_row(luid, *family).and_then(|back| {
                if back.0[at..at + len] == row.0[at..at + len] {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the interface does not hold the setting",
                    ))
                }
            });
            if let Err(e) = held {
                return Err(undone(e, put_fields(luid, &written, fields)));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// In the test build, the number of interface rows this thread writes
    /// before the next write fails, as the system may refuse one.
    static FAIL_WRITE: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Writes an interface's row of `family`.
fn write_row(row: &mut Row<INTERFACE_ROW>, family: u16) -> io::Result<()> {
    #[cfg(test)]
    if let Some(n) = FAIL_WRITE.get() {
        FAIL_WRITE.set(n.checked_sub(1));
        if n == 0 {
            // ERROR_GEN_FAILURE.
            return Err(io::Error::from_raw_os_error(31));
        }
    }
    // `SitePrefixLength` must be 0 for IPv4 when the row is set.
    if family == AF_INET {
        row.put(INTERFACE_SITE_PREFIX, &0u32.to_le_bytes());
    }
    // SAFETY: the function reads one `MIB_IPINTERFACE_ROW` at the pointer,
    // `row`'s bytes, live for the call.
    check(unsafe { SetIpInterfaceEntry(row.0.as_mut_ptr()) })
}

/// Gives each version's row of interface `luid` in `written` back what it
/// had of `fields`, the last written first, and fails where one cannot be.
fn put_fields(
    luid: u64,
    written: &[(u16, &Row<INTERFACE_ROW>)],
    fields: &[Field],
) -> io::Result<()> {
    let mut put = Ok(());
    for (family, old) in written.iter().rev() {
        let back = interface_row(luid, *family).and_then(|mut row| {
            for &(at, len) in fields {
                row.0[at..at + len].copy_from_slice(&old.0[at..at + len]);
            }
            write_row(&mut row, *family)
        });
        if put.is_ok() {
            put = back;
        }
    }
    put
}

/// Returns `e`, saying too where what was changed before it could not be
/// put back, `put`.
fn undone(e: io::Error, put: io::Result<()>) -> io::Error {
    match put {
        Ok(()) => e,
        Err(p) => io::Error::new(
            e.kind(),
            format!("{e}, and what the change had set could not be put back: {p}"),
        ),
    }
}

/// The offset of `RouterDiscoveryBehavior` in `MIB_IPINTERFACE_ROW`, and
/// its value `RouterDiscoveryDisabled`.
const INTERFACE_ROUTER_DISCOVERY: usize = 52;
const ROUTER_DISCOVERY_DISABLED: u32 = 0;

/// Turns router discovery off on interface `luid`, for IPv4 and IPv6, or
/// for neither, so that it takes nothing from router advertisements, and
/// reads it back.
pub(crate) fn ignore_router_advertisements(luid: u64) -> io::Result<()> {
    set_rows(luid, false, &[DISCOVERY], Some(DISCOVERY), &|_, row| {
        row.put(
            INTERFACE_ROUTER_DISCOVERY,
            &ROUTER_DISCOVERY_DISABLED.to_le_bytes(),
        );
    })
}

/// Returns the router discovery of each version interface `luid` has, as
/// [`put_discovery`] puts it back.
pub(crate) fn discovery(luid: u64) -> io::Result<Vec<(u16, u32)>> {
    let mut out = Vec::with_capacity(2);
    for family in [AF_INET, AF_INET6] {
        match row_if_any(luid, family)? {
            Some(row) => out.push((family, row.u32_at(INTERFACE_ROUTER_DISCOVERY))),
            None if family == AF_INET6 => {}
            None => return Err(gone()),
        }
    }
    Ok(out)
}

/// Gives interface `luid` back the router discovery `kept` of each version,
/// as [`discovery`] read it, where the version holds still what
/// [`ignore_router_advertisements`] set: one changed since is another's.
pub(crate) fn put_discovery(luid: u64, kept: &[(u16, u32)]) -> io::Result<()> {
    set_rows(
        luid,
        false,
        &[DISCOVERY],
        Some(DISCOVERY),
        &|family, row| {
            if let Some((_, was)) = kept.iter().find(|(f, _)| *f == family)
                && row.u32_at(INTERFACE_ROUTER_DISCOVERY) == ROUTER_DISCOVERY_DISABLED
            {
                row.put(INTERFACE_ROUTER_DISCOVERY, &was.to_le_bytes());
            }
        },
    )
}

/// The offsets of `UseAutomaticMetric` and `Metric` in
/// `MIB_IPINTERFACE_ROW`.
const INTERFACE_AUTOMATIC_METRIC: usize = 44;
const INTERFACE_METRIC: usize = 148;

/// Returns the metric of interface `index` for the version of `v6`, which
/// Windows adds to the metric of every route through it.
pub(crate) fn interface_metric(index: u32, v6: bool) -> io::Result<u32> {
    let family = if v6 { AF_INET6 } else { AF_INET };
    Ok(interface_row(luid_of_index(index)?, family)?.u32_at(INTERFACE_METRIC))
}

/// Gives interface `luid` the metric 0 of its own, for IPv4 and IPv6, or
/// for neither, so that a route's metric through it is the metric Windows
/// compares, as on every other system, and reads it back.
pub(crate) fn clear_metric(luid: u64) -> io::Result<()> {
    set_rows(
        luid,
        false,
        &[AUTOMATIC_METRIC, METRIC],
        Some(METRIC),
        &|_, row| {
            row.0[INTERFACE_AUTOMATIC_METRIC] = 0;
            row.put(INTERFACE_METRIC, &0u32.to_le_bytes());
        },
    )
}

/// The offset of `ForwardingEnabled` in `MIB_IPINTERFACE_ROW`.
const INTERFACE_FORWARDING: usize = 41;

/// Sets whether interface `luid` forwards IPv4 and IPv6, and reads it back.
/// A version the interface has not forwards nothing already, and is left.
///
/// # Errors
///
/// Fails before anything is changed where a version asked to forward is
/// one the interface has not and `strict` says the interface must forward
/// it, as one interface's description does; the system's forwarding, for
/// every interface, asks it of those that have the version.
pub(crate) fn set_forwarding(luid: u64, ipv4: bool, ipv6: bool, strict: bool) -> io::Result<()> {
    for (family, on) in [(AF_INET, ipv4), (AF_INET6, ipv6)] {
        if strict && on && row_if_any(luid, family)?.is_none() {
            return Err(io::Error::other(format!(
                "the interface has no {} to forward",
                if family == AF_INET { "IPv4" } else { "IPv6" }
            )));
        }
    }
    set_rows(
        luid,
        true,
        &[FORWARDING],
        Some(FORWARDING),
        &|family, row| {
            let on = if family == AF_INET { ipv4 } else { ipv6 };
            row.put(INTERFACE_FORWARDING, &[u8::from(on)]);
        },
    )
}

/// Returns whether interface `luid` forwards IPv4, and IPv6: a version
/// the interface has not forwards nothing.
pub(crate) fn forwarding(luid: u64) -> io::Result<(bool, bool)> {
    let (v4, v6) = forwards(luid)?;
    Ok((v4 == Some(true), v6 == Some(true)))
}

/// Returns whether interface `luid` forwards IPv4, and IPv6, with `None`
/// for a version it has not.
///
/// # Errors
///
/// Fails where a row cannot be read and the system does not say the
/// interface has none of that version.
pub(crate) fn forwards(luid: u64) -> io::Result<(Option<bool>, Option<bool>)> {
    let of = |family| -> io::Result<Option<bool>> {
        Ok(row_if_any(luid, family)?.map(|r| r.0[INTERFACE_FORWARDING] != 0))
    };
    Ok((of(AF_INET)?, of(AF_INET6)?))
}

/// Returns the MTU and connection state. A TAP adapter needs IPv4
/// connected and also IPv6 where present. An error reading either row
/// cannot establish readiness.
pub(crate) fn link(luid: u64, tap: bool) -> io::Result<(u32, bool)> {
    let row = interface_row(luid, AF_INET)?;
    let connected = row.0[INTERFACE_CONNECTED] != 0
        && (!tap || row_if_any(luid, AF_INET6)?.is_none_or(|v6| v6.0[INTERFACE_CONNECTED] != 0));
    Ok((row.u32_at(INTERFACE_MTU), connected))
}

/// Returns the row of an address of interface `luid`.
fn address_row(luid: u64, address: Prefix) -> Row<ADDRESS_ROW> {
    let mut row = Row::<ADDRESS_ROW>::new();
    // SAFETY: the function fills one `MIB_UNICASTIPADDRESS_ROW` at the
    // pointer, `row`'s bytes of that size, live and writable for the call.
    unsafe { InitializeUnicastIpAddressEntry(row.0.as_mut_ptr()) };
    row.put(ADDRESS_ADDRESS, &sockaddr(address.address()));
    row.put(ADDRESS_LUID, &luid.to_le_bytes());
    row.0[ADDRESS_PREFIX_LEN] = address.prefix_len();
    row.put(ADDRESS_DAD, &DAD_PREFERRED.to_le_bytes());
    row
}

/// Adds an address, and returns whether this call made it: one the
/// interface holds already, with any prefix, is no failure, and is not the
/// caller's to take back.
pub(crate) fn create_address(luid: u64, address: Prefix) -> io::Result<bool> {
    let row = address_row(luid, address);
    // SAFETY: the function reads one row at the pointer, live for the call.
    match unsafe { CreateUnicastIpAddressEntry(row.0.as_ptr()) } {
        ALREADY => Ok(false),
        code => check(code).map(|()| true),
    }
}

/// Removes an address; one already gone is no failure.
pub(crate) fn remove_address(luid: u64, address: Prefix) -> io::Result<()> {
    // Windows answers a removal of an address the interface has not with
    // ERROR_INVALID_PARAMETER as well as ERROR_NOT_FOUND, so it is asked
    // only for one there.
    let index = index_of(luid)?;
    if !addresses(index)?.contains(&address) {
        return Ok(());
    }
    let row = address_row(luid, address);
    // SAFETY: the function reads one row at the pointer, live for the call.
    match unsafe { DeleteUnicastIpAddressEntry(row.0.as_ptr()) } {
        NOT_FOUND => Ok(()),
        code => check(code),
    }
}

/// A route of the system's table: the parts the crate reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) prefix: Prefix,
    pub(crate) index: u32,
    pub(crate) gateway: Option<IpAddr>,
    pub(crate) metric: u32,
    pub(crate) protocol: u32,
    /// Whether the route is in reserve, by the metric the crate gives one.
    pub(crate) reserve: bool,
    /// Whether the route is scoped to its interface, by the metric the
    /// crate gives one.
    pub(crate) scoped: bool,
}

/// Returns the row of a route to `dst` through interface `index`.
fn route_row(
    index: u32,
    dst: Prefix,
    gateway: Option<IpAddr>,
    metric: Option<u32>,
) -> Row<ROUTE_ROW> {
    let mut row = Row::<ROUTE_ROW>::new();
    // SAFETY: the function fills one `MIB_IPFORWARD_ROW2` at the pointer,
    // `row`'s bytes of that size, live and writable for the call.
    unsafe { InitializeIpForwardEntry(row.0.as_mut_ptr()) };
    row.put(ROUTE_LUID, &0u64.to_le_bytes());
    row.put(ROUTE_INDEX, &index.to_le_bytes());
    let net = dst.network();
    row.put(ROUTE_PREFIX, &sockaddr(net.address()));
    row.0[ROUTE_PREFIX_LEN] = net.prefix_len();
    // No gateway is the unspecified address of the destination's version:
    // the destination is on the link.
    let hop = gateway.unwrap_or(match net.address() {
        IpAddr::V4(_) => IpAddr::from([0u8; 4]),
        IpAddr::V6(_) => IpAddr::from([0u8; 16]),
    });
    row.put(ROUTE_NEXT_HOP, &sockaddr(hop));
    if let Some(m) = metric {
        row.put(ROUTE_METRIC, &m.to_le_bytes());
    }
    row.put(ROUTE_PROTOCOL, &PROTO_NETMGMT.to_le_bytes());
    row
}

/// Adds a route, and returns whether it was added: one the system holds
/// already is no failure, and stays as it is.
pub(crate) fn add_route(
    index: u32,
    dst: Prefix,
    gateway: Option<IpAddr>,
    metric: Option<u32>,
) -> io::Result<bool> {
    let row = route_row(index, dst, gateway, metric);
    // SAFETY: the function reads one row at the pointer, live for the call.
    match unsafe { CreateIpForwardEntry2(row.0.as_ptr()) } {
        ALREADY => Ok(false),
        code => check(code).map(|()| true),
    }
}

/// Removes a route; one already gone is no failure.
pub(crate) fn remove_route(index: u32, dst: Prefix, gateway: Option<IpAddr>) -> io::Result<()> {
    let row = route_row(index, dst, gateway, None);
    // SAFETY: the function reads one row at the pointer, live for the call.
    match unsafe { DeleteIpForwardEntry2(row.0.as_ptr()) } {
        NOT_FOUND => Ok(()),
        code => check(code),
    }
}

/// Sets the route metric of the route to `dst` through interface `index`
/// by `gateway`; one already gone is no failure.
pub(crate) fn set_route_metric(
    index: u32,
    dst: Prefix,
    gateway: Option<IpAddr>,
    metric: u32,
) -> io::Result<()> {
    let mut row = route_row(index, dst, gateway, None);
    // SAFETY: the function reads the route's keys from one row at the
    // pointer and fills in the rest, `row`'s bytes, live and writable for
    // the call.
    match unsafe { GetIpForwardEntry2(row.0.as_mut_ptr()) } {
        NOT_FOUND => return Ok(()),
        code => check(code)?,
    }
    row.put(ROUTE_METRIC, &metric.to_le_bytes());
    // SAFETY: the function reads one row at the pointer, live for the call.
    match unsafe { SetIpForwardEntry2(row.0.as_ptr()) } {
        NOT_FOUND => Ok(()),
        code => check(code),
    }
}

/// Reads the rows of a table the system allocated: its count, then rows of
/// `size` bytes from [`TABLE_ROWS`], each given to `read`. The table is
/// freed here.
///
/// # Safety
///
/// `table` must be a `MIB_…_TABLE2` the system returned with rows of
/// `size` bytes, not yet freed.
unsafe fn rows<T>(table: *mut u8, size: usize, mut read: impl FnMut(&[u8]) -> Option<T>) -> Vec<T> {
    let mut out = Vec::new();
    if table.is_null() {
        return out;
    }
    // SAFETY: a table starts with its count of rows, a `ULONG`, which the
    // caller promises is there.
    let count = unsafe { table.cast::<u32>().read_unaligned() };
    let count = usize::try_from(count).unwrap_or(0).min(MAX_ROWS);
    // SAFETY: the rows start `TABLE_ROWS` bytes into the table, within the
    // allocation the caller promises.
    let first = unsafe { table.add(TABLE_ROWS) };
    // SAFETY: the system allocated the count's rows of `size` bytes from
    // `first`, as the caller promises; `count` is that count, bounded.
    let all = unsafe { std::slice::from_raw_parts(first, count.saturating_mul(size)) };
    for row in all.chunks_exact(size) {
        if let Some(t) = read(row) {
            out.push(t);
        }
    }
    // SAFETY: `table` came from the system's `Get…Table2` and is freed once,
    // after its last use above.
    unsafe { FreeMibTable(table.cast()) };
    out
}

/// Returns every route of the system.
pub(crate) fn routes() -> io::Result<Vec<Entry>> {
    let mut table: *mut u8 = std::ptr::null_mut();
    // SAFETY: the function writes a pointer to a table it allocates into
    // `table`, live for the call.
    check(unsafe { GetIpForwardTable2(AF_UNSPEC, &raw mut table) })?;
    // SAFETY: `table` is the routing table the system just gave, of rows of
    // `MIB_IPFORWARD_ROW2`.
    Ok(unsafe {
        rows(table, ROUTE_ROW, |r| {
            let dst = read_sockaddr(r.get(ROUTE_PREFIX..ROUTE_PREFIX + 28)?)?;
            let len = *r.get(ROUTE_PREFIX_LEN)?;
            let hop = read_sockaddr(r.get(ROUTE_NEXT_HOP..ROUTE_NEXT_HOP + 28)?)?;
            let word = |at: usize| Some(u32::from_le_bytes(r.get(at..at + 4)?.try_into().ok()?));
            Some(Entry {
                prefix: Prefix::new(dst, len).ok()?.network(),
                index: word(ROUTE_INDEX)?,
                gateway: (!hop.is_unspecified()).then_some(hop),
                metric: word(ROUTE_METRIC)?,
                protocol: word(ROUTE_PROTOCOL)?,
                reserve: false,
                scoped: false,
            })
        })
    })
}

/// Returns the alias of interface `index`, the name Windows shows, or its
/// number where it has none.
pub(crate) fn alias_of(index: u32) -> String {
    let mut luid = 0u64;
    // SAFETY: writes the interface's LUID into `luid`, live for the call.
    if unsafe { ConvertInterfaceIndexToLuid(index, &raw mut luid) } != NO_ERROR {
        return index.to_string();
    }
    let mut alias = [0u16; 257];
    // SAFETY: writes at most `alias.len()` units of the alias into it.
    if unsafe { ConvertInterfaceLuidToAlias(&raw const luid, alias.as_mut_ptr(), alias.len()) }
        != NO_ERROR
    {
        return index.to_string();
    }
    let end = alias.iter().position(|c| *c == 0).unwrap_or(alias.len());
    String::from_utf16_lossy(&alias[..end])
}

/// Returns every address of every interface, each with its interface's
/// index.
pub(crate) fn all_addresses() -> io::Result<Vec<(u32, Prefix)>> {
    let mut table: *mut u8 = std::ptr::null_mut();
    // SAFETY: the function writes a pointer to a table it allocates into
    // `table`, live for the call.
    check(unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &raw mut table) })?;
    // SAFETY: `table` is the address table the system just gave, of rows of
    // `MIB_UNICASTIPADDRESS_ROW`.
    Ok(unsafe {
        rows(table, ADDRESS_ROW, |r| {
            let i = u32::from_le_bytes(r.get(ADDRESS_INDEX..ADDRESS_INDEX + 4)?.try_into().ok()?);
            let a = read_sockaddr(r.get(ADDRESS_ADDRESS..ADDRESS_ADDRESS + 28)?)?;
            Some((i, Prefix::new(a, *r.get(ADDRESS_PREFIX_LEN)?).ok()?))
        })
    })
}

/// `GAA_FLAG_SKIP_UNICAST`, `GAA_FLAG_SKIP_ANYCAST` and
/// `GAA_FLAG_SKIP_MULTICAST`: what is not asked of the adapters.
const SKIP_ADDRESSES: u32 = 0x7;
/// `ERROR_BUFFER_OVERFLOW`: the adapters need a larger buffer.
const BUFFER_OVERFLOW: u32 = 111;
/// `ERROR_NO_DATA` and `ERROR_ADDRESS_NOT_ASSOCIATED`: no adapter to tell
/// of.
const NO_ADAPTERS: [u32; 2] = [232, 1228];
/// The most bytes of the adapters' list read, the most adapters, and the
/// most name servers of one.
const MAX_ADAPTERS_SIZE: usize = 16 << 20;
const MAX_ADAPTERS: usize = 4096;
const MAX_ADAPTER_SERVERS: usize = 64;
/// The size of `SOCKADDR_STORAGE`, which holds an address of any kind.
const MAX_SOCKADDR: usize = 128;
/// The offsets of the fields of `IP_ADAPTER_ADDRESSES_LH` the crate reads,
/// between which lie pointers of the program's width.
const POINTER: usize = size_of::<usize>();
const ADAPTER_INDEX: usize = 4;
const ADAPTER_NEXT: usize = 8;
const ADAPTER_DNS: usize = 8 + 5 * POINTER;
const ADAPTER_ALIAS: usize = 8 + 8 * POINTER;
const ADAPTER_INDEX_V6: usize = 8 + 9 * POINTER + 28;
/// The offsets of the fields of `IP_ADAPTER_DNS_SERVER_ADDRESS_XP`.
const DNS_NEXT: usize = 8;
const DNS_SOCKADDR: usize = 8 + POINTER;
const DNS_SOCKADDR_LEN: usize = 8 + 2 * POINTER;

/// Returns the name servers of each adapter that has any.
pub(crate) fn name_servers() -> io::Result<Vec<crate::resolver::SystemResolvers>> {
    let mut size = 16usize << 10;
    // The list may grow between two calls.
    for _ in 0..8 {
        // The list's structures hold pointers and 64-bit fields.
        let mut list = vec![0u64; size.div_ceil(8)];
        let mut len = u32::try_from(list.len() * 8).map_err(io::Error::other)?;
        // SAFETY: the function writes at most `len` bytes into `list`, which
        // has that many and is aligned for its structures, and the length it
        // needs into `len`; the reserved pointer is null.
        let r = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                SKIP_ADDRESSES,
                std::ptr::null_mut(),
                list.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        if NO_ADAPTERS.contains(&r) {
            return Ok(Vec::new());
        }
        if r != BUFFER_OVERFLOW {
            check(r)?;
            let bytes: Vec<u8> = list.iter().flat_map(|w| w.to_ne_bytes()).collect();
            return adapters(&bytes, list.as_ptr() as usize);
        }
        size = usize::try_from(len).unwrap_or(usize::MAX);
        if size > MAX_ADAPTERS_SIZE {
            break;
        }
    }
    Err(io::Error::other(
        "the system's adapters could not be listed within their bound",
    ))
}

/// Reads the list of adapters in `list`, which the system wrote at the
/// address `base`. Its pointers are followed only within the list.
///
/// # Errors
///
/// Fails where a pointer leads out of the list, a server cannot be read, or
/// the list goes on past its bounds, as one that turns back on itself.
fn adapters(list: &[u8], base: usize) -> io::Result<Vec<crate::resolver::SystemResolvers>> {
    let bad = |what: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the system's list of adapters {what}"),
        )
    };
    let at = |address: usize, field: usize, len: usize| -> Option<&[u8]> {
        let from = address.checked_sub(base)?.checked_add(field)?;
        list.get(from..from.checked_add(len)?)
    };
    let number = |address, field| -> Option<u32> {
        Some(u32::from_ne_bytes(at(address, field, 4)?.try_into().ok()?))
    };
    // `None` is the null pointer that ends a list.
    let pointer = |address, field| -> io::Result<Option<usize>> {
        let p = at(address, field, POINTER)
            .and_then(|b| b.try_into().ok())
            .map(usize::from_ne_bytes)
            .ok_or_else(|| bad("leads out of itself"))?;
        Ok((p != 0).then_some(p))
    };
    let server = |entry| -> io::Result<IpAddr> {
        let address = pointer(entry, DNS_SOCKADDR)?;
        number(entry, DNS_SOCKADDR_LEN)
            .and_then(|len| usize::try_from(len).ok())
            .filter(|len| *len <= MAX_SOCKADDR)
            .and_then(|len| read_sockaddr(at(address?, 0, len)?))
            .ok_or_else(|| bad("names a server that cannot be read"))
    };
    let mut out = Vec::new();
    let mut next = (!list.is_empty()).then_some(base);
    let mut seen = 0;
    while let Some(a) = next {
        if seen == MAX_ADAPTERS {
            return Err(bad("is longer than the crate reads"));
        }
        seen += 1;
        next = pointer(a, ADAPTER_NEXT)?;
        let mut servers: Vec<IpAddr> = Vec::new();
        let mut entry = pointer(a, ADAPTER_DNS)?;
        while let Some(s) = entry {
            if servers.len() == MAX_ADAPTER_SERVERS {
                return Err(bad("names more servers than the crate reads"));
            }
            servers.push(server(s)?);
            entry = pointer(s, DNS_NEXT)?;
        }
        // The IPv4 index, or on an adapter without IPv4 the IPv6 one.
        let index = [ADAPTER_INDEX, ADAPTER_INDEX_V6]
            .into_iter()
            .filter_map(|f| number(a, f))
            .find(|i| *i != 0);
        if servers.is_empty() {
            continue;
        }
        let index = index.ok_or_else(|| bad("names servers of no interface"))?;
        let alias: Vec<u16> = pointer(a, ADAPTER_ALIAS)?
            .into_iter()
            .flat_map(|p| (0..256).map_while(move |i| at(p, 2 * i, 2)))
            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
            .take_while(|c| *c != 0)
            .collect();
        out.push(crate::resolver::SystemResolvers {
            interface: String::from_utf16_lossy(&alias),
            index,
            servers,
            domains: Vec::new(),
            // The crate sets rules, and no adapter's servers.
            own: false,
        });
    }
    Ok(out)
}

/// The size of `MIB_IF_ROW2`, and the offsets of its fields the crate
/// reads: the LUID, the index, the alias of 257 units, the length of the
/// physical address and its bytes, the MTU, the type, the flags whose
/// second bit marks a filter, and the administrative status.
const IF_ROW: usize = 1352;
const IF_LUID: usize = 0;
const IF_INDEX: usize = 8;
const IF_ALIAS: usize = 28;
const IF_PHYSICAL_LEN: usize = 1056;
const IF_PHYSICAL: usize = 1060;
const IF_MTU: usize = 1124;
const IF_TYPE: usize = 1128;
const IF_FLAGS: usize = 1152;
const IF_ADMIN_STATUS: usize = 1160;
/// `IF_TYPE_SOFTWARE_LOOPBACK`, `IF_TYPE_PPP`, `IF_TYPE_PROP_VIRTUAL` and
/// `IF_TYPE_TUNNEL`.
const IF_TYPE_LOOPBACK: u32 = 24;
const POINT_TO_POINT_TYPES: [u32; 3] = [23, 53, 131];

/// Returns the system's interfaces: those the IP stack has, without the
/// filters Windows stacks on its adapters.
pub(crate) fn system_interfaces() -> io::Result<Vec<crate::system::SystemInterface>> {
    use crate::system::{InterfaceKind, SystemInterface};
    let mut table: *mut u8 = std::ptr::null_mut();
    // SAFETY: the function writes a pointer to a table it allocates into
    // `table`, live for the call.
    check(unsafe { GetIfTable2(&raw mut table) })?;
    let u32_of =
        |r: &[u8], at: usize| Some(u32::from_le_bytes(r.get(at..at + 4)?.try_into().ok()?));
    // SAFETY: `table` is the interface table the system just gave, of rows
    // of `MIB_IF_ROW2`.
    let all = unsafe {
        rows(table, IF_ROW, |r| {
            let luid = u64::from_le_bytes(r.get(IF_LUID..IF_LUID + 8)?.try_into().ok()?);
            let filter = r.get(IF_FLAGS)? & 0x2 != 0;
            let alias: Vec<u16> = r
                .get(IF_ALIAS..IF_ALIAS + 514)?
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|c| *c != 0)
                .collect();
            let kind = u32_of(r, IF_TYPE)?;
            let physical = usize::try_from(u32_of(r, IF_PHYSICAL_LEN)?).ok()?;
            let mac = if physical == 6 {
                <[u8; 6]>::try_from(r.get(IF_PHYSICAL..IF_PHYSICAL + 6)?).ok()
            } else {
                None
            };
            Some((
                luid,
                filter,
                SystemInterface {
                    name: String::from_utf16_lossy(&alias),
                    index: u32_of(r, IF_INDEX)?,
                    mtu: u32_of(r, IF_MTU)?,
                    up: u32_of(r, IF_ADMIN_STATUS)? == 1,
                    kind: if kind == IF_TYPE_LOOPBACK {
                        InterfaceKind::Loopback
                    } else if mac.is_some() {
                        InterfaceKind::Ethernet
                    } else if POINT_TO_POINT_TYPES.contains(&kind) || physical == 0 {
                        InterfaceKind::PointToPoint
                    } else {
                        InterfaceKind::Other
                    },
                    mac,
                },
            ))
        })
    };
    // The MTU is the IP stack's, as the crate sets it and as other systems
    // say it, not the adapter's own. An interface the IP stack may or may
    // not have, where the system does not say, fails the listing: the
    // caller takes one missing from it for gone, and drops what it keeps of
    // it.
    let mut out = Vec::with_capacity(all.len());
    for (luid, filter, mut i) in all {
        if filter || i.name.is_empty() || !presence(luid)? {
            continue;
        }
        if let Ok((mtu, _)) = link(luid, false) {
            i.mtu = mtu;
        }
        out.push(i);
    }
    Ok(out)
}

/// Returns the addresses of interface `index`.
pub(crate) fn addresses(index: u32) -> io::Result<Vec<Prefix>> {
    let mut table: *mut u8 = std::ptr::null_mut();
    // SAFETY: the function writes a pointer to a table it allocates into
    // `table`, live for the call.
    check(unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &raw mut table) })?;
    // SAFETY: `table` is the address table the system just gave, of rows of
    // `MIB_UNICASTIPADDRESS_ROW`.
    Ok(unsafe {
        rows(table, ADDRESS_ROW, |r| {
            let i = u32::from_le_bytes(r.get(ADDRESS_INDEX..ADDRESS_INDEX + 4)?.try_into().ok()?);
            if i != index {
                return None;
            }
            let a = read_sockaddr(r.get(ADDRESS_ADDRESS..ADDRESS_ADDRESS + 28)?)?;
            Prefix::new(a, *r.get(ADDRESS_PREFIX_LEN)?).ok()
        })
    })
}

/// The longest a wait on a watch's event lasts before it looks again: a
/// task's wait may take the event first.
const TAKEN: std::time::Duration = std::time::Duration::from_millis(100);

/// A notification of changes to the system's routes and addresses, which
/// sets an event.
#[derive(Debug)]
pub(crate) struct Watch {
    event: Handle,
    routes: Handle,
    addresses: Handle,
    interfaces: Handle,
    /// Set by a task's wait that took the event, which resets as a wait
    /// takes it.
    taken: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The number among the waits of [`crate::notify`] of the last task's
    /// wait on the event, 0 for none: forgotten before the event closes.
    waits: std::sync::Mutex<u64>,
}

// SAFETY: the handles are the system's, not tied to a thread; the
// notifications are cancelled, and the event closed, only in `drop`.
unsafe impl Send for Watch {}
// SAFETY: as above; waiting on an event from several threads is allowed.
unsafe impl Sync for Watch {}

/// Sets the event that is the notification's context.
extern "system" fn notified(context: *mut c_void, _row: *mut u8, _kind: u32) {
    // SAFETY: the context is the watch's event, alive until the
    // notification is cancelled, which happens before the event is closed.
    unsafe { SetEvent(context) };
}

impl Watch {
    pub(crate) fn new() -> io::Result<Watch> {
        // SAFETY: the function creates an unnamed auto-reset event with
        // default security; it reads no memory of ours.
        let event = unsafe { CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null()) };
        if event.is_null() {
            // SAFETY: reads this thread's last error.
            let code = unsafe { GetLastError() };
            return Err(io::Error::from_raw_os_error(
                i32::try_from(code).unwrap_or(i32::MAX),
            ));
        }
        let mut watch = Watch {
            event,
            routes: std::ptr::null_mut(),
            addresses: std::ptr::null_mut(),
            interfaces: std::ptr::null_mut(),
            taken: std::sync::Arc::default(),
            waits: std::sync::Mutex::new(0),
        };
        // SAFETY: the function registers `notified` with the event as its
        // context, and writes the registration's handle into `routes`, live
        // for the call; it is cancelled in `drop` before the event closes.
        check(unsafe { NotifyRouteChange2(AF_UNSPEC, notified, event, 0, &raw mut watch.routes) })?;
        // SAFETY: as above, for the addresses.
        check(unsafe {
            NotifyUnicastIpAddressChange(AF_UNSPEC, notified, event, 0, &raw mut watch.addresses)
        })?;
        // SAFETY: as above, for the interfaces, whose metrics Windows adds
        // to their routes'.
        check(unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, notified, event, 0, &raw mut watch.interfaces)
        })?;
        Ok(watch)
    }

    pub(crate) fn changed(&self, timeout: std::time::Duration) -> io::Result<bool> {
        use std::sync::atomic::Ordering;
        // In slices: a task's wait may take the event first, and then marks
        // `taken` alone.
        let end = crate::deadline(timeout);
        loop {
            if self.taken.swap(false, Ordering::AcqRel) {
                return Ok(true);
            }
            let left = end.saturating_duration_since(std::time::Instant::now());
            let ms = u32::try_from(left.min(TAKEN).as_millis()).unwrap_or(0);
            // SAFETY: `event` is the watch's event, alive while `self` is.
            match unsafe { WaitForSingleObject(self.event, ms) } {
                WAIT_OBJECT_0 => return Ok(true),
                WAIT_TIMEOUT if left.is_zero() => return Ok(false),
                WAIT_TIMEOUT => {}
                _ => return Err(io::Error::last_os_error()),
            }
        }
    }

    /// Has `waker` woken, as the wait `id`, once a change comes. The wait
    /// that takes the event marks `taken`, which the next look reads.
    pub(crate) fn register(&self, id: u64, waker: &std::task::Waker) -> io::Result<()> {
        // Under the lock, so that of two tasks that register at once, the
        // wait forgotten is never the one registered last.
        let mut waits = self
            .waits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *waits != 0 && *waits != id {
            crate::notify::forget(*waits);
        }
        *waits = id;
        crate::notify::register(
            id,
            crate::notify::Source::Raw(self.event as usize),
            waker,
            Some(std::sync::Arc::clone(&self.taken)),
        )
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // A task's wait lets go of the event before it closes, whatever
        // its caller did first.
        let waits = *self
            .waits
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if waits != 0 {
            crate::notify::forget(waits);
        }
        for h in [self.routes, self.addresses, self.interfaces] {
            if !h.is_null() {
                // SAFETY: `h` is a registration made in `new`, cancelled
                // once; after it returns, no callback runs.
                unsafe { CancelMibChangeNotify2(h) };
            }
        }
        // SAFETY: the event was created in `new` and is closed once, after
        // the notifications that set it are cancelled.
        unsafe { CloseHandle(self.event) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list of adapters at the address `base`: the first with two name
    /// servers and the second with none, `next` after it.
    fn adapter_list(base: usize, next: usize) -> Vec<u8> {
        let mut list = vec![0u8; 0x600];
        let mut put = |at: usize, b: &[u8]| list[at..at + b.len()].copy_from_slice(b);
        let pointer = |at: usize| (base + at).to_ne_bytes();
        put(ADAPTER_INDEX_V6, &7u32.to_ne_bytes());
        put(ADAPTER_NEXT, &pointer(0x200));
        put(ADAPTER_DNS, &pointer(0x400));
        put(ADAPTER_ALIAS, &pointer(0x500));
        for (i, c) in "Uplink".encode_utf16().enumerate() {
            put(0x500 + 2 * i, &c.to_ne_bytes());
        }
        put(0x200 + ADAPTER_INDEX, &8u32.to_ne_bytes());
        put(0x200 + ADAPTER_NEXT, &next.to_ne_bytes());
        put(0x400 + DNS_NEXT, &pointer(0x440));
        for (at, address, len) in [(0x400, "10.7.0.53", 16u32), (0x440, "fd00::53", 28)] {
            put(at + DNS_SOCKADDR, &pointer(at + 0x80));
            put(at + DNS_SOCKADDR_LEN, &len.to_ne_bytes());
            put(at + 0x80, &sockaddr(address.parse().unwrap()));
        }
        list
    }

    #[test]
    fn the_name_servers_of_adapters_are_read_within_the_list() {
        const BASE: usize = 0x10_0000;
        let list = adapter_list(BASE, 0);
        let found = adapters(&list, BASE).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].index, found[0].interface.as_str()), (7, "Uplink"));
        assert_eq!(
            found[0].servers,
            ["10.7.0.53", "fd00::53"].map(|s| s.parse::<IpAddr>().unwrap())
        );
        // One that turns back on itself, or has a pointer out of the list,
        // is refused: a server left out in silence would pass for none.
        for next in [BASE, 8, usize::MAX] {
            assert!(adapters(&adapter_list(BASE, next), BASE).is_err(), "{next}");
        }
        for n in 0..list.len() {
            let _ = adapters(&list[..n], BASE);
        }
        let mut rng = crate::fuzz::Rng::new(0x6761);
        for _ in 0..crate::fuzz::rounds() {
            let _ = adapters(&crate::fuzz::mutate(&mut rng, &list), BASE);
        }
        // What the system says of this machine.
        name_servers().unwrap();
    }

    #[test]
    fn addresses_are_written_as_the_system_reads_them() {
        let s = sockaddr("10.7.0.1".parse().unwrap());
        assert_eq!(s[..2], AF_INET.to_le_bytes());
        assert_eq!(read_sockaddr(&s), Some("10.7.0.1".parse().unwrap()));
        let s = sockaddr("fd00::1".parse().unwrap());
        assert_eq!(read_sockaddr(&s), Some("fd00::1".parse().unwrap()));
        assert_eq!(read_sockaddr(&[9, 0]), None);
        assert_eq!(read_sockaddr(&[]), None);
    }

    #[test]
    fn only_the_systems_word_that_an_interface_is_not_there_is_absence() {
        // ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND and a LUID no interface can
        // have say so; access denied, no memory or no code at all do not.
        assert!(absent(Some(2)) && absent(Some(1168)) && absent(Some(87)));
        assert!(!absent(Some(5)) && !absent(Some(8)) && !absent(None));
    }

    #[test]
    #[ignore = "changes the machine: run it in a virtual machine"]
    fn a_setting_that_fails_for_one_version_changes_neither() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            eprintln!("skipped: changes the machine");
            return;
        }
        let tun = crate::Tun::create(
            &crate::Config::new("nt-rows").with_address("10.89.0.5/24".parse().unwrap()),
        )
        .unwrap();
        let luid = luid_of_index(tun.index()).unwrap();
        let both = |field: Field| -> Vec<Vec<u8>> {
            [AF_INET, AF_INET6]
                .into_iter()
                .filter_map(|f| row_if_any(luid, f).unwrap())
                .map(|r| r.0[field.0..field.0 + field.1].to_vec())
                .collect()
        };
        assert_eq!(both(MTU).len(), 2, "the adapter has both versions");
        let (mtu, forwarding, discovery) = (both(MTU), both(FORWARDING), both(DISCOVERY));
        let fwd = forwards(luid).unwrap();
        // The second version's write fails, after the first took it, and
        // the first gets back what it had.
        FAIL_WRITE.set(Some(1));
        set_mtus(luid, Some(1300), Some(1300)).unwrap_err();
        assert_eq!(both(MTU), mtu);
        FAIL_WRITE.set(Some(1));
        set_forwarding(luid, fwd.0 != Some(true), fwd.1 != Some(true), false).unwrap_err();
        assert_eq!(both(FORWARDING), forwarding);
        FAIL_WRITE.set(Some(1));
        ignore_router_advertisements(luid).unwrap_err();
        assert_eq!(both(DISCOVERY), discovery);
        FAIL_WRITE.set(None);
        // Turned off and given back, each version has what it had.
        let kept = super::discovery(luid).unwrap();
        ignore_router_advertisements(luid).unwrap();
        put_discovery(luid, &kept).unwrap();
        assert_eq!(both(DISCOVERY), discovery);
    }
}
