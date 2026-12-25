//! macOS: a utun device for a TUN interface, which the kernel makes for a
//! system control socket; a pair of `feth` interfaces for a native TAP
//! interface, in `feth`; the routing socket for routes and the routing
//! table, in `rtsock`; and the system's `ifconfig` for an interface's
//! addresses, MTU, MAC and state, since setting those through `ioctl`
//! needs a socket of a network's family.
//!
//! The calls safe Rust cannot make are here, written by hand: the `socket`
//! that opens a system control socket, which reaches the kernel and no
//! network; `fcntl`, which keeps it from programs the process starts and
//! sets non-blocking mode; the `ioctl` that finds the utun control's
//! number; and `connect`, which makes the interface.
//!
//! The kernel names a utun interface itself, `utun` and a number, and a
//! `feth` interface likewise. Every packet on a utun carries the protocol
//! family before it, four bytes, which this module adds and takes away.
//! macOS holds one route to a destination at a time and has no metrics or
//! tables; a description that needs two, or a table, fails and says why.

use std::ffi::{c_int, c_ulong, c_void};
use std::fs::File;
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::process::Command;
use std::time::Duration;

use crate::Capability;
use crate::config::{Prefix, Route};
use crate::device::Kind;
use crate::iface::{State, UNTAGGED};
use crate::rule::Rule;

mod feth;
use super::ledger;
mod resolver;

/// Retains and releases the provider a `SystemTunnel` holds.
pub(crate) use super::apple::ne::{release_provider, retain_provider};
use super::apple::rtsock::{
    self, MARK_HELPER, MARK_ROUTE, RTF_BLACKHOLE, RTF_GATEWAY, RTF_IFSCOPE, RTF_REJECT, RTM_ADD,
    RTM_CHANGE, RTM_DELETE, Via,
};
use super::apple::tunnel::Tunnel;
use super::apple::{Claim, Utun, cloexec, ne};
use crate::tunnel::Handed;
use feth::Ethernet;

unsafe extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn connect(fd: c_int, address: *const c_void, length: u32) -> c_int;
}

/// The system's own protocol family, of kernel controls.
const PF_SYSTEM: c_int = 32;
const AF_SYSTEM: u8 = 32;
const AF_SYS_CONTROL: u16 = 2;
const SYSPROTO_CONTROL: c_int = 2;

/// `UTUN_OPT_MAX_PENDING_PACKETS` in `<net/if_utun.h>`.
const UTUN_OPT_MAX_PENDING_PACKETS: c_int = 16;
const SOCK_DGRAM: c_int = 2;
/// `CTLIOCGINFO`, `_IOWR('N', 3, struct ctl_info)` in `<sys/kern_control.h>`.
const CTLIOCGINFO: c_ulong = 0xc064_4e03;
const UTUN_CONTROL: &[u8] = b"com.apple.net.utun_control";
/// `EEXIST` and `ESRCH`, the answers to adding a route that is there and
/// removing one that is not.
const EEXIST: i32 = 17;
const ESRCH: i32 = 3;

pub(crate) const IFCONFIG: &str = "/sbin/ifconfig";

/// `struct ctl_info`.
#[repr(C)]
struct CtlInfo {
    id: u32,
    name: [u8; 96],
}

/// The size of a `struct sockaddr_ctl`, which a test checks.
const ADDRESS_LEN: u8 = 32;

/// `struct sockaddr_ctl`.
#[repr(C)]
struct SockaddrCtl {
    len: u8,
    family: u8,
    sysaddr: u16,
    id: u32,
    unit: u32,
    reserved: [u32; 5],
}

/// Answers for the interfaces made from now on: those of a packet tunnel
/// provider, where the setup gave one, carry IP alone and hold no scoped
/// route, as on iOS.
pub(crate) fn supported(capability: Capability) -> bool {
    supported_in(capability, mode())
}

/// What the program makes its interfaces from, which decides what it may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// The system itself, with the system's rights.
    System,
    /// A packet tunnel provider's tunnel, with the system's rights.
    Tunnel,
    /// A packet tunnel provider's tunnel alone, as in the sandbox of an app's
    /// Network Extension, which may change nothing else of the system's.
    Confined,
}

fn mode() -> Mode {
    let tunnel = matches!(
        crate::setup::tunnel().map(|t| t.0),
        Some(Handed::Apple { .. })
    );
    match (tunnel, tunnel && powerless()) {
        (false, _) => Mode::System,
        (true, false) => Mode::Tunnel,
        (true, true) => Mode::Confined,
    }
}

/// Returns whether this process may change nothing of the system's own: it
/// runs as another account than the system's, or in an app's sandbox.
pub(crate) fn powerless() -> bool {
    crate::sys::fdpass::euid() != 0 || shut_out()
}

/// Returns whether the system keeps this process out of `/var/db`, which holds
/// the crate's folders: every account may open it, and only an app's sandbox
/// refuses that.
pub(crate) fn shut_out() -> bool {
    File::open("/var/db").is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
}

fn supported_in(capability: Capability, mode: Mode) -> bool {
    match capability {
        Capability::CreateNativeTap => mode == Mode::System,
        Capability::ChangeRoutes
        | Capability::ChangeAddresses
        | Capability::ChangeResolvers
        | Capability::ChangeDomainResolvers
        | Capability::ChangeForwarding => mode != Mode::Confined,
        // macOS keeps a route's MTU, but holds UDP to it on a host route
        // alone; the crate holds to it on its own interfaces.
        Capability::UseRoutingRules
        | Capability::ChooseName
        | Capability::SetInterfaceForwarding
        | Capability::DisableLocalNames
        | Capability::ChangeRouteMtus => false,
        Capability::CreateTun
        | Capability::CreateEmulatedTap
        | Capability::SetAddresses
        | Capability::SetMtu
        | Capability::SetMac
        | Capability::HandOverDevice
        | Capability::CleanUpAfterCrash
        | Capability::UndoRun
        | Capability::SetRoutes
        | Capability::RouteAllTraffic
        | Capability::UpdateWhileRunning
        | Capability::CloseInterface
        | Capability::PreferRoutes
        | Capability::ReserveRoutes
        | Capability::PreferNetworks
        | Capability::SetRouteMtus
        | Capability::IgnoreAdvertisements
        | Capability::UseAdvertisedRoutes
        | Capability::SetResolvers
        | Capability::SetDomainResolvers
        | Capability::PreferResolvers
        | Capability::BindSocket
        | Capability::ProtectSocket
        | Capability::ReadInterfaces
        | Capability::ReadAddresses
        | Capability::ReadRoutes
        | Capability::WatchChanges
        | Capability::ReadResolvers
        | Capability::ReadDomainResolvers
        | Capability::ReadForwarding
        | Capability::ScopeRoutes => true,
    }
}

/// Runs one of the system's programs, and fails with what it said where it
/// fails.
pub(crate) fn run(program: &str, args: &[&str]) -> io::Result<()> {
    output(program, args).map(drop)
}

/// Runs one of the system's programs, and returns what it wrote, or fails
/// with what it said where it fails.
pub(crate) fn output(program: &str, args: &[&str]) -> io::Result<String> {
    let out = crate::sys::command::output(Command::new(program).args(args))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let said = String::from_utf8_lossy(&out.stderr);
    // The kind the program's message names, as a system call would give it.
    let kind = if said.contains("Permission denied") || said.contains("Operation not permitted") {
        io::ErrorKind::PermissionDenied
    } else if said.contains("does not exist") || said.contains("Device not configured") {
        io::ErrorKind::NotFound
    } else {
        io::ErrorKind::Other
    };
    Err(io::Error::new(
        kind,
        format!("{program} {}: {}", args.join(" "), cut(&said)),
    ))
}

/// Returns what one of the system's programs said, cut to the length of an
/// error's text.
fn cut(said: &str) -> String {
    said.trim().chars().take(512).collect()
}

/// Opens a system control socket, which reaches the kernel and no network,
/// and keeps it from the programs the process starts.
pub(crate) fn control_socket() -> io::Result<OwnedFd> {
    // SAFETY: `socket` takes three integers and returns a new descriptor or
    // -1; it reads and writes no memory of ours.
    let fd = unsafe { socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a descriptor the kernel has just opened for us, that
    // nothing else holds, so the `OwnedFd` is its one owner and closes it
    // once, on every path below.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    cloexec(&owned)?;
    Ok(owned)
}

/// Makes a utun interface, and returns its device and the name the kernel
/// gave it.
fn utun() -> io::Result<(File, String)> {
    let owned = control_socket()?;
    let mut info = CtlInfo {
        id: 0,
        name: [0; 96],
    };
    info.name[..UTUN_CONTROL.len()].copy_from_slice(UTUN_CONTROL);
    let ptr: *mut c_void = (&raw mut info).cast();
    // SAFETY: `CTLIOCGINFO` reads the control's name from one `struct
    // ctl_info` at the pointer and writes its id there; `info` is a live,
    // writable value with the kernel's layout, and the descriptor is open
    // while the call runs.
    if unsafe { ioctl(owned.as_raw_fd(), CTLIOCGINFO, ptr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let address = SockaddrCtl {
        len: ADDRESS_LEN,
        family: AF_SYSTEM,
        sysaddr: AF_SYS_CONTROL,
        id: info.id,
        // Unit 0 asks the kernel for the next free utun.
        unit: 0,
        reserved: [0; 5],
    };
    let length = u32::from(ADDRESS_LEN);
    // SAFETY: `connect` reads `length` bytes of the address at the pointer,
    // which is `address`, live for the call and of the kernel's layout; it
    // writes nothing of ours.
    let r = unsafe { connect(owned.as_raw_fd(), (&raw const address).cast(), length) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    let name = ne::utun_of(owned.as_raw_fd())
        .ok_or_else(|| io::Error::other("the kernel gave the utun no name of a utun"))?;
    let _ = let_wait(&owned, WAITING);
    Ok((File::from(owned), name))
}

/// How many packets wait in a utun's socket to be read. The kernel's own
/// number is one: each read then waits for a thread of the kernel to bring the
/// next packet, which takes five times as long as the read itself. The socket's
/// buffer holds 512 KiB, and drops what does not fit, so the packets are few
/// enough to fit at any MTU.
const WAITING: c_int = 4;

/// Sets how many packets wait in the utun's socket to be read, which changes
/// its speed alone.
fn let_wait(utun: &OwnedFd, packets: c_int) -> io::Result<()> {
    unsafe extern "C" {
        fn setsockopt(
            socket: c_int,
            level: c_int,
            option: c_int,
            value: *const c_void,
            length: u32,
        ) -> c_int;
    }
    const LENGTH: u32 = 4;
    let value: *const c_void = (&raw const packets).cast();
    // SAFETY: `setsockopt` reads `LENGTH` bytes at the pointer, which are those
    // of `packets`, live for the call; it writes nothing of ours.
    let r = unsafe {
        setsockopt(
            utun.as_raw_fd(),
            SYSPROTO_CONTROL,
            UTUN_OPT_MAX_PENDING_PACKETS,
            value,
            LENGTH,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Returns the index of the interface `name`, which the system has.
fn index(name: &str) -> io::Result<u32> {
    rtsock::index_of(name).ok_or_else(|| io::Error::from_raw_os_error(6))
}

/// Makes a TUN or native TAP interface, and returns its device, its name
/// and its index. A TAP interface's `feth` pair outlives the process, so
/// where `tag` marks the run, the pair is put in the tag's ledger for the
/// next run to remove, and taken out of it when the device drops.
pub(crate) fn create(
    config: &crate::Config,
    kind: Kind,
    system: Option<&crate::SystemTunnel>,
) -> io::Result<(Device, String, u32)> {
    let tag = crate::iface::tag_of(config);
    match system.map(|s| (s, s.0)) {
        Some((system, Handed::Apple { .. })) => {
            if kind == Kind::Tap {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "a native TAP interface in a packet tunnel is not supported on macos",
                ));
            }
            let claim = Claim::take(system)?;
            let (fd, name) = ne::find_utun()?;
            let index = index(&name)?;
            return Ok((Device::Utun(Utun::lent(fd, claim)), name, index));
        }
        Some((_, Handed::Android { .. })) => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "an Android tunnel is not supported on macos",
            ));
        }
        None => {}
    }
    match kind {
        Kind::Tun => {
            let (file, name) = utun()?;
            let index = index(&name)?;
            Ok((Device::Utun(Utun::owned(file)), name, index))
        }
        Kind::Tap => {
            // The pair goes in the ledger as soon as it can be told from
            // another of the same names, before anything else can fail.
            let ethernet = Ethernet::create(|line| {
                if tag == UNTAGGED {
                    Ok(false)
                } else {
                    ledger::add(tag, line).map(|()| true)
                }
            })?;
            let tap = Tap { ethernet, tag };
            let name = tap.ethernet.name();
            let index = index(&name)?;
            Ok((Device::Ethernet(tap), name, index))
        }
    }
}

/// Returns whether the interface named `name` has the index `index` now.
/// macOS gives the index of an interface that went to the next one made,
/// so what a ledger names by an index is taken back only through the
/// interface of the name written with it.
/// Fails where the system could not say, so that what a ledger names is
/// let go only once its interface is known to be gone.
fn still(index: u32, name: &str) -> io::Result<bool> {
    Ok(rtsock::lookup(name)? == Some(index))
}

/// Opens the lock file of `tag`, which one running process at a time
/// holds; `None` where there is none to hold.
pub(crate) fn tag_lock(tag: u8) -> io::Result<Option<File>> {
    ledger::lock_file(tag)
}

/// Removes what a run with `tag` left: its `feth` pairs, and its routes
/// through interfaces that stay. Each line stays in the ledger until what
/// it names is taken back, so that a run killed part way, or a line whose
/// undoing fails, leaves the rest for the next run, and the call fails.
/// The caller holds the tag's lock.
pub(crate) fn cleanup(tag: u8) -> io::Result<()> {
    let mut failed = resolver::remove_tagged(tag).err();
    let mut routes: Vec<String> = Vec::new();
    let mut displaced: Vec<String> = Vec::new();
    let mut helpers: Vec<String> = Vec::new();
    for line in ledger::read(tag)? {
        let result = match line.split_whitespace().collect::<Vec<_>>().as_slice() {
            // One in use, which this process made with the tag and gave
            // another since. Its line stays, for a run after this one.
            ["feth", system, ours, _] if feth::holds(system, ours) => continue,
            ["feth", system, ours, mark] => match feth::parse_mac(mark) {
                Some(mark) => feth::destroy_left(system, ours, mark),
                None => Ok(()),
            },
            ["forwarding", version @ ("ipv4" | "ipv6"), on @ ("0" | "1")] => {
                put_back_forwarding(version, *on == "1")
            }
            ["address", index, address, name, marks @ ..] => {
                match (index.parse::<u32>(), address.parse::<Prefix>(), marks) {
                    // An interface that has gone took its address with it; one
                    // the system could not look up keeps its line.
                    (Ok(index), Ok(address), [] | ["routed"]) => {
                        still(index, name).and_then(|stays| {
                            if !stays {
                                return Ok(());
                            }
                            // The route to its network is the run's to remove with
                            // it where the line says the run added it.
                            match Kernel::of(index) {
                                Ok(k) => k.remove_address_left(address, marks == ["routed"]),
                                Err(e) if rtsock::is_gone(&e) => Ok(()),
                                Err(e) => Err(e),
                            }
                        })
                    }
                    _ => Ok(()),
                }
            }
            // In the turn, after the addresses, whose removal settles in it.
            ["route", ..] => {
                routes.push(line);
                continue;
            }
            // After the routes that needed it, which come later in the
            // ledger.
            ["helper", ..] => {
                helpers.push(line);
                continue;
            }
            // Put back once the routes that took their place have gone.
            ["displaced", ..] => {
                displaced.push(line);
                continue;
            }
            _ => Ok(()),
        };
        if let Err(e) = result.and_then(|()| ledger::remove(tag, &line)) {
            failed.get_or_insert(e);
        }
    }
    // The routes it takes back and puts back change in the turn, beside
    // this process's watch and other programs' settling; without it, their
    // lines stay for the next run.
    let _turn = match turn() {
        Ok(turn) => turn,
        Err(e) => return Err(failed.unwrap_or(e)),
    };
    for line in routes {
        let words: Vec<&str> = line.split_whitespace().collect();
        let removed = Left::of(&words[1..]).map_or(Ok(()), |l| l.remove());
        if let Err(e) = removed.and_then(|()| ledger::remove(tag, &line)) {
            failed.get_or_insert(e);
        }
    }
    for line in helpers {
        if let Err(e) = remove_left_helper(tag, &line) {
            failed.get_or_insert(e);
        }
    }
    for line in displaced {
        if let Err(e) = put_back_left(tag, &line) {
            failed.get_or_insert(e);
        }
    }
    failed.map_or(Ok(()), Err)
}

/// Removes the host route to a gateway that the ledger line `line` of `tag`, a
/// `helper` one, names, and lets the line go. A route of this process's that
/// needs it still keeps it.
fn remove_left_helper(tag: u8, line: &str) -> io::Result<()> {
    let words: Vec<&str> = line.split_whitespace().collect();
    if let ["helper", gateway, index, name] = words.as_slice()
        && let (Ok(g), Ok(index)) = (gateway.parse(), index.parse())
        && still(index, name)?
    {
        match crate::prefer::needs_host_of(index, g, tag) {
            // One of this tag's that would not go: the next run removes both.
            Some(to) if to == tag => return Ok(()),
            Some(UNTAGGED) => {}
            // It is that route's now, and so is the line.
            Some(to) => ledger::add(to, &helper_line(g, index))?,
            None => delete(
                Prefix::host(g),
                Via::Link(u16::try_from(index).unwrap_or(0)),
                MARK_HELPER,
            )?,
        }
    }
    ledger::remove(tag, line)
}

/// Puts back the system's route that the ledger line `line` of `tag`, a
/// `displaced` one, names, where it is the system's to have again, and
/// lets the line go once it is settled; a line the system could not say
/// enough of to settle stays for the next run. A route the kernel refuses
/// to take back is reported once and let go, with its copy: kept, its line
/// would fail every later start with the tag for as long as the kernel
/// refused it.
fn put_back_left(tag: u8, line: &str) -> io::Result<()> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let Some(d) = Displaced::named(&words) else {
        return ledger::remove(tag, line);
    };
    match put_back_named(tag, d)? {
        Settled::Held => Ok(()),
        Settled::Gone => ledger::remove(tag, line),
        Settled::Refused(e) => {
            let _ = d.copy_gone();
            ledger::remove(tag, line).and(Err(e))
        }
    }
}

/// What became of a route of the system's that a record named, settled by
/// [`put_back_named`].
enum Settled {
    /// Put back, or the system's to bring back itself: the record goes.
    Gone,
    /// Another program's route holds its destination: this process holds
    /// the route, in its own records, for that program to put back.
    Held,
    /// The kernel refused to take it back.
    Refused(io::Error),
}

/// Settles `d`, a route of the system's that a record named with the name
/// of its interface, displaced by a run with `tag` or by a program that
/// ended: puts it back where it is the system's to have again. Fails where
/// the system could not say enough of it, and the record stays.
fn put_back_named(tag: u8, d: Displaced) -> io::Result<Settled> {
    let stays = still(u32::from(d.index), d.name.as_str())?;
    let table = rtsock::dump()?;
    // Where the system has an unscoped route there again, or the
    // route's interface has gone, the system has settled the
    // destination itself: only the scoped copy goes. Otherwise the
    // route that took its place went with its interface, or by the
    // line before, and the route comes back.
    let unscoped = table
        .iter()
        .find(|e| e.prefix == d.dst && e.flags & RTF_IFSCOPE == 0 && !e.made_by_the_system());
    // Another program's route holds the destination: the route is
    // held, and published, for that program to put back.
    if stays && unscoped.is_some_and(|e| e.flags & MARK_ROUTE != 0) {
        d.hold(tag)?;
        return Ok(Settled::Held);
    }
    // A route whose gateway its interface no longer reaches, as after
    // the machine moved to another network, is the system's to bring
    // back with the network: the kernel would refuse it.
    let reached = stays
        && match rtsock::link_state(d.name.as_str()) {
            Ok(link) => reaches(&link.addresses, &table, d.index, d.gateway),
            Err(e) if rtsock::is_gone(&e) => false,
            Err(e) => return Err(e),
        };
    if unscoped.is_some() || !reached {
        if stays {
            d.copy_gone()?;
        }
        return Ok(Settled::Gone);
    }
    Ok(match d.put_back(None) {
        Ok(_) => Settled::Gone,
        Err(e) => Settled::Refused(e),
    })
}

/// Returns whether an interface with `addresses` reaches `gateway` on its
/// link: the gateway is in one of its networks, or `table` holds a host
/// route to it on the link of the interface `index`. A route without a
/// gateway is on the link itself.
fn reaches(
    addresses: &[Prefix],
    table: &[rtsock::Entry],
    index: u16,
    gateway: Option<IpAddr>,
) -> bool {
    let Some(g) = gateway else {
        return true;
    };
    addresses.iter().any(|a| a.contains(g))
        || table
            .iter()
            .any(|e| e.prefix == Prefix::host(g) && e.index == index && e.flags & RTF_GATEWAY == 0)
}

/// A row of a route of the program's that a ledger names: `route
/// <destination> <index> <gateway> <name>`, with `-` for no gateway and
/// the name of the interface that had the index, then `scoped` for a row
/// scoped to the interface, as of a scoped route or of an unscoped one
/// that waits behind another, and `changed` for one put in place of
/// another, which carries no mark of the crate's. Each row this process
/// put there has its own line, so that a run killed after leaves to the
/// next exactly the rows it put there, and none another program held.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Left {
    dst: Prefix,
    index: u16,
    gateway: Option<IpAddr>,
    name: String,
    scoped: bool,
    changed: bool,
}

impl Left {
    /// Returns the line's route, added through interface `index`.
    fn new(route: &Route, index: u32, changed: bool) -> Left {
        Left {
            dst: route.destination(),
            index: u16::try_from(index).unwrap_or(0),
            gateway: route.gateway(),
            // An interface without a name has gone, and its routes with it.
            name: rtsock::name_of(index).unwrap_or_else(|| "-".to_string()),
            scoped: route.is_scoped(),
            changed,
        }
    }

    /// Reads the words of a line after `route`.
    fn of(words: &[&str]) -> Option<Left> {
        let [dst, index, gateway, name, marks @ ..] = words else {
            return None;
        };
        let (scoped, changed) = match marks {
            [] => (false, false),
            ["scoped"] => (true, false),
            ["changed"] => (false, true),
            ["scoped", "changed"] => (true, true),
            _ => return None,
        };
        Some(Left {
            dst: dst.parse().ok()?,
            index: index.parse().ok()?,
            gateway: match *gateway {
                "-" => None,
                g => Some(g.parse().ok()?),
            },
            name: (*name).to_string(),
            scoped,
            changed,
        })
    }

    /// Returns the line a ledger keeps for the route: its scope with it,
    /// so that removing a scoped route left behind never removes an
    /// unscoped one of the same destination, such as the system's own
    /// default route.
    fn line(&self) -> String {
        let g = self
            .gateway
            .map_or_else(|| "-".to_string(), |g| g.to_string());
        let scoped = if self.scoped { " scoped" } else { "" };
        let changed = if self.changed { " changed" } else { "" };
        format!(
            "route {} {} {g} {}{scoped}{changed}",
            self.dst, self.index, self.name
        )
    }

    /// Returns whether `other` names the same route, changed or not.
    fn same(&self, other: &Left) -> bool {
        (self.dst, self.index, self.gateway, self.scoped)
            == (other.dst, other.index, other.gateway, other.scoped)
    }

    /// Removes the route where the interface of its name still has its
    /// index: another interface the system gave the index to keeps its
    /// routes. A route that carries the crate's mark goes only with the
    /// mark; one put in place of another carries none, and goes by what
    /// the line names.
    fn remove(&self) -> io::Result<()> {
        if !still(u32::from(self.index), &self.name)? {
            return Ok(());
        }
        let via = match self.gateway {
            Some(g) => Via::Gateway(g, self.index),
            None => Via::Link(self.index),
        };
        let own = if self.changed { 0 } else { MARK_ROUTE };
        let scope = if self.scoped { RTF_IFSCOPE } else { 0 };
        delete(self.dst, via, own | scope)
    }
}

/// Removes from the ledger of `tag` the lines of the route `left`.
fn forget_left(tag: u8, left: &Left) -> io::Result<()> {
    for line in ledger::read(tag)? {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.first() == Some(&"route") && Left::of(&words[1..]).is_some_and(|l| l.same(left)) {
            ledger::remove(tag, &line)?;
        }
    }
    Ok(())
}

/// The routes this process put in place of others, which carry no mark of
/// the crate's: their destination, interface, gateway and scope.
static CHANGED: std::sync::Mutex<Vec<Changed>> = std::sync::Mutex::new(Vec::new());
/// A route's destination, interface, gateway, and whether it is scoped.
type Changed = (Prefix, u16, Option<IpAddr>, bool);
/// The most such routes kept.
const MAX_CHANGED: usize = 4 * crate::MAX_ENTRIES;
/// The most rows of the program's routes kept as added or put in place:
/// two for each route the crate holds, unscoped and scoped.
const MAX_ROWS: usize = 2 * 4 * crate::MAX_ENTRIES;

/// Fails where `rows` has no room for the row to `dst` through interface
/// `index` by `gateway` of the scope `scoped`, so that a row is never put
/// there without its record, which alone lets it go again.
fn room(
    rows: &std::sync::Mutex<Vec<Changed>>,
    dst: Prefix,
    index: u16,
    gateway: Option<IpAddr>,
    scoped: bool,
) -> io::Result<()> {
    let all = rows
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if all.len() >= MAX_ROWS && !all.contains(&(dst.network(), index, gateway, scoped)) {
        return Err(io::Error::other(format!(
            "the crate holds {MAX_ROWS} rows of routes already"
        )));
    }
    Ok(())
}

/// Returns whether this process put the route in place of another.
fn changed(dst: Prefix, index: u16, gateway: Option<IpAddr>, scoped: bool) -> bool {
    CHANGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&(dst.network(), index, gateway, scoped))
}

/// Keeps or forgets that this process put the route in place of another.
fn set_changed(dst: Prefix, index: u16, gateway: Option<IpAddr>, scoped: bool, is: bool) {
    let key = (dst.network(), index, gateway, scoped);
    let mut all = CHANGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    all.retain(|k| *k != key);
    if is && all.len() < MAX_ROWS {
        all.push(key);
    }
}

/// The routes of the program's this process added, those it marks with
/// [`MARK_ROUTE`], by destination, interface, gateway and scope; the
/// helper routes of addresses are not among them. A route the system
/// held already, which stands for the program's, carries no mark, and
/// this tells it from one the crate added that lost its mark to another
/// program.
static ADDED: std::sync::Mutex<Vec<Changed>> = std::sync::Mutex::new(Vec::new());

/// Returns whether this process added the route.
fn added(dst: Prefix, index: u16, gateway: Option<IpAddr>, scoped: bool) -> bool {
    ADDED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&(dst.network(), index, gateway, scoped))
}

/// Keeps or forgets that this process added the route.
fn set_added(dst: Prefix, index: u16, gateway: Option<IpAddr>, scoped: bool, is: bool) {
    let key = (dst.network(), index, gateway, scoped);
    let mut all = ADDED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    all.retain(|k| *k != key);
    if is && all.len() < MAX_ROWS {
        all.push(key);
    }
}

/// Forgets each row this process added, put in place of another or
/// inherited, and each route an address brought that it added, that
/// `table` no longer holds in any form: another process or the kernel
/// deleted it, and a row the system or another program makes the same way
/// later is not this process's. Run in the turn, with `table` read in it,
/// so that no row this process adds meanwhile is taken for one gone.
fn forget_gone(table: &[rtsock::Entry]) {
    let holds = |dst, index, gateway, scoped| holds_row(table, dst, index, gateway, scoped);
    for rows in [&ADDED, &CHANGED] {
        rows.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|&(dst, index, gateway, scoped)| holds(dst, index, gateway, scoped));
    }
    INHERITED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|&(dst, index, gateway, _)| holds(dst, index, gateway, false));
    // A preferred route takes an address's route out of the table.
    // Keep its existing owner until the address goes or the route comes
    // back. The mark alone does not make a borrowed route ours.
    let displaced = DISPLACED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    NETS.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|&(net, index, scoped)| {
            holds(net, index, None, scoped)
                || (!scoped
                    && displaced.iter().any(|d| {
                        d.dst == net
                            && d.index == index
                            && d.gateway.is_none()
                            && d.mark & MARK_HELPER != 0
                    }))
        });
}

/// Returns whether `table` holds the row to `dst` through interface
/// `index` by `gateway` of the scope `scoped`, whatever marks it carries.
fn holds_row(
    table: &[rtsock::Entry],
    dst: Prefix,
    index: u16,
    gateway: Option<IpAddr>,
    scoped: bool,
) -> bool {
    table.iter().any(|e| {
        e.prefix == dst
            && e.index == index
            && (e.flags & RTF_IFSCOPE != 0) == scoped
            // A row on the link may name an address as its gateway.
            && (e.gateway == gateway || (gateway.is_none() && e.flags & RTF_GATEWAY == 0))
    })
}

/// The unscoped rows of routes of the program's that this process stands
/// on and that another process added and publishes as added, by
/// destination, interface and gateway: where that process lets go of its
/// route first, the row is this one's to remove with its own, as no
/// process would otherwise.
static INHERITED: std::sync::Mutex<Vec<Inherited>> = std::sync::Mutex::new(Vec::new());
/// A row another process added: its destination, interface and gateway,
/// and whether it goes by the crate's mark, or by its name alone, as one
/// that other process put in place of another, which carries no mark.
type Inherited = (Prefix, u16, Option<IpAddr>, bool);

/// Returns whether this process stands on the row another added: with
/// `Some(true)` where the row goes by the crate's mark, and `Some(false)`
/// where it goes by its name.
fn inherited(dst: Prefix, index: u16, gateway: Option<IpAddr>) -> Option<bool> {
    INHERITED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(d, i, g, _)| (*d, *i, *g) == (dst.network(), index, gateway))
        .map(|(.., marked)| *marked)
}

/// Keeps, as `is` says, or forgets that this process stands on the row
/// another added.
fn set_inherited(dst: Prefix, index: u16, gateway: Option<IpAddr>, is: Option<bool>) {
    let key = (dst.network(), index, gateway);
    let mut all = INHERITED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    all.retain(|(d, i, g, _)| (*d, *i, *g) != key);
    if let Some(marked) = is
        && all.len() < MAX_CHANGED
    {
        all.push((key.0, key.1, key.2, marked));
    }
}

/// Returns the line by which a process publishes that it added the
/// unscoped row of its route to `dst` through interface `index` by
/// `gateway`, or stands on one another added and let go of.
fn installed_line(dst: Prefix, index: u16, gateway: Option<IpAddr>) -> String {
    let g = gateway.map_or_else(|| "-".to_string(), |g| g.to_string());
    format!("installed {} {index} {g}", dst.network())
}

/// Returns the line by which a process publishes that it added the row to
/// `dst` through interface `index` by `gateway` scoped to the interface,
/// or put it in place of another, and removes it when it lets go: no other
/// program stands on it as a route of its own, as nothing would keep the
/// row for that one then.
fn scoped_line(dst: Prefix, index: u16, gateway: Option<IpAddr>) -> String {
    let g = gateway.map_or_else(|| "-".to_string(), |g| g.to_string());
    format!("scoped {} {index} {g}", dst.network())
}

/// Returns the mark that the row of a route of the program's carries, by
/// which it is deleted: the crate's, or none for a route put in place of
/// another.
fn own_mark(dst: Prefix, via: Via, scoped: bool) -> i32 {
    let (index, gateway) = match via {
        Via::Link(i) => (i, None),
        Via::Gateway(g, i) => (i, Some(g)),
    };
    let scope = if scoped { RTF_IFSCOPE } else { 0 };
    if changed(dst, index, gateway, scoped) {
        scope
    } else {
        MARK_ROUTE | scope
    }
}

/// Removes the row of a route of the program's through `via` of the scope
/// `scoped`, where this process put it there: added it, or put it in place
/// of another. A row the system or another program held already, which
/// stands for the program's route, stays whatever marks it carries, as
/// another may set the crate's mark on a route of its own.
fn delete_own(dst: Prefix, via: Via, scoped: bool) -> io::Result<()> {
    let (index, gateway) = match via {
        Via::Link(i) => (i, None),
        Via::Gateway(g, i) => (i, Some(g)),
    };
    if !changed(dst, index, gateway, scoped) && !added(dst, index, gateway, scoped) {
        return Ok(());
    }
    delete(dst, via, own_mark(dst, via, scoped))
}

/// Returns whether the program asks for the route to `dst` through
/// interface `index` by `gateway` scoped to the interface, beside any
/// unscoped one: the row scoped to the interface is then that request's,
/// and stays while it does, rather than serve as where an unscoped route
/// waits.
fn requested_scoped(index: u32, dst: Prefix, gateway: Option<IpAddr>) -> bool {
    crate::prefer::all().iter().any(|(i, r, _)| {
        *i == index
            && r.is_scoped()
            && r.destination().network() == dst.network()
            && r.gateway() == gateway
    })
}

/// Returns the interface and gateway of `via`.
fn parts_of(via: Via) -> (u16, Option<IpAddr>) {
    match via {
        Via::Link(i) => (i, None),
        Via::Gateway(g, i) => (i, Some(g)),
    }
}

/// Returns the tag whose ledger keeps the row of the scope `scoped` to
/// `dst` through interface `index` by `gateway`: that of the program's
/// route of that scope there, else of any route of the program's there,
/// else `fallback`.
fn row_tag(index: u16, dst: Prefix, gateway: Option<IpAddr>, scoped: bool, fallback: u8) -> u8 {
    let there: Vec<(Route, u8)> = crate::prefer::of_interface(u32::from(index))
        .into_iter()
        .filter(|(r, _)| r.destination().network() == dst.network() && r.gateway() == gateway)
        .collect();
    there
        .iter()
        .find(|(r, _)| r.is_scoped() == scoped)
        .or(there.first())
        .map_or(fallback, |(_, t)| *t)
}

/// Returns the ledger line of a row: each row of the program's routes this
/// process put there has a line of its own, by which the next run with the
/// tag removes that row alone.
fn row_left(index: u16, dst: Prefix, gateway: Option<IpAddr>, scoped: bool) -> Left {
    Left {
        dst: dst.network(),
        index,
        gateway,
        name: rtsock::name_of(u32::from(index)).unwrap_or_else(|| "-".to_string()),
        scoped,
        // A row inherited by its name goes by its name, as a changed one.
        changed: changed(dst, index, gateway, scoped)
            || (!scoped && inherited(dst, index, gateway) == Some(false)),
    }
}

/// Writes the ledger line of the row `via` of the scope `scoped` to `dst`
/// before this process puts the row there, so that a run killed between
/// the two leaves the line; [`own_rows`] takes it out again where the row
/// turns out to stand on another's.
fn will_own(dst: Prefix, via: Via, scoped: bool, fallback: u8) -> io::Result<()> {
    let (index, gateway) = parts_of(via);
    let tag = row_tag(index, dst, gateway, scoped, fallback);
    if tag == UNTAGGED {
        return Ok(());
    }
    ledger::add(tag, &row_left(index, dst, gateway, scoped).line())
}

/// Brings the ledger lines of the rows of both scopes to `dst` by `via`
/// in line with what this process holds of them: a line for each row this
/// process put there, and none for another, under the tag of the routes
/// there, or `fallback` where none is left.
fn own_rows(dst: Prefix, via: Via, fallback: u8) -> io::Result<()> {
    let (index, gateway) = parts_of(via);
    for scoped in [false, true] {
        let row = row_left(index, dst, gateway, scoped);
        let tag = row_tag(index, dst, gateway, scoped, fallback);
        // A row inherited from another process is this one's to remove,
        // after a killed run too.
        let owned = added(dst, index, gateway, scoped)
            || changed(dst, index, gateway, scoped)
            || (!scoped && inherited(dst, index, gateway).is_some());
        for t in [tag, fallback] {
            if t != UNTAGGED && !(owned && t == tag) {
                forget_left(t, &row)?;
            }
        }
        if owned && tag != UNTAGGED {
            // The line as the row is now, changed or not, alone.
            let other = Left {
                changed: !row.changed,
                ..row.clone()
            };
            ledger::remove(tag, &other.line())?;
            ledger::add(tag, &row.line())?;
        }
    }
    Ok(())
}

/// Adds the row of a route of the program's, as [`add`] does, with its
/// ledger line written first and kept only where this process put the
/// row there.
fn add_row(dst: Prefix, via: Via, mark: i32, mtu: Option<u32>) -> io::Result<()> {
    will_own(dst, via, mark & RTF_IFSCOPE != 0, UNTAGGED)?;
    let added = add(dst, via, mark, mtu);
    let kept = own_rows(dst, via, UNTAGGED);
    added.and(kept)
}

/// Removes the row of a route of the program's, as [`delete_own`] does,
/// and its ledger line.
fn delete_row(dst: Prefix, via: Via, scoped: bool) -> io::Result<()> {
    delete_own(dst, via, scoped)?;
    own_rows(dst, via, UNTAGGED)
}

/// Returns the marks of a route the program described.
fn mark_of(route: &Route) -> i32 {
    if route.is_scoped() {
        MARK_ROUTE | RTF_IFSCOPE
    } else {
        MARK_ROUTE
    }
}

/// Sends a route message numbered by this process's own count, setting
/// the route's MTU where `mtu` names one, and returns the route a deletion
/// removed, where the kernel says.
fn send(
    kind: u8,
    dst: Prefix,
    via: Via,
    mark: i32,
    mtu: Option<u32>,
) -> io::Result<Option<rtsock::Entry>> {
    use std::sync::atomic::{AtomicI32, Ordering};
    static SEQ: AtomicI32 = AtomicI32::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let flags = if kind == RTM_ADD && finds_neighbours(dst, via)? {
        mark | rtsock::RTF_CLONING
    } else {
        mark
    };
    let mut m = rtsock::route_message(kind, dst, via, flags, seq);
    if let Some(mtu) = mtu {
        rtsock::set_mtu(&mut m, mtu);
    }
    if kind == RTM_ADD
        && let Some(source) = source_in(dst, via)?
    {
        rtsock::set_source(&mut m, source);
    }
    rtsock::send(&m)
}

/// Returns whether a route is one to an IPv6 network on an Ethernet link,
/// whose neighbours the kernel must find one by one. For IPv4 it does so
/// by itself; an IPv6 route it would take for a single neighbour's.
fn finds_neighbours(dst: Prefix, via: Via) -> io::Result<bool> {
    let Via::Link(index) = via else {
        return Ok(false);
    };
    if dst.address().is_ipv4() || dst.prefix_len() == 128 {
        return Ok(false);
    }
    Ok(rtsock::system_interfaces()?
        .iter()
        .any(|i| i.index == u32::from(index) && i.kind == crate::system::InterfaceKind::Ethernet))
}

/// Returns the IPv4 address a route to `dst` on the link of an interface
/// leaves from: the interface's first in that network. Without it, macOS
/// takes the interface's first address of all. For IPv6 it chooses by
/// destination.
fn source_in(dst: Prefix, via: Via) -> io::Result<Option<IpAddr>> {
    let Via::Link(index) = via else {
        return Ok(None);
    };
    if dst.address().is_ipv6() || dst.is_default() {
        return Ok(None);
    }
    Ok(system_addresses()?
        .into_iter()
        .find(|a| a.index == u32::from(index) && dst.contains(a.address.address()))
        .map(|a| a.address.address()))
}

/// Returns whether `table` holds the route to `dst` by `via` that `mark`
/// names: of the scope `mark` names, through the interface, on the link or
/// by the gateway as `via` says, and carrying each mark of the crate's in
/// `mark`.
fn names(table: &[rtsock::Entry], dst: Prefix, via: Via, mark: i32) -> bool {
    let (index, gateway) = match via {
        Via::Link(i) => (i, None),
        Via::Gateway(g, i) => (i, Some(g)),
    };
    let marks = mark & (MARK_ROUTE | MARK_HELPER);
    table.iter().any(|e| {
        e.prefix == dst.network()
            && (e.flags & RTF_IFSCOPE) == (mark & RTF_IFSCOPE)
            && e.index == index
            && match gateway {
                // A route on the link is never one by a gateway.
                None => e.flags & RTF_GATEWAY == 0,
                Some(_) => e.flags & RTF_GATEWAY != 0 && e.gateway == gateway,
            }
            && e.flags & marks == marks
    })
}

/// Removes a route; one already gone is no failure. The route goes only
/// where the table shows the one named, with the marks of the crate's that
/// `mark` names: a route the system or another program holds at the same
/// destination stays, also one of the same interface and gateway that the
/// crate did not add. macOS takes a deletion without a scope for whatever
/// route to the destination is unscoped, whatever interface and gateway
/// the message names, and a scoped one for whatever route is scoped to the
/// interface: [`take`] puts back one that is not the route named.
fn delete(dst: Prefix, via: Via, mark: i32) -> io::Result<()> {
    let (index, gateway) = match via {
        Via::Link(i) => (i, None),
        Via::Gateway(g, i) => (i, Some(g)),
    };
    let scoped = mark & RTF_IFSCOPE != 0;
    let table = rtsock::dump()?;
    // A route of the program's this process added is the crate's even
    // where macOS dropped the mark from its row.
    let there = names(&table, dst, via, mark & RTF_IFSCOPE);
    // A route the system no longer holds is not this process's to delete
    // when another of the same way comes there later.
    if !there {
        set_added(dst, index, gateway, scoped, false);
        return Ok(());
    }
    let ours = mark & MARK_ROUTE != 0 && added(dst, index, gateway, scoped);
    if !ours && !names(&table, dst, via, mark) {
        return Ok(());
    }
    let taken = take(dst, via, mark);
    if taken.is_ok() {
        set_added(dst, index, gateway, scoped, false);
    }
    taken
}

/// Sends the deletion of a route the table showed; one gone since is no
/// failure. The system may have put another route in its place after the
/// table was read, and that one then went: the kernel's answer names the
/// route it removed, and another than the one named is added again, as if
/// the table had shown it. One the system makes by itself is left to it.
fn take(dst: Prefix, via: Via, mark: i32) -> io::Result<()> {
    let removed = match send(RTM_DELETE, dst, via, mark, None) {
        Err(e) if e.raw_os_error() == Some(ESRCH) => return Ok(()),
        other => other?,
    };
    let Some(other) = removed.filter(|e| {
        !e.made_by_the_system() && !names(std::slice::from_ref(e), dst, via, mark & RTF_IFSCOPE)
    }) else {
        return Ok(());
    };
    let kept = RTF_IFSCOPE | MARK_ROUTE | MARK_HELPER | RTF_REJECT | RTF_BLACKHOLE;
    let flags = other.flags & kept;
    match send(
        RTM_ADD,
        other.prefix,
        via_of_entry(&other),
        flags,
        other.mtu,
    ) {
        // The system put one there again itself.
        Err(e) if e.raw_os_error() == Some(EEXIST) => Ok(()),
        added => added.map(drop),
    }
}

/// Adds a route marked `mark`, with the MTU `mtu` where one is named, and
/// returns whether this call added it. Where the system holds the route
/// already, of the same scope, interface and gateway, nothing is sent and
/// the route there stands for this one: it keeps the marks it has, so
/// [`delete`] takes it only where the crate added it. macOS holds one
/// route to a destination at a time, and one scoped to an interface, so
/// another one there fails the call.
fn add(dst: Prefix, via: Via, mark: i32, mtu: Option<u32>) -> io::Result<bool> {
    let (index, gateway) = match via {
        Via::Link(i) => (i, None),
        Via::Gateway(g, i) => (i, Some(g)),
    };
    let scope = mark & RTF_IFSCOPE;
    let marks = mark & (MARK_ROUTE | MARK_HELPER);
    let same = |e: &rtsock::Entry| {
        e.prefix == dst.network()
            && e.index == index
            && e.gateway == gateway
            && (e.flags & RTF_IFSCOPE) == scope
    };
    // A route that is there already, as this one, is not sent again: macOS
    // takes the second message as a change, and drops the route's mark.
    let there = rtsock::dump()?
        .into_iter()
        .find(|e| same(e) && !e.made_by_the_system());
    if let Some(e) = there {
        // A change keeps the route's flags, its mark among them. The MTU
        // of a row this process did not add stays as it is, whatever marks
        // the row carries: no record would put it back.
        return match mtu {
            Some(m) if e.mtu != Some(m) && marks != 0 && added(dst, index, gateway, scope != 0) => {
                send(RTM_CHANGE, dst, via, mark, mtu).map(|_| false)
            }
            _ => Ok(false),
        };
    }
    if mark & MARK_ROUTE != 0 {
        room(&ADDED, dst, index, gateway, scope != 0)?;
    }
    match send(RTM_ADD, dst, via, mark, mtu) {
        Ok(_) => {
            if mark & MARK_ROUTE != 0 {
                set_added(dst, index, gateway, scope != 0, true);
            }
            Ok(true)
        }
        Err(e) if e.raw_os_error() == Some(EEXIST) => {
            // Added meanwhile, or made by the system for a neighbour. A
            // helper route needs a route to its network through the
            // interface, which the system may have made in its own way, as
            // for an IPv6 address's prefix.
            let helped = |e: &rtsock::Entry| {
                marks & MARK_HELPER != 0 && e.prefix == dst.network() && e.index == index
            };
            if rtsock::dump()?.iter().any(|e| same(e) || helped(e)) {
                Ok(false)
            } else if scope != 0 {
                Err(io::Error::other(format!(
                    "the system holds a route to {} scoped to the interface by another gateway, and macOS holds one such route for an interface",
                    dst.network()
                )))
            } else {
                Err(io::Error::other(format!(
                    "the system holds a route to {} through another interface, and macOS holds one route to a destination at a time",
                    dst.network()
                )))
            }
        }
        Err(e) => Err(e),
    }
}

/// Returns how a route through interface `index` reaches its destination.
fn via_of(index: u32, route: &Route) -> io::Result<Via> {
    let index = u16::try_from(index)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "an interface index too large"))?;
    Ok(match route.gateway() {
        Some(g) => Via::Gateway(g, index),
        None => Via::Link(index),
    })
}

pub(crate) use super::apple::check_free;

/// Fails for a route in reserve of `config` that a packet tunnel's settings
/// could not hold, before a change is made.
pub(crate) fn check_tunnel(config: &crate::Config) -> io::Result<()> {
    super::apple::tunnel::check_reserve(config)
}

/// Fails for what macOS cannot hold: a route in a table of its own.
fn check_route(route: &Route) -> io::Result<()> {
    if route.table().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a route in a table of its own is not supported on macos, which has no tables",
        ));
    }
    Ok(())
}

/// A route a preferred one took the place of: its destination, interface
/// and gateway, and whether the crate added the copy scoped to its
/// interface that keeps it for the sockets bound there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Displaced {
    dst: Prefix,
    index: u16,
    gateway: Option<IpAddr>,
    copied: bool,
    /// The crate's marks the route had, such as that of the route to an
    /// interface's network the crate adds with an address.
    mark: i32,
    /// The route's MTU, where it had one, which it gets back with it.
    mtu: Option<u32>,
    /// The tag whose ledger keeps it.
    tag: u8,
    /// The name of its interface, which its line of the ledger keeps with
    /// the index; empty until the route is held.
    name: Name,
    /// Whether it stands in for a route the kernel did not make, which goes
    /// with the address it is for.
    stands_in: bool,
}

/// The name of an interface as the kernel holds it, at most 15 bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Name([u8; 16]);

impl Name {
    /// Returns `name`, cut to what the kernel holds; a longer one names
    /// no interface.
    fn of(name: &str) -> Name {
        let mut held = [0u8; 16];
        let cut = (0..=name.len().min(15))
            .rev()
            .find(|n| name.is_char_boundary(*n))
            .unwrap_or(0);
        held[..cut].copy_from_slice(&name.as_bytes()[..cut]);
        Name(held)
    }

    /// Returns the name, or `-` where there is none, which names no
    /// interface.
    fn as_str(&self) -> &str {
        let end = self.0.iter().position(|b| *b == 0).unwrap_or(self.0.len());
        match std::str::from_utf8(&self.0[..end]) {
            Ok(name) if !name.is_empty() && !name.contains(char::is_whitespace) => name,
            _ => "-",
        }
    }
}

/// The routes preferred ones took the place of, to put back.
static DISPLACED: std::sync::Mutex<Vec<Displaced>> = std::sync::Mutex::new(Vec::new());

impl Displaced {
    fn direct_helper(&self) -> bool {
        self.mark & MARK_HELPER != 0 && self.gateway.is_none()
    }

    /// Refuses a route we cannot reliably put back.
    fn check_displacement(&self, flags: i32) -> io::Result<()> {
        let dst = self.dst;
        // A route that refuses or drops what it matches would come back
        // as one that forwards it: it is not taken from its place.
        if flags & (RTF_REJECT | RTF_BLACKHOLE) != 0 {
            return Err(io::Error::other(format!(
                "the system's route to {dst} refuses or drops its traffic, which the crate cannot put back as it was"
            )));
        }
        // A direct helper row may belong to an address in another
        // process. Only its owner sees that address go and knows
        // when to stop holding the route for restoration.
        if self.direct_helper() && !net_added(dst, self.index, false) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("the route to {dst} may go with another program's address"),
            ));
        }
        Ok(())
    }

    fn via(&self) -> Via {
        match self.gateway {
            Some(g) => Via::Gateway(g, self.index),
            None => Via::Link(self.index),
        }
    }

    /// Returns the line a ledger keeps for it: what it publishes, then
    /// the name of its interface.
    fn ledger_line(&self) -> String {
        format!("{} {}", self.line(), self.name.as_str())
    }

    /// Returns the line it is published by.
    fn line(&self) -> String {
        let g = self
            .gateway
            .map_or_else(|| "-".to_string(), |g| g.to_string());
        let mtu = self.mtu.map_or_else(|| "-".to_string(), |m| m.to_string());
        format!(
            "displaced {} {} {g} {} {} {mtu}",
            self.dst,
            self.index,
            u8::from(self.copied),
            self.mark
        )
    }

    /// Reads a line [`Displaced::line`] wrote.
    fn of(line: &[&str]) -> Option<Displaced> {
        let [dst, index, gateway, copied, mark, mtu] = line else {
            return None;
        };
        Some(Displaced {
            dst: dst.parse().ok()?,
            index: index.parse().ok()?,
            gateway: if *gateway == "-" {
                None
            } else {
                Some(gateway.parse().ok()?)
            },
            copied: match *copied {
                "0" => false,
                "1" => true,
                _ => return None,
            },
            mark: mark.parse::<i32>().ok()? & (MARK_ROUTE | MARK_HELPER),
            mtu: match *mtu {
                "-" => None,
                m => Some(m.parse().ok().filter(|m| *m > 0)?),
            },
            tag: UNTAGGED,
            name: Name::default(),
            stands_in: false,
        })
    }

    /// Reads the words of a line [`Displaced::ledger_line`] wrote,
    /// `displaced` first, with the name of the route's interface.
    fn named(words: &[&str]) -> Option<Displaced> {
        let ["displaced", fields @ .., name] = words else {
            return None;
        };
        let d = Displaced::of(fields)?;
        let named = Name::of(name);
        // A name that does not read back as written names no interface.
        (named.as_str() == *name).then_some(Displaced { name: named, ..d })
    }

    /// Removes the copy scoped to the route's interface that the crate
    /// added for it, where it did.
    fn copy_gone(&self) -> io::Result<()> {
        if self.copied {
            delete(self.dst, self.via(), MARK_HELPER | RTF_IFSCOPE)
        } else {
            Ok(())
        }
    }

    /// Keeps the route among those to put back, in the ledger of `tag`
    /// too, with the name of its interface.
    fn hold(&self, tag: u8) -> io::Result<()> {
        let name = if self.name == Name::default() {
            Name::of(&rtsock::name_of(u32::from(self.index)).unwrap_or_default())
        } else {
            self.name
        };
        let held = Displaced { tag, name, ..*self };
        let full = DISPLACED
            .lock()
            .is_ok_and(|all| all.len() >= MAX_CHANGED && !all.iter().any(|x| x.dst == self.dst));
        if full {
            return Err(io::Error::other(format!(
                "the crate holds {MAX_CHANGED} routes of the system's to put back already"
            )));
        }
        if tag != UNTAGGED {
            ledger::add(tag, &held.ledger_line())?;
        }
        if let Ok(mut all) = DISPLACED.lock() {
            all.retain(|x| x.dst != self.dst);
            all.push(held);
        }
        Ok(())
    }

    /// Lets the route to its destination go from those to put back, and
    /// from the ledger that keeps it.
    fn release(&self) -> io::Result<()> {
        let held = DISPLACED.lock().ok().and_then(|mut all| {
            let at = all.iter().position(|x| x.dst == self.dst)?;
            Some(all.remove(at))
        });
        match held {
            Some(h) if h.tag != UNTAGGED => ledger::remove(h.tag, &h.ledger_line()),
            _ => Ok(()),
        }
    }

    /// Puts the route back as the one to its destination in place of
    /// `ours`, the preferred route there where it still is, and removes the
    /// scoped copy the crate added. macOS changes a route of a destination
    /// that has a scoped one beside it unreliably, so the preferred route
    /// goes and this one comes, while the scoped copy serves the sockets
    /// bound to its interface. Returns whether the route was added, rather
    /// than found there already.
    fn put_back(&self, ours: Option<Via>) -> io::Result<bool> {
        if let Some(via) = ours {
            delete(self.dst, via, MARK_ROUTE)?;
        }
        let added = add(self.dst, self.via(), self.mark, self.mtu)?;
        // A route the system or another program held, put back with the
        // marks it had, is not this process's.
        set_added(self.dst, self.index, self.gateway, false, false);
        if self.copied {
            delete(self.dst, self.via(), MARK_HELPER | RTF_IFSCOPE)?;
        }
        Ok(added)
    }
}

/// Settles the routes to `dst`, as macOS holds one unscoped route to a
/// destination: of the crate's routes there and the system's own, the
/// first in the order the system takes them is the unscoped one; each other
/// route of the crate's stays scoped to its interface, for the sockets
/// bound there; and the system's own, while a route of the crate's comes
/// before it, is kept as a copy scoped to its interface and put back when
/// none does, by a ledger line after a killed run. macOS changes a route
/// of a destination with a scoped one beside it unreliably, so a route
/// goes and another comes rather than change.
fn settle(dst: Prefix, tag: u8) -> io::Result<()> {
    // The watch settles beside the program's own calls: one at a time, so
    // that neither acts on a table the other has changed.
    // The watch retries a missed turn. Waiting here would add its
    // wait for the machine to that of a caller waiting behind it.
    let _turn = turn_within(Duration::ZERO)?;
    // A removal forgets its route before it takes the turn. It settles the
    // destination itself; where it fails, the route is recorded again, and
    // the watch settles at its next try.
    if unscoped_of(&rtsock::dump()?, dst.network()).is_some_and(|e| on_its_way_out(&e)) {
        return Err(io::Error::other(
            "a route to the destination is being removed",
        ));
    }
    settle_locked(dst, tag)
}

/// Returns the unscoped route to `dst` in `table`, but one the system made
/// by itself.
fn unscoped_of(table: &[rtsock::Entry], dst: Prefix) -> Option<rtsock::Entry> {
    table
        .iter()
        .find(|e| e.prefix == dst && e.flags & RTF_IFSCOPE == 0 && !e.made_by_the_system())
        .cloned()
}

/// Returns whether the unscoped row `e` is this process's to remove while
/// no route of the program's names it: a removal has forgotten the route
/// and not yet deleted the row, which is never the system's own.
fn on_its_way_out(e: &rtsock::Entry) -> bool {
    let gateway = e.gateway.filter(|_| e.flags & RTF_GATEWAY != 0);
    let ours = changed(e.prefix, e.index, gateway, false)
        || added(e.prefix, e.index, gateway, false)
        || inherited(e.prefix, e.index, gateway).is_some();
    ours && !crate::prefer::to(&Route::new(e.prefix))
        .iter()
        .any(|(i, r, _)| u32::from(e.index) == *i && gateway == r.gateway())
}

/// Returns `unscoped`, the row that holds a destination, unless
/// [`on_its_way_out`] names it: taken for the system's, it would replace the
/// route of the system's this process holds to put back. Such a row goes
/// here, ahead of its own removal, which then finds it gone. Where another
/// program holds the same route, it stays and is that program's.
fn without_leaving(
    unscoped: Option<rtsock::Entry>,
    peers: &crate::sys::peers::Peer,
) -> io::Result<Option<rtsock::Entry>> {
    let Some(e) = unscoped.as_ref().filter(|e| on_its_way_out(e)) else {
        return Ok(unscoped);
    };
    let via = via_of_entry(e);
    let (index, gateway) = parts_of(via);
    let shared = peers
        .routes
        .iter()
        .any(|h| h.index == u32::from(index) && h.gateway == gateway);
    if shared {
        set_added(e.prefix, index, gateway, false, false);
    } else if let Some(marked) = inherited(e.prefix, index, gateway) {
        delete(e.prefix, via, if marked { MARK_ROUTE } else { 0 })?;
    } else {
        delete_own(e.prefix, via, false)?;
    }
    set_inherited(e.prefix, index, gateway, None);
    set_changed(e.prefix, index, gateway, false, false);
    own_rows(e.prefix, via, UNTAGGED)?;
    Ok(unscoped.filter(|_| shared))
}

/// The turn at changing the routes: this process's, which the watch and
/// each change of a route of the program's take whole, so that a settling
/// that read the routes the program holds before a removal never acts
/// after it; and the machine's, so that no other program acts on, or reads
/// as published, a table this one is changing.
struct Turn {
    _process: std::sync::MutexGuard<'static, ()>,
    _machine: crate::sys::peers::Settling,
}

/// Takes the turn at changing the routes, before anything changes: where
/// the machine's turn cannot be had, nothing has.
fn turn() -> io::Result<Turn> {
    turn_within(crate::sys::peers::SETTLING_WAIT)
}

fn turn_within(wait: Duration) -> io::Result<Turn> {
    let process = SETTLING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Ok(Turn {
        _process: process,
        _machine: crate::sys::peers::settling(wait)?,
    })
}

/// Settles the routes to `dst` as [`settle`] does, in the turn.
fn settle_locked(dst: Prefix, tag: u8) -> io::Result<()> {
    settle_leaving(dst, tag, None)
}

/// An unscoped route of the program's to the destination being settled
/// that settling and publishing leave out, as one that goes while the
/// program's records still name it: its interface and gateway.
type Leaving = Option<(u32, Option<IpAddr>)>;

/// Returns whether `leaving` names the route `r` to `dst` through interface
/// `index`.
fn leaves(leaving: Leaving, dst: Prefix, index: u32, r: &Route) -> bool {
    leaving.is_some_and(|(i, g)| {
        i == index && g == r.gateway() && !r.is_scoped() && r.destination().network() == dst
    })
}

/// Settles the routes to `dst` as [`settle`] does, in the turn, leaving out
/// the route `leaving` names.
fn settle_leaving(dst: Prefix, tag: u8, leaving: Leaving) -> io::Result<()> {
    let settled = settle_alone(dst, tag, leaving);
    publish(dst, leaving);
    settled
}

/// Publishes the routes this process holds and the system's it displaced,
/// but the route to `dst` that `leaving` names. What other programs read is
/// kept as well as the system allows: a file that cannot be written now is
/// written at the next settling.
fn publish(dst: Prefix, leaving: Leaving) {
    // Each with the name of its interface, so that a reader that takes it
    // up after this process ends puts it back through that interface
    // alone, as the next run with a tag does from its ledger.
    let mut extra: Vec<String> = DISPLACED
        .lock()
        .map(|all| all.iter().map(Displaced::ledger_line).collect())
        .unwrap_or_default();
    // The unscoped rows this process is to remove when it lets go of its
    // route last, so that another process standing on one takes it over
    // when this one lets go first.
    for (i, r, _) in crate::prefer::all() {
        if leaves(leaving, dst, i, &r) {
            continue;
        }
        let (dst, gateway) = (r.destination().network(), r.gateway());
        let index = u16::try_from(i).unwrap_or(0);
        if !r.is_scoped()
            && (added(dst, index, gateway, false)
                || changed(dst, index, gateway, false)
                || inherited(dst, index, gateway).is_some())
        {
            let line = installed_line(dst, index, gateway);
            if !extra.contains(&line) {
                extra.push(line);
            }
        }
    }
    // Each row scoped to an interface this process put there: a scoped
    // route's, or where an unscoped one waits.
    let mut scoped: Vec<Changed> = Vec::new();
    for rows in [&ADDED, &CHANGED] {
        let all = rows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        scoped.extend(all.iter().filter(|(.., scoped)| *scoped));
    }
    scoped.sort_unstable();
    scoped.dedup();
    extra.extend(
        scoped
            .into_iter()
            .map(|(dst, index, gateway, _)| scoped_line(dst, index, gateway)),
    );
    let _ = crate::sys::peers::publish(&extra, &|i, r| leaves(leaving, dst, i, r));
}

/// Returns the way of a route of the routing table.
fn via_of_entry(e: &rtsock::Entry) -> Via {
    match e.gateway.filter(|_| e.flags & RTF_GATEWAY != 0) {
        Some(g) => Via::Gateway(g, e.index),
        None => Via::Link(e.index),
    }
}

/// Keeps every route of the crate's to `dst` that the system does not
/// hold as it is scoped to its interface, where it waits.
fn wait_scoped(dst: Prefix, ours: &[(u32, Route, Option<crate::Preference>)]) -> io::Result<()> {
    let now = rtsock::dump()?;
    for (i, r, _) in ours {
        let index = u16::try_from(*i).unwrap_or(0);
        let there = now
            .iter()
            .any(|e| e.prefix == dst && e.index == index && e.gateway == r.gateway());
        if !there {
            add_row(dst, via_of(*i, r)?, MARK_ROUTE | RTF_IFSCOPE, r.mtu())?;
        }
    }
    Ok(())
}

/// Settles the routes to `dst` as [`settle`] does, while no other thread
/// settles, leaving out the route `leaving` names.
fn settle_alone(dst: Prefix, tag: u8, leaving: Leaving) -> io::Result<()> {
    let dst = dst.network();
    forget_gone(&rtsock::dump()?);
    // Routes through an interface that has gone are no longer taken.
    let ours: Vec<_> = crate::prefer::to(&Route::new(dst))
        .into_iter()
        .filter(|(i, r, _)| !leaves(leaving, dst, *i, r) && Kernel::of(*i).is_ok())
        .collect();
    // Another program's routes here, and the system's routes it displaced.
    let peers = crate::sys::peers::others(dst, "displaced");
    // Another program's routes that are not known could be taken for the
    // system's: settling waits for a later pass.
    if peers.unread {
        return Err(io::Error::other(
            "the routes other programs publish could not all be read",
        ));
    }
    settle_handed_over(tag, &peers)?;
    // A peer may have displaced a route since this process added its
    // own. Leave that peer to put back an address's route.
    if listed_displaced(&peers).is_some_and(|d| d.direct_helper()) {
        return wait_scoped(dst, &ours);
    }
    without_the_kernels(dst)?;
    let unscoped = without_leaving(unscoped_of(&rtsock::dump()?, dst), &peers)?;
    // A route of the program's by its interface and gateway. The row may
    // be the system's own, there before the program asked for the route:
    // it stands for the program's while it is the unscoped one, and is
    // the crate's to move only where the crate added it.
    let is_ours = |e: &rtsock::Entry| {
        ours.iter()
            .any(|(i, r, _)| u32::from(e.index) == *i && e.gateway == r.gateway())
    };
    // The crate's mark alone does not make a row this process's: another
    // may set it, and a row another held stays theirs.
    let owned = |e: &rtsock::Entry| {
        is_ours(e)
            && (changed(dst, e.index, e.gateway, false) || added(dst, e.index, e.gateway, false))
    };
    note_inherited(dst, unscoped.as_ref(), &ours, &peers)?;
    let peer_waits = peers.routes.iter().any(|h| h.rank <= 1);
    let Beside::Goes(unscoped) = beside_peers(dst, &ours, &peers, unscoped)? else {
        return wait_scoped(dst, &ours);
    };
    let (own_held, adopted, waiting) = held_at(dst, &peers, &ours)?;
    let held = own_held.or(adopted).or(waiting);
    // The system's own route: the unscoped one where it is not the
    // crate's, or one a route of the crate's took the place of before.
    let system = match &unscoped {
        Some(e) if !owned(e) => Some(the_systems(e, own_held, tag)?),
        _ => held,
    };
    let first_ours = |below_system: bool| {
        ours.iter()
            .find(|(_, _, p)| (crate::prefer::rank(*p, true) > 2) == below_system)
            .copied()
    };
    let top = first_ours(false)
        .map(Ok)
        .or(system.map(Err))
        .or_else(|| first_ours(true).map(Ok));
    // What is unscoped now goes scoped, where it is not the first.
    let top_is_unscoped = match (&top, &unscoped) {
        (Some(Ok((i, r, _))), Some(e)) => u32::from(e.index) == *i && e.gateway == r.gateway(),
        (Some(Err(_)), Some(e)) => !owned(e),
        _ => false,
    };
    if !top_is_unscoped && let Some(e) = &unscoped {
        let via = via_of_entry(e);
        if owned(e) {
            let mtu = ours
                .iter()
                .find(|(i, r, _)| u32::from(e.index) == *i && e.gateway == r.gateway())
                .and_then(|(_, r, _)| r.mtu());
            delete(dst, via, own_mark(dst, via, false))?;
            // What comes in its place carries the crate's mark.
            set_changed(dst, e.index, e.gateway, false, false);
            add_row(dst, via, MARK_ROUTE | RTF_IFSCOPE, mtu)?;
        } else if let Some(d) = system {
            d.check_displacement(e.flags)?;
            // Kept first, so that a run killed here leaves it in the ledger.
            d.hold(d.tag)?;
            if d.copied {
                add(dst, d.via(), MARK_HELPER | RTF_IFSCOPE, d.mtu)?;
            }
            delete(dst, d.via(), 0)?;
        }
    }
    if let (Some(d), Some(Ok(_))) = (&adopted, &top) {
        d.hold(tag)?;
    }
    match top {
        Some(Ok((i, r, _))) if !top_is_unscoped => {
            let via = via_of(i, &r)?;
            // Where it waited scoped, unless the program asks for that
            // row as a scoped route of its own.
            if !requested_scoped(i, dst, r.gateway()) {
                delete_row(dst, via, true)?;
            }
            add_row(dst, via, MARK_ROUTE, r.mtu())?;
        }
        // The first route is the unscoped one already, on a row of its own
        // or on one the system or another program held: the copy where it
        // waited goes, as when it takes the place, and a repeated addition
        // keeps no second row.
        Some(Ok((i, r, _))) => {
            if !requested_scoped(i, dst, r.gateway()) {
                delete_row(dst, via_of(i, &r)?, true)?;
            }
        }
        // Where another program's route waits for the place, that program
        // takes it, and the route with it, from what this one publishes.
        Some(Err(d)) if !top_is_unscoped && !peer_waits => {
            let added = d.put_back(None)?;
            d.release()?;
            // The address's route came back unscoped: this process's to
            // remove with the address where it added the row, and no
            // other's.
            if d.stands_in {
                set_stand_in(dst, d.index, added);
            } else if waiting == Some(d) {
                set_net(dst, d.index, true, false);
                set_net(dst, d.index, false, added);
            }
        }
        _ => {}
    }
    // Every other route of the crate's waits scoped to its interface.
    wait_scoped(dst, &ours)
}

/// Returns the route of the system's to `dst` to put back, of three
/// kinds, at most one of them: the one this process displaced and holds;
/// one another program displaced and lists, this one's to put back once
/// it takes the place; and the route an address brought to the network,
/// waiting scoped behind a route of the program's, which is the system's
/// route there where no other is held and comes back unscoped once
/// nothing comes before it. Beside routes of the program's in reserve, the
/// last may be the one to another interface's network that the kernel left
/// out.
fn held_at(
    dst: Prefix,
    peers: &crate::sys::peers::Peer,
    ours: &[(u32, Route, Option<crate::Preference>)],
) -> io::Result<(Option<Displaced>, Option<Displaced>, Option<Displaced>)> {
    let own_held = DISPLACED
        .lock()
        .ok()
        .and_then(|all| all.iter().find(|d| d.dst == dst).copied());
    let adopted = own_held
        .is_none()
        .then(|| listed_displaced(peers))
        .flatten();
    let waiting = if own_held.is_some() || adopted.is_some() {
        None
    } else {
        match waiting_net(dst)? {
            None if ours_in_reserve(ours) => network_of_another(dst, ours)?,
            waits => waits,
        }
    };
    Ok((own_held, adopted, waiting))
}

/// Notes the unscoped row to `dst`, where a route of `ours` stands on it,
/// as this process's to remove where another process added it and
/// publishes so, and lets go of its route first.
fn note_inherited(
    dst: Prefix,
    unscoped: Option<&rtsock::Entry>,
    ours: &[(u32, Route, Option<crate::Preference>)],
    peers: &crate::sys::peers::Peer,
) -> io::Result<()> {
    let Some(e) = unscoped.filter(|e| {
        ours.iter()
            .any(|(i, r, _)| u32::from(e.index) == *i && e.gateway == r.gateway() && !r.is_scoped())
    }) else {
        return Ok(());
    };
    let own = changed(dst, e.index, e.gateway, false) || added(dst, e.index, e.gateway, false);
    if own
        || inherited(dst, e.index, e.gateway).is_some()
        || !peers
            .beside
            .contains(&installed_line(dst, e.index, e.gateway))
    {
        return Ok(());
    }
    // A row another put in place of another carries no mark, and goes by
    // its name; its ledger line is this process's from here.
    set_inherited(dst, e.index, e.gateway, Some(e.flags & MARK_ROUTE != 0));
    own_rows(dst, via_of_entry(e), UNTAGGED)
}

/// Returns the unscoped route `e`, the system's own, as one to displace
/// and put back. Where this process still holds a route it displaced at
/// the destination before, `held`, and the system has another there now,
/// the one held is the system's no more: it goes with its copy and its
/// line. Where the system has the same route again, the copy the crate
/// made for it before stays the crate's to remove.
fn the_systems(e: &rtsock::Entry, held: Option<Displaced>, tag: u8) -> io::Result<Displaced> {
    let dst = e.prefix;
    let gateway = e.gateway.filter(|_| e.flags & RTF_GATEWAY != 0);
    let again = held.filter(|h| h.index == e.index && h.gateway == gateway);
    if let Some(h) = held.filter(|_| again.is_none()) {
        if h.copied {
            delete(dst, h.via(), MARK_HELPER | RTF_IFSCOPE)?;
        }
        h.release()?;
    }
    let scoped_there = rtsock::dump()?
        .iter()
        .any(|x| x.prefix == dst && x.index == e.index && x.flags & RTF_IFSCOPE != 0);
    Ok(Displaced {
        dst,
        index: e.index,
        gateway,
        copied: again.map_or(!scoped_there, |h| h.copied),
        mark: e.flags & (MARK_ROUTE | MARK_HELPER),
        mtu: e.mtu,
        tag: again.map_or(tag, |h| h.tag),
        name: again.map_or_else(Name::default, |h| h.name),
        stands_in: false,
    })
}

/// Settles the system's routes that other programs displaced and that
/// pass to this one: those of a program that ended, which come back where
/// nothing holds their destination, and are this process's to put back
/// where a route of the crate's does; and lets go of each this process
/// displaced that a running program, holding its destination, lists too.
/// A route of an ended program's that the kernel refuses to take back, or
/// that the system could not say enough of, is held by this process, and
/// published, so that a later settling tries it again; so is one this
/// process holds whose destination no program has a route to any more.
fn settle_handed_over(tag: u8, peers: &crate::sys::peers::Peer) -> io::Result<()> {
    for line in &peers.orphans {
        let words: Vec<&str> = line.split(' ').collect();
        let Some(d) = Displaced::named(&words) else {
            continue;
        };
        // A route of the system's this process holds at the destination
        // already is the one to put back there; the orphan's would take
        // its place, under another tag.
        let own = DISPLACED
            .lock()
            .is_ok_and(|all| all.iter().any(|x| x.dst == d.dst));
        if own {
            continue;
        }
        if !matches!(put_back_named(tag, d), Ok(Settled::Gone | Settled::Held)) {
            d.hold(UNTAGGED)?;
        }
    }
    let held: Vec<Displaced> = DISPLACED
        .lock()
        .map(|all| {
            all.iter()
                .filter(|d| crate::prefer::to(&Route::new(d.dst)).is_empty())
                .copied()
                .collect()
        })
        .unwrap_or_default();
    // One whose place a row on its way out still has comes back with that
    // row's removal.
    let table = if held.is_empty() {
        Vec::new()
    } else {
        rtsock::dump()?
    };
    let held = held
        .into_iter()
        .filter(|d| !unscoped_of(&table, d.dst).is_some_and(|e| on_its_way_out(&e)));
    for d in held {
        if peers.everywhere.iter().any(|l| *l == d.ledger_line()) {
            d.release()?;
        } else if crate::sys::peers::held_whole(d.dst).is_ok_and(|h| h.routes.is_empty())
            && let Ok(Settled::Gone) = put_back_named(d.tag, d)
        {
            d.release()?;
        }
    }
    Ok(())
}

/// Settles `dst` beside another program's route that the system holds
/// there unscoped, in the order of preference, then of the program that
/// came to the destination first. Gives [`Beside::Waits`] where the
/// other's comes first and this process's routes wait, leaving a route of the system's
/// it displaced to the other program where that program lists it;
/// otherwise removes the other's, which its program keeps scoped, and
/// gives the unscoped route left.
fn beside_peers(
    dst: Prefix,
    ours: &[(u32, Route, Option<crate::Preference>)],
    peers: &crate::sys::peers::Peer,
    unscoped: Option<rtsock::Entry>,
) -> io::Result<Beside> {
    let Some(e) = unscoped else {
        return Ok(Beside::Goes(None));
    };
    // A route this process holds is its own, whoever else lists it. One
    // without the crate's mark is the system's, which stands for the
    // other program's route and is settled as the system's own.
    let own = ours
        .iter()
        .any(|(i, r, _)| u32::from(e.index) == *i && e.gateway == r.gateway());
    // Only a row the other program publishes as one it added is its to
    // move without keeping: a row it stands on, the system's or a third's,
    // is settled as the system's own, whatever marks it carries.
    let added_by_them = peers
        .beside
        .contains(&installed_line(dst, e.index, e.gateway));
    let Some(h) = peers
        .routes
        .iter()
        .find(|h| h.index == u32::from(e.index) && h.gateway == e.gateway)
        .filter(|_| !own && e.flags & MARK_ROUTE != 0 && added_by_them)
    else {
        return Ok(Beside::Goes(Some(e)));
    };
    let mine = crate::sys::peers::since(dst);
    let ours_first = ours
        .first()
        .is_some_and(|(_, _, p)| (crate::prefer::rank(*p, true), mine) < (h.rank, h.since));
    if ours_first {
        delete(dst, via_of_entry(&e), MARK_ROUTE)?;
        return Ok(Beside::Goes(None));
    }
    Ok(Beside::Waits)
}

/// Returns a route of the system's that another program displaced and
/// lists.
fn listed_displaced(peers: &crate::sys::peers::Peer) -> Option<Displaced> {
    peers.extra.iter().find_map(|l| {
        let words: Vec<&str> = l.split(' ').collect();
        Displaced::named(&words)
    })
}

/// What [`beside_peers`] leaves to the rest of settling.
enum Beside {
    /// Another program's route comes first, and this process's wait.
    Waits,
    /// This process settles on, with the unscoped route left.
    Goes(Option<rtsock::Entry>),
}

/// Serialises settling, which the watch does beside the program's calls.
static SETTLING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Returns the folder where each process publishes the routes it holds,
/// beside the ledgers.
pub(crate) fn held_folder() -> io::Result<std::path::PathBuf> {
    Ok(ledger::records()?.join("held"))
}

/// Whether the watch of the routes runs.
static WATCHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Watches the routing socket while the crate holds routes, and settles a
/// destination of its routes when another process or the kernel changes a
/// route there: so a route in reserve is taken when the system's route goes,
/// and steps aside when it comes back, as on every system. The crate's own
/// changes, which settle as they are made, are left out. The watch ends
/// when the crate holds no route.
fn watch() {
    use std::sync::atomic::Ordering;
    if WATCHING.swap(true, Ordering::AcqRel) {
        return;
    }
    let started = std::thread::Builder::new()
        .name("nethertun-routes".to_string())
        .spawn(|| {
            let watched = (|| -> io::Result<()> {
                let socket = rtsock::open()?;
                let own = rtsock::own_pid();
                let mut buf = vec![0u8; 8192];
                // Settles every destination, and returns how many more
                // times to try where one could not be settled, as while
                // another process held the machine's settling: no message
                // may come to try again for.
                let settle_all = || {
                    #[cfg(test)]
                    let _held = hold_watch();
                    let mut failed = false;
                    for dst in crate::prefer::destinations() {
                        failed |= settle(dst, crate::prefer::tag_of(dst)).is_err();
                    }
                    if failed { MAX_RETRIES } else { 0 }
                };
                // No message tells of what changed between the settling
                // that started the watch and the socket's opening: each
                // destination is settled once it listens.
                let mut retries = settle_all();
                loop {
                    if !crate::prefer::holds_any() {
                        return Ok(());
                    }
                    if !crate::sys::wait::readable(socket.as_raw_fd(), Duration::from_secs(1))? {
                        if retries > 0 {
                            retries = settle_all().min(retries - 1);
                        }
                        continue;
                    }
                    // A message the kernel dropped, or a read a signal cut
                    // short, is a change all the same.
                    let changed = match (&socket).read(&mut buf) {
                        Ok(n) => relevant(buf.get(..n).unwrap_or_default(), own),
                        Err(e) if missed(&e) => true,
                        Err(e) => return Err(e),
                    };
                    if !changed {
                        continue;
                    }
                    // The system may take more away at once, as when an
                    // interface goes: what comes in a moment counts too.
                    std::thread::sleep(Duration::from_millis(100));
                    // Bounded: messages that never stop coming are
                    // settled all the same.
                    for _ in 0..MAX_MESSAGES {
                        if !crate::sys::wait::readable(socket.as_raw_fd(), Duration::ZERO)? {
                            break;
                        }
                        match (&socket).read(&mut buf) {
                            Ok(_) => {}
                            Err(e) if missed(&e) => {}
                            Err(e) => return Err(e),
                        }
                    }
                    retries = settle_all();
                }
            })();
            WATCHING.store(false, Ordering::Release);
            // A route the program added while the watch was ending is
            // watched anew; a watch that failed is not retried at once.
            if watched.is_ok() && crate::prefer::holds_any() {
                watch();
            }
        });
    if started.is_err() {
        WATCHING.store(false, Ordering::Release);
    }
}

/// Keeps the watch from settling while the guard lives, for a test that takes a
/// route away beneath the crate's record of it, which the watch puts back.
#[cfg(test)]
pub(crate) fn hold_watch() -> std::sync::MutexGuard<'static, ()> {
    static HELD: std::sync::Mutex<()> = std::sync::Mutex::new(());
    HELD.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The most messages the watch reads away as one change before it settles.
const MAX_MESSAGES: u32 = 1024;

/// The most times the watch settles again, a second apart, where settling
/// failed and no message comes.
const MAX_RETRIES: u32 = 30;

/// `ENOBUFS`: the kernel dropped messages the routing socket could not
/// hold.
const ENOBUFS: i32 = 55;

/// Returns whether a failed read of the routing socket tells of a change
/// all the same: messages the kernel dropped, or a read a signal cut short.
fn missed(e: &io::Error) -> bool {
    e.raw_os_error() == Some(ENOBUFS) || e.kind() == io::ErrorKind::Interrupted
}

/// Returns whether `message`, read from the routing socket, may change
/// which route to a destination of the crate's the system takes: a route's
/// change by another process or the kernel, there, or an address or an
/// interface that comes or goes, as the kernel takes routes with it.
fn relevant(message: &[u8], own: i32) -> bool {
    /// `RTM_NEWADDR`, `RTM_DELADDR` and `RTM_IFINFO`.
    const INTERFACE: [u8; 3] = [0xc, 0xd, 0xe];
    match message.get(3) {
        Some(k) if INTERFACE.contains(k) => true,
        // A message that does not read may be of any route.
        Some(&(RTM_ADD | RTM_DELETE | RTM_CHANGE)) => match rtsock::route_of(message) {
            Ok(Some(e)) => e.pid != own && !crate::prefer::to(&Route::new(e.prefix)).is_empty(),
            Ok(None) => false,
            Err(rtsock::Malformed) => true,
        },
        _ => false,
    }
}

/// The routes to the network of an address of a point-to-point interface
/// that this process added with the address, by network, interface, and
/// whether the row is scoped to the interface, as one waits behind a route
/// of the program's: only those go with the last address in the network,
/// as one there before is the system's or another's.
static NETS: std::sync::Mutex<Vec<(Prefix, u16, bool)>> = std::sync::Mutex::new(Vec::new());

/// Returns whether this process added the route to `net` through interface
/// `index` of the scope `scoped` for an address.
fn net_added(net: Prefix, index: u16, scoped: bool) -> bool {
    NETS.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&(net.network(), index, scoped))
}

/// Keeps or forgets that this process added the route to `net` through
/// interface `index` of the scope `scoped` for an address.
fn set_net(net: Prefix, index: u16, scoped: bool, is: bool) {
    let key = (net.network(), index, scoped);
    let mut all = NETS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    all.retain(|k| *k != key);
    if is && all.len() < MAX_CHANGED {
        all.push(key);
    }
}

/// The networks of the addresses the crate gave without the kernel's route
/// to them, each with its interface: the description orders that route, so
/// the kernel's goes wherever it comes.
static BARE: std::sync::Mutex<Vec<(Prefix, u16)>> = std::sync::Mutex::new(Vec::new());

/// The routes to the network of another interface's address that this
/// process added in the kernel's place, each with its interface. The kernel
/// adds none where a route to the network is there as the address comes, and
/// takes none back with the address then.
static STAND_INS: std::sync::Mutex<Vec<(Prefix, u16)>> = std::sync::Mutex::new(Vec::new());

/// Returns whether `list` holds the network `net` with interface `index`.
fn noted(list: &std::sync::Mutex<Vec<(Prefix, u16)>>, net: Prefix, index: u16) -> bool {
    list.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&(net.network(), index))
}

/// Notes or forgets the network `net` with interface `index` in `list`, and
/// returns whether there was room.
fn note(list: &std::sync::Mutex<Vec<(Prefix, u16)>>, net: Prefix, index: u16, is: bool) -> bool {
    let key = (net.network(), index);
    let mut all = list
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    all.retain(|k| *k != key);
    if is && all.len() >= MAX_CHANGED {
        return false;
    }
    if is {
        all.push(key);
    }
    true
}

/// Notes that this process added the route to `net` through interface
/// `index` in the kernel's place, where it `added` one.
fn set_stand_in(net: Prefix, index: u16, added: bool) {
    if added {
        note(&STAND_INS, net, index, true);
    }
}

/// Removes the routes to `dst` that the kernel made for an address
/// whose network's route the description orders, and one this process added
/// in the kernel's place for an address that is gone since.
fn without_the_kernels(dst: Prefix) -> io::Result<()> {
    let direct = |e: &rtsock::Entry| e.prefix == dst && e.flags & RTF_GATEWAY == 0;
    let table = rtsock::dump()?;
    // Scoped too, as the kernel makes the route where another interface is
    // in the network. No program made one that is not static.
    for e in table
        .iter()
        .filter(|e| direct(e) && e.flags & rtsock::RTF_STATIC == 0 && noted(&BARE, dst, e.index))
    {
        delete(dst, Via::Link(e.index), e.flags & RTF_IFSCOPE)?;
    }
    let Some(e) = unscoped_of(&table, dst).filter(direct) else {
        return Ok(());
    };
    let left = noted(&STAND_INS, dst, e.index)
        && !system_addresses()?
            .iter()
            .any(|a| a.index == u32::from(e.index) && a.address.network() == dst);
    if left {
        delete(dst, Via::Link(e.index), 0)?;
        note(&STAND_INS, dst, e.index, false);
    }
    Ok(())
}

/// Returns whether every unscoped route of `ours` comes after the system's.
fn ours_in_reserve(ours: &[(u32, Route, Option<crate::Preference>)]) -> bool {
    !ours.is_empty()
        && ours
            .iter()
            .all(|(_, _, p)| crate::prefer::rank(*p, true) > 2)
}

/// Returns the route to `dst` through an interface that has an address in
/// that network and none of `ours`, as one of the system's to put in place.
/// The kernel makes it with the address, but not where a route of the
/// program's to the network was there first.
fn network_of_another(
    dst: Prefix,
    ours: &[(u32, Route, Option<crate::Preference>)],
) -> io::Result<Option<Displaced>> {
    let with: Vec<u32> = system_addresses()?
        .into_iter()
        .filter(|a| {
            a.address.network() == dst
                && a.address.prefix_len() < Prefix::host(a.address.address()).prefix_len()
                && !ours.iter().any(|(i, ..)| *i == a.index)
        })
        .map(|a| a.index)
        .collect();
    if with.is_empty() {
        return Ok(None);
    }
    Ok(rtsock::system_interfaces()?
        .into_iter()
        // An IPv4 address of a point-to-point interface brings a route to
        // its other end alone.
        .find(|i| {
            i.up && with.contains(&i.index)
                && (dst.address().is_ipv6() || i.kind == crate::system::InterfaceKind::Ethernet)
        })
        .and_then(|i| {
            Some(Displaced {
                dst,
                index: u16::try_from(i.index).ok()?,
                gateway: None,
                copied: false,
                mark: 0,
                mtu: None,
                tag: UNTAGGED,
                name: Name::of(&i.name),
                stands_in: true,
            })
        }))
}

/// Returns the route to `dst` that an address brought and that waits
/// scoped to its interface, where this process added one and the system
/// holds it still, as a route of the system's to put back.
fn waiting_net(dst: Prefix) -> io::Result<Option<Displaced>> {
    let waits: Vec<u16> = NETS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|(n, _, scoped)| *n == dst && *scoped)
        .map(|(_, i, _)| *i)
        .collect();
    if waits.is_empty() {
        return Ok(None);
    }
    let table = rtsock::dump()?;
    Ok(waits
        .into_iter()
        .find(|i| {
            table.iter().any(|e| {
                e.prefix == dst
                    && e.index == *i
                    && e.flags & RTF_IFSCOPE != 0
                    && e.flags & MARK_HELPER != 0
            })
        })
        .map(|index| Displaced {
            dst,
            index,
            gateway: None,
            copied: true,
            mark: MARK_HELPER,
            mtu: None,
            tag: UNTAGGED,
            name: Name::of(&rtsock::name_of(u32::from(index)).unwrap_or_default()),
            stands_in: false,
        }))
}

/// The host route on the link to a gateway of a route on the link, which
/// is how macOS takes a gateway outside the interface's networks: its line
/// in a ledger, `helper <gateway> <index> <name>`, where the crate added it.
fn helper_line(gateway: IpAddr, index: u32) -> String {
    let name = rtsock::name_of(index).unwrap_or_else(|| "-".to_string());
    format!("helper {gateway} {index} {name}")
}

/// The host routes on the link to a gateway that this process added, by
/// gateway and interface: only those go when no route needs them, as one
/// there before is the system's or another's.
static HELPED: std::sync::Mutex<Vec<(IpAddr, u16)>> = std::sync::Mutex::new(Vec::new());

/// Fails where no more host routes to gateways can be kept, so that none
/// is added without its record. Those `table` no longer holds, as of an
/// interface that went, are let go first.
fn room_to_help(table: &[rtsock::Entry]) -> io::Result<()> {
    let mut all = HELPED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    all.retain(|&(g, i)| names(table, Prefix::host(g), Via::Link(i), 0));
    if all.len() >= MAX_CHANGED {
        return Err(io::Error::other(format!(
            "the crate holds {MAX_CHANGED} host routes to gateways already"
        )));
    }
    Ok(())
}

/// Keeps or forgets that this process added the host route to `gateway`
/// on the link of interface `index`.
fn set_helped(gateway: IpAddr, index: u16, is: bool) {
    let mut all = HELPED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    all.retain(|k| *k != (gateway, index));
    if is && all.len() < MAX_CHANGED {
        all.push((gateway, index));
    }
}

/// Adds the host route on the link of interface `index` to `gateway`,
/// which a route on the link through it needs, and puts it in the ledger
/// of `tag` where the crate added it: one there already is another's, or
/// another route's of this process, and stays theirs.
fn add_helper(gateway: IpAddr, index: u32, tag: u8) -> io::Result<()> {
    let host = Prefix::host(gateway);
    let short = u16::try_from(index).unwrap_or(0);
    let via = Via::Link(short);
    let table = rtsock::dump()?;
    if names(&table, host, via, 0) {
        return Ok(());
    }
    room_to_help(&table)?;
    if tag != UNTAGGED {
        ledger::add(tag, &helper_line(gateway, index))?;
    }
    if add(host, via, MARK_HELPER, None)? {
        set_helped(gateway, short, true);
    } else if tag != UNTAGGED {
        // Made meanwhile by another: its line is not this run's.
        ledger::remove(tag, &helper_line(gateway, index))?;
    }
    Ok(())
}

/// Removes the host route on the link that `route` through interface
/// `index` needed, where this process added it and no other route of the
/// program's through the interface needs it still.
fn remove_helper(index: u32, route: &Route, tag: u8) -> io::Result<()> {
    let (true, Some(g)) = (route.is_onlink(), route.gateway()) else {
        return Ok(());
    };
    let needed = crate::prefer::all().iter().any(|(i, r, _)| {
        *i == index
            && r.is_onlink()
            && r.gateway() == Some(g)
            && (r.destination().network(), r.is_scoped())
                != (route.destination().network(), route.is_scoped())
    });
    if needed {
        return Ok(());
    }
    let short = u16::try_from(index).unwrap_or(0);
    let helped = HELPED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&(g, short));
    if helped {
        delete(Prefix::host(g), Via::Link(short), MARK_HELPER)?;
        set_helped(g, short, false);
    }
    if tag != UNTAGGED {
        ledger::remove(tag, &helper_line(g, index))?;
    }
    Ok(())
}

/// Adds `route` through interface `index`, tagged `tag`. A gateway on the
/// link at any address first gets a host route on the link.
pub(crate) fn add_route(index: u32, route: &Route, tag: u8) -> io::Result<()> {
    // No row changed before the turn. An undo would wait again if
    // another interface still had a route to the same destination.
    let _turn = turn().map_err(|e| io::Error::new(e.kind(), crate::error::TakenBack(e)))?;
    add_route_locked(index, route, tag)
}

/// Adds `route` as [`add_route`] does, in this process's turn. What the
/// crate refuses is refused before anything changes; where a later step
/// fails, the rows of a route that had none before go again, so that a
/// failed addition leaves the system as it was. The rows of a route there
/// before stay, for the route the program holds already.
fn add_route_locked(index: u32, route: &Route, tag: u8) -> io::Result<()> {
    check_route(route)?;
    let via = via_of(index, route)?;
    let dst = route.destination().network();
    let (short, gateway) = parts_of(via);
    let table = rtsock::dump()?;
    refuse(&table, dst, via, route)?;
    let fresh = !table.iter().any(|e| {
        e.prefix == dst && e.index == short && e.gateway == gateway && !e.made_by_the_system()
    });
    let added = add_route_rows(index, route, tag, via, dst);
    if added.is_err() && fresh {
        let _ = remove_route_locked(index, route, tag);
    }
    added
}

/// Takes the steps of [`add_route_locked`].
fn add_route_rows(index: u32, route: &Route, tag: u8, via: Via, dst: Prefix) -> io::Result<()> {
    if let (true, Some(g)) = (route.is_onlink(), route.gateway()) {
        add_helper(g, index, tag)?;
    }
    // A scoped route's row, and the one an unscoped route waits in until
    // the order makes it the route: its ledger line is written first, and
    // kept only where this process put the row there rather than stand on
    // another's.
    will_own(dst, via, true, tag)?;
    let added = add(dst, via, MARK_ROUTE | RTF_IFSCOPE, route.mtu());
    let kept = own_rows(dst, via, tag);
    added.and(kept)?;
    if route.is_scoped() {
        // So that no other program stands on the row as a route of its
        // own; settling publishes an unscoped route's.
        publish(dst, None);
    } else {
        settle_locked(dst, tag)?;
        watch();
    }
    Ok(())
}

/// Fails, before anything changes, for a route to `dst` by `via` that the
/// crate would refuse part way, as `table` holds the routes there: one
/// scoped to its interface where a running program publishes that it put
/// that row there, since nothing would keep the row for this one when
/// that program removes it; an unscoped one where the routes other
/// programs publish there are not all known, as settling would fail after
/// the row it waits in was added; and an unscoped one that would take the
/// place of the system's route that refuses or drops its traffic, which
/// would come back as one that forwards it. A row a program that ended
/// left stands for this one, as a row the system held does.
fn refuse(table: &[rtsock::Entry], dst: Prefix, via: Via, route: &Route) -> io::Result<()> {
    let (index, gateway) = parts_of(via);
    if route.is_scoped() {
        // A copy that waits behind a preferred route goes with that
        // route or its address, even while a scoped request would stay.
        if table.iter().any(|e| {
            e.prefix == dst
                && e.index == index
                && e.flags & (MARK_HELPER | RTF_IFSCOPE) == (MARK_HELPER | RTF_IFSCOPE)
                && parts_of(via_of_entry(e)).1 == gateway
        }) {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                format!("the scoped route to {dst} is temporary"),
            ));
        }
        // A row of another's, marked or put in place of one, whose program
        // runs and publishes it.
        let other = holds_row(table, dst, index, gateway, true)
            && !added(dst, index, gateway, true)
            && !changed(dst, index, gateway, true);
        let theirs = other
            && crate::sys::peers::held_whole(dst)?
                .beside
                .contains(&scoped_line(dst, index, gateway));
        if theirs {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                format!(
                    "another program holds the route to {dst} scoped to the interface, and macOS holds one such route for an interface"
                ),
            ));
        }
        return Ok(());
    }
    let peers = crate::sys::peers::held_whole(dst)?;
    // Taking over a peer's route would also take over restoration
    // of the network route its address brought. Only the peer sees
    // that address go. Refuse before adding even the scoped row.
    for line in peers.beside {
        if let Some(d) = Displaced::named(&line.split(' ').collect::<Vec<_>>()) {
            d.check_displacement(0)?;
        }
    }
    if crate::prefer::rank(route.preference(), true) > 2 {
        return Ok(());
    }
    let drops = table.iter().any(|e| {
        e.prefix == dst
            && e.flags & RTF_IFSCOPE == 0
            && !e.made_by_the_system()
            && e.flags & (RTF_REJECT | RTF_BLACKHOLE) != 0
            && !(e.index == index && e.gateway == gateway)
            && !added(dst, e.index, e.gateway, false)
            && !changed(dst, e.index, e.gateway, false)
    });
    if drops {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!(
                "the system's route to {dst} refuses or drops its traffic, which the crate cannot put back as it was"
            ),
        ));
    }
    Ok(())
}

/// Returns the route of `table` that a change to the route to `dst`
/// through interface `index` would change: the unscoped one, or for a
/// scoped route the one scoped to that interface, as a scoped route is
/// looked up by its interface. The routes the system makes for its
/// neighbours and for each destination it sends to are not changed.
fn takes_place(
    table: &[rtsock::Entry],
    dst: Prefix,
    index: u16,
    scoped: bool,
) -> Option<rtsock::Entry> {
    table
        .iter()
        .find(|e| {
            e.prefix == dst.network()
                && !e.made_by_the_system()
                && if scoped {
                    e.flags & RTF_IFSCOPE != 0 && e.index == index
                } else {
                    e.flags & RTF_IFSCOPE == 0
                }
        })
        .cloned()
}

/// Takes away the row `e`, scoped to an interface, of a route to `dst`,
/// where this process put it there, and returns how to put it back;
/// fails for one the system or another program holds.
fn lift(dst: Prefix, e: &rtsock::Entry) -> io::Result<(Via, Option<u32>)> {
    let via = via_of_entry(e);
    if !added(dst, e.index, e.gateway, true) && !changed(dst, e.index, e.gateway, true) {
        return Err(io::Error::other(format!(
            "the system holds another's route to {dst} scoped to the interface, which macOS would change in place of the unscoped one"
        )));
    }
    delete_row(dst, via, true)?;
    Ok((via, e.mtu))
}

/// Returns the MTU a change of the row `taken` to `route` through
/// interface `index` sets: the route's, or where it has none and the row
/// has one other than the interface's, the interface's, which limits
/// nothing. A change without an MTU keeps the row's, which was the route's
/// it takes the place of: smaller, it would cut the program's packets, and
/// larger, it would let packets past what the interface takes.
fn replacing_mtu(index: u32, route: &Route, taken: &rtsock::Entry) -> Option<u32> {
    route.mtu().or_else(|| {
        rtsock::name_of(index)
            .and_then(|name| rtsock::link_state(&name).ok())
            .map(|link| link.mtu)
            .filter(|m| taken.mtu.is_some_and(|t| t != *m))
    })
}

/// Changes the row `taken` of a route to `dst` to one by `via`, marked
/// `mark`, with the MTU `mtu`. macOS changes a row in one step, but keeps
/// its flags, `RTF_GATEWAY` among them, so it cannot turn a direct route
/// into one through a gateway or back: there the row goes, whoever added
/// it, and another comes, and where macOS refuses that one, the first comes
/// back with its marks. What this process keeps of the first, in memory and
/// in the ledgers, is the caller's to change once this succeeds, so a row
/// that came back is still known for what it was. The new row carries no
/// mark of the crate's, as a changed one does not.
fn change_row(
    dst: Prefix,
    via: Via,
    mark: i32,
    mtu: Option<u32>,
    taken: &rtsock::Entry,
) -> io::Result<()> {
    let old = via_of_entry(taken);
    if matches!(old, Via::Link(_)) == matches!(via, Via::Link(_)) {
        return send(RTM_CHANGE, dst, via, mark, mtu).map(drop);
    }
    let scope = taken.flags & RTF_IFSCOPE;
    take(dst, old, scope)?;
    let added = send(RTM_ADD, dst, via, scope, mtu);
    #[cfg(test)]
    let added = if REFUSE.take() {
        added.and_then(|_| take(dst, via, scope).and(Err(io::ErrorKind::HostUnreachable.into())))
    } else {
        added
    };
    let Err(refused) = added else {
        return Ok(());
    };
    let kept = RTF_IFSCOPE | MARK_ROUTE | MARK_HELPER | RTF_REJECT | RTF_BLACKHOLE;
    match send(RTM_ADD, dst, old, taken.flags & kept, taken.mtu) {
        // The system put one there again itself.
        Err(e) if e.raw_os_error() != Some(EEXIST) => Err(io::Error::new(
            refused.kind(),
            format!("{refused}, and the route before it could not be put back: {e}"),
        )),
        _ => Err(refused),
    }
}

#[cfg(test)]
thread_local! {
    /// Whether the next row [`change_row`] adds on this thread in place of
    /// one it took away is refused.
    static REFUSE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Puts `route` through interface `index`, tagged `tag`, in place of the
/// route to its destination: macOS holds one.
pub(crate) fn replace_route(index: u32, route: &Route, tag: u8) -> io::Result<()> {
    let _turn = turn()?;
    check_route(route)?;
    let via = via_of(index, route)?;
    let scoped = route.is_scoped();
    let dst = route.destination();
    let short = u16::try_from(index).unwrap_or(0);
    let table = rtsock::dump()?;
    let Some(taken) = takes_place(&table, dst, short, scoped) else {
        return add_route_locked(index, route, tag);
    };
    // A change keeps the row's marks. The address or route that
    // lent this scoped copy would take the replacement away with it.
    if scoped && taken.flags & MARK_HELPER != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!("the scoped route to {dst} is temporary"),
        ));
    }
    room(&CHANGED, dst.network(), short, route.gateway(), scoped)?;
    // macOS applies a change of an unscoped route to the row scoped to the
    // interface the message names, where there is one: such a row of this
    // process's goes first, and comes back after where the program asks
    // for it as a scoped route of its own. One the system or another
    // program holds there stays, and the change is refused.
    let lifted = if scoped {
        None
    } else {
        table
            .iter()
            .find(|e| {
                e.prefix == dst.network()
                    && e.flags & RTF_IFSCOPE != 0
                    && e.index == short
                    && !e.made_by_the_system()
            })
            .map(|e| lift(dst, e))
            .transpose()?
    };
    let put_back = |lifted: Option<(Via, Option<u32>)>| {
        if let Some((via, mtu)) = lifted {
            let _ = add_row(dst, via, MARK_ROUTE | RTF_IFSCOPE, mtu);
        }
    };
    // A change keeps the flags the route had, so a changed route carries no
    // mark of the crate's; the ledger, which names it by its destination,
    // gateway and interface, is what a later run removes it by. Written
    // first, so that a run killed between the two leaves a line.
    let prepared = match (route.is_onlink(), route.gateway()) {
        (true, Some(g)) => add_helper(g, index, tag),
        _ => Ok(()),
    }
    .and_then(|()| {
        if tag == UNTAGGED {
            Ok(())
        } else {
            ledger::add(tag, &Left::new(route, index, true).line())
        }
    });
    if let Err(e) = prepared {
        put_back(lifted);
        return Err(e);
    }
    if let Err(e) = change_row(
        dst,
        via,
        mark_of(route),
        replacing_mtu(index, route, &taken),
        &taken,
    ) {
        if tag != UNTAGGED {
            let _ = ledger::remove(tag, &Left::new(route, index, true).line());
        }
        // The host route to its gateway goes too, where no other route of
        // the program's needs it, and the scoped row lifted comes back.
        let _ = remove_helper(index, route, tag);
        put_back(lifted);
        return Err(e);
    }
    // The kernel changed the row in place: what this process kept of the
    // route the row held before goes with it, so that the row is never
    // taken for that route's again, as when the system makes the same
    // route anew later.
    set_added(dst, taken.index, taken.gateway, scoped, false);
    set_changed(dst, taken.index, taken.gateway, scoped, false);
    if !scoped {
        set_inherited(dst, taken.index, taken.gateway, None);
    }
    set_changed(dst, short, route.gateway(), scoped, true);
    own_rows(dst, via, tag)?;
    if let Some((via, mtu)) = lifted
        && requested_scoped(index, dst, parts_of(via).1)
    {
        add_row(dst, via, MARK_ROUTE | RTF_IFSCOPE, mtu)?;
    }
    let dst = dst.network();
    forget_replaced(index, route, dst);
    // Published, so that other programs know the route, which carries no
    // mark of the crate's, and watched; it takes the place of the others,
    // which the caller forgets after, so nothing is settled here.
    publish(dst, None);
    if !scoped {
        watch();
    }
    Ok(())
}

/// Takes the program's other routes to `dst` that `route` through
/// interface `index` took the place of from the table and the ledgers,
/// as [`replace_route`] does.
fn forget_replaced(index: u32, route: &Route, dst: Prefix) {
    // The program's other routes there, which the caller forgets after,
    // go from the table and the ledgers too: an unscoped one waits scoped
    // to its interface, a row that stays where the program asks for it as
    // a scoped route of its own. As well as the system allows: one that
    // stays is removed with its interface or by the next run.
    let scoped = route.is_scoped();
    for (i, other, _) in crate::prefer::all() {
        let same = i == index && other.gateway() == route.gateway();
        // A scoped route takes the place of its own interface's alone.
        let elsewhere = scoped && i != index;
        if other.destination().network() != dst.network()
            || other.is_scoped() != scoped
            || same
            || elsewhere
        {
            continue;
        }
        let held = crate::prefer::of_interface(i).into_iter().find(|(r, _)| {
            r.destination() == other.destination()
                && r.gateway() == other.gateway()
                && r.is_scoped() == scoped
        });
        let t = held.map_or(UNTAGGED, |(_, t)| t);
        if let Ok(via) = via_of(i, &other) {
            if scoped || !requested_scoped(i, dst, other.gateway()) {
                let _ = delete_own(dst, via, true);
            }
            let other_index = u16::try_from(i).unwrap_or(0);
            set_changed(dst, other_index, other.gateway(), scoped, false);
            if !scoped {
                set_inherited(dst, other_index, other.gateway(), None);
            }
            // Its rows' lines go with the rows, but for one that stays.
            let _ = own_rows(dst, via, t);
        }
        // The host route to the gateway of a route on the link that this
        // one takes the place of goes, where no other route of the
        // program's needs it.
        let _ = remove_helper(i, &other, t);
    }
}

/// Removes `route` through interface `index`; one already gone is no
/// failure. A route the system held before the program asked for it
/// carries no mark of the crate's, and stays.
pub(crate) fn remove_route(index: u32, route: &Route, tag: u8) -> io::Result<()> {
    check_route(route)?;
    if holds_nothing_of(index, route) {
        return Ok(());
    }
    let _turn = turn()?;
    remove_route_locked(index, route, tag)
}

/// Returns whether this process holds nothing of `route` through interface
/// `index` that its removal would change: no row of it, no host route to
/// its gateway, no route of the program's to its destination left to
/// settle, no route of the system's held there, and no publication of a
/// route there. Such a removal needs no turn, so that undoing an addition
/// that never took its turn does not wait for it again.
fn holds_nothing_of(index: u32, route: &Route) -> bool {
    let Ok(short) = u16::try_from(index) else {
        return false;
    };
    let dst = route.destination().network();
    let gateway = route.gateway();
    let rows = [false, true]
        .into_iter()
        .any(|scoped| added(dst, short, gateway, scoped) || changed(dst, short, gateway, scoped))
        || inherited(dst, short, gateway).is_some();
    let helped = route.is_onlink()
        && gateway.is_some_and(|g| {
            HELPED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&(g, short))
        });
    let displaced = DISPLACED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|d| d.dst == dst);
    !rows
        && !helped
        && !displaced
        && crate::prefer::to(&Route::new(dst)).is_empty()
        && crate::sys::peers::since(dst).0 == u64::MAX
}

/// Removes `route` as [`remove_route`] does, in this process's turn, and
/// settles its destination without it, whether or not the program's
/// records still name it. The row scoped to the interface goes first, the
/// route's own or where an unscoped one waited, as it is this process's
/// alone: where the routes other programs publish cannot all be read, an
/// unscoped route's row, which another may share, stays and the removal
/// fails, to be tried again.
fn remove_route_locked(index: u32, route: &Route, tag: u8) -> io::Result<()> {
    let via = via_of(index, route)?;
    let dst = route.destination().network();
    let short = u16::try_from(index).unwrap_or(0);
    // The row scoped to the interface, where the program does not ask for
    // it as a scoped route of its own beside this unscoped one.
    if route.is_scoped() || !requested_scoped(index, dst, route.gateway()) {
        let gone = delete_own(dst, via, true)
            .map(|()| set_changed(dst, short, route.gateway(), true, false));
        let rows = own_rows(dst, via, tag);
        gone.and(rows)?;
    }
    if route.is_scoped() {
        // A scoped route changes no order: what a program that ended left
        // is taken up here as well as the system allows, and the watch
        // tries again where it cannot be. Settling publishes that the row
        // is gone.
        let _ = settle_leaving(dst, tag, None);
        return remove_helper(index, route, tag);
    }
    // Two programs that hold the same unscoped route hold one route of the
    // system's: it stays while the other lists it. Read in the machine's
    // turn, so that of two programs that let go at once, the second sees
    // the first gone.
    let shared = crate::sys::peers::held_whole(dst)?
        .routes
        .iter()
        .any(|h| h.index == index && h.gateway == route.gateway());
    if shared {
        // The other process that holds the route stands on the row, and
        // takes it over: it publishes that this one added it.
        set_added(dst, short, route.gateway(), false, false);
    } else {
        delete_own(dst, via, false)?;
        // A row another process added, which it let go of first, goes with
        // the last route on it: by the crate's mark where it carries it,
        // as no other took it since, or by its name.
        if let Some(marked) = inherited(dst, short, route.gateway()) {
            delete(dst, via, if marked { MARK_ROUTE } else { 0 })?;
        }
    }
    set_inherited(dst, short, route.gateway(), None);
    set_changed(dst, short, route.gateway(), false, false);
    // The next in the order takes its place. Where settling fails, the
    // rows already gone lose their lines all the same.
    let settled = settle_leaving(dst, tag, Some((index, route.gateway())));
    let helper = remove_helper(index, route, tag);
    let rows = own_rows(dst, via, tag);
    settled.and(helper).and(rows)
}

/// Returns the routes of the program's among `table`'s through interface
/// `index`: those that carry the crate's mark, and each row without it
/// that stands for one of `described`, the routes the program added
/// through the interface, where no marked row does. Such a row was there
/// before the program asked for the route, or was put in place of another,
/// and has its destination and gateway; a row scoped to the interface
/// stands for an unscoped route that waits behind another too.
fn held_routes(table: &[rtsock::Entry], index: u32, described: &[Route]) -> Vec<Route> {
    let through = |e: &&rtsock::Entry| u32::from(e.index) == index && !e.made_by_the_system();
    let helpers: Vec<Prefix> = table
        .iter()
        .filter(|e| u32::from(e.index) == index && e.flags & MARK_HELPER != 0)
        .map(|e| e.prefix)
        .collect();
    let marked: Vec<&rtsock::Entry> = table
        .iter()
        .filter(through)
        .filter(|e| e.flags & MARK_ROUTE != 0)
        .collect();
    let stands = |e: &&rtsock::Entry| {
        let scoped = e.flags & RTF_IFSCOPE != 0;
        e.flags & MARK_ROUTE == 0
            && described.iter().any(|r| {
                r.destination().network() == e.prefix
                    && r.gateway() == e.gateway
                    && (scoped || !r.is_scoped())
            })
            && !marked
                .iter()
                .any(|m| m.prefix == e.prefix && m.gateway == e.gateway)
    };
    let standing: Vec<&rtsock::Entry> = table.iter().filter(through).filter(stands).collect();
    marked
        .into_iter()
        .chain(standing)
        .map(|e| {
            let onlink = e
                .gateway
                .is_some_and(|g| helpers.contains(&Prefix::host(g)));
            let held = Route::held(e.prefix, e.gateway, None, None, onlink).held_mtu(e.mtu);
            if e.flags & RTF_IFSCOPE != 0 {
                held.with_scope()
            } else {
                held
            }
        })
        .collect()
}

/// Returns the routes the program added through interface `index`, with
/// their gateways; macOS keeps no tag, metric or table with a route.
pub(crate) fn routes_of(index: u32, _tag: u8) -> io::Result<Vec<Route>> {
    let described: Vec<Route> = crate::prefer::of_interface(index)
        .into_iter()
        .map(|(r, _)| r)
        .collect();
    Ok(held_routes(&rtsock::dump()?, index, &described))
}

/// Sets the resolvers of interface `index` in an entry marked with `tag`,
/// or with `None` removes what the crate set there.
///
/// The entry's key names the tag, so an entry set with another tag before
/// goes once this one holds: the interface has one set of the program's,
/// whether its description or `resolver::set` gave it.
pub(crate) fn set_resolvers_of(
    index: u32,
    resolvers: Option<&crate::Resolvers>,
    tag: u8,
) -> io::Result<()> {
    // Taking back needs no name, so it holds for an interface that has
    // gone too.
    let name = match resolvers {
        Some(_) => Kernel::of(index)?.name.clone(),
        None => String::new(),
    };
    set_entry(index, &name, resolvers, tag)
}

/// Sets the resolvers of interface `index`, named `name`, as
/// [`set_resolvers_of`] does. The entry is recorded before it is written,
/// so one whose write took before its check failed is still the crate's
/// to remove, and each entry it replaces stays recorded until its removal
/// holds.
fn set_entry(
    index: u32,
    name: &str,
    resolvers: Option<&crate::Resolvers>,
    tag: u8,
) -> io::Result<()> {
    let key = resolvers.map(|_| resolver::key(tag, name));
    if resolvers.is_some() && tag == UNTAGGED {
        // As well as the system allows: one left stays until the machine
        // starts again, as it would have before.
        let _ = resolver::remove_left(name);
    }
    if let (Some(r), Some(key)) = (resolvers, &key) {
        record_entry(index, key)?;
        resolver::set(key, Some(r))?;
    }
    let mut failed = None;
    for old in entries_of(index) {
        if key.as_ref() == Some(&old) {
            continue;
        }
        match resolver::set(&old, None) {
            Ok(()) => forget_entry(index, &old),
            Err(e) => {
                failed.get_or_insert(e);
            }
        }
    }
    failed.map_or(Ok(()), Err)
}

/// The entries of resolvers this process set, each by the index of its
/// interface: those of a description and those of `resolver::set` alike.
static ENTRIES: std::sync::Mutex<Vec<(u32, String)>> = std::sync::Mutex::new(Vec::new());

/// Returns the keys of the entries recorded for interface `index`.
fn entries_of(index: u32) -> Vec<String> {
    ENTRIES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|(i, _)| *i == index)
        .map(|(_, k)| k.clone())
        .collect()
}

/// Records the entry `key` of interface `index`, or fails where the record
/// is full, before anything is written that it could not then remove.
fn record_entry(index: u32, key: &str) -> io::Result<()> {
    let mut all = ENTRIES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if all.iter().any(|(i, k)| *i == index && k == key) {
        return Ok(());
    }
    if all.len() >= crate::MAX_ENTRIES {
        return Err(io::Error::other(format!(
            "the crate holds {} entries of resolvers already",
            crate::MAX_ENTRIES
        )));
    }
    all.push((index, key.to_string()));
    Ok(())
}

/// Forgets the entry `key` of interface `index`, once it is removed.
fn forget_entry(index: u32, key: &str) {
    ENTRIES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|(i, k)| !(*i == index && k == key));
}

/// Returns a record that cleanup would still act on for this interface.
pub(crate) fn address_owner(
    index: u32,
    addresses: &std::collections::BTreeSet<Prefix>,
    tag: u8,
) -> io::Result<Option<(Prefix, u8)>> {
    ledger::other_address(tag, |line| {
        let mut words = line.split_whitespace();
        if words.next() == Some("address")
            && words.next().and_then(|i| i.parse().ok()) == Some(index)
            && let Some(a) = words.next().and_then(|a| a.parse::<Prefix>().ok())
            && addresses.contains(&a)
            && let Some(name) = words.next()
            && matches!(words.next(), None | Some("routed"))
            && words.next().is_none()
            && still(index, name)?
        {
            return Ok(Some(a));
        }
        Ok(None)
    })
}

/// Gives interface `index` an address, and returns whether this call made
/// it, recorded for `tag` where it did: an address the interface held
/// already is another's, which the next run with the tag must not remove.
/// The line is written once the address is there, so a run killed between
/// the two leaves an address behind rather than a line that would take
/// away another's.
pub(crate) fn add_address_of(index: u32, address: Prefix, tag: u8) -> io::Result<bool> {
    let k = Kernel::of(index)?;
    // `ifconfig` gives no sign of an address there already, and with
    // another prefix it would change that address in place.
    let held = rtsock::link_state(&k.name)?.addresses;
    if held.iter().any(|a| a.address() == address.address()) {
        return Ok(false);
    }
    let routed = k.add_address_routed(address)?;
    if tag != UNTAGGED
        && let Err(e) = ledger::add(tag, &address_line(index, address, &k.name, routed))
    {
        let _ = k.remove_address(address);
        return Err(e);
    }
    Ok(true)
}

/// Returns the ledger line of an address a run gave interface `index`,
/// named `name`: `address <index> <address> <name>`, then `routed` where
/// the call added the route to its network too, which the next run then
/// removes with it.
fn address_line(index: u32, address: Prefix, name: &str, routed: bool) -> String {
    let routed = if routed { " routed" } else { "" };
    format!("address {index} {address} {name}{routed}")
}

/// Takes an address of interface `index` back.
pub(crate) fn remove_address_of(index: u32, address: Prefix, tag: u8) -> io::Result<()> {
    let k = Kernel::of(index)?;
    k.remove_address(address)?;
    if tag != UNTAGGED {
        for routed in [false, true] {
            ledger::remove(tag, &address_line(index, address, &k.name, routed))?;
        }
    }
    Ok(())
}

/// Returns whether the system forwards IPv4 and IPv6.
pub(crate) fn system_forwarding() -> io::Result<(bool, bool)> {
    super::apple::forwarding()
}

/// The versions of IP whose forwarding a ledger records, by the word of
/// each line: `forwarding ipv4 <0|1>` and `forwarding ipv6 <0|1>`.
const VERSIONS: [&str; 2] = ["ipv4", "ipv6"];

/// Sets whether the system forwards, recording for `tag` what each version
/// that changes did before, once, so that a later run puts it back. A
/// version back at what its record holds, by this call or another, loses
/// its record: kept, it would have the next run undo a later change of
/// another's, and a version that never changed has none.
pub(crate) fn set_system_forwarding(ipv4: bool, ipv6: bool, tag: u8) -> io::Result<()> {
    /// One change of forwarding at a time, so that a record is this call's
    /// alone.
    static CHANGING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _changing = CHANGING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if tag == UNTAGGED {
        return super::apple::set_forwarding(ipv4, ipv6);
    }
    let before = super::apple::forwarding()?;
    let line = |version: &str, on: bool| format!("forwarding {version} {}", u8::from(on));
    for (version, (was, will)) in VERSIONS
        .into_iter()
        .zip([(before.0, ipv4), (before.1, ipv6)])
    {
        if was != will {
            ledger::add_first(tag, &format!("forwarding {version} "), &line(version, was))?;
        }
    }
    let set = super::apple::set_forwarding(ipv4, ipv6);
    if let Ok(now) = super::apple::forwarding() {
        for (version, on) in VERSIONS.into_iter().zip([now.0, now.1]) {
            ledger::remove(tag, &line(version, on))?;
        }
    }
    set
}

/// Puts back the forwarding of `version` that a ledger line recorded as
/// `on`, leaving the other version's as it is.
fn put_back_forwarding(version: &str, on: bool) -> io::Result<()> {
    let (ipv4, ipv6) = super::apple::forwarding()?;
    match version {
        "ipv4" => super::apple::set_forwarding(on, ipv6),
        _ => super::apple::set_forwarding(ipv4, on),
    }
}

/// Returns the name servers the system asks.
pub(crate) fn system_resolvers() -> io::Result<Vec<crate::resolver::SystemResolvers>> {
    resolver::system()
}

pub(crate) use super::apple::table::{
    default_routes, system_addresses, system_interfaces, system_routes,
};
/// Wintun is Windows' alone; elsewhere a library handed over is not
/// needed, and is ignored.
#[expect(clippy::unnecessary_wraps, reason = "the same signature as Windows")]
pub(crate) fn use_wintun(_dll: &[u8]) -> io::Result<()> {
    Ok(())
}

/// macOS makes a native TAP interface of a `feth` pair, and needs no
/// driver.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the systems that need a driver"
)]
pub(crate) fn install_tap_driver(_inf: &std::path::Path) -> io::Result<()> {
    Ok(())
}

pub(crate) fn rule(_: bool, _: &Rule, _: u8) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "a routing rule is not supported on macos",
    ))
}

pub(crate) fn rules() -> io::Result<Vec<Rule>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "routing rules are not supported on macos",
    ))
}

/// A native TAP interface's `feth` pair, and its line in the ledger of
/// its run's tag.
#[derive(Debug)]
pub(crate) struct Tap {
    ethernet: Ethernet,
    tag: u8,
}

/// The pair goes first, and its line in the ledger only once it has: a
/// pair the process could not destroy stays for the next run.
impl Drop for Tap {
    fn drop(&mut self) {
        self.end();
    }
}

impl Tap {
    /// Destroys the pair, with its line in the ledger, and returns whether
    /// it is gone. The kernel ends every read of its BPF device.
    fn end(&self) -> bool {
        let gone = self.ethernet.destroy();
        if gone && self.tag != UNTAGGED {
            let _ = ledger::remove(self.tag, &self.ethernet.line());
        }
        gone
    }
}

/// The device of an interface: a utun, or the BPF device on this crate's
/// side of a `feth` pair.
#[derive(Debug)]
pub(crate) enum Device {
    Utun(Utun),
    Ethernet(Tap),
    /// A relay's socket, whose datagrams are the helper's frames or
    /// packets.
    Relay(std::os::unix::net::UnixDatagram),
}

impl Device {
    pub(crate) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Device::Utun(u) => u.read(buf),
            Device::Ethernet(tap) => tap.ethernet.bpf().read(buf),
            Device::Relay(r) => r.recv(buf),
        }
    }

    pub(crate) fn write(&self, packet: &[u8]) -> io::Result<()> {
        match self {
            Device::Utun(u) => u.write(packet),
            Device::Ethernet(tap) => tap.ethernet.bpf().write(packet),
            Device::Relay(r) => super::apple::relay_send(r, packet),
        }
    }

    pub(crate) fn readable(&self, timeout: Duration) -> io::Result<bool> {
        match self {
            Device::Utun(u) => u.readable(timeout),
            Device::Ethernet(tap) => tap.ethernet.bpf().readable(timeout),
            Device::Relay(r) => crate::sys::wait::readable(r.as_raw_fd(), timeout),
        }
    }

    /// Takes the interface back while the device still lives, and ends
    /// every read that waits on it.
    pub(crate) fn close(&self, borrowed: bool) -> io::Result<()> {
        match self {
            Device::Utun(u) => u.close(borrowed),
            Device::Ethernet(tap) => {
                if tap.end() {
                    Ok(())
                } else {
                    Err(io::Error::other("the feth pair could not be destroyed"))
                }
            }
            Device::Relay(_) => Ok(()),
        }
    }

    pub(crate) fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        super::apple::set_nonblocking(self.as_fd().as_raw_fd(), nonblocking)
    }

    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Device::Utun(u) => u.as_fd(),
            Device::Ethernet(tap) => tap.ethernet.bpf().as_fd(),
            Device::Relay(r) => std::os::fd::AsFd::as_fd(r),
        }
    }

    /// Fails: macOS relays every handover. Whoever holds a BPF device could
    /// bind it to any other interface.
    #[expect(clippy::unused_self, reason = "the same signature as Linux")]
    pub(crate) fn handover(&self) -> io::Result<(std::os::fd::RawFd, u8)> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the descriptor of a device is not handed on on macos",
        ))
    }

    /// Takes the relay's socket another process handed on, the one
    /// `flavor` that macOS sends, and no device itself.
    pub(crate) fn from_handover(fd: OwnedFd, flavor: u8, _: Kind) -> io::Result<Device> {
        super::apple::relay_end(fd, flavor).map(Device::Relay)
    }
}

/// Returns an IPv4 address in dotted decimal, or an IPv6 address in full,
/// as `ifconfig` reads both.
fn text(a: IpAddr) -> String {
    match a {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => a
            .segments()
            .iter()
            .map(|g| format!("{g:x}"))
            .collect::<Vec<_>>()
            .join(":"),
    }
}

/// The settings of an interface: one the crate made, through `ifconfig`
/// and the routing socket, or a packet tunnel's, through its settings.
#[derive(Debug)]
pub(crate) enum Interface {
    Kernel(Kernel),
    Tunnel(Box<Tunnel>),
}

impl Interface {
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the same signature as the systems that can fail here"
    )]
    pub(crate) fn open(
        name: &str,
        index: u32,
        kind: Kind,
        system: Option<&crate::SystemTunnel>,
    ) -> io::Result<Interface> {
        if let Some(s) = system.filter(|s| matches!(s.0, Handed::Apple { .. })) {
            return Ok(Interface::Tunnel(Box::new(Tunnel::new(s, name, index))));
        }
        Ok(Interface::Kernel(Kernel::open(name, index, kind)))
    }

    /// Ends a packet tunnel's changes and clears the settings it gave its
    /// provider, as the interface goes; an interface the crate made goes
    /// with its device.
    pub(crate) fn close(&self) -> io::Result<()> {
        match self {
            Interface::Tunnel(t) => t.close(),
            Interface::Kernel(_) => Ok(()),
        }
    }

    /// Takes back what the crate keeps of an interface it made, once.
    pub(crate) fn let_go(&self) -> io::Result<()> {
        match self {
            Interface::Kernel(k) => k.let_go(),
            Interface::Tunnel(_) => Ok(()),
        }
    }

    pub(crate) fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        match self {
            Interface::Kernel(k) => k.set_mtu(mtu),
            Interface::Tunnel(t) => t.set_mtu(mtu),
        }
    }

    /// Sets a native TAP interface's MAC, and returns whether the system
    /// cleared what the interface was given, as Windows does when it
    /// restarts an adapter for one.
    pub(crate) fn set_mac(&self, mac: [u8; 6]) -> io::Result<bool> {
        match self {
            Interface::Kernel(k) => k.set_mac(mac).map(|()| false),
            Interface::Tunnel(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a MAC of a packet tunnel is not supported on macos",
            )),
        }
    }

    pub(crate) fn set_up(&self, up: bool) -> io::Result<()> {
        match self {
            Interface::Kernel(k) => k.set_up(up),
            Interface::Tunnel(_) => Ok(()),
        }
    }

    pub(crate) fn add_address(&self, address: Prefix, bare: bool) -> io::Result<()> {
        match self {
            Interface::Kernel(k) => {
                k.add_address(address, bare)?;
                crate::system::disown(k.index, address, None);
                Ok(())
            }
            Interface::Tunnel(t) => t.add_address(address, bare),
        }
    }

    pub(crate) fn remove_address(&self, address: Prefix) -> io::Result<()> {
        match self {
            Interface::Kernel(k) if crate::system::owned(k.index, address, None) => Ok(()),
            Interface::Kernel(k) => k.remove_address(address),
            Interface::Tunnel(t) => t.remove_address(address),
        }
    }

    pub(crate) fn add_route(&self, route: &Route, tag: u8) -> io::Result<()> {
        match self {
            Interface::Kernel(k) => add_route(k.index, route, tag),
            Interface::Tunnel(t) => t.add_route(route),
        }
    }

    pub(crate) fn remove_route(&self, route: &Route, tag: u8) -> io::Result<()> {
        match self {
            Interface::Kernel(k) => remove_route(k.index, route, tag),
            Interface::Tunnel(t) => t.remove_route(route),
        }
    }

    pub(crate) fn route_now(&self, route: &Route, add: bool) -> io::Result<()> {
        match self {
            Interface::Tunnel(t) => t.route_now(route, add),
            Interface::Kernel(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    pub(crate) fn commit(&self) -> io::Result<()> {
        match self {
            Interface::Kernel(_) => Ok(()),
            Interface::Tunnel(t) => t.commit(),
        }
    }

    /// Returns the settings a change in progress has given a packet
    /// tunnel so far, where the interface is one.
    pub(crate) fn pending(&self) -> Option<crate::sys::handed::Settings> {
        match self {
            Interface::Kernel(_) => None,
            Interface::Tunnel(t) => t.pending(),
        }
    }

    /// Puts `settings` back as what a change in progress has given a
    /// packet tunnel, where the interface is one.
    pub(crate) fn put_back(&self, settings: crate::sys::handed::Settings) {
        if let Interface::Tunnel(t) = self {
            t.put_back(settings);
        }
    }

    /// Sets the name servers the system asks while the interface is up, or
    /// with `None` takes back those set; settings that outlive the
    /// interface carry `tag`.
    /// Keeps a socket out of the interface: a packet tunnel provider's own
    /// connections leave outside its tunnel already; a kernel interface's
    /// program binds the socket to another with `system::bind`.
    pub(crate) fn protect(&self, _: i64) -> io::Result<()> {
        match self {
            Interface::Tunnel(_) => Ok(()),
            Interface::Kernel(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "keeping a socket out of an interface is not supported on macos; system::bind binds it to another",
            )),
        }
    }

    pub(crate) fn set_resolvers(
        &self,
        resolvers: Option<&crate::Resolvers>,
        tag: u8,
    ) -> io::Result<()> {
        match self {
            Interface::Tunnel(t) => t.set_resolvers(resolvers),
            Interface::Kernel(k) => k.set_resolvers(resolvers, tag),
        }
    }

    /// The interface takes no advertisement, as macOS takes none on a utun,
    /// a packet tunnel or a `feth` interface no service configures, so
    /// `Ignore` holds already; the crate takes the routes of those the
    /// program writes, where they are asked.
    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as the systems that set it per interface"
    )]
    pub(crate) fn set_router_advertisements(
        &self,
        _mode: crate::RouterAdvertisements,
    ) -> io::Result<()> {
        Ok(())
    }

    #[expect(
        clippy::unused_self,
        reason = "the system has no such setting for one interface"
    )]
    pub(crate) fn set_local_names(&self, _on: bool) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "lookups of local names on one interface cannot be turned off on {}",
                std::env::consts::OS
            ),
        ))
    }

    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as the systems that have the setting"
    )]
    pub(crate) fn local_names_off(&self) -> io::Result<bool> {
        Ok(false)
    }

    /// Returns whether the resolvers the crate set for the interface are gone
    /// from the system, with nothing of another program's in their place.
    pub(crate) fn resolvers_gone(&self, tag: u8) -> io::Result<bool> {
        match self {
            // A provider's settings go to the system whole.
            Interface::Tunnel(_) => Ok(false),
            Interface::Kernel(k) => {
                let key = resolver::key(tag, &k.name);
                Ok(entries_of(k.index).contains(&key) && resolver::gone(&key)?)
            }
        }
    }

    #[expect(
        clippy::unused_self,
        reason = "macOS forwards for every interface at once"
    )]
    pub(crate) fn set_forwarding(&self, _: bool, _: bool) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "forwarding for one interface is not supported on {}",
                std::env::consts::OS
            ),
        ))
    }

    #[expect(
        clippy::unused_self,
        reason = "macOS forwards for every interface at once"
    )]
    pub(crate) fn forwarding(&self) -> io::Result<(bool, bool)> {
        super::apple::forwarding()
    }

    /// macOS has no setting of redirects that overrides an interface's.
    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the same signature as Linux"
    )]
    pub(crate) fn accepts_redirects(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub(crate) fn state(&self, tag: u8) -> io::Result<State> {
        match self {
            Interface::Kernel(k) => k.state(tag),
            Interface::Tunnel(t) => t.state(),
        }
    }
}

/// An interface the crate made.
#[derive(Debug)]
pub(crate) struct Kernel {
    name: String,
    index: u32,
    /// The crate's side of a native TAP interface's `feth` pair, which must
    /// carry the frames of the system's side.
    peer: Option<String>,
    /// Whether the interface is a link with MACs, which takes an address as
    /// an alias, rather than a link to one other end.
    ethernet: bool,
    /// Whether this is the interface of a description, whose entries of
    /// resolvers go when it drops, rather than any interface of the
    /// system's looked up to change.
    made: std::sync::atomic::AtomicBool,
}

impl Drop for Kernel {
    fn drop(&mut self) {
        let _ = self.let_go();
    }
}

impl Kernel {
    /// Forgets the interface's networks without a route and takes its
    /// resolvers back, once: a later interface may get its index. Where the
    /// system refuses the resolvers, a later call tries again.
    fn let_go(&self) -> io::Result<()> {
        use std::sync::atomic::Ordering;
        if self.made.load(Ordering::Acquire) {
            let index = u16::try_from(self.index).unwrap_or(0);
            BARE.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|(_, i)| *i != index);
            set_entry(self.index, &self.name, None, UNTAGGED)?;
            self.made.store(false, Ordering::Release);
        }
        Ok(())
    }
}

impl Kernel {
    fn open(name: &str, index: u32, kind: Kind) -> Kernel {
        let peer = match kind {
            Kind::Tun => None,
            Kind::Tap => feth::peer_of(name),
        };
        Kernel {
            name: name.to_string(),
            index,
            ethernet: peer.is_some(),
            peer,
            made: std::sync::atomic::AtomicBool::new(true),
        }
    }

    /// Returns any interface of the system, by its index, to change its
    /// addresses as the crate's own are.
    fn of(index: u32) -> io::Result<Kernel> {
        let all = rtsock::system_interfaces()?;
        // A listing the crate cut at its bound does not say an interface
        // past it is gone.
        let whole = all.len() < rtsock::MAX_LINKS;
        let found = all.into_iter().find(|i| i.index == index).ok_or_else(|| {
            if whole {
                io::Error::from_raw_os_error(6)
            } else {
                io::Error::other(format!(
                    "the system has more interfaces than the crate lists, and interface {index} is not among those listed"
                ))
            }
        })?;
        Ok(Kernel {
            ethernet: found.kind == crate::system::InterfaceKind::Ethernet,
            name: found.name,
            index,
            peer: None,
            made: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn set_resolvers(&self, resolvers: Option<&crate::Resolvers>, tag: u8) -> io::Result<()> {
        set_entry(self.index, &self.name, resolvers, tag)
    }

    fn ethernet(&self) -> bool {
        self.ethernet
    }

    fn link(&self) -> Via {
        Via::Link(u16::try_from(self.index).unwrap_or(0))
    }

    pub(crate) fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        // The side that carries the frames to this process takes the MTU
        // first, so it never drops a frame the system's side sends.
        if let Some(peer) = &self.peer {
            run(IFCONFIG, &[peer, "mtu", &mtu.to_string()])?;
        }
        run(IFCONFIG, &[&self.name, "mtu", &mtu.to_string()])
    }

    pub(crate) fn set_mac(&self, mac: [u8; 6]) -> io::Result<()> {
        let mac = mac
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        run(IFCONFIG, &[&self.name, "lladdr", &mac])
    }

    pub(crate) fn set_up(&self, up: bool) -> io::Result<()> {
        run(IFCONFIG, &[&self.name, if up { "up" } else { "down" }])
    }

    /// Gives the interface `address`: with `bare`, without the route to its
    /// network.
    pub(crate) fn add_address(&self, address: Prefix, bare: bool) -> io::Result<()> {
        // ifconfig replaces an existing alias, and removing it from
        // the description later would remove the original with it.
        if rtsock::link_state(&self.name)?
            .addresses
            .iter()
            .any(|a| a.address() == address.address())
        {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                format!("{} already holds {}", self.name, address.address()),
            ));
        }
        if bare {
            return self.add_bare_address(address);
        }
        self.add_address_routed(address).map(drop)
    }

    /// Gives the interface `address` without a route to its network, which
    /// the description orders. The kernel's goes in the same turn at
    /// changing the routes.
    fn add_bare_address(&self, address: Prefix) -> io::Result<()> {
        let _turn = turn()?;
        let net = address.network();
        let index = u16::try_from(self.index).unwrap_or(0);
        if !note(&BARE, net, index, true) {
            return Err(io::Error::other(format!(
                "the crate holds {MAX_CHANGED} networks of addresses already"
            )));
        }
        let given = self
            .alias(address, true)
            .and_then(|()| without_the_kernels(net));
        if given.is_err() {
            let _ = self.alias(address, false);
            note(&BARE, net, index, false);
        }
        given
    }

    /// Returns whether the address needs a route to its network of the
    /// crate's: a utun is point to point, and its IPv4 address and global
    /// IPv6 one get the route an address brings elsewhere.
    fn routed(&self, address: Prefix) -> bool {
        match address.address() {
            IpAddr::V4(_) => !self.ethernet(),
            IpAddr::V6(v6) => !self.ethernet() && !v6.is_unicast_link_local(),
        }
    }

    /// Gives the interface `address`, as [`Kernel::add_address`] does, and
    /// returns whether this call added the route to its network. The
    /// address and its route are made in the turn at changing the routes,
    /// beside settling.
    fn add_address_routed(&self, address: Prefix) -> io::Result<bool> {
        let _turn = if self.routed(address) {
            Some(turn()?)
        } else {
            None
        };
        self.alias(address, true)?;
        if !self.routed(address) {
            return Ok(false);
        }
        let net = address.network();
        let index = u16::try_from(self.index).unwrap_or(0);
        // Where a route of the program's holds the network, the address's
        // route waits scoped to the interface, and settling puts it in
        // place when nothing of the program's comes before it.
        let scoped = !crate::prefer::to(&Route::new(net)).is_empty();
        let mark = if scoped {
            MARK_HELPER | RTF_IFSCOPE
        } else {
            MARK_HELPER
        };
        // A route added without its record would never go again.
        let full = {
            let all = NETS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            all.len() >= MAX_CHANGED && !all.contains(&(net, index, scoped))
        };
        let added = if full {
            Err(io::Error::other(format!(
                "the crate holds {MAX_CHANGED} routes of addresses already"
            )))
        } else {
            add(net, self.link(), mark, None)
        };
        match added {
            Ok(added) => {
                if added {
                    set_net(net, index, scoped, true);
                }
                Ok(added)
            }
            Err(e) => {
                // An address without its route is taken away again, so
                // that the interface is as it was.
                let _ = self.alias(address, false);
                Err(e)
            }
        }
    }

    /// Gives the interface `address`, or with `add` false takes it away;
    /// an address already gone is no failure.
    fn alias(&self, address: Prefix, add: bool) -> io::Result<()> {
        let a = address.address();
        let len = address.prefix_len().to_string();
        let way = if add { "alias" } else { "-alias" };
        let result = match a {
            IpAddr::V4(_) if !add => run(IFCONFIG, &[&self.name, "inet", &text(a), way]),
            IpAddr::V4(_) => {
                let mask = text(rtsock_mask(a, address.prefix_len()));
                if self.ethernet() {
                    // An Ethernet interface is a link: the kernel routes the
                    // network to it with the address.
                    run(
                        IFCONFIG,
                        &[&self.name, "inet", &text(a), "netmask", &mask, way],
                    )
                } else {
                    // A utun is point to point: the address is its own peer.
                    run(
                        IFCONFIG,
                        &[
                            &self.name,
                            "inet",
                            &text(a),
                            &text(a),
                            "netmask",
                            &mask,
                            way,
                        ],
                    )
                }
            }
            IpAddr::V6(v6) => {
                let shown = if v6.is_unicast_link_local() {
                    format!("{}%{}", text(a), self.name)
                } else {
                    text(a)
                };
                run(
                    IFCONFIG,
                    &[&self.name, "inet6", &shown, "prefixlen", &len, way],
                )
            }
        };
        match result {
            Err(_) if !add && !rtsock::link_state(&self.name)?.addresses.contains(&address) => {
                Ok(())
            }
            other => other,
        }
    }

    /// Takes `address` away, and with the last address of the interface in
    /// its network, the route to that network this process added for it,
    /// all in the turn at changing the routes. Where a step after the
    /// address goes fails, the removal tried again finds the address gone
    /// and still removes the route this process added for it.
    pub(crate) fn remove_address(&self, address: Prefix) -> io::Result<()> {
        self.remove_address_left(address, false)
    }

    /// Takes `address` away as [`Kernel::remove_address`] does; with `left`,
    /// the route to its network, of either scope, is taken as one this
    /// process added, as a killed run's ledger says it added it.
    fn remove_address_left(&self, address: Prefix, left: bool) -> io::Result<()> {
        let held = rtsock::link_state(&self.name)?.addresses;
        // Only the address with the prefix it was given is the one the
        // crate made: the system may give the same address again with
        // another, as after a change of network, and `ifconfig` removes an
        // IPv4 address whatever its prefix. One already gone is no failure.
        let present = held.contains(&address);
        if !shares_network(&held, address) {
            let index = u16::try_from(self.index).unwrap_or(0);
            note(&BARE, address.network(), index, false);
        }
        if !self.routed(address) {
            return if present {
                self.alias(address, false)
            } else {
                Ok(())
            };
        }
        let net = address.network();
        let index = u16::try_from(self.index).unwrap_or(0);
        let ours = |scoped: bool| left || net_added(net, index, scoped);
        if !present && !ours(false) && !ours(true) {
            return Ok(());
        }
        let _turn = turn()?;
        if present {
            self.alias(address, false)?;
        }
        // The route to its network stays while another address of the
        // interface is in the network.
        if shares_network(&held, address) {
            return Ok(());
        }
        if ours(false) {
            delete(net, self.link(), MARK_HELPER)?;
        }
        // The row scoped to the interface: the route that waited there, or
        // the copy of the route a route of the program's took the place
        // of, which goes with the route it kept.
        let displaced = DISPLACED.lock().ok().and_then(|all| {
            all.iter()
                .find(|d| d.dst == net && d.index == index && d.mark & MARK_HELPER != 0)
                .copied()
        });
        let own_copy = displaced.is_some_and(|d| d.copied && ours(false));
        if ours(true) || own_copy {
            delete(net, self.link(), MARK_HELPER | RTF_IFSCOPE)?;
        }
        if let Some(d) = displaced.filter(|_| ours(false)) {
            d.release()?;
        }
        set_net(net, index, false, false);
        set_net(net, index, true, false);
        // A route in reserve to the network is taken now, as well as the
        // system allows: the address is gone, and the watch, which hears of
        // it, settles again where this cannot.
        let _ = settle_locked(net, UNTAGGED);
        Ok(())
    }

    pub(crate) fn state(&self, tag: u8) -> io::Result<State> {
        let link = rtsock::link_state(&self.name)?;
        Ok(State {
            mtu: link.mtu,
            up: link.up,
            mac: link.mac,
            addresses: link.addresses,
            routes: routes_of(self.index, tag)?,
            mtus_differ: false,
            moved: None,
        })
    }
}

/// Returns whether another address among `held` than `address` is in its
/// network, and so needs the route to it.
fn shares_network(held: &[Prefix], address: Prefix) -> bool {
    held.iter()
        .any(|other| *other != address && other.network() == address.network())
}

/// Returns the netmask of a prefix of `len` bits of the version of `like`.
fn rtsock_mask(like: IpAddr, len: u8) -> IpAddr {
    match like {
        IpAddr::V4(_) => IpAddr::from(
            u32::MAX
                .checked_shl(32 - u32::from(len))
                .unwrap_or(0)
                .to_be_bytes(),
        ),
        IpAddr::V6(_) => IpAddr::from(
            u128::MAX
                .checked_shl(128 - u32::from(len))
                .unwrap_or(0)
                .to_be_bytes(),
        ),
    }
}

/// A routing socket, which hears of every change to the routing table and
/// the interfaces' addresses.
#[derive(Debug)]
pub(crate) struct Watch {
    socket: File,
}

impl Watch {
    pub(crate) fn new() -> io::Result<Watch> {
        let socket = rtsock::open()?;
        // Reads never wait: another reader of the watch may take the
        // message a look found.
        crate::sys::wait::set_nonblocking(socket.as_raw_fd())?;
        Ok(Watch { socket })
    }

    /// Has `waker` woken, as the wait `id`, once a change comes.
    pub(crate) fn register(&self, id: u64, waker: &std::task::Waker) -> io::Result<()> {
        let fd = self.socket.as_raw_fd();
        crate::notify::register(id, crate::notify::Source::Raw(fd), waker, None)
    }

    /// Waits at most `timeout` for a change, then reads away every message
    /// that is there, so that one wait reports any number of changes once.
    pub(crate) fn changed(&self, timeout: Duration) -> io::Result<bool> {
        // Only that a change came matters, not what it was, and one the
        // kernel dropped is a change too.
        crate::sys::wait::changed(&self.socket, timeout, 256, missed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The packets that wait to be read fit in the socket's buffer, which
    /// drops the others, at the largest MTU.
    #[test]
    #[ignore = "changes the machine: run it in a virtual machine"]
    fn the_packets_that_wait_fit_in_the_sockets_buffer() {
        unsafe extern "C" {
            fn getsockopt(
                socket: c_int,
                level: c_int,
                option: c_int,
                value: *mut c_void,
                length: *mut u32,
            ) -> c_int;
        }
        const SOL_SOCKET: c_int = 0xffff;
        const SO_RCVBUF: c_int = 0x1002;
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            return;
        }
        let (utun, _) = utun().unwrap();
        let held = |level, option| {
            let (mut value, mut length): (c_int, u32) = (0, 4);
            let (v, l) = ((&raw mut value).cast(), &raw mut length);
            // SAFETY: `getsockopt` writes at most `length` bytes at the
            // pointer, which are those of `value`, and the length itself.
            let r = unsafe { getsockopt(utun.as_raw_fd(), level, option, v, l) };
            assert_eq!(r, 0, "{}", io::Error::last_os_error());
            value
        };
        assert_eq!(
            held(SYSPROTO_CONTROL, UTUN_OPT_MAX_PENDING_PACKETS),
            WAITING
        );
        assert!(held(SOL_SOCKET, SO_RCVBUF) >= WAITING * (65_535 + 4));
    }

    #[test]
    fn the_kernels_layouts_hold() {
        assert_eq!(size_of::<SockaddrCtl>(), usize::from(ADDRESS_LEN));
        assert_eq!(size_of::<CtlInfo>(), 100);
    }

    #[test]
    fn a_packet_tunnel_answers_as_it_takes() {
        for c in Capability::ALL {
            let [alone, tunnel, confined] =
                [Mode::System, Mode::Tunnel, Mode::Confined].map(|mode| supported_in(*c, mode));
            match c {
                Capability::CreateNativeTap => assert!(alone && !tunnel && !confined, "{c:?}"),
                Capability::ChangeRoutes
                | Capability::ChangeAddresses
                | Capability::ChangeResolvers
                | Capability::ChangeDomainResolvers
                | Capability::ChangeForwarding => assert!(alone && tunnel && !confined, "{c:?}"),
                _ => assert!(alone == tunnel && tunnel == confined, "{c:?}"),
            }
        }
    }

    #[test]
    fn a_packet_tunnel_set_up_and_taken_away_changes_the_answers() {
        let _serial = crate::state::serial();
        let provider = ne::fake::provider();
        // SAFETY: the provider is live; the tunnel retains it.
        let system = unsafe { crate::SystemTunnel::apple(provider) };
        ne::fake::release_object(provider);
        crate::setup(&crate::Setup::new().with_system_tunnel(system)).unwrap();
        let held = [
            supported(Capability::CreateNativeTap),
            supported(Capability::ChangeRoutes),
            supported(Capability::SetDomainResolvers),
        ];
        // Without the system's rights, a tag is taken without its lock, and
        // undoing it once the setup changed touches no other process's.
        let confined = powerless();
        let tag = crate::Tag::new(174).unwrap();
        if confined {
            tag.clean_up().unwrap();
            assert_eq!(crate::iface::took(tag), crate::iface::Hold::Here);
        }
        crate::setup(&crate::Setup::new().without_system_tunnel()).unwrap();
        if confined {
            tag.undo().unwrap();
            assert_eq!(crate::iface::took(tag), crate::iface::Hold::Here);
        }
        assert_eq!(held, [false, !confined, true]);
        assert!(supported(Capability::CreateNativeTap));
        assert!(supported(Capability::ChangeRoutes));
    }

    #[test]
    fn addresses_are_written_for_ifconfig() {
        assert_eq!(text("10.42.0.5".parse().unwrap()), "10.42.0.5");
        assert_eq!(
            text("fd12:3456:789a:1::abcd".parse().unwrap()),
            "fd12:3456:789a:1:0:0:0:abcd"
        );
        assert_eq!(
            text(rtsock_mask("10.0.0.0".parse().unwrap(), 22)),
            "255.255.252.0"
        );
    }

    fn entry(prefix: &str, index: u16, flags: i32, gateway: Option<&str>) -> rtsock::Entry {
        rtsock::Entry {
            prefix: prefix.parse().unwrap(),
            index,
            flags,
            gateway: gateway.map(|g| g.parse().unwrap()),
            mtu: Some(1500),
            pid: 0,
        }
    }

    #[test]
    fn a_ledgers_route_reads_back() {
        let line = |route: &Route, changed| {
            Left {
                name: "utun7".to_string(),
                ..Left::new(route, 7, changed)
            }
            .line()
        };
        let r =
            Route::new("10.9.0.0/16".parse().unwrap()).with_gateway("10.0.0.1".parse().unwrap());
        assert_eq!(line(&r, false), "route 10.9.0.0/16 7 10.0.0.1 utun7");
        assert_eq!(
            line(&"::/0".parse().unwrap(), false),
            "route ::/0 7 - utun7"
        );
        let scoped = Route::new("0.0.0.0/0".parse().unwrap()).with_scope();
        assert_eq!(line(&scoped, false), "route 0.0.0.0/0 7 - utun7 scoped");
        assert_eq!(
            line(&scoped, true),
            "route 0.0.0.0/0 7 - utun7 scoped changed"
        );
        assert_eq!(line(&r, true), "route 10.9.0.0/16 7 10.0.0.1 utun7 changed");
        for (route, changed) in [(r, false), (r, true), (scoped, false), (scoped, true)] {
            let text = line(&route, changed);
            let words: Vec<&str> = text.split_whitespace().collect();
            let read = Left::of(&words[1..]).unwrap();
            assert_eq!(read.line(), text);
            assert_eq!(read.name, "utun7");
            assert!(read.same(&Left::new(&route, 7, !changed)));
        }
        // A line without the interface's name, or with words it does not
        // know, names no route.
        for bad in [
            "",
            "10.9.0.0/16 7 10.0.0.1",
            "10.9.0.0/16 x - utun7",
            "10.9.0.0/16 7 nowhere utun7",
            "10.9.0.0/16 7 - utun7 changed scoped",
            "10.9.0.0/16 7 - utun7 scoped changed more",
        ] {
            let words: Vec<&str> = bad.split_whitespace().collect();
            assert!(Left::of(&words).is_none(), "{bad:?}");
        }
        let mut rng = crate::fuzz::Rng::new(5);
        for _ in 0..crate::fuzz::rounds() {
            let cut = crate::fuzz::mutate(&mut rng, b"10.9.0.0/16 7 10.0.0.1 utun7 scoped");
            let text = String::from_utf8_lossy(&cut).into_owned();
            let words: Vec<&str> = text.split_whitespace().collect();
            let _ = Left::of(&words);
        }
    }

    #[test]
    fn a_route_goes_only_with_the_marks_named() {
        let dst: Prefix = "0.0.0.0/0".parse().unwrap();
        let gw = Via::Gateway("192.168.1.1".parse().unwrap(), 5);
        // The system's own default route, and its scoped one of a second
        // uplink: neither carries a mark of the crate's.
        let table = [
            entry("0.0.0.0/0", 5, RTF_GATEWAY, Some("192.168.1.1")),
            entry("0.0.0.0/0", 6, RTF_GATEWAY | RTF_IFSCOPE, Some("10.0.0.1")),
        ];
        assert!(!names(&table, dst, gw, MARK_ROUTE));
        assert!(!names(&table, dst, gw, MARK_HELPER));
        // Named without a mark, as a route the crate displaces is.
        assert!(names(&table, dst, gw, 0));
        let second = Via::Gateway("10.0.0.1".parse().unwrap(), 6);
        assert!(!names(&table, dst, second, MARK_ROUTE | RTF_IFSCOPE));
        assert!(!names(&table, dst, second, MARK_HELPER | RTF_IFSCOPE));
        // An unscoped deletion never names a scoped route, nor the other
        // way, nor a route through another interface or gateway.
        assert!(!names(&table, dst, second, 0));
        assert!(!names(&table, dst, gw, RTF_IFSCOPE));
        assert!(!names(
            &table,
            dst,
            Via::Gateway("192.168.1.2".parse().unwrap(), 5),
            0
        ));
        assert!(!names(&table, dst, Via::Link(7), 0));
        // A route on the link never names one by a gateway through the
        // same interface and scope, nor the other way.
        let net: Prefix = "198.51.100.0/24".parse().unwrap();
        let by_gateway = [entry(
            "198.51.100.0/24",
            4,
            RTF_GATEWAY | RTF_IFSCOPE,
            Some("192.0.2.1"),
        )];
        assert!(!names(&by_gateway, net, Via::Link(4), RTF_IFSCOPE));
        let on_link = [entry("198.51.100.0/24", 4, RTF_IFSCOPE, None)];
        assert!(names(&on_link, net, Via::Link(4), RTF_IFSCOPE));
        assert!(!names(
            &on_link,
            net,
            Via::Gateway("192.0.2.1".parse().unwrap(), 4),
            RTF_IFSCOPE
        ));
        // The crate's own rows go by their marks.
        let own = [
            entry(
                "0.0.0.0/0",
                5,
                RTF_GATEWAY | MARK_ROUTE,
                Some("192.168.1.1"),
            ),
            entry(
                "0.0.0.0/0",
                6,
                RTF_GATEWAY | RTF_IFSCOPE | MARK_HELPER,
                Some("10.0.0.1"),
            ),
        ];
        assert!(names(&own, dst, gw, MARK_ROUTE));
        assert!(!names(&own, dst, gw, MARK_HELPER));
        assert!(names(&own, dst, second, MARK_HELPER | RTF_IFSCOPE));
        assert!(!names(&own, dst, second, MARK_ROUTE | RTF_IFSCOPE));
    }

    #[test]
    fn a_route_the_system_held_stands_for_the_programs() {
        let via = "192.168.1.1".parse().unwrap();
        let default = Route::new("0.0.0.0/0".parse().unwrap()).with_gateway(via);
        let network: Route = "10.7.0.0/24".parse().unwrap();
        // The system's default route, which the program asked for too, and
        // the route of an address to its network, likewise.
        let table = [
            entry("0.0.0.0/0", 5, RTF_GATEWAY, Some("192.168.1.1")),
            entry("10.7.0.0/24", 5, MARK_HELPER, None),
            entry("10.8.0.0/24", 5, 0, None),
            entry("10.7.0.0/24", 6, 0, None),
        ];
        // As the callers read them: an MTU that is the interface's own
        // limits nothing.
        let held: Vec<Route> = held_routes(&table, 5, &[default, network])
            .into_iter()
            .map(|h| h.limited(1500))
            .collect();
        assert_eq!(held.len(), 2);
        assert!(held.iter().any(|h| default.matches(h)));
        assert!(held.iter().any(|h| network.matches(h)));
        // Nothing the program did not ask for, and nothing twice where the
        // crate's own row is there beside the system's.
        assert_eq!(held_routes(&table, 5, &[]).len(), 0);
        let beside = [
            entry("0.0.0.0/0", 5, RTF_GATEWAY, Some("192.168.1.1")),
            entry(
                "0.0.0.0/0",
                5,
                RTF_GATEWAY | RTF_IFSCOPE | MARK_ROUTE,
                Some("192.168.1.1"),
            ),
        ];
        let held = held_routes(&beside, 5, &[default]);
        assert_eq!(held.len(), 1);
        assert!(held[0].is_scoped());
        // A scoped row of the system's stands for an unscoped route that
        // waits, never an unscoped row for a scoped route.
        let scoped = [entry(
            "0.0.0.0/0",
            5,
            RTF_GATEWAY | RTF_IFSCOPE,
            Some("192.168.1.1"),
        )];
        assert_eq!(held_routes(&scoped, 5, &[default]).len(), 1);
        assert_eq!(held_routes(&scoped, 5, &[default.with_scope()]).len(), 1);
        assert_eq!(held_routes(&table, 5, &[default.with_scope()]).len(), 0);
    }

    #[test]
    fn a_route_in_a_table_is_refused_before_it_is_recorded() {
        let _serial = crate::state::serial();
        // An index no interface has: the refusal comes before the lookup.
        let r = Route::new("10.91.0.0/16".parse().unwrap()).with_table(100);
        for e in [
            crate::route::add(u32::from(u16::MAX), &r, None).unwrap_err(),
            crate::route::replace(u32::from(u16::MAX), &r, None).unwrap_err(),
        ] {
            assert_eq!(e.kind(), crate::ErrorKind::Unsupported, "{e}");
        }
        assert_eq!(crate::prefer::to(&Route::new(r.destination())).len(), 0);
    }

    #[test]
    fn a_scoped_replace_looks_at_its_own_interface() {
        let dst: Prefix = "0.0.0.0/0".parse().unwrap();
        // Another interface's scoped default route, and a neighbour's.
        let table = [
            entry("0.0.0.0/0", 6, RTF_GATEWAY | RTF_IFSCOPE, Some("10.0.0.1")),
            entry("10.1.2.3/32", 5, 0x400, None),
        ];
        assert!(takes_place(&table, dst, 5, true).is_none());
        assert_eq!(takes_place(&table, dst, 6, true), Some(table[0].clone()));
        assert!(takes_place(&table, dst, 6, false).is_none());
        assert!(takes_place(&table, "10.1.2.3/32".parse().unwrap(), 5, false).is_none());
        // The row taken is the one whose records go with the change.
        let unscoped = [entry("0.0.0.0/0", 6, RTF_GATEWAY, Some("10.0.0.1"))];
        assert_eq!(
            takes_place(&unscoped, dst, 5, false),
            Some(unscoped[0].clone())
        );
        assert!(takes_place(&unscoped, dst, 6, true).is_none());
    }

    #[test]
    fn an_addresss_route_stays_for_another_in_its_network() {
        let a: Prefix = "fd00::1/64".parse().unwrap();
        let b: Prefix = "fd00::2/64".parse().unwrap();
        let other: Prefix = "fd01::1/64".parse().unwrap();
        let wider: Prefix = "fd00::3/48".parse().unwrap();
        assert!(shares_network(&[a, b], a));
        assert!(shares_network(&[a, b], b));
        assert!(!shares_network(&[a], a));
        assert!(!shares_network(&[a, other, wider], a));
        assert!(!shares_network(&[], a));
    }

    #[test]
    fn a_gateway_is_reached_through_a_network_or_a_host_route() {
        let home: Prefix = "192.168.1.20/24".parse().unwrap();
        let g = Some("192.168.1.1".parse().unwrap());
        assert!(reaches(&[home], &[], 5, g));
        assert!(reaches(&[], &[], 5, None));
        // On another network, or with no address at all, it is not.
        assert!(!reaches(&["10.0.0.5/8".parse().unwrap()], &[], 5, g));
        assert!(!reaches(&[], &[], 5, g));
        // A gateway on the link at any address has a host route there.
        let host = [entry("192.168.1.1/32", 5, MARK_HELPER, None)];
        assert!(reaches(&[], &host, 5, g));
        assert!(!reaches(&[], &host, 6, g));
        let through = [entry("192.168.1.1/32", 5, RTF_GATEWAY, Some("10.0.0.1"))];
        assert!(!reaches(&[], &through, 5, g));
    }

    #[test]
    fn a_displaced_route_keeps_its_interfaces_name() {
        let d = Displaced {
            dst: "0.0.0.0/0".parse().unwrap(),
            index: 5,
            gateway: Some("192.168.1.1".parse().unwrap()),
            copied: true,
            mark: 0,
            mtu: None,
            tag: 201,
            name: Name::of("en0"),
            stands_in: false,
        };
        assert_eq!(d.line(), "displaced 0.0.0.0/0 5 192.168.1.1 1 0 -");
        assert_eq!(
            d.ledger_line(),
            "displaced 0.0.0.0/0 5 192.168.1.1 1 0 - en0"
        );
        let line = d.ledger_line();
        let words: Vec<&str> = line.split_whitespace().collect();
        let read = Displaced::of(&words[1..7]).unwrap();
        assert_eq!((read.dst, read.index, read.gateway), (d.dst, 5, d.gateway));
        assert_eq!(read.mtu, None);
        assert_eq!(words[7], "en0");
        // What a process publishes, and what a reader takes up after it
        // ends, names the interface as the ledger does.
        assert_eq!(
            Displaced::named(&words),
            Some(Displaced { tag: UNTAGGED, ..d })
        );
        for bad in [&words[..7], &words[1..], &[&words[..7], &["a b"]].concat()] {
            assert!(Displaced::named(bad).is_none(), "{bad:?}");
        }
        let long = [&words[..7], &["a-name-far-too-long"]].concat();
        assert!(Displaced::named(&long).is_none());
        // A route's MTU goes and comes back with it.
        let with_mtu = Displaced {
            mtu: Some(1300),
            ..d
        };
        let line = with_mtu.line();
        let words: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(Displaced::of(&words[1..]).unwrap().mtu, Some(1300));
        for bad in ["0", "x", "-1"] {
            let mut cut = words.clone();
            cut[6] = bad;
            assert!(Displaced::of(&cut[1..]).is_none(), "{bad}");
        }
        assert!(Displaced::of(&words[1..6]).is_none());
        // No name, or one no interface can have, names none.
        assert_eq!(Name::default().as_str(), "-");
        assert_eq!(Name::of("a b").as_str(), "-");
        assert_eq!(
            Name::of("a-name-far-too-long-for-an-interface")
                .as_str()
                .len(),
            15
        );
        assert_eq!(Name::of("utun12").as_str(), "utun12");
    }

    #[test]
    fn only_an_interface_known_gone_lets_its_lines_go() {
        assert_eq!(still(1, "lo0").unwrap(), rtsock::index_of("lo0") == Some(1));
        assert!(!still(1, "feth9876").unwrap());
        assert!(!still(1, "a\0b").unwrap());
        // That the interface is gone, and not that the system could not
        // look, as when it runs out of descriptors.
        assert!(rtsock::is_gone(&io::Error::from_raw_os_error(6)));
        assert!(rtsock::is_gone(&io::Error::from_raw_os_error(19)));
        assert!(!rtsock::is_gone(&io::Error::from_raw_os_error(24)));
        assert!(!rtsock::is_gone(&io::Error::from_raw_os_error(12)));
    }

    #[test]
    #[ignore = "changes the machine: run it in a virtual machine"]
    fn a_refused_replacement_leaves_the_programs_route_its_own() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            eprintln!("skipped: changes the machine");
            return;
        }
        let tag = Some(crate::Tag::new(209).unwrap());
        let tun = crate::Tun::create(
            &crate::Config::new("utun").with_address("100.94.9.5/24".parse().unwrap()),
        )
        .unwrap();
        let direct = Route::new("198.51.100.0/24".parse().unwrap());
        let via = direct.with_gateway("100.94.9.1".parse().unwrap());
        let held = || {
            let all = crate::route::list().unwrap();
            all.into_iter()
                .find(|r| r.route.destination() == direct.destination())
                .map(|r| r.route.gateway())
        };
        crate::route::add(tun.index(), &direct, tag).unwrap();
        REFUSE.set(true);
        let refused = crate::route::replace(tun.index(), &via, tag);
        assert!(!REFUSE.take(), "no row was taken away");
        assert!(refused.is_err());
        assert_eq!(held(), Some(None), "the route is not as it was");
        // It is the program's still, and goes when the program says.
        crate::route::remove(tun.index(), &direct, tag).unwrap();
        assert_eq!(held(), None, "the route stayed");
    }

    #[test]
    #[ignore = "changes the machine: run it in a virtual machine"]
    fn a_route_put_in_the_place_of_the_one_deleted_comes_back() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            eprintln!("skipped: changes the machine");
            return;
        }
        let tun = |addresses: [&str; 2]| {
            let config = crate::Config::new("utun")
                .with_address(addresses[0].parse().unwrap())
                .with_address(addresses[1].parse().unwrap());
            crate::Tun::create(&config).unwrap()
        };
        let a = tun(["10.86.7.5/24", "fd86:7::5/64"]);
        let b = tun(["10.86.8.5/24", "fd86:8::5/64"]);
        let short = |t: &crate::Tun| u16::try_from(t.index()).unwrap();
        for (dst, near, far) in [
            ("10.87.0.0/16", "10.86.7.1", "10.86.8.1"),
            ("10.87.0.9/32", "10.86.7.1", "10.86.8.1"),
            ("fd87::/32", "fd86:7::1", "fd86:8::1"),
        ] {
            let dst: Prefix = dst.parse().unwrap();
            let gateway = Via::Gateway(near.parse().unwrap(), short(&a));
            let others = [
                Via::Link(short(&b)),
                Via::Gateway(far.parse().unwrap(), short(&b)),
            ];
            for there in [Via::Link(short(&a)), gateway] {
                let row = || {
                    rtsock::dump()
                        .unwrap()
                        .into_iter()
                        .find(|e| e.prefix == dst)
                };
                send(RTM_ADD, dst, there, MARK_HELPER, Some(1300)).unwrap();
                let before = row().unwrap();
                // The table showed another route when the deletion was
                // decided on: the one there since stays as it was.
                for named in others {
                    take(dst, named, 0).unwrap();
                    let now = row().unwrap();
                    assert_eq!(
                        (now.index, now.gateway, now.flags, now.mtu),
                        (before.index, before.gateway, before.flags, before.mtu),
                        "{dst} {named:?}"
                    );
                }
                // The one named goes, and one gone already is no failure.
                take(dst, there, 0).unwrap();
                assert!(row().is_none(), "{dst} {there:?}");
                take(dst, there, 0).unwrap();
            }
        }
    }

    #[test]
    #[ignore = "changes the machine: run it in a virtual machine"]
    fn a_route_being_removed_is_never_taken_for_the_systems() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            eprintln!("skipped: changes the machine");
            return;
        }
        let tun = |address: &str| {
            let config = crate::Config::new("utun").with_address(address.parse().unwrap());
            crate::Tun::create(&config).unwrap()
        };
        // The system routes `a`'s network through it, until the program
        // routes it through `b`.
        let a = tun("10.86.11.5/24");
        let b = tun("10.86.12.5/24");
        let net: Prefix = "10.86.11.0/24".parse().unwrap();
        let rows = || {
            let mut rows: Vec<(u32, bool)> = rtsock::dump()
                .unwrap()
                .into_iter()
                .filter(|e| e.prefix == net && !e.made_by_the_system())
                .map(|e| (u32::from(e.index), e.flags & RTF_IFSCOPE != 0))
                .collect();
            rows.sort_unstable();
            rows
        };
        let before = rows();
        assert_eq!(before, [(a.index(), false)]);
        for route in [Route::new(net), Route::new(net).preferred()] {
            for watched in [true, false] {
                crate::route::add(b.index(), &route, None).unwrap();
                let during = rows();
                assert!(during.contains(&(a.index(), true)), "{during:?}");
                assert!(during.contains(&(b.index(), false)), "{during:?}");
                // The removal has forgotten the route and waits its turn,
                // which keeps the watch out until then.
                let held = turn().unwrap();
                crate::prefer::forget(b.index(), &route);
                if watched {
                    // The watch leaves the destination to the removal.
                    drop(held);
                    settle(net, UNTAGGED).unwrap_err();
                    assert_eq!(rows(), during);
                } else {
                    // Another change there settles it without the route.
                    settle_locked(net, UNTAGGED).unwrap();
                    drop(held);
                    assert_eq!(rows(), before);
                }
                remove_route(b.index(), &route, UNTAGGED).unwrap();
                assert_eq!(rows(), before, "the system's route is not as it was");
            }
        }
    }

    #[test]
    #[ignore = "changes the machine: run it in a virtual machine"]
    fn an_entry_whose_check_failed_is_still_removed() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            eprintln!("skipped: changes the machine");
            return;
        }
        let config = crate::Config::new("utun").with_address("10.86.3.5/24".parse().unwrap());
        let tun = crate::Tun::create(&config).unwrap();
        let name = tun.name();
        let held = || {
            resolver::keys()
                .unwrap()
                .contains(&resolver::key(UNTAGGED, &name).replace("State:/Network/Service/", ""))
        };
        let with = config.clone().with_resolvers(
            crate::Resolvers::new(["192.0.2.53".parse().unwrap()]).with_domain("fail.example"),
        );
        // The first set takes, then its check fails: the change is undone,
        // the entry with it.
        resolver::FAIL_CHECK.set(true);
        tun.apply(&with).unwrap_err();
        assert!(!held(), "{}", resolver::keys().unwrap());
        // Set, then dropped with the interface.
        tun.apply(&with).unwrap();
        assert!(held());
        drop(tun);
        assert!(!held(), "{}", resolver::keys().unwrap());
    }

    #[test]
    #[ignore = "changes the machine: run it in a virtual machine"]
    fn a_failed_change_puts_back_resolvers_set_beside_the_description() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            eprintln!("skipped: changes the machine");
            return;
        }
        let set = |n: u8| {
            crate::Resolvers::new([IpAddr::from([192, 0, 2, n])]).with_domain("mixed.example")
        };
        let config = crate::Config::new("utun").with_address("10.86.6.5/24".parse().unwrap());
        let tun = crate::Tun::create(&config.clone().with_resolvers(set(61))).unwrap();
        crate::resolver::set(tun.index(), &set(62), None).unwrap();
        // A change of the description's resolvers whose check fails puts
        // back what the interface held, the set given beside it.
        resolver::FAIL_CHECK.set(true);
        tun.apply(&config.clone().with_resolvers(set(63)))
            .unwrap_err();
        let servers: Vec<IpAddr> = crate::resolver::list()
            .unwrap()
            .into_iter()
            .filter(|s| s.domains.iter().any(|d| d == "mixed.example"))
            .flat_map(|s| s.servers)
            .collect();
        assert_eq!(servers, [IpAddr::from([192, 0, 2, 62])]);
    }

    #[test]
    fn a_row_is_held_whatever_its_marks_and_gone_in_any_other_form() {
        let dst: Prefix = "10.71.0.0/16".parse().unwrap();
        let g: IpAddr = "192.168.1.1".parse().unwrap();
        let table = [
            entry(
                "10.71.0.0/16",
                7,
                RTF_GATEWAY | RTF_IFSCOPE,
                Some("192.168.1.1"),
            ),
            entry("10.71.0.0/16", 8, 0, Some("10.9.0.1")),
        ];
        // Marked or not, the row is there.
        assert!(holds_row(&table, dst, 7, Some(g), true));
        // Another scope, interface or gateway is another row, gone.
        assert!(!holds_row(&table, dst, 7, Some(g), false));
        assert!(!holds_row(&table, dst, 9, Some(g), true));
        assert!(!holds_row(&table, dst, 7, None, true));
        assert!(!holds_row(
            &table,
            "10.72.0.0/16".parse().unwrap(),
            7,
            Some(g),
            true
        ));
        // A row on the link that names an address as its gateway is the
        // row on the link.
        assert!(holds_row(&table, dst, 8, None, false));
    }

    #[test]
    fn only_a_relays_socket_is_taken_from_a_helper() {
        let (ours, theirs) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let relayed = crate::handover::wire::RELAYED;
        // A device itself is refused, whatever its descriptor is.
        for flavor in [0, 1, 2, 4] {
            let fd = OwnedFd::from(ours.try_clone().unwrap());
            let e = Device::from_handover(fd, flavor, Kind::Tap).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{flavor}");
        }
        let null = OwnedFd::from(File::open("/dev/null").unwrap());
        assert!(Device::from_handover(null, relayed, Kind::Tap).is_err());
        let taken = Device::from_handover(OwnedFd::from(ours), relayed, Kind::Tap).unwrap();
        assert!(matches!(taken, Device::Relay(_)));
        assert!(taken.handover().is_err());
        drop(theirs);
    }

    #[test]
    fn what_a_program_said_is_cut() {
        assert_eq!(cut(" no such thing\n"), "no such thing");
        assert_eq!(cut(&"é".repeat(600)), "é".repeat(512));
    }

    #[test]
    fn a_dropped_message_is_a_change() {
        assert!(missed(&io::Error::from_raw_os_error(ENOBUFS)));
        assert!(missed(&io::Error::from(io::ErrorKind::Interrupted)));
        assert!(!missed(&io::Error::from_raw_os_error(9)));
    }
}
