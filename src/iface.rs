//! What [`crate::Tun`] and [`crate::Tap`] share: making an interface from
//! its description, changing it, and checking that the system holds what
//! was asked.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use crate::advert::Withdrawn;
use crate::clamp::Mtus;
use crate::config::{Config, Prefix, Route, TapMode};
use crate::device::{Device, Kind};
use crate::emulate::Emulator;
use crate::error::{Error, ErrorKind, Result};
use crate::sys;

/// The protocol number of routes without a tag: Linux's `RTPROT_STATIC`,
/// routes an administrator added.
pub(crate) const UNTAGGED: u8 = 4;

/// An interface as its [`crate::Tun`] or [`crate::Tap`] owns it, with its
/// device, which go when this drops.
///
/// Another thread holds them for a while in two cases:
///
/// - On Windows, one gives a restarted adapter its settings again, and
///   anywhere one looks for the interfaces of another tag. The drop waits for
///   it.
/// - One undoes the interface's tag, and closes the interface itself: it has
///   gone once the undoing ends.
#[derive(Debug)]
pub(crate) struct Owned {
    interface: Arc<Interface>,
    pub(crate) device: Arc<Device>,
    /// Last, so that an undoing waits until the interface and its device are
    /// gone.
    going: crate::undo::Going,
}

/// An interface the program owns, with its device.
type Listed = (std::sync::Weak<Interface>, std::sync::Weak<Device>);

/// The interfaces the program owns, for [`again`] and [`marked`].
static OWNED: Mutex<Vec<Listed>> = Mutex::new(Vec::new());

fn owned() -> std::sync::MutexGuard<'static, Vec<Listed>> {
    OWNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// An interface the program owns, held for the undoing of its tag.
pub(crate) struct Made {
    /// First, so that whoever waits to hold the interface alone holds its
    /// device alone too.
    device: Arc<Device>,
    interface: Arc<Interface>,
}

impl Made {
    /// Has every read, write and wait on the interface end.
    pub(crate) fn closing(&self) {
        self.device.closing();
        // A change in progress, which the undoing waits for, ends sooner.
        #[cfg(windows)]
        self.interface.sys.closing();
    }

    /// Returns what names the interface without holding it.
    pub(crate) fn id(&self) -> std::sync::Weak<Interface> {
        Arc::downgrade(&self.interface)
    }

    /// Returns whether this is the interface that `id` names.
    pub(crate) fn is(&self, id: &std::sync::Weak<Interface>) -> bool {
        std::ptr::eq(id.as_ptr(), Arc::as_ptr(&self.interface))
    }

    /// Closes the interface, as [`crate::Tun::close`] does.
    pub(crate) fn close(&self) -> Result<()> {
        close(&self.interface, &self.device)
    }
}

/// Returns the interfaces the program owns that are marked `tag`, for its
/// undoing.
pub(crate) fn marked(tag: crate::Tag) -> Vec<Made> {
    // Each is let go of only outside the list's lock: that may be what drops
    // it.
    let all: Vec<Made> = {
        let owned = owned();
        let held = |(i, d): &Listed| {
            let (interface, device) = (i.upgrade()?, d.upgrade()?);
            // Under the lock, which a drop takes first: a drop that waits for
            // other threads sees that this one is not to be waited for.
            if interface.config().tag == Some(tag) {
                interface.undoing.store(true, Ordering::Release);
            }
            Some(Made { device, interface })
        };
        owned.iter().filter_map(held).collect()
    };
    all.into_iter()
        .filter(|m| m.interface.undoing.load(Ordering::Acquire))
        .filter(|m| m.interface.config().tag == Some(tag))
        .collect()
}

/// Closes `interface` and `device`, its device, as [`crate::Tun::close`]
/// says.
fn close(interface: &Interface, device: &Device) -> Result<()> {
    // Before anything waits: a reader's waker may call back into the crate,
    // and a change in progress ends sooner.
    device.closing();
    #[cfg(windows)]
    interface.sys.closing();
    interface.close(device)
}

impl Owned {
    fn new(interface: Interface, device: Device) -> Owned {
        let interface = Arc::new(interface);
        let device = Arc::new(device);
        owned().push((Arc::downgrade(&interface), Arc::downgrade(&device)));
        Owned {
            interface,
            device,
            going: crate::undo::Going::default(),
        }
    }

    /// Closes the interface and its device, as [`crate::Tun::close`] says.
    pub(crate) fn close(&self) -> Result<()> {
        close(&self.interface, &self.device)
    }
}

impl std::ops::Deref for Owned {
    type Target = Interface;

    fn deref(&self) -> &Interface {
        &self.interface
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        self.going.begin(self.interface.config().tag);
        let mine = Arc::downgrade(&self.interface);
        owned().retain(|(i, _)| !i.ptr_eq(&mine));
        #[cfg(windows)]
        self.interface.sys.closing();
        // The interface goes as this returns, not later with the thread, which
        // takes it from the list alone. Each wait of the thread's is bounded.
        while Arc::strong_count(&self.interface) > 1
            && !self.interface.undoing.load(Ordering::Acquire)
        {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}

/// Gives interface `index` its settings again after Windows restarted its
/// TAP adapter. Where that keeps failing, the adapter's reads and writes fail
/// from then on, so that the program learns of it: its traffic would otherwise
/// leave by other routes unnoticed.
#[cfg(windows)]
pub(crate) fn again(index: u32) {
    let find = || {
        let all: Vec<Arc<Interface>> = owned().iter().filter_map(|(i, _)| i.upgrade()).collect();
        // One that closed may have had an index that is another's now.
        all.into_iter()
            .find(|i| i.index() == index && !i.retired.load(Ordering::Acquire))
    };
    // One still being made is owned a moment later.
    for _ in 0..100 {
        if let Some(i) = find() {
            let given = i.give_again();
            // Let go of first: this can wake a task that drops the
            // interface, which waits for this thread to let go of it.
            drop(i);
            sys::given_again(index, given.is_ok());
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// The main routing table of Linux, `RT_TABLE_MAIN`, which holds the routes
/// the kernel makes with an address. No other system numbers its tables.
const MAIN_TABLE: u32 = 254;

/// What the system holds of an interface, as [`sys::Interface::state`]
/// reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct State {
    /// The MTU, for IPv4 where each version has its own.
    pub(crate) mtu: u32,
    /// Whether IPv6 has another MTU than IPv4, as Windows can hold.
    pub(crate) mtus_differ: bool,
    pub(crate) up: bool,
    pub(crate) mac: Option<[u8; 6]>,
    /// Every address of the interface, those the system gave it itself
    /// included.
    pub(crate) addresses: Vec<Prefix>,
    /// The routes through the interface that carry the interface's tag, in
    /// every table, with every part the system holds.
    pub(crate) routes: Vec<Route>,
    /// The name and index the interface has now, where a change gave it
    /// others: Android makes a new interface for a tunnel established anew.
    pub(crate) moved: Option<(String, u32)>,
}

/// An interface the crate made, and the description it holds.
#[derive(Debug)]
pub(crate) struct Interface {
    pub(crate) sys: Arc<sys::Interface>,
    /// Its name and index, which an Android tunnel established anew
    /// changes beneath the program.
    live: Arc<Live>,
    pub(crate) kind: Kind,
    /// The description it holds, which `apply` changes beside the
    /// program's reads.
    config: Mutex<Config>,
    /// Serialises the changes, which may come from several threads.
    applying: Mutex<()>,
    /// The tunnel the system handed the app, which the interface keeps.
    system: Option<crate::SystemTunnel>,
    /// The emulator of a TAP interface run over a TUN interface.
    emulator: Option<Arc<Mutex<Emulator>>>,
    /// The route MTUs the crate holds to, where the system keeps none.
    mtus: Option<Arc<Mtus>>,
    /// What the crate takes from router advertisements, where the system
    /// cannot take their routes alone.
    advertised: Arc<crate::advert::Advertised>,
    /// The routes in reserve of a tunnel the system hands an app, which
    /// takes every route of its own over the system's.
    reserve: Option<Arc<crate::reserve::Reserve>>,
    /// Whether what the crate keeps of the interface went.
    retired: AtomicBool,
    /// What the system refused to take back, which another try takes.
    left: Mutex<Left>,
    /// Whether the program closed the interface, and it is gone.
    closed: AtomicBool,
    /// Whether an undoing of the interface's tag held it.
    undoing: AtomicBool,
}

/// What closing an interface has not taken back from the system yet.
#[derive(Debug, Default)]
struct Left {
    /// Routes, each with its tag and whether the description named it.
    routes: Vec<(Route, u8, bool)>,
    /// The sets of resolvers of other interfaces that come in place of the
    /// interface's own.
    others: Vec<Next>,
}

/// A set of resolvers the system is to be given for another interface, and
/// what the program's order held of that interface when it was chosen.
#[derive(Debug)]
struct Next {
    set: (u32, u8, Option<crate::Resolvers>),
    held: Option<(crate::Resolvers, u8)>,
}

/// Returns how the crate holds the routes in reserve of a tunnel the
/// system hands an app: out of it while the system has a route to their
/// destination through another interface.
fn reserve(
    system: Option<&crate::SystemTunnel>,
    live: &Arc<Live>,
    sys: &Arc<sys::Interface>,
    mtus: Option<&Arc<Mtus>>,
) -> Option<Arc<crate::reserve::Reserve>> {
    system?;
    let to = Arc::clone(sys);
    // The interface's own, whichever has its index by the time a route
    // moves.
    let mtus = mtus.cloned();
    let moves = Arc::clone(live);
    let apply: crate::reserve::Apply = Box::new(move |route, add| {
        tunnel_route(&to, route, add)?;
        follow(&moves, to.state(UNTAGGED).ok().and_then(|s| s.moved));
        if let Some(m) = &mtus {
            m.reserve_moved(route, add);
        }
        refresh_emulators();
        Ok(())
    });
    let of = Arc::clone(live);
    let current: crate::reserve::Current = Box::new(move || of.index());
    Some(crate::reserve::Reserve::new(apply, current))
}

/// Adds `route` to the settings of a tunnel the system hands an app, or
/// with `false` removes it, and has the system take them: for the routes
/// the crate moves by itself, on a thread of its own.
///
/// A tunnel takes this route alone. A description being applied may
/// still be incomplete, with a route whose address has just gone.
fn tunnel_route(sys: &sys::Interface, route: &Route, add: bool) -> std::io::Result<()> {
    #[cfg(any(
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    ))]
    return sys.route_now(route, add);
    #[cfg(not(any(
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    )))]
    {
        let _ = (sys, route, add);
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// The name and index of an interface, which an Android tunnel
/// established anew changes beneath the program.
#[derive(Debug)]
pub(crate) struct Live {
    name: Mutex<String>,
    index: AtomicU32,
}

impl Live {
    pub(crate) fn new(name: String, index: u32) -> Live {
        Live {
            name: Mutex::new(name),
            index: AtomicU32::new(index),
        }
    }

    fn name(&self) -> String {
        self.name
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn index(&self) -> u32 {
        self.index.load(Ordering::Acquire)
    }

    /// Gives the interface `name` and `index`; only [`crate::state::moved`]
    /// calls it, which files everything of the interface under the index.
    pub(crate) fn set(&self, name: String, index: u32) {
        *self
            .name
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = name;
        self.index.store(index, Ordering::Release);
    }
}

/// Follows an interface the system made anew for a change, `moved` its new
/// name and index: everything the crate keeps of it is filed under the new
/// index.
fn follow(live: &Live, moved: Option<(String, u32)>) {
    if let Some((name, index)) = moved {
        crate::state::moved(live, name, index);
    }
}

/// Returns the MAC of an emulated TAP interface whose description sets
/// none: a locally administered unicast one made from the name, the same
/// for the same name.
fn mac_of(name: &str) -> [u8; 6] {
    let h = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    let b = h.to_be_bytes();
    [0x02, b[0], b[1], b[2], b[3], b[4]]
}

/// Removes what an earlier run with `tag` left, once in the life of the
/// process: at the first call that adds or removes anything with the tag,
/// before it does, so that what this process holds under the tag stays,
/// and a second process with the tag, refused its lock, changes nothing of
/// the first's.
///
/// The tag's lock is taken first and kept only once the cleanup succeeds:
/// where it fails, the lock goes with it, and the next call takes it again
/// and cleans anew.
///
/// The call with the tag is in progress while what this returns lives. It
/// fails where the program undid the tag.
pub(crate) fn clean(tag: Option<crate::Tag>) -> Result<crate::undo::Pass> {
    clean_for(tag, crate::setup::tunnel().is_some())
}

/// Takes `tag` as [`clean`] does, where `handed` says whether the call is for
/// a tunnel the system handed the app, whatever the setup holds by now.
fn clean_for(tag: Option<crate::Tag>, handed: bool) -> Result<crate::undo::Pass> {
    #[cfg(target_os = "linux")]
    here()?;
    let pass = crate::undo::Pass::begin(tag)?;
    let Some(tag) = tag else {
        return Ok(pass);
    };
    let mut cleaned = CLEANED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let done = &mut cleaned[usize::from(tag.get())];
    if *done == Hold::Locked {
        return Ok(pass);
    }
    let held = hold(tag.get(), handed)?;
    fault(Step::Clean)
        .and_then(|()| match held {
            Some(_) => sys::cleanup(tag.get()),
            None => Ok(()),
        })
        .map_err(|e| {
            Error::system(
                format!("removing what an earlier run with tag {} left", tag.get()),
                e,
            )
        })?;
    if let Some(file) = held {
        HELD.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(file);
        *done = Hold::Locked;
    } else {
        *done = Hold::Here;
    }
    Ok(pass)
}

/// Returns whether this process took `tag`, as [`clean`] does.
pub(crate) fn took(tag: crate::Tag) -> Hold {
    CLEANED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)[usize::from(tag.get())]
}

/// Fails with [`ErrorKind::Refused`] from a thread in another network
/// namespace than the one this process changes, that of its first change:
/// what the crate keeps, by an interface's index or by a tag, is of that
/// one, and the index is another interface's in another.
#[cfg(target_os = "linux")]
fn here() -> Result<()> {
    sys::netns::here().map_err(|e| Error::system("changing the network", e))
}

/// How this process took a tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hold {
    /// Not at all.
    No,
    /// Without a lock, for an app's own tunnel, which leaves nothing on the
    /// system: another process may hold the tag, and what it left is not this
    /// one's to undo. The first call that changes the system itself takes the
    /// lock.
    Here,
    /// With its lock, once what an earlier run left was removed.
    Locked,
}

/// How this process took each tag.
static CLEANED: Mutex<[Hold; 256]> = Mutex::new([Hold::No; 256]);

/// The lock files of the tags this process holds, open while it lives.
static HELD: Mutex<Vec<std::fs::File>> = Mutex::new(Vec::new());

/// Takes the lock of `tag`, where the system keeps one, and returns its
/// file, which holds the lock while it is open: a second process with the
/// tag would otherwise remove what the first one holds, as left by a
/// killed run. A system that keeps no lock, as an app's own tunnel on a
/// phone, gives `None`, and so does macOS for a tunnel `handed` to an app that
/// may change nothing else.
fn hold(tag: u8, handed: bool) -> Result<Option<std::fs::File>> {
    #[cfg(target_os = "macos")]
    if handed && sys::powerless() {
        return Ok(None);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = handed;
    let what = || format!("holding the tag {tag}");
    let Some(file) = sys::tag_lock(tag).map_err(|e| Error::system(what(), e))? else {
        return Ok(None);
    };
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::new(
            ErrorKind::Refused,
            format!(
                "another running process holds the tag {tag}: one process at a time runs with a tag"
            ),
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(Error::system(what(), e)),
    }
}

/// Fails where a route of `config`, the description of the interface
/// named `name`, has a gateway off the interface's link. A gateway is
/// reached on the link: inside one of its networks, under a route of the
/// description without a gateway, or where the route says it is on the
/// link. Every system is held to that, as Linux holds itself.
fn reachable(config: &Config, name: &str) -> Result<()> {
    if let Some(r) = config.routes.iter().find(|r| {
        r.gateway().is_some_and(|g| {
            !r.is_onlink()
                && !config.addresses.iter().any(|a| a.contains(g))
                && !config
                    .routes
                    .iter()
                    .any(|l| l.gateway().is_none() && l.destination().contains(g))
        })
    }) {
        return Err(Error::new(
            ErrorKind::Refused,
            format!(
                "{name}: the gateway of {r} is in none of the interface's networks; describe a gateway on the link with Route::with_onlink"
            ),
        ));
    }
    Ok(())
}

/// Returns whether a description that asks for a TAP interface made as
/// `mode` fits an interface of `kind`, emulated or not: a TUN interface
/// ignores the mode, and [`TapMode::Auto`] fits either.
fn mode_fits(kind: Kind, emulated: bool, mode: TapMode) -> bool {
    match (kind, mode) {
        (Kind::Tun, _) | (_, TapMode::Auto) => true,
        (_, TapMode::Native) => !emulated,
        (_, TapMode::Emulated) => emulated,
    }
}

/// Fails where the app has an interface of `tunnel`, the one the system hands
/// it, already, or where a route or the resolvers of `config` have a rival:
/// there the tunnel established takes the place of one that went down, which
/// a refusal after would leave with neither.
#[cfg_attr(
    not(any(target_os = "android", target_vendor = "apple")),
    expect(unused_variables, reason = "only an app's system hands it a tunnel")
)]
fn preflight(config: &Config, tunnel: &crate::SystemTunnel) -> Result<()> {
    let name = &config.name;
    // Before the rivals: a second interface is refused as that, not for a
    // route the first one holds.
    #[cfg(any(target_os = "android", target_vendor = "apple"))]
    sys::check_free(tunnel)
        .map_err(|e| Error::making(format!("making the interface {name}"), e))?;
    // No interface has this index: every route of the crate's is another's.
    let none = u32::MAX;
    for r in &config.routes {
        crate::route::rival(none, r, &|| format!("{name}: the route {r}"))?;
    }
    if let Some(r) = &config.resolvers {
        crate::resolver::rival(none, r, &|| format!("{name}: its resolvers"))?;
    }
    Ok(())
}

/// Fails with [`ErrorKind::Unsupported`] where `config` asks for what the
/// system cannot do, before anything changes: a change that failed on it
/// part way would have staged the rest in a tunnel the system hands an app.
///
/// Resolvers and lookups of local names that `held`, the description the
/// interface holds, has already are not asked for again: the system may have
/// lost the capability since, as Linux does when systemd-resolved stops, and
/// that is no reason to refuse a change of anything else.
fn capable(config: &Config, held: Option<&Config>, name: &str) -> Result<()> {
    for route in &config.routes {
        crate::route::tables(route)?;
        if route.is_scoped() {
            crate::needs(
                crate::Capability::ScopeRoutes,
                &format!("{name}: the scoped route {route}"),
            )?;
            if cfg!(target_os = "android") && route.destination().address().is_ipv6() {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    format!(
                        "{name}: the scoped route {route}: one of IPv6 is not supported on android, where a bound socket reaches no IPv6 destination the tunnel has no route to"
                    ),
                ));
            }
        }
    }
    // A new tag gives the system the resolvers again.
    if let Some(r) = &config.resolvers
        && held.is_none_or(|h| h.resolvers != config.resolvers || h.tag != config.tag)
    {
        let what = format!("{name}: its resolvers");
        crate::needs(crate::Capability::SetResolvers, &what)?;
        if !r.domains().is_empty() {
            crate::needs(crate::Capability::SetDomainResolvers, &what)?;
        }
    }
    if config.local_names_off && held.is_none_or(|h| !h.local_names_off) {
        let what = format!("{name}: keeping the lookups of local names off");
        crate::needs(crate::Capability::DisableLocalNames, &what)?;
    }
    if config.forwarding.is_some() && !crate::supported(crate::Capability::SetInterfaceForwarding) {
        return Err(Error::new(
            ErrorKind::Unsupported,
            format!(
                "{name}: forwarding of one interface is not supported on {}",
                std::env::consts::OS
            ),
        ));
    }
    Ok(())
}

/// Fails with [`ErrorKind::Unsupported`] where `config`, the description
/// of a tunnel the system hands an app, names a route in reserve and
/// another route to its destination: the tunnel's settings hold one route
/// to a destination, which leads into the tunnel whatever its preference,
/// so the crate could not take the route in reserve out of the tunnel while
/// the other stays, nor tell which of the two the tunnel holds.
fn one_reserve_route(config: &Config, name: &str) -> Result<()> {
    // The settings hold no scoped route: see `Interface::scoped_apart`.
    let routes = || config.routes.iter().filter(|r| !r.is_scoped());
    let reserve = Some(crate::Preference::Reserve);
    for r in routes().filter(|r| r.preference() == reserve) {
        if routes().any(|o| o != r && o.destination() == r.destination())
            || config
                .addresses
                .iter()
                .any(|a| a.network() == r.destination() && !config.routes_network_of(*a))
        {
            return Err(Error::new(
                ErrorKind::Unsupported,
                format!(
                    "{name}: the route {r}: a route in reserve beside another route to {} in a tunnel the system hands an app is not supported",
                    r.destination()
                ),
            ));
        }
    }
    Ok(())
}

/// Returns whether a TAP interface of `mode` is emulated over a TUN one, where
/// `native` says whether the system can make one of its own.
fn emulates(mode: TapMode, native: bool) -> bool {
    match mode {
        TapMode::Auto => !native,
        TapMode::Native => false,
        TapMode::Emulated => true,
    }
}

/// Fails with [`ErrorKind::Unsupported`] where `route`, through an emulated
/// TAP interface, names a table or is scoped: the emulator finds a
/// packet's next hop among the interface's routes by its destination
/// alone, as a packet out of the TUN device carries nothing of the table
/// or the socket its route was chosen for, so such a route, with a gateway
/// or without, could give a packet the next hop of a route it did not
/// take.
fn one_table(route: &Route, what: &dyn Fn() -> String) -> Result<()> {
    if route.table().is_some() || route.is_scoped() {
        return Err(Error::new(
            ErrorKind::Unsupported,
            format!(
                "{}: a route in a table of its own or scoped, through an emulated TAP interface, is not supported: its emulator finds next hops in one table",
                what()
            ),
        ));
    }
    Ok(())
}

/// Fails as [`one_table`] does where interface `index` is an emulated TAP
/// interface: for the routes the program adds through it beside its
/// description.
pub(crate) fn emulated_route(index: u32, route: &Route, what: &dyn Fn() -> String) -> Result<()> {
    if crate::state::emulators().iter().any(|(i, _)| *i == index) {
        one_table(route, what)?;
    }
    Ok(())
}

/// Returns the protocol number a description's routes carry.
pub(crate) fn tag_of(config: &Config) -> u8 {
    config.tag.map_or(UNTAGGED, crate::Tag::get)
}

/// The interface's routes and everything else the crate keeps of it go
/// with it, and its resolvers from the program's order, the next set for
/// the same names coming in their place.
impl Drop for Interface {
    fn drop(&mut self) {
        // Closed already, its index may be another interface's.
        if !self.closed.load(Ordering::Acquire) {
            let _ = self.retire();
        }
    }
}

/// How long a closed interface has to go from the system.
const AWAY: std::time::Duration = std::time::Duration::from_secs(3);

impl Interface {
    /// Closes the interface and `device`, its device, and waits until the
    /// system has it no longer. After a failure a later call goes on with
    /// what is left.
    fn close(&self, device: &Device) -> Result<()> {
        // A change in progress ends first, and a later one finds the
        // interface closed.
        let _applying = self
            .applying
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let taken = self.take_back();
        device
            .close()
            .map_err(|e| Error::system(format!("{}: closing the interface", self.name()), e))?;
        // A packet tunnel's interface is its provider's, and stays.
        if self.system.is_none() || cfg!(target_os = "android") {
            self.away()?;
        }
        if let Err(e) = taken {
            if self.system.is_some() {
                return Err(e);
            }
            // The system took much of it with the interface: what is still
            // refused is what stays.
            self.take_back()?;
        }
        self.closed.store(true, Ordering::Release);
        Ok(())
    }

    /// Waits until the system has the interface no longer.
    fn away(&self) -> Result<()> {
        let name = self.name();
        let end = std::time::Instant::now() + AWAY;
        loop {
            // Linux numbers the interfaces of each network namespace anew,
            // and the calling thread may be in another than the interface.
            #[cfg(target_os = "linux")]
            let there = self
                .sys
                .is_there()
                .map_err(|e| Error::system(format!("{name}: closing the interface"), e))?;
            #[cfg(not(target_os = "linux"))]
            let there = crate::system::interfaces()?
                .iter()
                .any(|i| i.index == self.index());
            if !there {
                return Ok(());
            }
            if std::time::Instant::now() >= end {
                return Err(Error::new(
                    ErrorKind::TimedOut,
                    format!("{name}: the system still has the closed interface"),
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Fails with [`ErrorKind::Stopped`] where the program closed the
    /// interface.
    fn open(&self) -> Result<()> {
        if self.retired.load(Ordering::Acquire) {
            return Err(crate::device::stopped());
        }
        Ok(())
    }

    /// Takes back everything the interface changed on the system, as far as
    /// the system lets it: what it refuses is left for the next call.
    fn take_back(&self) -> Result<()> {
        let retired = self.retire();
        let let_go = self.sys.let_go();
        retired.and(let_go).map_err(|e| {
            Error::system(
                format!("{}: taking back what the interface changed", self.name()),
                e,
            )
        })
    }

    /// Takes back the interface's routes and resolvers, and everything else
    /// the crate keeps of it, once: another interface may get its index
    /// later. A later call tries again what the system refused, and changes
    /// nothing else.
    fn retire(&self) -> std::io::Result<()> {
        let again = self.retired.swap(true, Ordering::AcqRel);
        let mut left = self
            .left
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The threads that move a tunnel's routes hold its settings past
        // the interface: they change nothing once it goes, before its
        // device closes, and a packet tunnel's provider is told to clear
        // the settings the interface gave it.
        #[cfg(any(
            target_os = "android",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "macos"
        ))]
        let cleared = self.sys.close();
        #[cfg(not(any(
            target_os = "android",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "macos"
        )))]
        let cleared = Ok(());
        if again {
            return cleared.and(self.retry(&mut left));
        }
        let config = self.config();
        // No route is taken from an advertisement from here on, and a change
        // of one in progress ends first: before the resolvers' lock below,
        // which that change may take through `route::present`. The routes
        // taken go with the rest.
        self.advertised.retire();
        // Each route through the interface goes the way a removed one does,
        // so that what it changed of the system's routes is put back: a
        // route it displaced on macOS, the metrics it raised on Windows, its
        // rules on Linux. The system takes the routes with the interface,
        // but would leave those. Those of a tunnel's description go with its
        // settings, but one the program added beside them, as macOS allows
        // with the system's rights, is the system's own.
        if self.system.is_none() || cfg!(target_os = "macos") {
            let index = self.index();
            // Each with the tag it was added with, which its removal names.
            for (r, tag) in crate::prefer::of_interface(index) {
                let described = config.routes.contains(&r);
                if self.system.is_some() && described {
                    continue;
                }
                crate::prefer::forget(index, &r);
                left.routes.push((r, tag, described));
            }
        }
        // The interface's set of resolvers, the description's or one given
        // with `resolver::set`, goes, and the next for its names comes.
        let index = self.index();
        let serial = crate::resolver::serial();
        if let Some((_, tag)) = crate::order::of(index) {
            let given = crate::order::set(index, None, tag);
            // One the system refuses here, `sys::Interface::let_go` takes.
            if self.system.is_none() {
                let _ = sys::set_resolvers_of(index, None, tag);
            }
            left.others = given
                .others
                .into_iter()
                .map(|set| Next {
                    held: crate::order::of(set.0),
                    set,
                })
                .collect();
        }
        drop(serial);
        crate::state::gone(index);
        cleared.and(self.retry(&mut left))
    }

    /// Tries to take back what is `left`, keeps there what the system
    /// refuses, and returns the first refusal.
    fn retry(&self, left: &mut Left) -> std::io::Result<()> {
        let index = self.index();
        let mut failed = Ok(());
        left.routes.retain(|(r, tag, described)| {
            // An interface made since may have the index, and the route.
            if crate::prefer::entry(index, r).is_some() {
                return false;
            }
            let given = if sys::KEEPS_ROUTE_MTUS {
                *r
            } else {
                r.without_mtu()
            };
            // On Linux the interface's own socket reaches them all, from a
            // thread in any network namespace.
            let removed = if cfg!(target_os = "linux") || *described {
                self.sys.remove_route(&given, *tag)
            } else {
                sys::remove_route(index, &given, *tag)
            };
            let kept = removed.is_err();
            if failed.is_ok() {
                failed = removed;
            }
            kept
        });
        let _serial = crate::resolver::serial();
        left.others.retain(|next| {
            // The program gave that interface another set since, or closed it.
            if crate::order::of(next.set.0) != next.held {
                return false;
            }
            let given =
                crate::resolver::kept_back(crate::resolver::give(std::slice::from_ref(&next.set)));
            let kept = given.is_err();
            if failed.is_ok() {
                failed = given;
            }
            kept
        });
        failed
    }
}

/// Returns how the crate takes the routes alone of the advertisements the
/// program writes, the same on every system: macOS and Windows take a
/// router's routes and addresses together or nothing, a tunnel the system
/// hands an app nothing, and Linux's kernel routes alone only where it was
/// built for them. The routes go through the system's routes, or a
/// tunnel's settings.
fn advertised(
    tunnel: bool,
    live: &Arc<Live>,
    sys: &Arc<sys::Interface>,
    reserve: Option<&Arc<crate::reserve::Reserve>>,
) -> Arc<crate::advert::Advertised> {
    let index = live.index();
    // A tunnel's routes go into its settings, which an Android tunnel takes
    // by being established anew, as for any change of its description.
    let apply: crate::advert::Apply = if tunnel {
        let sys = Arc::clone(sys);
        let live = Arc::clone(live);
        let reserve = reserve.cloned();
        Box::new(move |route, add, _tag| {
            // One in reserve goes in and out with the system's routes.
            if let Some(reserve) = &reserve
                && route.preference() == Some(crate::Preference::Reserve)
            {
                return reserve.advertised(route, add).map_err(|e| {
                    Error::system(format!("holding the advertised route {route}"), e)
                });
            }
            tunnel_route(&sys, route, add)
                .map_err(|e| Error::system(format!("taking the advertised route {route}"), e))?;
            follow(&live, sys.state(UNTAGGED).ok().and_then(|s| s.moved));
            // An emulated TAP interface's next hops follow the route, as
            // they follow one `route::add` adds on a desktop.
            refresh_emulators();
            Ok(())
        })
    } else {
        Box::new(move |route, add, tag| {
            if add {
                crate::route::learn(index, route, tag)
            } else {
                crate::route::withdraw(index, route, tag)
            }
        })
    };
    // A tunnel holds no route but the crate's; elsewhere the system may
    // hold the route already, as an administrator's.
    let held: crate::advert::Held = if tunnel {
        Box::new(|_| false)
    } else {
        let live = Arc::clone(live);
        Box::new(move |route| {
            crate::route::list().is_ok_and(|t| {
                t.iter().any(|r| {
                    r.index == live.index()
                        && r.route.destination() == route.destination()
                        && r.route.gateway() == route.gateway()
                })
            })
        })
    };
    crate::advert::Advertised::new(Arc::clone(live), apply, held)
}

impl Interface {
    /// Returns the description the interface holds.
    pub(crate) fn config(&self) -> Config {
        self.config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns the interface's name now.
    pub(crate) fn name(&self) -> String {
        self.live.name()
    }

    /// Returns the interface's index now.
    pub(crate) fn index(&self) -> u32 {
        self.live.index()
    }

    /// Makes an interface of `kind` as `config` describes, and returns it
    /// and its device. Where a step fails, what was made is removed again.
    pub(crate) fn create(config: &Config, kind: Kind) -> Result<Owned> {
        // The tunnel the system handed the app, where setup gave one, is
        // the interface; the program's description never names it.
        let system = crate::setup::tunnel();
        // Every check of the arguments, and of whether the system supports
        // what they ask, comes before the tag is taken and anything
        // changes.
        config.check()?;
        let config = &config.with_networks()?;
        reachable(config, &config.name)?;
        capable(config, None, &config.name)?;
        if system.is_some() {
            #[cfg(any(
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "visionos"
            ))]
            sys::check_tunnel(config)
                .map_err(|e| Error::system(format!("{}: its routes", config.name), e))?;
            one_reserve_route(config, &config.name)?;
        }
        // A tunnel the system handed the app carries IP alone.
        let native = sys::supported(crate::Capability::CreateNativeTap) && system.is_none();
        let emulate = kind == Kind::Tap && emulates(config.tap_mode, native);
        if emulate {
            for r in &config.routes {
                one_table(r, &|| format!("{}: the route {r}", config.name))?;
            }
        }
        if kind == Kind::Tap && config.tap_mode == TapMode::Native && !native {
            return Err(Error::new(
                ErrorKind::Unsupported,
                format!(
                    "a native TAP interface is not supported on {}",
                    std::env::consts::OS
                ),
            ));
        }
        if let Some(tunnel) = &system {
            preflight(config, tunnel)?;
        }
        let _pass = clean_for(config.tag, system.is_some())?;
        let (made_kind, what) = match (kind, emulate) {
            (Kind::Tun, _) => (Kind::Tun, "TUN"),
            (Kind::Tap, false) => (Kind::Tap, "TAP"),
            (Kind::Tap, true) => (Kind::Tun, "TUN interface for an emulated TAP"),
        };
        let (device, name, index) =
            sys::create(config, made_kind, system.as_ref()).map_err(|e| {
                Error::making(format!("making the {what} interface {}", config.name), e)
            })?;
        let sys = Arc::new(
            sys::Interface::open(&name, index, made_kind, system.as_ref())
                .map_err(|e| Error::system(format!("opening the interface {name}"), e))?,
        );
        let emulator = emulate.then(|| {
            Arc::new(Mutex::new(Emulator::new(
                config.mac.unwrap_or_else(|| mac_of(&name)),
                &[],
                &[],
            )))
        });
        let device = match &emulator {
            Some(e) => Device::emulated(device, Arc::clone(e))?,
            None => Device::new(device, kind),
        };
        // Where the system keeps no route MTUs, as on Windows and in a
        // tunnel the system hands an app, the crate holds to them.
        let mtus = (!crate::supported(crate::Capability::ChangeRouteMtus) || system.is_some())
            .then(|| {
                // A tunnel the system hands an app holds its routes in reserve
                // out of it while the system has its own.
                Arc::new(if system.is_some() {
                    Mtus::holding_reserve()
                } else {
                    Mtus::default()
                })
            });
        let device = match &mtus {
            Some(m) => device.with_mtus(Arc::clone(m))?,
            None => device,
        };
        let live = Arc::new(Live::new(name, index));
        let reserve = reserve(system.as_ref(), &live, &sys, mtus.as_ref());
        let advertised = advertised(system.is_some(), &live, &sys, reserve.as_ref());
        let device = device.with_advertised(Arc::clone(&advertised));
        // What the crate kept under the index for an interface that went
        // is not this one's: its set of resolvers goes as a gone
        // interface's does, the next set for its names in its place, and
        // the rest is forgotten.
        crate::resolver::retire(index);
        crate::state::gone(index);
        crate::state::made(&live, mtus.as_ref(), reserve.as_ref(), emulator.as_ref());
        let made = Interface {
            sys,
            live,
            kind,
            config: Mutex::new(Config::new(&config.name)),
            applying: Mutex::new(()),
            system,
            emulator,
            mtus,
            advertised,
            reserve,
            retired: AtomicBool::new(false),
            left: Mutex::new(Left::default()),
            closed: AtomicBool::new(false),
            undoing: AtomicBool::new(false),
        };
        // Dropping the device on failure takes the interface, and the
        // routes through it, with it.
        made.apply_whole(config)?;
        Ok(Owned::new(made, device))
    }

    /// Gives the interface its description again, and what the program gave
    /// it beside, after Windows restarted its TAP adapter, which cleared its
    /// addresses, routes and settings.
    #[cfg(windows)]
    fn give_again(&self) -> Result<()> {
        let _applying = self
            .applying
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // One the program closed meanwhile is given nothing.
        if self.retired.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut held = self.config();
        let own = tag_of(&held);
        // Not a route the program removed, or took under another tag, since.
        held.routes
            .retain_mut(|r| match crate::prefer::entry(self.index(), r) {
                Some((now, tag)) if tag == own => {
                    *r = now;
                    true
                }
                _ => false,
            });
        let anew = self
            .sys
            .started_anew()
            .map_err(|e| Error::system(format!("{}: after its restart", self.name()), e))?;
        if !anew {
            return Ok(());
        }
        // A MAC set outside the crate stays until the next `apply`: giving
        // the described one would restart the adapter once more.
        held.mac = held.mac.filter(|m| self.mac().is_ok_and(|now| now == *m));
        let routes = crate::prefer::of_interface(self.index());
        let (given, _) = self.change_from(&held, &held, None, &mut Vec::new(), true);
        let given = given.and_then(|()| self.check(&held));
        if given.is_err() {
            // The next try gives what the record names: a route this one
            // did not reach is the program's still.
            for (route, tag) in routes {
                if crate::prefer::entry(self.index(), &route).is_none() {
                    crate::prefer::record(self.index(), &route, tag);
                }
            }
        }
        given
    }

    /// Changes the interface from the description it holds to `config`,
    /// doing only what differs, then checks that the system holds what
    /// `config` asks. What the system no longer holds of the old one, since
    /// another program took it away, counts as a difference, and is given
    /// again. Where a step fails, the steps already taken are undone, so
    /// the interface is left as it was.
    pub(crate) fn apply(&self, config: &Config) -> Result<()> {
        self.open()?;
        config.check()?;
        self.apply_whole(&config.with_networks()?)
    }

    /// Changes the interface as [`Interface::apply`] does, to a description
    /// that has the routes to its addresses' networks among its own.
    fn apply_whole(&self, config: &Config) -> Result<()> {
        let _applying = self
            .applying
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.open()?;
        #[cfg(target_os = "linux")]
        {
            here()?;
            self.sys
                .check_there()
                .map_err(|e| Error::system(format!("{}: finding it", self.name()), e))?;
        }
        let current = self.config();
        self.check_change(&current, config)?;
        // The change is a call with the tag it has, too: an undoing of that tag
        // would otherwise miss an interface that a failed change gives it back.
        let _held = crate::undo::Pass::begin(current.tag)?;
        // What an earlier run left under a tag this interface takes goes
        // first, as when an interface is made with it.
        let _pass = if config.tag == current.tag {
            None
        } else {
            Some(clean_for(config.tag, self.system.is_some())?)
        };
        // A route already removed or taken under another tag is no
        // longer the description's to remove or to put back on failure.
        // Leave unchanged routes in place for the check against the system.
        let mut old = current.clone();
        old.routes.retain_mut(|r| {
            if current.tag == config.tag && config.routes.contains(r) {
                return true;
            }
            if let Some((held, tag)) = crate::prefer::entry(self.index(), r)
                && tag == tag_of(&current)
            {
                // A separate addition may have changed the MTU.
                *r = held;
                return true;
            }
            false
        });
        let lost = self.lost(&mut old, config);
        let mut undo = self.held_now(&old, config);
        // What was gone before the change is not the change's to undo.
        undo.routes.retain(|r| !lost.contains(r));
        // Of those gone, the program may have removed some itself.
        let claimed: Vec<Route> = lost
            .into_iter()
            .filter(|r| crate::prefer::entry(self.index(), r).is_some())
            .collect();
        // A tunnel the system hands an app takes its settings in one piece:
        // an undoing puts back its MTU, addresses and resolvers from before
        // the change whole, whatever the change gave them, and its routes
        // step by step, beside those the crate moved by itself meanwhile.
        let before = self.pending();
        // The routes taken from advertisements that the change removes,
        // which an undoing takes again.
        let mut withdrawn = Vec::new();
        let (changed, reached) = self.change(&old, config, None, &mut withdrawn);
        if let Err(e) = changed {
            let e = self.undo(reached, &undo, e, &withdrawn, before);
            self.still_claimed(&claimed, &current);
            return Err(e);
        }
        *self
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = config.clone();
        // An undoing of the tag it had may have ended the device already. Looked
        // at only once the new tag stands: one that begins later leaves it.
        let settled = self.check(config).and_then(|()| {
            if config.tag != current.tag && crate::undo::ended(current.tag) {
                return Err(Error::new(
                    ErrorKind::Stopped,
                    format!("{}: its tag is being undone", self.name()),
                ));
            }
            Ok(())
        });
        if let Err(e) = settled {
            let e = self.undo(reached, &undo, e, &withdrawn, before);
            self.still_claimed(&claimed, &current);
            *self
                .config
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = current;
            return Err(e);
        }
        Ok(())
    }

    /// Takes out of `old`, the description the interface held, each part
    /// that `new` keeps and the system holds no longer, so that the change
    /// to `new` gives it again: its MTU, MAC, forwarding, addresses and
    /// resolvers.
    /// Returns the routes gone in the same way, which the change finds
    /// itself once the addresses are there.
    ///
    /// Nothing of a tunnel the system hands an app is looked at, whose
    /// settings go to the system whole.
    fn lost(&self, old: &mut Config, new: &Config) -> Vec<Route> {
        if self.system.is_some() {
            return Vec::new();
        }
        let Ok(state) = self.sys.state(tag_of(old)) else {
            return Vec::new();
        };
        let gone = self.routes_gone(old, new, &state);
        old.addresses
            .retain(|a| state.addresses.contains(a) || !new.addresses.contains(a));
        old.mtu = old.mtu.filter(|m| *m == state.mtu && !state.mtus_differ);
        if self.kind == Kind::Tap && self.emulator.is_none() {
            old.mac = old.mac.filter(|m| state.mac.is_none_or(|s| s == *m));
        }
        // Where the system does not say, they are turned off again. A
        // description without this has them put back, each that is off.
        // While nothing runs that looks them up, there is nothing to repair:
        // systemd-resolved keeps the setting for when it starts.
        if old.local_names_off
            && new.local_names_off
            && crate::supported(crate::Capability::DisableLocalNames)
            && !self.sys.local_names_off().is_ok_and(|off| off)
        {
            old.local_names_off = false;
        }
        if let Some(f) = old.forwarding
            && self
                .sys
                .forwarding()
                .is_ok_and(|now| now != (f.ipv4, f.ipv6))
        {
            old.forwarding = None;
        }
        // Resolvers that wait behind another set of the program's are not the
        // system's, and those the program set or removed apart are not the
        // description's.
        let tag = tag_of(old);
        if let Some(r) = &old.resolvers
            && new.resolvers.as_ref() == Some(r)
            && old.tag == new.tag
            && crate::order::is_given(self.index(), r, tag)
            && self.sys.resolvers_gone(tag).is_ok_and(|gone| gone)
        {
            old.resolvers = None;
        }
        gone
    }

    /// Returns the routes of `old` that `new` keeps with their tag and that
    /// `state` shows the system no longer holds.
    fn routes_gone(&self, old: &Config, new: &Config, state: &State) -> Vec<Route> {
        if self.system.is_some() || old.tag != new.tag {
            return Vec::new();
        }
        let held = self.rows(old, state);
        old.routes
            .iter()
            .filter(|r| new.routes.contains(r) && self.lacks(r, &held, state.mtu))
            .copied()
            .collect()
    }

    /// Keeps `lost`, routes of the description `held` that a failed change
    /// did not bring back, as the program's still.
    fn still_claimed(&self, lost: &[Route], held: &Config) {
        for r in lost {
            crate::prefer::record(self.index(), r, tag_of(held));
        }
    }

    /// A description changes addresses without a separate tag. A native
    /// TAP restart on Windows can also clear addresses outside it.
    #[cfg(any(windows, target_os = "macos"))]
    fn check_addresses(&self, current: &Config, config: &Config) -> Result<()> {
        // Those the interface has already are passed over there; one that
        // both descriptions name and the system lost is given again.
        let asked = config.addresses.iter().copied();
        crate::system::check_owner(self.index(), asked, UNTAGGED, self.system.is_none())?;
        if self.system.is_none() {
            let restart = cfg!(windows)
                && self.kind == Kind::Tap
                && self.emulator.is_none()
                && config.mac.is_some()
                && (current.mac != config.mac || self.mac().ok() != config.mac);
            // The restart takes even addresses the description keeps
            // and adds them again, including ones no longer present. So
            // does a change of how an address has its network's route.
            let unrouted = self.unrouted(current);
            let taken = current
                .addresses
                .iter()
                .filter(|a| {
                    restart
                        || !config.addresses.contains(a)
                        || current.routes_network_of(**a) != config.routes_network_of(**a)
                        || unrouted.contains(a)
                })
                .copied();
            crate::system::check_removal(self.index(), taken, restart)?;
        }
        Ok(())
    }

    /// Checks the new description against the running interface before
    /// taking a tag or changing anything on the system.
    fn check_change(&self, current: &Config, config: &Config) -> Result<()> {
        config.check()?;
        if config.name != current.name {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "{}: a running interface keeps its name; make another for {}",
                    self.name(),
                    config.name
                ),
            ));
        }
        if !mode_fits(self.kind, self.emulator.is_some(), config.tap_mode) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "{}: a running TAP interface keeps how it was made; make another for a TAP interface of the other mode",
                    self.name()
                ),
            ));
        }
        reachable(config, &self.name())?;
        capable(config, Some(current), &self.name())?;
        #[cfg(target_os = "linux")]
        if current.local_names_off && !config.local_names_off {
            self.sys.check_local_names_back().map_err(|e| {
                Error::system(
                    format!("{}: putting the lookups of local names back", self.name()),
                    e,
                )
            })?;
        }
        // Linux drops the interface's IPv6 addresses and routes at
        // once below 1280, even those outside the description.
        #[cfg(target_os = "linux")]
        if config.mtu.is_some_and(|m| m < 1280) {
            self.sys.check_ipv4_only().map_err(|e| {
                Error::system(format!("{}: lowering the MTU below 1280", self.name()), e)
            })?;
        }
        // A route in reserve the tunnel could not take is refused now, not
        // once the system's route to its destination goes.
        #[cfg(any(
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos"
        ))]
        if self.system.is_some() {
            sys::check_tunnel(config)
                .map_err(|e| Error::system(format!("{}: its routes", self.name()), e))?;
        }
        if self.system.is_some() {
            one_reserve_route(config, &self.name())?;
        }
        if self.emulator.is_some() {
            for r in &config.routes {
                one_table(r, &|| format!("{}: the route {r}", self.name()))?;
            }
        }
        #[cfg(any(windows, target_os = "macos"))]
        self.check_addresses(current, config)?;
        for r in &config.routes {
            // Changing the MTU leaves the route's identity alone. Only
            // a route still held under the description's tag is its own
            // to remove before adding the new one.
            if let Some((before, tag)) = crate::prefer::entry(self.index(), r)
                && !(tag == tag_of(current)
                    && current
                        .routes
                        .iter()
                        .any(|o| crate::prefer::exactly(o, o.preference(), r)))
                && !crate::advert::owns(self.index(), r)
                && (tag != tag_of(config) || (cfg!(target_os = "linux") && before != *r))
            {
                return Err(Error::new(
                    ErrorKind::Refused,
                    format!(
                        "{}: the program added {before} beside the description with tag {tag}; remove it before taking {r}",
                        self.name()
                    ),
                ));
            }
            // A route of the old description that the new one drops makes
            // way for this one.
            let replaced = current.routes.iter().any(|o| {
                !config.routes.contains(o)
                    && o.destination() == r.destination()
                    && o.is_scoped() == r.is_scoped()
                    && o.table() == r.table()
                    && o.preference() == r.preference()
            });
            // So does a route taken from an advertisement, which goes where
            // a route of the program's own comes to its destination.
            let advertised = crate::advert::takes(self.index(), r.destination());
            if (replaced || advertised)
                && crate::prefer::rival(self.index(), r) == Some(self.index())
            {
                continue;
            }
            crate::route::rival(self.index(), r, &|| {
                format!("{}: the route {r}", self.name())
            })?;
        }
        if let Some(r) = &config.resolvers {
            crate::resolver::rival(self.index(), r, &|| {
                format!("{}: its resolvers", self.name())
            })?;
        }
        Ok(())
    }

    /// Takes the interface back from what a change that failed with
    /// `failed` reached, `reached`, to `undo`, and the routes of
    /// `withdrawn`, taken from advertisements, which the change removed;
    /// returns the error to give: `failed`, saying so where the interface
    /// could not be put back. Only the steps the change took are undone, so
    /// that what the program set beside the description, such as a route
    /// or resolvers, stays where the change never reached it. Every step of
    /// the undoing is taken, whichever fails, and each succeeds where there
    /// is nothing to undo.
    ///
    /// In a tunnel the system hands an app, `before` holds its settings
    /// from before the change: their MTU, addresses and resolvers take the
    /// place of whatever the change gave them, an unset MTU included, and
    /// the routes are put back step by step, so that a route in reserve or
    /// one from an advertisement that the crate moved by itself meanwhile
    /// stays as its record says. The settings are committed once, so the
    /// system never takes a mix of the old and the new.
    fn undo(
        &self,
        reached: Reached,
        undo: &Config,
        failed: Error,
        withdrawn: &[Withdrawn],
        before: Pending,
    ) -> Error {
        let back = Restore {
            resolvers: reached.resolvers_before,
            own_taken_back: reached.resolvers_taken_back,
            settings: before,
        };
        let (undone, _) = self.change(&reached.config, undo, Some(back), &mut Vec::new());
        // A route the program held beside the description, which the
        // change took as the description's, keeps the tag it had, and the
        // MTU the crate held it to beside the description.
        for (r, tag, added) in &reached.claims_before {
            crate::prefer::record(self.index(), r, *tag);
            if let Some(added) = added {
                crate::clamp::readopt(self.index(), added);
            }
        }
        let restored = self.advertised.restore(withdrawn);
        self.follow_moves(undo);
        // Last, since the steps above need the interface up.
        let down = if reached.was_down {
            self.sys
                .set_up(false)
                .map_err(|e| Error::system(format!("{}: bringing it down again", self.name()), e))
        } else {
            Ok(())
        };
        #[cfg(target_os = "linux")]
        let down = down.and(reached.lookups_before.map_or(Ok(()), |held| {
            self.sys.put_local_names(&held).map_err(|e| {
                Error::system(
                    format!("{}: putting the lookups of local names back", self.name()),
                    e,
                )
            })
        }));
        #[cfg(windows)]
        let down = down.and(reached.mtus_before.map_or(Ok(()), |(v4, v6)| {
            self.sys
                .set_mtus(v4, v6)
                .map_err(|e| Error::system(format!("{}: putting its MTUs back", self.name()), e))
        }));
        match undone.and(restored).and(down) {
            Ok(()) => failed,
            Err(e) => failed.and_not_undone(&e),
        }
    }

    /// Gives the interface back the program's set of resolvers it held
    /// before a change, `resolvers`, tagged `tag`, or none: a step of an
    /// undoing. Where the system's side took back the interface's own part
    /// of the change itself, `own_taken_back`, the system is given nothing
    /// more for the interface, and a part it takes back again holds what
    /// another program set since, which stays: neither is a failure.
    fn restore_resolvers(
        &self,
        resolvers: Option<&crate::Resolvers>,
        tag: u8,
        own_taken_back: bool,
    ) -> Result<()> {
        let name = self.name();
        let context = |e: std::io::Error, what: &str| Error::system(format!("{name}: {what}"), e);
        let _serial = crate::resolver::serial();
        let given = crate::order::set(self.index(), resolvers, tag);
        let own = if own_taken_back {
            Ok(())
        } else {
            crate::resolver::kept_back(self.sys.set_resolvers(given.own.as_ref(), tag))
                .map_err(|e| context(e, "putting the resolvers back"))
        };
        let others = crate::resolver::kept_back(crate::resolver::give(&given.others))
            .map_err(|e| context(e, "giving the next resolvers in their place"));
        own.and(others)
    }

    /// Returns the settings a change in progress has given the tunnel the
    /// system handed the app, where the interface is one.
    #[cfg(any(
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    ))]
    fn pending(&self) -> Pending {
        self.sys.pending()
    }

    #[cfg(not(any(
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    )))]
    #[expect(clippy::unused_self, reason = "only the systems that hand a tunnel")]
    fn pending(&self) -> Pending {
        None
    }

    /// Puts the MTU, addresses and resolvers of `settings` back as what a
    /// change in progress has given the tunnel the system handed the app,
    /// beside the routes it holds now.
    #[cfg(any(
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    ))]
    fn put_back(&self, settings: sys::handed::Settings) {
        self.sys.put_back(settings);
    }

    #[cfg(not(any(
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    )))]
    #[expect(clippy::unused_self, reason = "only the systems that hand a tunnel")]
    fn put_back(&self, (): ()) {}

    /// Follows the interface where the system made it anew, as Android
    /// does for a tunnel established anew, `config` the description it
    /// holds: a change and its undoing may each move it, and the
    /// interface, its device and everything the crate keeps of it are
    /// then filed under the index it has now.
    fn follow_moves(&self, config: &Config) {
        follow(
            &self.live,
            self.sys.state(tag_of(config)).ok().and_then(|s| s.moved),
        );
    }

    /// Returns `old` with what the system holds now of what it leaves
    /// unset, the MTU, a native TAP interface's MAC and forwarding, so that
    /// undoing a change puts back what the change set beyond it; and with
    /// the interface's resolvers as the crate gave them last, which
    /// `resolver::set` may have set since the description.
    fn held_now(&self, old: &Config, new: &Config) -> Config {
        let mut undo = old.clone();
        undo.resolvers = crate::order::of(self.index()).map(|(r, _)| r);
        if let Ok(state) = self.sys.state(tag_of(old)) {
            // A route or address already gone before this change removes
            // it is not one to put back. Leave unchanged rows for the
            // final check, without trying to remove them on failure.
            if self.system.is_none() {
                let held = self.rows(old, &state);
                undo.routes.retain(|r| {
                    (old.tag == new.tag && new.routes.contains(r))
                        || if cfg!(target_os = "linux") {
                            state
                                .routes
                                .iter()
                                .any(|h| crate::prefer::exactly(h, h.preference(), r))
                        } else {
                            !self.lacks(r, &held, state.mtu)
                        }
                });
                undo.addresses
                    .retain(|a| new.addresses.contains(a) || state.addresses.contains(a));
            }
            undo.mtu = undo.mtu.or(Some(state.mtu).filter(|m| *m > 0));
            if self.kind == Kind::Tap && self.emulator.is_none() {
                undo.mac = undo.mac.or(state.mac);
            }
        }
        // An emulated TAP interface's MAC is the emulator's.
        if let Some(e) = &self.emulator
            && let Ok(e) = e.lock()
        {
            undo.mac = undo.mac.or(Some(e.mac()));
        }
        // Where the system forwards for itself alone, an interface has no
        // setting of its own to put back.
        if undo.forwarding.is_none()
            && crate::supported(crate::Capability::SetInterfaceForwarding)
            && let Ok((ipv4, ipv6)) = self.sys.forwarding()
        {
            undo.forwarding = Some(crate::Forwarding { ipv4, ipv6 });
        }
        undo
    }

    /// Returns whether the system forwards packets of either version
    /// between the interface and others.
    pub(crate) fn forwarding(&self) -> Result<crate::Forwarding> {
        self.open()?;
        let (ipv4, ipv6) = self.sys.forwarding().map_err(|e| {
            Error::system(
                format!("{}: reading whether the system forwards", self.name()),
                e,
            )
        })?;
        Ok(crate::Forwarding { ipv4, ipv6 })
    }

    /// Returns whether the system takes IPv4 redirects on the interface
    /// whatever its own setting says.
    pub(crate) fn accepts_redirects(&self) -> Result<bool> {
        self.open()?;
        self.sys.accepts_redirects().map_err(|e| {
            Error::system(
                format!("{}: reading whether redirects are taken", self.name()),
                e,
            )
        })
    }

    /// Returns whether a TAP interface has the system answer ARP for the
    /// interface's own addresses alone, as [`crate::Tap`] says.
    pub(crate) fn answers_only_for_itself(&self) -> Result<bool> {
        self.open()?;
        // The emulator knows no other address.
        #[cfg(target_os = "linux")]
        if !self.emulated() {
            return self.sys.answers_only_for_itself().map_err(|e| {
                Error::system(
                    format!("{}: reading whom ARP is answered for", self.name()),
                    e,
                )
            });
        }
        Ok(true)
    }

    /// Keeps a socket out of the interface: through the system, for a
    /// tunnel it handed the app; otherwise by binding the socket to the
    /// interface of the system's first default route of the socket's
    /// version that leaves by another interface, as the system would route
    /// it without this one.
    pub(crate) fn protect(&self, socket: i64) -> Result<()> {
        self.open()?;
        let what = || format!("{}: keeping a socket out", self.name());
        if self.system.is_some() {
            return self
                .sys
                .protect(socket)
                .map_err(|e| Error::system(what(), e));
        }
        #[cfg(target_os = "linux")]
        here()?;
        let ipv6 = sys::bind::is_ipv6(socket).map_err(|e| Error::system(what(), e))?;
        let uplinks = sys::uplinks().map_err(|e| Error::system(what(), e))?;
        let uplink = uplinks
            .iter()
            .find(|r| r.ipv6 == ipv6 && r.index != self.index())
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::Refused,
                    format!(
                        "{}: no default route of the socket's version leaves by another interface",
                        what()
                    ),
                )
            })?;
        sys::bind::bind(socket, uplink.index).map_err(|e| Error::system(what(), e))
    }

    /// Returns whether the interface is a TAP interface the crate emulates.
    pub(crate) fn emulated(&self) -> bool {
        self.emulator.is_some()
    }

    /// Returns the MAC of a TAP interface: the emulator's for an emulated
    /// one, and what the system holds for a native one.
    pub(crate) fn mac(&self) -> Result<[u8; 6]> {
        self.open()?;
        if let Some(e) = &self.emulator {
            return Ok(e
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .mac());
        }
        let index = self.index();
        crate::system::interfaces()?
            .into_iter()
            .find(|i| i.index == index)
            .and_then(|i| i.mac)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::Gone,
                    format!("{}: the system shows no MAC of the interface", self.name()),
                )
            })
    }

    /// Gives a native TAP interface the MAC of `new` where it changes.
    /// Where the system starts the adapter anew for it, without what the
    /// crate gave it, the routes of `old` go from the crate's record,
    /// putting back what they changed, and this returns the description the
    /// adapter holds now, which the rest of the change starts from.
    fn change_mac(
        &self,
        old: &Config,
        new: &Config,
        given: &dyn Fn(&Route) -> Route,
        steps: &mut Steps,
    ) -> Result<Option<Config>> {
        let name = self.name();
        let context = |e: std::io::Error, what: &str| Error::system(format!("{name}: {what}"), e);
        let mac = new
            .mac
            .filter(|m| self.kind == Kind::Tap && self.emulator.is_none() && old.mac != Some(*m));
        let restarted = match mac {
            _ if steps.restarted => true,
            None => false,
            Some(mac) => {
                let restarted = self
                    .sys
                    .set_mac(mac)
                    .map_err(|e| context(e, "setting the MAC"));
                // While undoing, a MAC that cannot be put back keeps none of
                // the other steps from being taken.
                match restarted {
                    Err(e) if steps.undoing => {
                        steps.take(Err(e))?;
                        false
                    }
                    other => other?,
                }
            }
        };
        if !restarted {
            return Ok(None);
        }
        let cleared = Config {
            mtu: None,
            mac: mac.or(old.mac),
            addresses: Vec::new(),
            routes: Vec::new(),
            forwarding: None,
            router_advertisements: crate::RouterAdvertisements::default(),
            ..old.clone()
        };
        // The adapter holds the cleared description from the restart on,
        // so an undoing of a step that fails below starts from it.
        steps.reached.config = cleared.clone();
        for r in &old.routes {
            crate::prefer::forget(self.index(), r);
            if old.tag != new.tag || !new.routes.contains(r) {
                self.take_mtu(r, tag_of(old), steps);
            }
            if !self.apart(r) {
                steps.take(
                    self.sys
                        .remove_route(&given(r), tag_of(old))
                        .map_err(|e| context(e, &format!("removing the route {r}"))),
                )?;
            }
        }
        Ok(Some(cleared))
    }

    /// Takes the interface from `old` to `new`. While undoing a change
    /// that failed, with `back` what it puts back beyond the description,
    /// every step is taken whichever fails, and the first failure is
    /// returned at the end. The routes taken from advertisements that the
    /// change removes are added to `withdrawn`.
    ///
    /// Returns, beside the result, what the change reached, for an undoing
    /// to start from.
    fn change(
        &self,
        old: &Config,
        new: &Config,
        back: Option<Restore>,
        withdrawn: &mut Vec<Withdrawn>,
    ) -> (Result<()>, Reached) {
        self.change_from(old, new, back, withdrawn, false)
    }

    /// Changes the interface as [`Interface::change`] does, where `restarted`
    /// says that its adapter was started anew already, and holds nothing of
    /// `old`.
    fn change_from(
        &self,
        old: &Config,
        new: &Config,
        back: Option<Restore>,
        withdrawn: &mut Vec<Withdrawn>,
        restarted: bool,
    ) -> (Result<()>, Reached) {
        let mut steps = Steps {
            restarted,
            undoing: back.is_some(),
            back,
            failed: None,
            reached: Reached {
                config: old.clone(),
                resolvers_before: None,
                resolvers_taken_back: false,
                claims_before: Vec::new(),
                was_down: false,
                #[cfg(target_os = "linux")]
                lookups_before: None,
                #[cfg(windows)]
                mtus_before: None,
            },
        };
        let result = self.change_steps(old, new, &mut steps, withdrawn);
        let result = match steps.failed {
            Some(e) => Err(e),
            None => result,
        };
        (result, steps.reached)
    }

    /// Returns the addresses of `config` that came with the route to their
    /// network, to which the system now has none on the link: such as where
    /// another program removed it, or it went as the link was down.
    ///
    /// A route through another interface counts too: of two in one network
    /// a system may give one alone the route. One in a table of its own
    /// does not: no packet may look there.
    fn unrouted(&self, config: &Config) -> Vec<Prefix> {
        let brings = |a: &&Prefix| {
            let link_local =
                matches!(a.address(), std::net::IpAddr::V6(v6) if v6.is_unicast_link_local());
            !link_local
                && !config.routes_network_of(**a)
                && a.prefix_len() < Prefix::host(a.address()).prefix_len()
        };
        let mut left: Vec<Prefix> = config.addresses.iter().filter(brings).copied().collect();
        if self.system.is_some() || left.is_empty() {
            return Vec::new();
        }
        // Where the routes cannot be read, nothing says one is gone.
        let Ok(routes) = sys::system_routes() else {
            return Vec::new();
        };
        left.retain(|a| {
            !routes.iter().any(|r| {
                r.route.destination() == a.network()
                    && r.route.gateway().is_none()
                    && r.route.table().is_none_or(|t| t == MAIN_TABLE)
            })
        });
        left
    }

    /// Sets the lookups of local names, removes the addresses of `old` that
    /// `new` leaves out, then adds those `new` brings, each through `steps`. An address comes with its
    /// network's route or without it, so one that changes in that, or whose
    /// route another program took, goes and comes again.
    fn change_addresses(&self, old: &Config, new: &Config, steps: &mut Steps) -> Result<()> {
        let name = self.name();
        let context = |e: std::io::Error, what: &str| Error::system(format!("{name}: {what}"), e);
        // Before the interface has an address to ask or answer from.
        if new.local_names_off != old.local_names_off {
            // Asking a systemd-resolved that does not run would start it.
            // One that went took the settings with it, so an undoing has
            // none to give back.
            let runs = crate::supported(crate::Capability::DisableLocalNames);
            #[cfg(target_os = "linux")]
            if !steps.undoing && runs {
                steps.reached.lookups_before = self.sys.local_names().ok();
            }
            let set = if steps.undoing && !runs {
                Ok(())
            } else {
                self.sys
                    .set_local_names(!new.local_names_off)
                    .map_err(|e| context(e, "setting the lookups of local names"))
            };
            steps.reached.config.local_names_off = new.local_names_off;
            steps.take(set)?;
        }
        let unrouted = self.unrouted(old);
        let within = |a: &Prefix, c: &Config, other: &Config| {
            c.addresses.contains(a)
                && c.routes_network_of(*a) == other.routes_network_of(*a)
                && !unrouted.contains(a)
        };
        for a in old.addresses.iter().filter(|a| !within(a, new, old)) {
            steps.take(
                self.sys
                    .remove_address(*a)
                    .map_err(|e| context(e, &format!("removing the address {a}"))),
            )?;
            steps.reached.config.addresses.retain(|x| x != a);
        }
        // Those left came the way `new` has them.
        steps.reached.config.network_preference = new.network_preference;
        for a in new.addresses.iter().filter(|a| !within(a, old, new)) {
            steps.take(
                self.sys
                    .add_address(*a, new.routes_network_of(*a))
                    .map_err(|e| context(e, &format!("adding the address {a}"))),
            )?;
            steps.reached.config.addresses.push(*a);
        }
        Ok(())
    }

    /// Takes the steps of [`Interface::change`], each through `steps`.
    fn change_steps(
        &self,
        old: &Config,
        new: &Config,
        steps: &mut Steps,
        withdrawn: &mut Vec<Withdrawn>,
    ) -> Result<()> {
        let name = self.name();
        let context = |e: std::io::Error, what: &str| Error::system(format!("{name}: {what}"), e);
        let (old_tag, tag) = (tag_of(old), tag_of(new));
        // The system is given no MTU it keeps not.
        let keeps = sys::KEEPS_ROUTE_MTUS && self.system.is_none();
        let given = |r: &Route| if keeps { *r } else { r.without_mtu() };
        // The routes the program added through the interface beside its
        // description, which a restart for a MAC takes with the rest.
        let beside: Vec<(Route, u8)> = crate::prefer::of_interface(self.index())
            .into_iter()
            .filter(|(r, _)| !old.routes.contains(r))
            .collect();
        let cleared = self.change_mac(old, new, &given, steps)?;
        let restarted = cleared.is_some();
        match &cleared {
            Some(c) => steps.reached.config = c.clone(),
            None if new.mac.is_some() => steps.reached.config.mac = new.mac,
            None => {}
        }
        let old = cleared.as_ref().unwrap_or(old);
        // A setting written for each IP version apart, as Windows writes
        // the MTU and forwarding, may hold the new value for one version
        // where the write for the other failed: the undoing writes the old
        // value back whatever this one's write came to.
        if let Some(mtu) = new.mtu
            && old.mtu != Some(mtu)
        {
            #[cfg(windows)]
            if !steps.undoing && !restarted {
                steps.reached.mtus_before = self.sys.mtus().ok();
            }
            let set = self
                .sys
                .set_mtu(mtu)
                .map_err(|e| context(e, "setting the MTU"));
            steps.reached.config.mtu = Some(mtu);
            steps.take(set)?;
        }
        // Restore separately added addresses first. Where the description
        // now includes one, it must find it in place and leave it alone
        // when a later description drops it.
        if restarted {
            self.readdress(steps)?;
        }
        self.change_addresses(old, new, steps)?;
        self.advertised.prefer(new.advertised_preference);
        self.advertised
            .ignore(new.router_advertisements == crate::RouterAdvertisements::Ignore);
        steps.take(self.advertised.set(
            match new.router_advertisements {
                crate::RouterAdvertisements::RoutesOnly { shortest } => Some(shortest),
                _ => None,
            },
            new.tag,
            &new.routes,
            withdrawn,
        ))?;
        if new.router_advertisements != old.router_advertisements {
            let set = self
                .sys
                .set_router_advertisements(new.router_advertisements)
                .map_err(|e| context(e, "setting what it takes from router advertisements"));
            steps.reached.config.router_advertisements = new.router_advertisements;
            steps.take(set)?;
        }
        self.bring_up(tag, steps)?;
        self.change_routes(old, new, &given, steps)?;
        if let Some(f) = new.forwarding
            && new.forwarding != old.forwarding
        {
            let set = self
                .sys
                .set_forwarding(f.ipv4, f.ipv6)
                .map_err(|e| context(e, "setting forwarding"));
            steps.reached.config.forwarding = new.forwarding;
            steps.take(set)?;
        }
        // A description without resolvers leaves the interface's as they
        // are, whatever its tag; an undoing puts back the set the change
        // took the place of, before its settings are committed.
        if let Some(back) = &mut steps.back {
            let (resolvers, own_taken_back) = (back.resolvers.take(), back.own_taken_back);
            if let Some((r, t)) = resolvers {
                let restored = self.restore_resolvers(r.as_ref(), t, own_taken_back);
                steps.take(restored)?;
            }
        } else if (new.resolvers.is_some() || old.resolvers.is_some())
            && (new.resolvers != old.resolvers || old_tag != tag)
        {
            self.change_resolvers(new, tag, old_tag, steps)?;
            steps.reached.config.resolvers.clone_from(&new.resolvers);
        }
        if let Some(settings) = steps.back.as_mut().and_then(|b| b.settings.take()) {
            self.put_back(settings);
        }
        steps.take(
            self.sys
                .commit()
                .map_err(|e| context(e, "applying the settings")),
        )?;
        if restarted {
            self.replay(&beside, &given, steps)?;
        }
        steps.take(self.hold(new))
    }

    /// Brings the interface up: a step of [`Interface::change`], whose routes
    /// carry the tag `tag`. An undoing leaves an interface the change did not
    /// reach as it is, and takes one the change brought up down again at its
    /// end.
    fn bring_up(&self, tag: u8, steps: &mut Steps) -> Result<()> {
        if steps.undoing {
            return Ok(());
        }
        steps.reached.was_down =
            self.system.is_none() && !cfg!(windows) && self.sys.state(tag).is_ok_and(|s| !s.up);
        steps.take(
            self.sys
                .set_up(true)
                .map_err(|e| Error::system(format!("{}: bringing it up", self.name()), e)),
        )
    }

    /// Adds again `beside`, the routes the program holds beside the
    /// description, each with its tag, after a restart for a MAC: a step of
    /// [`Interface::change`].
    fn replay(
        &self,
        beside: &[(Route, u8)],
        given: &dyn Fn(&Route) -> Route,
        steps: &mut Steps,
    ) -> Result<()> {
        for (r, t) in beside {
            // A tighter advertisement policy may have withdrawn a route
            // since the restart. Only replay surviving claims.
            if crate::prefer::entry(self.index(), r) != Some((*r, *t)) {
                continue;
            }
            steps.take(self.sys.add_route(&given(r), *t).map_err(|e| {
                Error::system(format!("{}: adding the route {r} again", self.name()), e)
            }))?;
        }
        Ok(())
    }

    /// Returns `old` without the routes the system dropped that `new` keeps,
    /// such as with an address or while the link was down, so that they are
    /// added again: a step of [`Interface::change`].
    fn without_dropped(&self, old: &Config, new: &Config, steps: &mut Steps) -> Config {
        let mut old = old.clone();
        if let Ok(state) = self.sys.state(tag_of(&old)) {
            for r in self.routes_gone(&old, new, &state) {
                crate::prefer::forget(self.index(), &r);
                old.routes.retain(|x| *x != r);
                steps.reached.config.routes.retain(|x| *x != r);
            }
        }
        old
    }

    /// Gives the interface again the addresses the program gave it with
    /// `system::add_address`, with their tags, that a restart for a MAC
    /// took with the rest: a step of [`Interface::change`].
    fn readdress(&self, steps: &mut Steps) -> Result<()> {
        let index = self.index();
        let standalone: Vec<(Prefix, u8)> = crate::state::lock()
            .addresses
            .iter()
            .filter(|(i, _, _)| *i == index)
            .map(|(_, a, t)| (*a, *t))
            .collect();
        for (a, t) in standalone {
            steps.take(sys::add_address_of(index, a, t).map(drop).map_err(|e| {
                Error::system(format!("{}: adding the address {a} again", self.name()), e)
            }))?;
        }
        Ok(())
    }

    /// Gives the system the resolvers of `new`, tagged `tag`, a step of
    /// [`Interface::change`]: the first of the program's sets for the same
    /// names alone.
    fn change_resolvers(
        &self,
        new: &Config,
        tag: u8,
        old_tag: u8,
        steps: &mut Steps,
    ) -> Result<()> {
        let name = self.name();
        let context = |e: std::io::Error, what: &str| Error::system(format!("{name}: {what}"), e);
        let _serial = crate::resolver::serial();
        // The check for a rival made before the change is made again
        // here, with the change, where another thread's set for the
        // same names may have come in between.
        #[cfg(target_os = "android")]
        if new.resolvers.is_some() {
            crate::resolver::one_tunnel(self.index())?;
        }
        let crate::resolver::Change { before, given } =
            crate::resolver::claim(self.index(), new.resolvers.as_ref(), tag, Some(old_tag))
                .map_err(|e| e.error(&|| format!("{name}: its resolvers")))?;
        steps.reached.resolvers_before = Some(before);
        let own = self.sys.set_resolvers(given.own.as_ref(), tag);
        // The system's side took its part back itself: an undoing gives it
        // nothing more for the interface.
        steps.reached.resolvers_taken_back = own.as_ref().is_err_and(crate::error::taken_back);
        steps.take(own.map_err(|e| context(e, "setting the resolvers")))?;
        steps.take(
            crate::resolver::give(&given.others)
                .map_err(|e| context(e, "giving the next resolvers in their place")),
        )?;
        Ok(())
    }

    /// Takes the routes from `old` to `new`, the steps of
    /// [`Interface::change`] for them.
    fn change_routes(
        &self,
        old: &Config,
        new: &Config,
        given: &dyn Fn(&Route) -> Route,
        steps: &mut Steps,
    ) -> Result<()> {
        let name = self.name();
        let context = |e: std::io::Error, what: &str| Error::system(format!("{name}: {what}"), e);
        let (old_tag, tag) = (tag_of(old), tag_of(new));
        let old = &self.without_dropped(old, new, steps);
        // A tunnel's routes in reserve that leave the description, and that
        // it holds now, leave its settings with this change, which commits
        // them once with everything else: so no commit takes them beside
        // addresses that no longer fit them, and one the description keeps
        // as an ordinary route stays.
        if let Some(reserve) = &self.reserve {
            let kept: Vec<Route> = new
                .routes
                .iter()
                .filter(|r| self.reserved(r))
                .copied()
                .collect();
            for r in reserve.leave(&kept) {
                // Even when the row stays as an ordinary route, it
                // leaves the set of active reserves.
                if !new.routes.iter().any(|n| !self.apart(n) && *n == r) {
                    steps.take(
                        self.sys
                            .remove_route(&given(&r), UNTAGGED)
                            .map_err(|e| context(e, &format!("removing the route {r}"))),
                    )?;
                }
                if let Some(m) = crate::state::mtus(self.index()) {
                    m.reserve_moved(&r, false);
                }
            }
        }
        for r in old
            .routes
            .iter()
            .filter(|r| !new.routes.contains(r) || old_tag != tag)
        {
            crate::prefer::forget(self.index(), r);
            if !self.apart(r) {
                let removed = fault_route(r)
                    .and_then(|()| self.sys.remove_route(&given(r), old_tag))
                    .or_else(|e| match e.kind() {
                        // While undoing, a route the system cannot hold was
                        // never added: there is nothing to take away.
                        std::io::ErrorKind::Unsupported if steps.undoing => Ok(()),
                        _ => Err(e),
                    });
                if let Err(e) = removed {
                    // The route stays in the system, and so does the
                    // crate's record of it, for the undoing and for a later
                    // change.
                    if !steps.undoing {
                        crate::prefer::record(self.index(), r, old_tag);
                    }
                    steps.take(Err(context(e, &format!("removing the route {r}"))))?;
                    continue;
                }
                self.take_mtu(r, old_tag, steps);
            }
            steps.reached.config.routes.retain(|x| x != r);
        }
        // Every route of the old tag is gone: what is added from here on
        // carries the new one.
        steps.reached.config.tag = new.tag;
        // A gateway can be reached through a direct route in this
        // description. Install the direct routes first, also on undo.
        let routes = new.routes.iter();
        for r in routes
            .clone()
            .filter(|r| r.gateway().is_none())
            .chain(routes.filter(|r| r.gateway().is_some()))
            .filter(|r| !old.routes.contains(r) || old_tag != tag)
        {
            steps.take(
                fault(Step::AddRoute).map_err(|e| context(e, &format!("adding the route {r}"))),
            )?;
            // A route the program added beside the description is the
            // description's from now on; an undoing leaves it, with the
            // tag it had, and a refusal keeps it as it was.
            let beside = if steps.undoing {
                crate::prefer::record(self.index(), r, tag);
                None
            } else {
                // Check for a rival and for room again while taking the
                // route. Another interface may have claimed either.
                crate::prefer::claim(self.index(), r, tag).map_err(|why| {
                    crate::route::refused(r, &why, &|| format!("{name}: the route {r}"))
                })?
            };
            if !self.apart(r)
                && let Err(e) = fault_route(r).and_then(|()| self.sys.add_route(&given(r), tag))
            {
                match beside {
                    Some((before, t)) => crate::prefer::record(self.index(), &before, t),
                    None => crate::prefer::forget(self.index(), r),
                }
                steps.take(Err(context(e, &format!("adding the route {r}"))))?;
                continue;
            }
            crate::clamp::reinstate(self.index(), r);
            match beside {
                // The MTU the crate held the route to beside the
                // description is the description's from now on.
                Some((before, t)) => {
                    let added = crate::clamp::adopt(self.index(), r);
                    steps.reached.claims_before.push((before, t, added));
                }
                None => steps.reached.config.routes.push(*r),
            }
        }
        self.restore_rules(steps)
    }

    /// Adds again the routing rules that the routes need on Linux, those
    /// that stay among them, where another program removed some. An undoing
    /// leaves the rules as it finds them.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            clippy::unused_self,
            clippy::unnecessary_wraps,
            reason = "the same signature as Linux"
        )
    )]
    fn restore_rules(&self, steps: &mut Steps) -> Result<()> {
        #[cfg(target_os = "linux")]
        if !steps.undoing {
            steps.take(self.sys.restore_rules().map_err(|e| {
                Error::system(format!("{}: restoring the routing rules", self.name()), e)
            }))?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = steps;
        Ok(())
    }

    /// A route leaving the description takes a separately set MTU
    /// with it, including across an adapter restart. Keep it for undo.
    fn take_mtu(&self, route: &Route, tag: u8, steps: &mut Steps) {
        if let Some(added) = crate::clamp::adopt(self.index(), route)
            && !steps.undoing
        {
            steps.reached.claims_before.push((*route, tag, Some(added)));
        }
    }

    /// Has the crate hold what the system does not of `new`: the routes in
    /// reserve of a tunnel the system hands an app, in and out of it; the
    /// emulated TAP interface's MAC, addresses and next hops; and the route
    /// MTUs.
    fn hold(&self, new: &Config) -> Result<()> {
        if let Some(reserve) = &self.reserve {
            let held: Vec<Route> = new
                .routes
                .iter()
                .filter(|r| self.reserved(r))
                .copied()
                .collect();
            reserve.set(&held).map_err(|e| {
                Error::system(format!("{}: holding the routes in reserve", self.name()), e)
            })?;
        }
        if let Some(emulator) = &self.emulator {
            // What is read here is set before another refresh reads.
            let _emulating = emulating();
            // The emulator answers for every address the system holds of
            // the interface, those it gave itself, such as its link-local
            // address, as well as the described ones.
            let mut own = new.addresses.clone();
            if let Ok(state) = self.sys.state(tag_of(new)) {
                for a in state.addresses.into_iter().take(crate::config::MAX_ENTRIES) {
                    if !own.contains(&a) {
                        own.push(a);
                    }
                }
            }
            let mut e = emulator
                .lock()
                .map_err(|_| Error::new(ErrorKind::Other, "the TAP emulator was poisoned"))?;
            let mac = new.mac.unwrap_or_else(|| e.mac());
            e.set(mac, &own, &emulated_routes(self.index()));
        }
        if let Some(m) = &self.mtus {
            // An address whose network's route is among the description's
            // brings none of its own.
            m.set(&new.bringing(), &new.routes);
        }
        Ok(())
    }

    /// Returns whether `r` is a route in reserve the crate holds itself,
    /// in and out of a tunnel the system hands an app.
    fn reserved(&self, r: &Route) -> bool {
        self.reserve.is_some()
            && r.preference() == Some(crate::Preference::Reserve)
            && !self.scoped_apart(r)
    }

    /// Returns whether `r` is a scoped route of an app's tunnel on iOS,
    /// macOS or Android. All let every socket take a route of the tunnel's
    /// settings, so the crate leaves this one out of them. The sockets bound
    /// to the tunnel enter it on iOS and macOS by the scoped default route
    /// the system keeps on every app's tunnel itself, which no other socket
    /// takes, and on Android because
    /// Linux sends IPv4 from a socket held to an interface straight to it
    /// where it finds no route.
    fn scoped_apart(&self, r: &Route) -> bool {
        self.system.is_some() && r.is_scoped()
    }

    /// Returns whether the crate keeps `r` out of a tunnel's settings, or
    /// moves it in and out of them itself.
    fn apart(&self, r: &Route) -> bool {
        self.reserved(r) || self.scoped_apart(r)
    }

    /// Returns whether the system has a route through the interface that a
    /// socket bound to it takes to `r`'s destination, waiting for one: iOS
    /// and macOS add their own to a tunnel after it took the settings. A route
    /// the interface holds itself, as it does all but an app's tunnel's scoped
    /// ones, is not asked about, nor one on Android, which needs none.
    fn leads(&self, r: &Route) -> bool {
        if !self.scoped_apart(r) || cfg!(target_os = "android") {
            return true;
        }
        let (index, to) = (self.index(), r.destination());
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let there = crate::route::list().is_ok_and(|all| {
                all.iter().any(|s| {
                    let d = s.route.destination();
                    s.index == index
                        && d.prefix_len() <= to.prefix_len()
                        && d.contains(to.address())
                })
            });
            if there || std::time::Instant::now() >= end {
                return there;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Reads what the system holds of the interface, once it has the MAC of
    /// `config`. On Linux udev gives a new link a MAC of its own, once, where
    /// the link has none that was set. It looks first and writes after, so it
    /// can write over the one the crate set in between, which is set again.
    fn state_with_mac(&self, config: &Config) -> std::io::Result<State> {
        const TRIES: usize = 5;
        let mut state = self.sys.state(tag_of(config))?;
        for _ in 0..TRIES {
            let Some(mac) = config.mac.filter(|m| {
                cfg!(target_os = "linux")
                    && self.kind == Kind::Tap
                    && self.emulator.is_none()
                    && state.mac.is_some_and(|s| s != *m)
            }) else {
                break;
            };
            self.sys.set_mac(mac)?;
            let moved = state.moved.take();
            state = self.sys.state(tag_of(config))?;
            state.moved = state.moved.or(moved);
        }
        Ok(state)
    }

    /// Reads what the system holds of the interface, and fails where it
    /// differs from `config`. An interface the system made anew for the
    /// change is the interface's from then on.
    fn check(&self, config: &Config) -> Result<()> {
        let mut state = self.state_with_mac(config).map_err(|e| {
            Error::system(format!("{}: reading what the system holds", self.name()), e)
        })?;
        follow(&self.live, state.moved.take());
        let differs = |what: String| {
            Err(Error::new(
                ErrorKind::Mismatch,
                format!("{}: the system {what}", self.name()),
            ))
        };
        if fault(Step::Check).is_err() {
            return differs("holds what the test says it does not".to_string());
        }
        if !state.up {
            return differs("has the interface down".to_string());
        }
        if config.mtu.is_some() && state.mtus_differ {
            return differs("has another MTU for IPv6 than for IPv4".to_string());
        }
        if let Some(mtu) = config.mtu
            && state.mtu != mtu
        {
            return differs(format!("has an MTU of {} where {mtu} was set", state.mtu));
        }
        if self.kind == Kind::Tap
            && self.emulator.is_none()
            && let Some(mac) = config.mac
            && state.mac.is_some_and(|m| m != mac)
        {
            return differs("has another MAC than the one set".to_string());
        }
        for a in &config.addresses {
            if !state.addresses.contains(a) {
                return differs(format!("lacks the address {a}"));
            }
        }
        let held = self.rows(config, &state);
        let matches = |r: &Route, h: &Route| self.matches(r, h, state.mtu);
        if let Some(r) = config.routes.iter().find(|r| !self.leads(r)) {
            return differs(format!("lacks a route for the sockets bound for {r}"));
        }
        for r in config.routes.iter().filter(|r| !self.scoped_apart(r)) {
            let waits = self.reserve.as_ref().is_some_and(|w| w.waits(r));
            if !waits && self.lacks(r, &held, state.mtu) {
                return differs(format!("lacks the route {r}"));
            }
        }
        match self.unasked(config, &held, &matches) {
            Some(h) => differs(format!("holds the route {h}, which was not asked")),
            None => Ok(()),
        }
    }

    /// Returns the routes of `state`, what the system holds through the
    /// interface, each as `config` would describe it.
    fn rows(&self, config: &Config, state: &State) -> Vec<Route> {
        // Where the crate holds to the routes' MTUs itself and the system
        // keeps none, the crate's own are what holds.
        let keeps = sys::KEEPS_ROUTE_MTUS && self.system.is_none();
        let held = |h: &Route| match &self.mtus {
            Some(_) if !keeps => {
                // The described route of the held route's own gateway: only a
                // tunnel the system hands an app keeps no gateway to tell
                // two routes to one destination apart by.
                let mtu = config
                    .routes
                    .iter()
                    .find(|r| {
                        if self.system.is_some() {
                            r.preference() == h.preference() && r.plain().matches(&h.plain())
                        } else {
                            r.gateway() == h.gateway() && r.plain().matches(&h.plain())
                        }
                    })
                    .and_then(Route::mtu);
                h.held_mtu(mtu).limited(state.mtu)
            }
            _ => h.limited(state.mtu),
        };
        state
            .routes
            .iter()
            .map(|h| {
                if self.system.is_none() {
                    return crate::prefer::held(self.index(), held(h));
                }
                // A tunnel's settings distinguish a plain route from a
                // preferred one. Only a reserve goes in plain, always
                // alone at its destination. Restore it before its MTU.
                if config
                    .routes
                    .iter()
                    .any(|r| self.reserved(r) && r.destination() == h.destination())
                {
                    held(&h.reserve())
                } else {
                    held(h)
                }
            })
            .collect()
    }

    /// Returns whether the row `held` of the system's is the route `route`
    /// through the interface, whose MTU is `mtu`.
    fn matches(&self, route: &Route, held: &Route, mtu: u32) -> bool {
        let compare = if self.system.is_some() {
            Route::matches
        } else {
            Route::matches_row
        };
        compare(&route.limited(mtu), held)
    }

    /// Returns whether none of `held`, the rows of the system's, is `route`.
    fn lacks(&self, route: &Route, held: &[Route], mtu: u32) -> bool {
        !held.iter().any(|h| self.matches(route, h, mtu))
    }

    /// Returns a route of `held`, those the system holds through the
    /// interface, that is surely the crate's and that `config`, by
    /// `matches`, does not describe.
    fn unasked<'a>(
        &self,
        config: &Config,
        held: &'a [Route],
        matches: &dyn Fn(&Route, &Route) -> bool,
    ) -> Option<&'a Route> {
        // Only routes with the program's own tag are surely the crate's;
        // others through the interface may be an administrator's. Those
        // the program added beside the description with the tag, through
        // `route::add`, are its own too. Every route of an Android tunnel
        // is the crate's, tag or none.
        if config.tag.is_none() && !(cfg!(target_os = "android") && self.system.is_some()) {
            return None;
        }
        let beside = crate::prefer::of_interface(self.index());
        let added = |h: &Route| {
            beside.iter().any(|(b, _)| {
                b.destination() == h.destination()
                    && b.gateway() == h.gateway()
                    && b.is_scoped() == h.is_scoped()
            })
        };
        held.iter().find(|h| {
            !config.routes.iter().any(|r| matches(r, h))
                && !crate::advert::taken(self.index(), h)
                && !added(h)
        })
    }
}

/// Returns the routes an emulated TAP interface `index` takes its next hops
/// from. Use the live claims alone. A route removed separately may
/// still be in the description, even after a failed change.
fn emulated_routes(index: u32) -> Vec<Route> {
    let mut routes = Vec::new();
    // A route taken from an advertisement goes into a tunnel's settings,
    // not through the crate's routes, and is the emulator's all the same.
    let taken = crate::advert::routes_of(index);
    for r in crate::prefer::of_interface(index)
        .into_iter()
        .map(|(r, _)| r)
        .chain(taken)
    {
        if !routes.contains(&r) {
            routes.push(r);
        }
    }
    if let Some(mtus) = crate::state::mtus(index) {
        mtus.leave_out_waiting(&mut routes);
    }
    routes
}

/// Returns the lock that has one update of the emulators at a time read
/// what it gives them and give it, so that an older reading never takes
/// the place of a newer one.
fn emulating() -> std::sync::MutexGuard<'static, ()> {
    static EMULATING: Mutex<()> = Mutex::new(());
    EMULATING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Updates the networks the route MTUs apply to, then gives the
/// emulator of every emulated TAP interface the addresses the
/// system holds of its interface and the routes the crate added through
/// it, after a change beside its description, such as
/// [`crate::route::add`] or [`crate::system::add_address`]: its next hops
/// and answers follow the system's.
pub(crate) fn refresh_emulators() {
    let _emulating = emulating();
    for (limits, networks) in crate::state::beside() {
        limits.set_beside(networks);
    }
    let emulators = crate::state::emulators();
    if emulators.is_empty() {
        return;
    }
    let held = sys::system_addresses().ok();
    // Those a thread in another network namespace reads are of other
    // interfaces.
    #[cfg(target_os = "linux")]
    let held = held.filter(|_| here().is_ok());
    for (index, emulator) in emulators {
        let routes = emulated_routes(index);
        let mut e = emulator
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let addresses: Vec<Prefix> = match &held {
            Some(held) => held
                .iter()
                .filter(|a| a.index == index)
                .map(|a| a.address)
                .take(crate::config::MAX_ENTRIES)
                .collect(),
            None => e.addresses().to_vec(),
        };
        let mac = e.mac();
        e.set(mac, &addresses, &routes);
    }
}

/// The steps of one change: while undoing a change that failed, a step
/// that fails is kept and the next one taken, since each puts back
/// something of its own.
struct Steps {
    undoing: bool,
    /// Whether the adapter was started anew before the change, and holds
    /// nothing the crate gave it.
    restarted: bool,
    /// What an undoing puts back beyond the description.
    back: Option<Restore>,
    failed: Option<Error>,
    /// What the steps taken so far reached.
    reached: Reached,
}

/// What the steps of a change reached, which an undoing takes back alone.
struct Reached {
    /// The description the system holds as far as the steps went: the old
    /// one, with each step that succeeded taken into it.
    config: Config,
    /// The program's set of resolvers on the interface, and its tag, before
    /// the change set its own, where it did.
    resolvers_before: Option<(Option<crate::Resolvers>, u8)>,
    /// Whether the system's side took back the interface's own resolvers
    /// itself, as [`crate::error::TakenBack`] says.
    resolvers_taken_back: bool,
    /// The routes the program held through the interface beside the
    /// description, each with its tag and the route with the MTU the crate
    /// held it to beside, that the change took into it.
    claims_before: Vec<(Route, u8, Option<Route>)>,
    /// Whether the interface was down before the change brought it up.
    was_down: bool,
    /// How the interface looked local names up before the change set that.
    #[cfg(target_os = "linux")]
    lookups_before: Option<sys::LookupsHeld>,
    /// The MTU of each version before the change set it, `None` for a
    /// version the interface has not.
    #[cfg(windows)]
    mtus_before: Option<(Option<u32>, Option<u32>)>,
}

/// What an undoing puts back beyond the description: the program's set of
/// resolvers from before the change, and the settings of a tunnel the
/// system hands an app from before it.
struct Restore {
    resolvers: Option<(Option<crate::Resolvers>, u8)>,
    own_taken_back: bool,
    settings: Pending,
}

/// The settings of a tunnel the system hands an app, as a change in
/// progress has given them, where the interface is one.
#[cfg(any(
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
type Pending = Option<sys::handed::Settings>;
#[cfg(not(any(
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
)))]
type Pending = Option<()>;

impl Steps {
    /// Returns the result of a step, or while undoing keeps its failure,
    /// the first, and goes on.
    fn take(&mut self, result: Result<()>) -> Result<()> {
        match result {
            Err(e) if self.undoing => {
                self.failed.get_or_insert(e);
                Ok(())
            }
            other => other,
        }
    }
}

/// A step of `apply` that the crate's own tests make the system refuse,
/// since no system refuses one step after another the same way.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    AddRoute,
    Check,
    Clean,
}

#[cfg(test)]
thread_local! {
    /// The step the next `apply` on this thread fails at, once.
    static FAIL_AT: std::cell::Cell<Option<Step>> = const { std::cell::Cell::new(None) };
    /// What another thread does while that step runs, such as a route the
    /// crate moves by itself.
    static MEANWHILE: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}

/// Fails where a test asked `step` to fail, once; never outside the
/// crate's own tests.
#[cfg(test)]
fn fault(step: Step) -> std::io::Result<()> {
    if FAIL_AT.get() == Some(step) {
        FAIL_AT.set(None);
        if let Some(meanwhile) = MEANWHILE.take() {
            meanwhile();
        }
        // As the system turns a change down: something there already.
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "refused, as the test asked",
        ));
    }
    Ok(())
}

#[cfg(not(test))]
#[expect(clippy::unnecessary_wraps, reason = "fails in the crate's own tests")]
fn fault(_: Step) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// The destination whose routes the system refuses to add or remove on
    /// this thread, every time, as macOS and Windows refuse a route in a
    /// table of its own.
    static REFUSED: std::cell::Cell<Option<Prefix>> = const { std::cell::Cell::new(None) };
}

/// Fails for a route a test has the system refuse, every time; never
/// outside the crate's own tests.
#[cfg(test)]
fn fault_route(route: &Route) -> std::io::Result<()> {
    if REFUSED.get() == Some(route.destination()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "not supported, as the test asked",
        ));
    }
    Ok(())
}

#[cfg(not(test))]
#[expect(clippy::unnecessary_wraps, reason = "fails in the crate's own tests")]
fn fault_route(_: &Route) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Prefix, Tun, route, system};

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    #[ignore = "changes the machine: run in a virtual machine"]
    fn only_the_last_call_that_made_an_address_can_take_it_back() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            return;
        }
        let name = if cfg!(windows) { "nt-reuse9" } else { "utun" };
        let bare = Config::new(name);
        let a = "100.93.7.5/24".parse().unwrap();
        let described = bare.clone().with_address(a);
        let tun = Tun::create(&described).unwrap();
        let i = tun.index();
        // Delete through the system alone, leaving the old record.
        sys::remove_address_of(i, a, UNTAGGED).unwrap();
        system::add_address(i, a, None).unwrap();
        tun.apply(&bare).unwrap();
        assert!(held(i).1.contains(&a));
        sys::remove_address_of(i, a, UNTAGGED).unwrap();
        tun.apply(&described).unwrap();
        system::remove_address(i, a, None).unwrap();
        assert!(held(i).1.contains(&a));
        tun.apply(&bare).unwrap();
        assert!(!held(i).1.contains(&a));
        // A tag also leaves a record on disk. A replacement must wait
        // until its owner clears that record, even on a bare interface.
        let first = crate::Tag::new(225).unwrap();
        let next = Some(crate::Tag::new(226).unwrap());
        system::add_address(i, a, Some(first)).unwrap();
        system::add_address(i, a, next).unwrap();
        sys::remove_address_of(i, a, UNTAGGED).unwrap();
        assert_eq!(
            system::add_address(i, a, next).unwrap_err().kind(),
            ErrorKind::Refused
        );
        assert_eq!(
            tun.apply(&described).unwrap_err().kind(),
            ErrorKind::Refused
        );
        assert!(!held(i).1.contains(&a));
        system::remove_address(i, a, Some(first)).unwrap();
        system::add_address(i, a, next).unwrap();
        sys::cleanup(first.get()).unwrap();
        assert!(held(i).1.contains(&a));
        system::remove_address(i, a, next).unwrap();
        // One the description has, gone since, waits for the record too.
        tun.apply(&described).unwrap();
        sys::remove_address_of(i, a, UNTAGGED).unwrap();
        sys::add_address_of(i, a, first.get()).unwrap();
        sys::remove_address_of(i, a, UNTAGGED).unwrap();
        crate::state::lock().addresses.retain(|(_, x, _)| *x != a);
        let e = tun.apply(&described).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        assert!(!held(i).1.contains(&a));
        sys::cleanup(first.get()).unwrap();
        tun.apply(&described).unwrap();
        assert!(held(i).1.contains(&a));
    }

    /// Undoing a change gives back neither an address nor a route that was
    /// gone before it, and leaves a link that was down so.
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    #[test]
    #[ignore = "changes the machine: run in a virtual machine"]
    fn a_failed_change_gives_back_nothing_that_was_gone() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            return;
        }
        let name = if cfg!(target_os = "macos") {
            "utun"
        } else {
            "nt-gone9"
        };
        let bare = Config::new(name).with_address("100.93.9.5/24".parse().unwrap());
        let a = "100.93.8.5/32".parse().unwrap();
        let r = Route::new("100.94.0.0/16".parse().unwrap());
        let config = bare.clone().with_address(a).with_route(r);
        let tun = Interface::create(&config, Kind::Tun).unwrap();
        let i = tun.index();
        let sys = Arc::clone(&tun.sys);
        // The watch would put back the route the crate still has a record of.
        #[cfg(target_os = "macos")]
        let _watch = sys::hold_watch();
        sys.remove_route(&r, UNTAGGED).unwrap();
        sys.remove_address(a).unwrap();
        let before = held(i);
        let next = bare
            .clone()
            .with_route(Route::new("100.95.0.0/16".parse().unwrap()));
        FAIL_AT.set(Some(Step::AddRoute));
        tun.apply(&next).unwrap_err();
        assert_eq!(held(i), before);
        if !cfg!(windows) {
            sys.set_up(false).unwrap();
            FAIL_AT.set(Some(Step::AddRoute));
            tun.apply(&next).unwrap_err();
            assert!(!sys.state(UNTAGGED).unwrap().up);
        }
        tun.apply(&next).unwrap();
        assert!(sys.state(UNTAGGED).unwrap().up);
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    #[ignore = "changes the machine: run in a virtual machine"]
    fn a_replacement_waits_for_the_record_left_by_another_process() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none() {
            return;
        }
        let first = crate::Tag::new(230).unwrap();
        let next = Some(crate::Tag::new(231).unwrap());
        let a = "100.93.8.5/24".parse().unwrap();
        let key = "NETHERTUN_ADDRESS_CHILD";
        if let Ok(value) = std::env::var(key) {
            let (index, tag) = value.split_once(' ').unwrap();
            let tag = crate::Tag::new(tag.parse().unwrap()).unwrap();
            system::add_address(index.parse().unwrap(), a, Some(tag)).unwrap();
            return;
        }
        let bare = Config::new(if cfg!(windows) { "nt-reuse10" } else { "utun" });
        let tun = Tun::create(&bare).unwrap();
        let i = tun.index();
        // Keep the interface while the process that gave it an address exits.
        let give = |i: u32, tag: crate::Tag| {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "iface::tests::a_replacement_waits_for_the_record_left_by_another_process",
                ])
                .env(key, format!("{i} {tag}"))
                .status()
                .unwrap();
            assert!(status.success());
            assert!(held(i).1.contains(&a));
        };
        give(i, first);
        system::add_address(i, a, next).unwrap();
        system::remove_address(i, a, next).unwrap();
        assert!(held(i).1.contains(&a));

        sys::remove_address_of(i, a, UNTAGGED).unwrap();
        for tag in [next, None] {
            assert_eq!(
                system::add_address(i, a, tag).unwrap_err().kind(),
                ErrorKind::Refused
            );
        }
        assert_eq!(
            tun.apply(&bare.clone().with_address(a)).unwrap_err().kind(),
            ErrorKind::Refused
        );
        assert!(!held(i).1.contains(&a));
        system::remove_address(i, a, Some(first)).unwrap();
        system::add_address(i, a, next).unwrap();
        sys::cleanup(first.get()).unwrap();
        assert!(held(i).1.contains(&a));
        system::remove_address(i, a, next).unwrap();

        // A description or a separate untagged call can also be the
        // earlier owner. Neither may remove the child's replacement.
        for (described, n) in [(true, 232), (false, 233)] {
            if described {
                tun.apply(&bare.clone().with_address(a)).unwrap();
            } else {
                system::add_address(i, a, None).unwrap();
            }
            sys::remove_address_of(i, a, UNTAGGED).unwrap();
            let tag = crate::Tag::new(n).unwrap();
            give(i, tag);
            let take = || {
                if described {
                    tun.apply(&bare)
                } else {
                    system::remove_address(i, a, None)
                }
            };
            assert_eq!(take().unwrap_err().kind(), ErrorKind::Refused);
            assert!(held(i).1.contains(&a));
            system::remove_address(i, a, Some(tag)).unwrap();
            take().unwrap();
        }
        #[cfg(windows)]
        if crate::supported(crate::Capability::CreateNativeTap) {
            let config = Config::new("nt-other10")
                .with_tap_mode(TapMode::Native)
                .with_mac([0x02, 0x56, 0x54, 0, 8, 1])
                .with_address(a);
            let tap = crate::Tap::create(&config).unwrap();
            sys::remove_address_of(tap.index(), a, UNTAGGED).unwrap();
            let tag = crate::Tag::new(234).unwrap();
            give(tap.index(), tag);
            let changed = config.with_mac([0x02, 0x56, 0x54, 0, 8, 2]);
            assert_eq!(tap.apply(&changed).unwrap_err().kind(), ErrorKind::Refused);
            assert!(held(tap.index()).1.contains(&a));
            sys::remove_address_of(tap.index(), a, UNTAGGED).unwrap();
            assert_eq!(tap.apply(&changed).unwrap_err().kind(), ErrorKind::Refused);
            system::remove_address(tap.index(), a, Some(tag)).unwrap();
            tap.apply(&changed).unwrap();
            assert!(held(tap.index()).1.contains(&a));
        }
    }

    #[test]
    fn an_emulated_tap_takes_routes_of_one_table() {
        let what = String::new;
        let r = Route::new("10.81.0.0/16".parse().unwrap());
        let via = r.with_gateway("10.7.0.1".parse().unwrap());
        for ok in [r, via, via.reserve()] {
            one_table(&ok, &what).unwrap();
        }
        for refused in [
            r.with_table(100),
            r.with_scope(),
            via.with_table(100),
            via.with_scope(),
        ] {
            let e = one_table(&refused, &what).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        }
    }

    #[test]
    fn a_running_tap_interface_keeps_how_it_was_made() {
        for emulated in [false, true] {
            assert!(mode_fits(Kind::Tap, emulated, TapMode::Auto));
            assert_eq!(mode_fits(Kind::Tap, emulated, TapMode::Native), !emulated);
            assert_eq!(mode_fits(Kind::Tap, emulated, TapMode::Emulated), emulated);
        }
        for mode in [TapMode::Auto, TapMode::Native, TapMode::Emulated] {
            assert!(mode_fits(Kind::Tun, false, mode));
        }
    }

    /// Returns what the system holds of interface `index`: its MTU, its
    /// addresses and the destinations of its routes.
    fn held(index: u32) -> (u32, Vec<Prefix>, Vec<Prefix>) {
        let mtu = system::interfaces()
            .unwrap()
            .into_iter()
            .find(|i| i.index == index)
            .unwrap()
            .mtu;
        let mut addresses: Vec<Prefix> = system::addresses()
            .unwrap()
            .into_iter()
            .filter(|a| a.index == index)
            .map(|a| a.address)
            .collect();
        addresses.sort_unstable_by_key(ToString::to_string);
        let mut routes: Vec<Prefix> = route::list()
            .unwrap()
            .into_iter()
            .filter(|r| r.index == index)
            .map(|r| r.route.destination())
            .collect();
        routes.sort_unstable_by_key(ToString::to_string);
        routes.dedup();
        (mtu, addresses, routes)
    }

    #[test]
    #[ignore = "changes the machine: run it in a container or a virtual machine"]
    fn a_failed_apply_leaves_what_the_system_held() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none()
            && std::env::var_os("NETHERTUN_CONTAINER").is_none()
        {
            eprintln!("skipped: changes the machine");
            return;
        }
        let name = if cfg!(target_os = "macos") {
            "utun"
        } else {
            "nt-fail"
        };
        let old = Config::new(name)
            .with_address("10.86.0.5/24".parse().unwrap())
            .with_route(Route::new("10.87.0.0/16".parse().unwrap()));
        let tun = Tun::create(&old).unwrap();
        let before = held(tun.index());
        // A new MTU and address are set before the routes, and the check
        // comes last: both failures come after the first change.
        let new = old
            .clone()
            .with_mtu(before.0 - 100)
            .with_address("10.86.1.5/24".parse().unwrap())
            .with_route(Route::new("10.88.0.0/16".parse().unwrap()));
        for (step, kind) in [
            (Step::AddRoute, ErrorKind::Refused),
            (Step::Check, ErrorKind::Mismatch),
        ] {
            FAIL_AT.set(Some(step));
            let e = tun.apply(&new).unwrap_err();
            assert_eq!(e.kind(), kind, "{step:?}: {e}");
            assert_eq!(tun.config(), old, "{step:?}");
            assert_eq!(held(tun.index()), before, "{step:?}");
        }
        tun.apply(&new).unwrap();
        let after = held(tun.index());
        assert_eq!(after.0, before.0 - 100);
        assert!(after.1.contains(&"10.86.1.5/24".parse().unwrap()));
        assert!(after.2.contains(&"10.88.0.0/16".parse().unwrap()));
    }

    #[test]
    #[ignore = "changes the machine: run it in a container or a virtual machine"]
    fn a_failed_apply_leaves_what_the_program_set_beside_the_description() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none()
            && std::env::var_os("NETHERTUN_CONTAINER").is_none()
        {
            eprintln!("skipped: changes the machine");
            return;
        }
        let name = if cfg!(target_os = "macos") {
            "utun"
        } else {
            "nt-beside"
        };
        let old = Config::new(name).with_address("10.86.3.5/24".parse().unwrap());
        let tun = Tun::create(&old).unwrap();
        let index = tun.index();
        let beside = Route::new("10.91.0.0/16".parse().unwrap());
        route::add(index, &beside, None).unwrap();
        let new = old
            .clone()
            .with_route(Route::new("10.92.0.0/16".parse().unwrap()))
            .with_route(beside);
        // The first addition fails before the change reaches the route the
        // program added beside, and then the check fails after it: the
        // route stays each time, kept as the program added it.
        for step in [Step::AddRoute, Step::Check] {
            FAIL_AT.set(Some(step));
            tun.apply(&new).unwrap_err();
            FAIL_AT.set(None);
            assert!(held(index).2.contains(&beside.destination()), "{step:?}");
            assert_eq!(
                crate::prefer::tag_recorded(index, &beside),
                Some(UNTAGGED),
                "{step:?}"
            );
            assert_eq!(tun.config(), old, "{step:?}");
        }
        route::remove(index, &beside, None).unwrap();
        // A route added beside with another tag than the description's is
        // refused before anything changes.
        let tag = crate::Tag::new(213).unwrap();
        route::add(index, &beside, Some(tag)).unwrap();
        let e = tun.apply(&new).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        assert_eq!(tun.config(), old);
        assert_eq!(crate::prefer::tag_recorded(index, &beside), Some(213));
        route::remove(index, &beside, Some(tag)).unwrap();
    }

    #[test]
    #[ignore = "changes the machine: run it in a container or a virtual machine"]
    fn a_route_the_system_refuses_both_ways_leaves_the_old_one() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none()
            && std::env::var_os("NETHERTUN_CONTAINER").is_none()
        {
            eprintln!("skipped: changes the machine");
            return;
        }
        let name = if cfg!(target_os = "macos") {
            "utun"
        } else {
            "nt-refuse"
        };
        let x = Route::new("10.89.0.0/16".parse().unwrap());
        let y = Route::new("10.90.0.0/16".parse().unwrap());
        let old = Config::new(name)
            .with_address("10.86.2.5/24".parse().unwrap())
            .with_route(x);
        let tun = Tun::create(&old).unwrap();
        let before = held(tun.index());
        assert!(before.2.contains(&x.destination()));
        // The system refuses to add the new route, and to remove it while
        // the change is undone: the old route comes back all the same.
        let new = Config {
            routes: vec![y],
            ..old.clone()
        };
        REFUSED.set(Some(y.destination()));
        let e = tun.apply(&new).unwrap_err();
        REFUSED.set(None);
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        assert!(!e.to_string().contains("undoing"), "{e}");
        assert_eq!(tun.config(), old);
        assert_eq!(held(tun.index()), before);
    }

    #[test]
    #[ignore = "changes the machine: run it in a container or a virtual machine"]
    fn a_route_whose_removal_fails_keeps_its_record() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none()
            && std::env::var_os("NETHERTUN_CONTAINER").is_none()
        {
            eprintln!("skipped: changes the machine");
            return;
        }
        let name = if cfg!(target_os = "macos") {
            "utun"
        } else {
            "nt-kept"
        };
        let x = Route::new("10.93.0.0/16".parse().unwrap());
        let old = Config::new(name)
            .with_address("10.86.4.5/24".parse().unwrap())
            .with_route(x);
        let tun = Tun::create(&old).unwrap();
        // The system refuses to remove the route: it stays, and so does the
        // crate's record of it.
        let new = Config {
            routes: Vec::new(),
            ..old.clone()
        };
        REFUSED.set(Some(x.destination()));
        tun.apply(&new).unwrap_err();
        REFUSED.set(None);
        assert_eq!(tun.config(), old);
        assert!(held(tun.index()).2.contains(&x.destination()));
        assert!(crate::prefer::recorded(tun.index(), &x));
    }

    #[test]
    #[ignore = "changes the machine: run it in a container or a virtual machine"]
    fn a_failed_cleanup_leaves_the_tag_free_for_a_retry() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none()
            && std::env::var_os("NETHERTUN_CONTAINER").is_none()
        {
            eprintln!("skipped: changes the machine");
            return;
        }
        let tag = crate::Tag::new(219).unwrap();
        FAIL_AT.set(Some(Step::Clean));
        // The cleanup failed, not the lock.
        let e = clean(Some(tag)).unwrap_err();
        assert!(
            e.to_string().contains("removing what an earlier run"),
            "{e}"
        );
        // The retry takes the lock the failed call let go of, and cleans.
        drop(clean(Some(tag)).unwrap());
        drop(clean(Some(tag)).unwrap());
    }

    #[test]
    #[ignore = "changes the machine: run it in a container or a virtual machine"]
    fn a_refused_interface_takes_no_tag() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none()
            && std::env::var_os("NETHERTUN_CONTAINER").is_none()
        {
            eprintln!("skipped: changes the machine");
            return;
        }
        let tag = crate::Tag::new(218).unwrap();
        let config = Config::new("nt-refused")
            .with_tag(tag)
            .with_tap_mode(TapMode::Emulated)
            .with_route(Route::new("10.82.0.0/16".parse().unwrap()).with_table(1002));
        let e = Interface::create(&config, Kind::Tap).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        let cleaned = CLEANED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)[usize::from(tag.get())];
        assert_eq!(cleaned, Hold::No, "the refused call took the tag");
    }

    /// An interface over a packet tunnel whose provider is a stand-in and
    /// whose utun is the loopback interface, so that a commit changes
    /// nothing of the machine.
    #[cfg(target_os = "macos")]
    fn handed() -> Interface {
        use crate::sys::apple::{ne, rtsock};
        let provider = ne::fake::provider();
        // SAFETY: the provider is live; the tunnel retains it.
        let system = unsafe { crate::SystemTunnel::apple(provider) };
        ne::fake::release_object(provider);
        let index = rtsock::index_of("lo0").unwrap();
        let sys = Arc::new(sys::Interface::open("lo0", index, Kind::Tun, Some(&system)).unwrap());
        let live = Arc::new(Live::new("lo0".to_string(), index));
        let advertised = advertised(true, &live, &sys, None);
        let mtus = Arc::new(Mtus::holding_reserve());
        let reserve = reserve(Some(&system), &live, &sys, Some(&mtus));
        crate::state::made(&live, Some(&mtus), reserve.as_ref(), None);
        Interface {
            sys,
            live,
            kind: Kind::Tun,
            config: Mutex::new(Config::new("lo0")),
            applying: Mutex::new(()),
            system: Some(system),
            emulator: None,
            mtus: Some(mtus),
            advertised,
            reserve,
            retired: AtomicBool::new(false),
            left: Mutex::new(Left::default()),
            closed: AtomicBool::new(false),
            undoing: AtomicBool::new(false),
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_full_record_of_routes_refuses_a_description_before_installing_one() {
        use crate::sys::apple::ne::fake::{ANSWER, Answer};
        let _serial = crate::state::serial();
        *ANSWER.lock().unwrap() = Answer::Took;
        let t = handed();
        let base = t.config().with_address("127.0.0.1/8".parse().unwrap());
        t.apply(&base).unwrap();
        let r = Route::new("10.74.0.0/16".parse().unwrap());
        let next = Route::new("10.75.0.0/16".parse().unwrap());
        let before = t.sys.pending().unwrap();
        let first = 8_330_000;
        let indices = first..first + u32::try_from(4 * crate::MAX_ENTRIES).unwrap();
        for i in indices.clone() {
            if !crate::prefer::room(i, &r) {
                break;
            }
            crate::prefer::record(i, &r, UNTAGGED);
        }
        let result = t.apply(&t.config().with_route(next));
        crate::state::lock()
            .routes
            .retain(|(i, _, _, _)| !indices.contains(i));
        let err = result.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Refused, "{err}");
        assert!(err.to_string().contains("as many routes"), "{err}");
        assert_eq!(t.sys.pending().unwrap(), before);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn only_a_packet_tunnels_description_can_move_its_resolvers() {
        use crate::sys::apple::ne::fake::{ANSWER, Answer};
        let _serial = crate::state::serial();
        *ANSWER.lock().unwrap() = Answer::Took;
        let t = handed();
        let names = crate::Resolvers::new(["127.0.0.53".parse().unwrap()]);
        let base = Config::new("lo0").with_address("127.0.0.1/8".parse().unwrap());
        t.apply(&base.clone().with_resolvers(names.clone()))
            .unwrap();
        let before = t.sys.pending().unwrap();
        let err = crate::resolver::remove(t.index(), None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Refused);
        let err = crate::resolver::set(t.index(), &names, None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Refused);
        assert!(matches!(
            crate::order::claim(98_021, Some(&names.clone().preferred()), UNTAGGED),
            Err(crate::order::Refusal::Provider)
        ));
        assert_eq!(crate::order::of(t.index()), Some((names, UNTAGGED)));
        assert_eq!(t.sys.pending().unwrap(), before);
        t.apply(&base).unwrap();
        assert!(crate::order::of(t.index()).is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_failed_apply_puts_a_tunnels_settings_back_whole() {
        use crate::sys::apple::ne::fake::{ANSWER, Answer, HANDED};
        let _serial = crate::state::serial();
        *ANSWER.lock().unwrap() = Answer::Took;
        let t = handed();
        let base = Config::new("lo0").with_address("127.0.0.1/8".parse().unwrap());
        t.apply(&base).unwrap();
        let before = t.sys.pending().unwrap();
        HANDED.lock().unwrap().clear();
        // The provider would refuse the settings: resolvers for one domain
        // beside a default route. Undoing the change takes the default
        // route out, which leaves settings the provider would take, with
        // the new resolvers; it is handed nothing.
        let corp =
            crate::Resolvers::new(["127.0.0.53".parse().unwrap()]).with_domain("corp.example");
        let refused = base
            .clone()
            .with_route(Route::new("0.0.0.0/0".parse().unwrap()))
            .with_resolvers(corp);
        let e = t.apply(&refused).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}");
        assert!(!e.to_string().contains("undoing"), "{e}");
        assert_eq!(*HANDED.lock().unwrap(), [false; 0]);
        assert_eq!(t.sys.pending().unwrap(), before);
        assert!(crate::order::of(t.index()).is_none());
        assert_eq!(t.config(), base);
        // A change that set the first MTU and failed after leaves the
        // tunnel without one, as it was, and hands the provider nothing.
        let route = Route::new("10.80.0.0/16".parse().unwrap());
        FAIL_AT.set(Some(Step::AddRoute));
        t.apply(&base.clone().with_mtu(1300).with_route(route))
            .unwrap_err();
        assert_eq!(t.sys.pending().unwrap(), before);
        assert_eq!(t.sys.pending().unwrap().mtu, None);
        assert_eq!(*HANDED.lock().unwrap(), [false; 0]);
        // A change that failed once the provider took it is handed back
        // whole.
        FAIL_AT.set(Some(Step::Check));
        let near = Route::new("127.1.0.0/16".parse().unwrap());
        t.apply(&base.clone().with_route(near)).unwrap_err();
        assert_eq!(t.sys.pending().unwrap(), before);
        assert_eq!(*HANDED.lock().unwrap(), [true, true]);
        // A route the crate moves by itself while a change runs, such as
        // one in reserve, stays where it moved it when the change fails.
        let moved = Route::new("127.2.0.0/16".parse().unwrap());
        let sys = Arc::clone(&t.sys);
        MEANWHILE.set(Some(Box::new(move || {
            tunnel_route(&sys, &moved, true).unwrap();
        })));
        FAIL_AT.set(Some(Step::AddRoute));
        t.apply(&base.clone().with_route(near)).unwrap_err();
        let after = t.sys.pending().unwrap();
        assert_eq!(after.routes, [moved]);
        assert_eq!(
            after,
            sys::handed::Settings {
                routes: vec![moved],
                ..before
            }
        );
        drop(t);
    }
}
