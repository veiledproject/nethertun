# Changelog

All notable changes to Nethertun are recorded in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, as Cargo reads versions, a release that changes the API
in a way that breaks code raises the minor version (0.1 to 0.2), and a
patch release (0.1.0 to 0.1.1) breaks nothing. Raising the oldest
supported Rust is not counted as breaking.

## [0.1.0] - 2026-12-22

### Added

- TUN and TAP interfaces on Linux, macOS, Windows, Android and iOS, made
  from a description, `Config`, and changed to a new one with `apply`,
  from any thread, with the result read back after every change and a
  change that fails undone whole, a handed tunnel's settings included. A
  TAP interface is native or emulated over TUN, chosen by `TapMode`;
  native on Linux, on macOS over a pair of `feth` interfaces, and on
  Windows through `tap-windows6`. Only a native Windows process can
  install the package with `install_tap_driver` or make a native adapter.
  Under x64 emulation on Arm, automatic TAP uses Wintun. A native
  adapter takes a new MAC while it runs and reports it through
  `Tap::mac`. The crate waits up to
  5 s for the adapter to connect before setting the first MAC and again
  after a restart. A change that leaves it down fails. Windows takes
  Wintun beside the program, or carried in it and written to a folder of
  the crate's in Program Files, made open to administrators and the
  system alone. The process keeps one copy of Wintun loaded and
  refuses a switch to another. Under x64 emulation it allows up to one
  second for Wintun cleanup after each adapter creation or close.
  On Android and iOS the interface is the tunnel the
  system hands a VPN app, `SystemTunnel`, which holds its own reference
  to what the system handed, as is a Network Extension's on macOS. `Tun::config` and the `without_` calls of
  `Config` give the description to change one part of.
- `setup` and `Setup`: what a program carries for its system, given once
  at its start, each part taken where it applies and ignored elsewhere,
  so the same code builds and runs on every system.
- A skill for coding agents, `skills/nethertun/SKILL.md` in the package,
  which the guide says how to use.
- One API and one effect on every system, with `supported` and
  `Capability`, among them `Capability::ALL`, saying beforehand where a
  call fails with `Unsupported`. Each capability is one thing a program
  can do, with reading and changing apart, the core that works on every
  system first, and a test of its own on each system. Every error is the crate's own `Error`,
  whose `ErrorKind` means the same on every system, whose source is the
  system's error and whose `raw_os_error` its code. A table of the
  features on each system in the README, which the tests hold to
  `supported`.
- Routes as the program describes them, with a gateway, preference,
  table, scope and MTU, through the interface or, with `route::add` and
  `route::replace`, through any other. Routes to one destination are
  taken in one order on every system: the program's preferred route,
  then its route without a preference, then the system's own, then its
  route in reserve. A route's MTU holds on every system, by the kernel on
  Linux and by the crate on its own interfaces elsewhere. Scoped routes
  serve only the sockets bound to their interface, through tables and
  rules on Linux and metrics on Windows. On macOS, through the primary
  interface, sockets bound to none take them too. Two programs'
  routes to one
  destination keep the same order, then that of the program that came
  first: each process publishes the routes it holds, its scoped routes
  included. A scoped route on a row another program put there is refused
  only while that program runs, and where a running program's routes
  cannot be read, a change that needs them fails rather than take them
  for the system's. A route the system cannot hold as described fails
  before anything changes, and through an emulated TAP interface, a
  route in a table of its own or scoped fails with `Unsupported`. On
  macOS a removal of a scoped route or an address fails only where what
  it removes stays, and an address's removal tried again after a failure
  part way also takes the route the address brought. A direct helper
  route that may belong to another process's address stays in place.
  On Linux a change of MTU that would erase IPv6 settings is refused.
  So is adding the same route again with a different tag, MTU or
  on-link setting. A description installs direct routes before those
  that reach a gateway through them.
  A tunnel's routes in reserve and routes from advertisements change
  independently of a description in progress.
- Router advertisements and redirects ignored, with
  `RouterAdvertisements::Ignore`, on every system.
- Routes alone from router advertisements, `RouterAdvertisements::RoutesOnly`,
  read and set by the crate from the advertisements the program writes,
  at most 32 from one advertisement, which withdraws at most 256; a
  change that fails puts back the routes it withdrew as the
  advertisements written since left them. A description can take
  over a learned route. A separate `route::add` for it is refused.
- The system's routes, default routes and resolvers, with `route::list`,
  `route::defaults` and `resolver::list`, and its interfaces and
  addresses, in the module `system`, read on every system, and a watch
  told of their changes at once, or, on a phone that gives no source of
  changes, by comparing what the system holds every 250 ms.
- Async waiting, the same on every system and with any runtime:
  `Device::poll_readable` and `route::Watch::poll_changed` wake a task
  once the device has something to read or a change comes. On Linux,
  macOS, Android and iOS a device also gives its descriptor through
  `AsFd`.
- DNS servers of the interface, for every name or for some domains, with `Config::with_resolvers`
  and `resolver::set`, taken in one order for the same names, and on
  Linux put back only where the system still holds what the crate set,
  with no write over an `/etc/resolv.conf` another program wrote;
  addresses of any interface with `system::add_address`, an address
  given again with its tag keeping its record; forwarding for one
  interface and for the system, recorded for each IP version it changes,
  and turned back even where an interface added since has a name no
  record keeps. On macOS a packet tunnel takes resolvers through its
  description alone and cannot share their names with another set.
  On macOS and Windows an address recorded by an earlier process
  waits for cleanup under the original tag before replacement.
- Bounds on addresses, routes, name servers and domains while a
  description is built. A description that exceeds a limit fails as a
  whole. Interface names cannot start with a hyphen. Windows refuses
  a read count larger than the device buffer and reports the pending
  write and link state when a TAP write times out.
- Readiness that never waits past its timeout, on every system: where
  the crate reads packets on their way for the program, `readable` and
  `poll_readable` take them with reads that never wait, and the crate's
  own answers are written without waiting, or lost where the device has
  no room.
- `system::bind`, which keeps a socket to one interface, and
  `Tun::protect`, which keeps one out of the interface, on every system.
  A bound socket's packet leaves by no other interface where no route
  leads there, a VPN app's on Android included, from Linux 5.7. An app on
  Android holds scoped routes of IPv4 from the same version.
- A native TAP interface goes on across a restart of its adapter by
  Windows, as when it joins a bridge, and gets its addresses, routes, MTU
  and resolvers again.
- Linux's routing rules, tagged, and read back with `rule::list`; a
  rule for table 0, which the kernel would give a table of its own
  choosing, is refused.
- `Handover`: a device handed from a helper with the system's rights to
  an engine of one account, by its descriptor on Linux and
  through a relay where the crate does in the device what the system does
  not. The two find each other by a name, where the crate picks the place
  on each system, on iOS in the folder of an app group that
  `Setup::with_handover_folder` names, or at a path of the program's own. `send` returns once
  the engine closes its device, on every system, one at a time: a second
  send of the same handover from another thread fails with `Refused`.
  `stop` ends it. A full device may drop a relayed packet.
  On Linux the interface goes when the helper's
  interface drops, even where the engine still holds the descriptor or
  made it persistent. A path's folder that its group or others may
  write is refused.
- Tags, by which the next run removes what a killed run left: routes,
  rules, addresses, resolvers, forwarding and the system's routes the
  crate changed. Where the system keeps a record of it, one running
  process at a time holds a tag, from its first call that names it once
  the call's arguments pass their checks and the system supports what
  it asks. A record longer than the crate writes is moved aside as
  `tag-<n>.long`. Each network namespace on Linux, and each start of the
  machine on macOS, has records of its own. Resolvers are set in the
  machine's own network namespace alone, and on Linux a process makes its
  changes in one network namespace, that of its first.
- Examples of each major use, an async task among them, and a guide to
  each, `GUIDE.md`, which is the `guide` module on docs.rs.
