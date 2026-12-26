# Changelog

All notable changes to Nethertun are recorded in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, as Cargo reads versions, a release that changes the API
in a way that breaks code raises the minor version (0.1 to 0.2), and a
patch release (0.1.0 to 0.1.1) breaks nothing. Raising the oldest
supported Rust is not counted as breaking.

## [0.2.1] - 2026-12-27

Windows shows an interface's own name for its network.

### Fixed

- On Windows, the network of a new interface has the interface's name in the
  settings and the network list. It had a name such as `nethertun-new-1a2b-0`
  over Wintun, and `Local Area Connection 12` as a native TAP. Windows takes an
  interface over Wintun for a new network once, and forgets whether it was set as
  public or private.

## [0.2.0] - 2026-12-26

An app holds one tunnel at a time on Android, as it does on Apple platforms.

### Added

- The guide says how to ship a program with the Windows drivers: where to get
  Wintun and `tap-windows6`, where each file goes, and what each licence asks.

### Changed

- **Breaking, on Android:** a second `Tun::create` or `Tap::create` fails with
  `NameInUse` while the app's first tunnel is up, and the first carries on.
  Before, the second took the first one down. To replace a tunnel, change it with
  `apply`, or close it first.
- In an Apple packet tunnel, a second interface with a route or DNS servers of
  the first fails with `NameInUse` too, where it failed with `Refused`.

## [0.1.4] - 2026-12-24

Nethertun works in an app's Network Extension on macOS, inside its sandbox.

### Added

- A tunnel app to start from, in `examples/app`: the engine, and the app around
  it for Android and Apple platforms.
- tvOS, from 17, and visionOS, in an app's packet tunnel, with the same
  capabilities as iOS.
- Scoped routes in a Network Extension's packet tunnel on macOS, so
  `ScopeRoutes` holds there too.
- Handing the tunnel from a Network Extension on macOS to its app by name, in
  the folder that `Setup::with_handover_folder` gives.
- Two columns for macOS in the README's table: for a program that runs as root,
  and for an app's extension.

### Changed

- Where a scoped route and a wider one both lead to a destination, packets hold to
  the smaller of their MTUs on every system but Linux.

### Fixed

**In an app's Network Extension on macOS**

- What the sandbox forbids fails with `Unsupported`, where it failed with other
  errors, and `supported` answers `false` for it: `ChangeRoutes`, `ChangeAddresses`,
  `ChangeResolvers`, `ChangeDomainResolvers` and `ChangeForwarding`.
- Calls with a tag work, `Tag::clean_up` included. They failed with
  `PermissionDenied`.

**In an Apple packet tunnel**

- A route the program added through the interface with `route::add` goes when the
  interface closes.
- A provider that did not clear its settings holds no other interface until it has.

**On every platform**

- A route refused for its MTU no longer takes its tag.
- `Tag::undo` cleans up after earlier runs only where the process holds the tag's
  lock.
- A socket path past the system's limit is refused before anything is made for it.

## [0.1.3] - 2026-12-23

One call undoes what a program set up, before it ends on a signal. Reading a
busy tunnel on macOS takes a fifth of the time.

### Added

- `Tag::undo`, which closes the interfaces and takes back the routes,
  addresses, DNS servers, rules and forwarding the process set up with the
  tag, while its other threads work. The tag has then ended for the process:
  later calls with it, `Tag::clean_up` included, fail with `Stopped`.
- The capability `UndoRun`, which every system has.
- `Route::beside_default`: the routes that take a default route's packets and
  leave the system's default route as it is.
- `Tap::answers_only_for_itself`, which tells whether Linux refused the ARP
  settings that keep the machine's other addresses from a native TAP
  interface's network.
- `SystemResolvers::own`, which marks the DNS servers this process set.
- The example `shut_down`.

### Changed

- `apply` gives an interface its DNS servers again where the system lost them.
  Those another program put in their place stay, as does `/etc/resolv.conf`.
- On macOS, four packets of a TUN interface wait to be read, where it was one,
  and neither a read nor a write copies the packet.

## [0.1.2] - 2026-12-23

Interfaces on Linux can be changed while systemd-resolved is stopped.

### Fixed

- `apply` changes the addresses, routes and other settings of an interface on
  Linux while systemd-resolved is stopped, where the description keeps its DNS
  servers and `without_local_names`. It failed with `Unsupported`.
- `apply` of a description that drops `without_local_names` no longer starts a
  systemd-resolved that was stopped. It fails with `Unsupported` before
  anything changes.

## [0.1.1] - 2026-12-23

Interfaces close from any thread, choose their order against the machine's own
networks, and are repaired by `apply`.

### Added

- `Tun::close` and `Tap::close`, which take an interface away while other
  threads or tasks wait on it, and say what the system refused to give back.
- `Config::with_network_preference`, `without_network_preference` and
  `network_preference`: whether the interface or the machine's own comes
  first where both are in one network.
- `Config::with_advertised_preference`, `without_advertised_preference` and
  `advertised_preference`: the same for routes from router advertisements.
- `Config::without_local_names` and `is_without_local_names`, which keep the
  system's lookups over LLMNR and Multicast DNS off the interface, on Linux
  with systemd-resolved.
- `Tag::clean_up`, which removes what a killed run left without making an
  interface.
- The capabilities `CloseInterface`, `PreferNetworks` and
  `DisableLocalNames`.

### Changed

- `apply` puts right what another program changed of the interface: its
  addresses, routes, MTU, forwarding and lookups of local names, a native TAP
  interface's MAC, and the routing rules its routes need on Linux. So a second
  `apply` of a description with forwarding turns it on again after an
  administrator turned it off. An app's tunnel is the system's to keep.
- `resolver::list` fails where it cannot read a server, where it left the
  server out, and for a file or a list past its bounds. On Linux with
  systemd-resolved it also lists the servers of a plain `/etc/resolv.conf`,
  and a link once for every name and once for its domains.
- `supported` answers `PreferResolvers` as it does `SetResolvers` on Linux.
- A native TAP interface on Linux answers ARP for its own addresses alone, and
  asks from them alone, where the system lets the program set that.
- The routing rules on Linux have priorities from 29000 to 30292, which a
  program can rely on.
- The documentation is shorter and easier to scan. The reference is a page
  on docs.rs too, as the module `reference`.

### Fixed

- A change that fails leaves out of its undoing what another program had
  removed already, and puts back the MTU of each IP version, the link's state
  and the lookups of local names as they were.
- Making a native TAP interface with a MAC on Linux no longer fails now and
  then where udev gives the new link a MAC of its own at the same moment.
- `supported` says that systemd-resolved does not run after it was stopped,
  where making an interface that needs it failed.
- `route::list` and `route::defaults` name the interface and gateway of a route
  through a next hop object on Linux with `nexthop_compat_mode` off, where they
  gave interface 0. They fail where such an object cannot be read.
- `route::list` tells the preference of a route an app's tunnel took from a
  router advertisement.
- An interface gives back an IPv4 address that is alone in its network where
  `/proc/sys` is read-only, as in an ordinary container on Linux.
- An IPv6 route without a gateway, through a native TAP interface on macOS,
  reaches its destinations.
- `route::add` of a direct route on Windows adds it where the program has a
  route through a gateway to the same destination, where it failed with
  `Mismatch`. Beside another program's such route it fails with `Refused`.
- An address on Windows leaves another program's route to its network alone.
- With addresses in several networks, a route to one of them leaves from the
  interface's address in it, on the interfaces the crate makes.
- `system::set_forwarding` fails with `PermissionDenied` where Linux denies the
  write, where it gave `Other`.

## [0.1.0] - 2026-12-23

The first release: virtual network interfaces with the same API on
Linux, macOS, Windows, Android and iOS.

### Added

**Interfaces**

- `Tun` for IP packets and `Tap` for Ethernet frames, made from one
  description, `Config`, and changed with `apply` while they run.
- TAP on every platform: native where the system has it, emulated over
  TUN elsewhere.
- Blocking reads and writes, and async waiting with any runtime.
- `setup` for what a program carries: `wintun.dll` on Windows, and the
  tunnel of a VPN app on Android and iOS.

**Routes, DNS servers and addresses**

- Routes that come before the system's own, or wait in reserve behind
  them, in the same order on every platform.
- Route MTUs, and routes for the sockets bound to an interface alone.
- DNS servers for every name, or for some domains where the system allows
  it.
- Reading and watching the system's interfaces, addresses, routes and DNS
  servers, and changing them on desktops.
- Forwarding, routes from IPv6 router advertisements, and Linux's routing
  rules.

**Sockets**

- `Tun::protect`, which keeps a socket outside the tunnel.
- `system::bind`, which keeps one to an interface.

**Safety**

- Every change is read back, and undone if it fails part way.
- `Tag`, by which the next run removes what a killed run left.
- `Handover`, by which a helper with the system's rights gives its device
  to a process without them.

**Knowing what works**

- `supported` and `Capability`, which tell what a platform can do before a
  program tries it.
- One `Error`, whose `ErrorKind` means the same on every platform.
- A [guide](https://github.com/veiledproject/nethertun/blob/main/GUIDE.md)
  with code for each use, a
  [reference](https://github.com/veiledproject/nethertun/blob/main/REFERENCE.md)
  for each platform, examples, and a skill for coding agents.
