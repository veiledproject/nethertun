# Changelog

All notable changes to Nethertun are recorded in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, as Cargo reads versions, a release that changes the API
in a way that breaks code raises the minor version (0.1 to 0.2), and a
patch release (0.1.0 to 0.1.1) breaks nothing. Raising the oldest
supported Rust is not counted as breaking.

## [Unreleased]

### Changed

- The documentation is shorter and easier to scan. The reference is a page
  on docs.rs too, as the module `reference`.

### Fixed

- `route::list()` names the interface and gateway of a route through a next
  hop object on Linux with `nexthop_compat_mode` off, where it gave
  interface 0.
- An interface gives back an IPv4 address that is alone in its network where
  `/proc/sys` is read-only, as in an ordinary container on Linux.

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
