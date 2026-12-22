<img src="https://raw.githubusercontent.com/veiledproject/nethertun/main/assets/nethertun.svg" alt="" width="96" height="96">

# Nethertun

**One virtual network interface for all your platforms.**

Ethernet leads to a wire. Wi-Fi leads to the air. Nethertun leads to your
software, on Linux, macOS, Windows, Android and iOS.

![A device with Ethernet, Wi-Fi and a virtual interface from Nethertun, which leads to your software.](https://raw.githubusercontent.com/veiledproject/nethertun/main/assets/nethertun-diagram.svg)

Nethertun is a Rust crate for TUN and TAP interfaces. `Tun` carries IP
packets, and `Tap` carries Ethernet frames, on every system, phones
included. A program describes the interface it wants, and Nethertun
creates it, sets its MTU, addresses, routes and DNS servers, and brings
it up. The
program then reads and writes one packet or frame per call.

```sh
cargo add nethertun
```

```rust,no_run
use nethertun::{Config, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::new("tun0")
        .with_mtu(1400)
        .with_address("10.7.0.1/24".parse()?)
        .with_route("10.8.0.0/16".parse()?);
    let tun = Tun::create(&config)?;
    let mut packet = vec![0; 65_535];
    let n = tun.read(&mut packet)?;
    tun.write(&packet[..n])?;
    Ok(())
}
```

## The same code on every system

A VPN client's interface to a company's network, written once for Linux,
macOS, Windows, Android and iOS:

```rust,no_run
use std::net::UdpSocket;

use nethertun::{Capability, Config, Resolvers, Route, Tun, supported};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // What a system cannot do is asked at run time, not compiled out:
    // the names under one domain alone go to the tunnel's DNS server where
    // the system can hold that, and every name elsewhere.
    let resolvers = Resolvers::new(["10.9.0.1".parse()?]);
    let resolvers = if supported(Capability::SetDomainResolvers) {
        resolvers.with_domain("corp.example")
    } else {
        resolvers.preferred()
    };
    let config = Config::new("tun0")
        .with_address("10.9.0.2/24".parse()?)
        // Taken over any route of the system's own to the same network.
        .with_route(Route::new("10.8.0.0/16".parse()?).preferred())
        // Taken only where the system has no route of its own there.
        .with_route(Route::new("10.0.0.0/8".parse()?).reserve())
        .with_resolvers(resolvers);
    // A phone's VPN app gives `nethertun::setup` the tunnel the system
    // handed it, once at its start. Nothing here changes.
    let tun = Tun::create(&config)?;

    // The connection that carries the tunnel stays on the uplink.
    let uplink = UdpSocket::bind("0.0.0.0:0")?;
    tun.protect(&uplink)?;
    Ok(())
}
```

Each system gets there its own way. Linux holds the preferred route in
routing tables and rules of Nethertun's own, Windows in the metrics it
compares, macOS by putting it in place of the system's route, and a
phone's tunnel in its settings; the route in reserve waits behind the
system's own on each. One suite of tests runs the same scenarios on
every system to hold them to the same effect, and the table under
[Features by system](#features-by-system) shows what each supports.

[The guide](GUIDE.md) walks through every use with code, the most common
first: a VPN client, a split tunnel, the packet loop, changes, errors,
routes, the uplink, TAP interfaces, phones, handing a device on and
routers. The [examples](#examples) carry each one further as a program to
run.

**Using a coding agent?** Point it to the
[Nethertun skill](skills/nethertun/SKILL.md): what to know to write a
program that leaves the machine's network as it found it.

## What it does

- **One API for every system.** Every type and function exists on
  every system, so a program needs no code of its own for any of them.
  What a system lacks, Nethertun builds where the system offers a way,
  such as a route's MTU, scoped routes on Linux and Windows, or keeping a socket out
  of an interface on a desktop. What a system cannot do at all fails with
  the error kind `Unsupported`, and `nethertun::supported` says so
  beforehand. A wrong argument fails with `InvalidInput` on every system
  before anything is asked of it. Give an address only one prefix
  length in a description. To change it, remove the old prefix first.
  A description holds up to 1,024 addresses and 1,024 routes. Once
  either limit is exceeded, build a new description. The crate refuses
  the whole change, even after a later removal.
- **One setup, where a system needs one.** What a program carries for
  its system, it gives `nethertun::setup` once at its start: a
  `wintun.dll` carried in the binary for Windows, and the tunnel a phone
  hands a VPN app. Each part takes effect where it applies and is ignored
  elsewhere, so the same code builds and runs on every system. A desktop
  program that ships `wintun.dll` beside itself needs no setup.
- **A description, not a sequence of calls.** `Tun::create` and
  `Tap::create` make an interface from a `Config`; `apply` changes a
  running interface to a new description, doing only what differs, and
  `config()` with the `without_` calls gives the description to change.
  `route::add`, `route::replace` and `route::remove` run one at a time
  in a process, and a description that names a route the program added
  beside it under another tag fails with `Refused`. On Linux remove
  a separately added route before changing its tag, MTU or on-link
  setting. Otherwise the kernel may keep both copies, so Nethertun
  refuses the change.
- **Checked results.** After every change, Nethertun reads back what the
  system holds, and fails with `Mismatch` where it differs from what was
  set. A change that fails part way is undone; where the undoing itself
  falls short, the error says so, and part of the change may remain.
- **A clean start after a crash.** Routes carry the program's `Tag`, and
  the next run with the same tag removes what a run that was killed left
  behind. On the desktop systems, which keep a record of it, one running
  process at a time holds a tag, so a second process with it fails rather
  than remove the first one's routes. A process takes the tag at its
  first tagged call, removals included, once the call's arguments pass
  their checks and the system supports what it asks, before anything
  else. If a tag's record is longer than Nethertun writes, a call
  with that tag moves it aside as `tag-<n>.long` and fails. The next
  call starts without it. Checking another tag's record for an address
  fails in that case and leaves the record in place. The tags' records
  are kept in `/run/nethertun` on Linux, in a folder for each network
  namespace, and in `/var/db/nethertun` on macOS, in a folder for each
  start of the machine, so no run acts on the records of another
  namespace or of an earlier start of the machine. A container whose
  `/run` is kept on disk needs a `tmpfs` there for that: its records
  would outlive the machine's restart. The folder must belong to the
  process's own account; where it does not, a tagged call fails with
  `PermissionDenied` before it changes anything. On Linux a tag held in
  one network namespace is free in another. Let the processes of one
  network namespace share `/run/nethertun` and a process namespace:
  the crate cannot see a process of another process namespace, as of
  another container, and takes one that set an interface's resolvers as
  running while the system has the interface. The next run with the same
  tag takes them back, so give a tag to a program that sets resolvers in a
  container that shares the machine's network. Before Linux 5.14 the
  kernel does not tell a network namespace from an earlier one that had
  its number. There, a run with a tag that cannot see that it is in the
  machine's own, as in a container, removes the routes and rules a
  killed run left, and leaves the addresses and the forwarding it set. On
  Windows the resolvers a killed run left outlast a restart of the
  machine, and without a tag nothing removes them.
- **One error type.** `nethertun::Error` has a kind that means the same
  on every system, says what was being done to which interface, and
  carries what the system reported as its source, with its code from
  `raw_os_error`.
- **Routes as the program describes them.** A route is a destination
  with the gateway, preference, table and MTU the program sets;
  Nethertun sets it as it is and decides nothing of it. In place of a
  metric, which each system compares its own way, routes to one
  destination are taken in one order on every system: the program's
  `preferred` route, then the program's route without a preference, then
  the system's own, then the program's route in `reserve`, with one of
  each from the program.
- **One order on every system, held each system's way.** Linux holds it
  with tables and rules of Nethertun's own and the highest metric.
  Windows holds it with the metrics it compares, raising those of the
  routes after a route of the program's where the interface's own metric
  would put it after them. macOS holds it by putting the first route in
  the place of the system's route and scoping the others to their
  interfaces. A phone's tunnel takes all its routes over the system's,
  and Nethertun holds a route in reserve out of it while the system has
  its own.
- **Route MTUs and scoped routes.** A route's MTU holds on
  every system: a packet that may be fragmented is sent in fragments no
  longer than it, and the sender of one that may not is told it. Linux
  does this itself; elsewhere Nethertun does it on the interfaces it
  made. A scoped route serves only the sockets bound to its interface:
  through a table and rule of Nethertun's own on Linux, and on Windows
  through the highest metric and a copy of the other sockets' route. On
  macOS, through the primary interface, sockets bound to no interface
  take it too. A scoped route chooses the sockets that use it, and does
  not limit where they can go: see `system::bind`. A packet tunnel on
  macOS has no scoped routes, and one on Android has them for IPv4 alone,
  from Linux 5.7.
- **The machine's own routes.** `route::add` sets a route through any
  interface, such as a host route through the machine's uplink, and
  `route::replace` puts one in place of the system's, such as a default
  route through another gateway, with no moment without a route,
  but on macOS where a direct route and one through a gateway trade places.
  `route::list`, `route::defaults` and `route::Watch` show the system's
  routes, its default routes and their changes, and the `system` module
  its interfaces with their MTU and kind, its addresses and forwarding,
  so a program can follow the uplink as it chooses. Reading routes,
  interfaces and addresses works on every system, the phones included;
  an app on iOS may not read forwarding, and one on Android reads through
  the `VpnService` it gives the setup. `route::Watch` tells a
  change at once where the system tells of it; on a phone that gives
  no source of changes, it compares what the system holds every 250 ms,
  and a change undone between two looks goes unseen. Routing tables `0x5654_0000` to `0x5657_ffff` are
  Nethertun's own, and a route or rule that names one fails with
  `InvalidInput`, as does a gateway of the other IP version, or one that
  is unspecified, multicast or broadcast. A route cannot explicitly
  name table 0, the main table (254) or the local table (255). Leave
  the table unset for normal routing.
- **Handing a device on.** A helper with the system's rights makes the
  interface and hands its device, with `Handover`, to an engine running
  as an account of its own, which alone may take it; the engine reads
  and writes the packets with no rights of its own. The two find each
  other by a name, and Nethertun picks where each system listens for
  it: a folder of its own that only root may write on Linux and macOS,
  an abstract socket on Android, a named pipe on Windows, and on iOS the
  folder of the app group that the program names; a helper
  without root hands over to its own account, at a path in a folder of
  its own. On Linux the device's descriptor passes over a Unix socket,
  and whether it blocks is one setting for the helper and the engine;
  the interface goes when the helper's interface drops, even where the
  engine still holds the descriptor or made the interface persistent;
  after a helper that was killed, the engine keeps the interface while
  it holds the descriptor. Where Nethertun does work in the device, for
  an emulated TAP interface, route MTUs, or advertisements the interface
  ignores or takes routes alone from, and on macOS, on iOS between an app and its extension, on Android
  between the processes of one app, and on Windows, where Wintun lets no session be handed on, the helper relays the
  packets behind the same calls. A relay is the device's only reader
  while it runs. A full device can drop a relayed packet.
  The engine takes a device only from a helper: by name,
  one running as root, on Android a process of its own app's user or of
  the system's account, on iOS one that reaches the group's folder, or on
  Windows one running as an elevated
  administrator or as the system; by path, one running as root or
  owning the socket's folder. One helper at a time listens at a name or
  path, and a second fails with `NameInUse`; one `send` of a handover
  runs at a time, and a second fails with `Refused`.
- **DNS servers.** `Config::with_resolvers` sets the interface's DNS
  servers, called resolvers in the API, on every system. The system asks
  them while the interface is up, for every name or, with
  `Resolvers::with_domain`, for the names under some domains alone. A
  server must name a host. An unspecified or multicast address or the
  IPv4 limited broadcast fails with `InvalidInput`. Nethertun sets them
  through systemd-resolved on Linux, an entry of its own in the
  configuration store on macOS, the Name Resolution Policy Table on
  Windows, and the tunnel's own settings on Android and iOS, and takes
  them back when the interface drops. On macOS a process without a tag
  has entries of its own, as on Windows. On Linux without
  systemd-resolved it writes them in `/etc/resolv.conf`, for every name,
  and puts the file back as it was, from a copy kept in
  `/var/lib/nethertun`, which outlives a restart of the machine, unless
  another program has written the file since. Nethertun never writes
  over such a file. Until the last set goes, a change that would write
  servers fails with `Refused`. A set may still wait its turn. If taking
  back the first set would put a waiting one in its place, remove the
  waiting set first. After an edit, release the last set with
  `resolver::remove`. An `apply` that would release it fails with
  `Refused`, since undoing a later step could overwrite the edit.
  Setting resolvers through an `/etc/resolv.conf` that is a link fails
  with `Unsupported`, as `supported` says. `resolver::list` can still
  read through the link. A file over 64 KiB is refused in the same way.
  systemd-resolved and `/etc/resolv.conf` serve the machine's own
  network namespace, so in another, such as one of `ip netns` or a
  container that shares the machine's files, setting resolvers fails
  with `Unsupported`, and `supported` says so. Nethertun tells the
  machine's own by its first process, or by systemd's sockets where it
  may not read that process. Where it may not and systemd does not run,
  it takes the process to be in the machine's own. A container's first
  process is its own, so a container with a network of its own sets the
  resolvers of its own `/etc/resolv.conf`. Through systemd-resolved it
  puts back the link's lists of servers and domains and its DNS
  default-route setting, each only where the link still holds what
  Nethertun set. If another program changed those settings, `apply`
  cannot change the resolvers and a set cannot move between links. Both
  fail with `Refused`. Take the sets back with `resolver::remove`,
  waiting sets first. On Linux one running process at a time holds an
  interface's resolvers, and another's set fails with `Refused`. For the
  same names, the system asks one set, in one order on every system: the
  program's `preferred` resolvers, then its resolvers without a
  preference, then its own; the program gives one set of each, and
  Nethertun gives the system the first alone, and the next when it goes.
  Sets for other domains stand apart, and one that shares a domain with
  another fails with `Refused`, since that domain would have two first
  sets. On macOS a packet tunnel takes its resolvers through its
  description alone. It cannot share a set of names with another
  interface. For an interface such as the uplink, `resolver::set` gives
  it resolvers and `system::add_address` an address. Both take a tag for
  cleanup after a crash. `system::remove_address` takes back only an
  address the program added with the same tag. An address the interface
  held already stays. On macOS and Windows, if a tagged address went
  outside the crate, remove its record with the same tag before adding
  it under another tag, without a tag or through a description. The
  check includes records left by processes that have exited.
  `resolver::list` reads the servers the system asks for every name on
  every system, on Android each network's and on iOS the system's, and
  those for some domains alone on Linux, macOS and Windows.
- **Keeping a connection on the uplink.** `system::bind` binds a socket
  to an interface whatever the routes say, such as a connection that
  must keep to the uplink while a route through a gateway takes
  everything else; on Android, to the network on that interface. Where
  no route of the interface leads to a packet's destination, the packet
  leaves by no other: it enters the interface, as in a tunnel on iOS, or
  sending it fails, as the documentation of `system::bind` lists for
  each system. An Android device with a kernel before Linux 5.7 is the
  exception.
  `Tun::protect` keeps a socket out of the interface: through the system
  on Android and iOS, and on a desktop by binding it to the interface of
  the system's first default route that leaves by another. Both work on
  every system. Any socket that gives its descriptor or handle will do,
  such as one a networking library hands a program.
- **Forwarding.** `Config::with_forwarding` sets it for one interface where
  the system has it, and `system::set_forwarding` for the system, which
  reads the result back and fails with `Mismatch` where it differs. On
  Linux an interface's own IPv6 forwarding is its `force_forwarding`,
  from Linux 6.17; Nethertun never writes the interface's IPv6
  `forwarding`, which forwards nothing by itself, and at whose every
  write the kernel drops the default routes that every interface learned
  from router advertisements. A change of the system's forwarding puts
  back every setting it also changes, each interface's included, and is
  refused before it is made where an interface's name could not be
  recorded; turning it back leaves such an interface out, and it takes
  the system's setting. On Linux, asking for forwarding of an IP version
  the system lacks fails with `Unsupported` before anything changes.
  Where one version fails, the other is put back on every system. On Windows the system's
  forwarding changes on every interface or on none. With a tag, a later
  run puts back what a killed run changed.
- **Routes from router advertisements.** With
  `RouterAdvertisements::RoutesOnly`, an interface takes the routes named
  in the advertisements the program writes into it, to prefixes at least
  as long as the program allows, through the router, and nothing else of
  them: no address, no
  default route and no route of their prefixes. Nethertun reads each
  advertisement itself and sets its routes, removing each when its
  lifetime ends, since most systems take all of an advertisement or
  none of it. One advertisement gives at most 32 routes, and withdraws
  at most 256. A longer shortest prefix set later takes back the routes
  it then leaves out, and a change that fails puts back a route it
  withdrew as the advertisements written since left it: with the
  lifetime the last of them gave it, or not at all where the last
  withdrew it. To take over a learned route, put it in the description.
  A separate `route::add` for it fails with `Refused`.
- **Linux's routing rules**, which no other system has.

## Features by system

The core comes first: an interface with its addresses, routes and DNS
servers, for part of the traffic or all of it. The first two parts work
on every system. The last is for special cases, which each system allows
or not. Each row is something a program can do. Its flag is a variant of
`Capability`, and `nethertun::supported(Capability::SetResolvers)`, for
one, tells at run time whether the system has it.

✅ works, as its note says where it has one. ❌ fails with the error
kind `Unsupported`, except that asking for a name is never an error. A
number points to a note below the table, which says where Nethertun
emulates, which condition applies, what still fails with `Unsupported`,
or why a system cannot. The tests hold the table to the code on every
system.

| Feature | Flag in `Capability` | Linux | macOS | Windows | Android | iOS |
|---------|------|:-----:|:-----:|:-------:|:-------:|:---:|
| **The core, on every system** | | | | | | |
| Create a TUN interface, which carries IP packets | `CreateTun` | ✅ | ✅ | ✅ | ✅¹ | ✅¹ |
| Create an emulated TAP interface, which carries Ethernet frames of IPv4 and IPv6 | `CreateEmulatedTap` | ✅² | ✅² | ✅² | ✅² | ✅² |
| Give it IPv4 and IPv6 addresses | `SetAddresses` | ✅ | ✅ | ✅ | ✅ | ✅ |
| Set its MTU | `SetMtu` | ✅ | ✅ | ✅ | ✅ | ✅ |
| Route chosen networks through it, for a split tunnel | `SetRoutes` | ✅ | ✅ | ✅ | ✅ | ✅ |
| Route all traffic through it, for a full tunnel | `RouteAllTraffic` | ✅ | ✅ | ✅ | ✅ | ✅ |
| Set its DNS servers | `SetResolvers` | ✅³ | ✅ | ✅ | ✅ | ✅ |
| Update its addresses, routes and DNS servers while it runs | `UpdateWhileRunning` | ✅ | ✅ | ✅ | ✅ | ✅ |
| Keep a connection outside the tunnel | `ProtectSocket` | ✅⁴ | ✅⁵ | ✅⁴ | ✅ | ✅ |
| Bind a socket to an interface | `BindSocket` | ✅⁶ | ✅ | ✅ | ✅⁷ | ✅⁸ |
| Watch interfaces, addresses and routes for changes | `WatchChanges` | ✅ | ✅ | ✅ | ✅ | ✅ |
| Clean up after a crash | `CleanUpAfterCrash` | ✅ | ✅ | ✅ | ✅ | ✅ |
| **More, on every system** | | | | | | |
| Put a route before the system's own | `PreferRoutes` | ✅ | ✅⁹ | ✅¹⁰ | ✅ | ✅ |
| Keep a route in reserve, after the system's own | `ReserveRoutes` | ✅ | ✅¹¹ | ✅ | ✅¹² | ✅¹² |
| Give a route to the sockets bound to the interface alone | `ScopeRoutes` | ✅¹³ | ✅¹⁴ | ✅¹⁵ | ✅¹⁶ | ✅¹⁷ |
| Put its DNS servers before those of other interfaces | `PreferResolvers` | ✅ | ✅¹⁸ | ✅ | ✅ | ✅ |
| Give a route an MTU of its own | `SetRouteMtus` | ✅ | ✅¹⁹ | ✅¹⁹ | ✅¹⁹ | ✅¹⁹ |
| Set the MAC address of a TAP interface | `SetMac` | ✅ | ✅ | ✅²⁰ | ✅ | ✅ |
| Hand the interface over to another process | `HandOverDevice` | ✅²¹ | ✅²² | ✅²³ | ✅²⁴ | ✅²⁵ |
| Ignore IPv6 router advertisements | `IgnoreAdvertisements` | ✅ | ✅ | ✅ | ✅²⁶ | ✅ |
| Take only the routes from IPv6 router advertisements | `UseAdvertisedRoutes` | ✅²⁷ | ✅²⁷ | ✅²⁷ | ✅²⁷ | ✅²⁷ |
| Read the system's interfaces | `ReadInterfaces` | ✅ | ✅ | ✅ | ✅ | ✅ |
| Read the addresses of every interface | `ReadAddresses` | ✅ | ✅ | ✅ | ✅ | ✅ |
| Read the system's routes | `ReadRoutes` | ✅ | ✅ | ✅ | ✅ | ✅ |
| Read the DNS servers in use | `ReadResolvers` | ✅ | ✅ | ✅ | ✅ | ✅ |
| **For special cases, where the system allows it** | | | | | | |
| Create a native TAP interface, which carries frames of every EtherType and can be bridged | `CreateNativeTap` | ✅ | ✅²⁸ | ✅²⁹ | ❌³⁰ | ❌³⁰ |
| Choose the interface's name | `ChooseName` | ✅ | ❌³¹ | ✅ | ❌³¹ | ❌³¹ |
| Set DNS servers for some domains alone, for split DNS | `SetDomainResolvers` | ✅³² | ✅³³ | ✅ | ❌³⁴ | ✅³⁵ |
| Set forwarding for the interface alone | `SetInterfaceForwarding` | ✅³⁶ | ❌³⁷ | ✅ | ❌³⁸ | ❌³⁸ |
| Read whether the system forwards packets | `ReadForwarding` | ✅ | ✅ | ✅ | ✅ | ❌³⁹ |
| Read the DNS servers of some domains alone | `ReadDomainResolvers` | ✅³² | ✅ | ✅ | ❌³⁴ | ❌⁴⁰ |
| Change the routes of other interfaces | `ChangeRoutes` | ✅ | ✅ | ✅ | ❌⁴¹ | ❌⁴¹ |
| Change the addresses of other interfaces | `ChangeAddresses` | ✅ | ✅ | ✅ | ❌⁴¹ | ❌⁴¹ |
| Change the DNS servers of other interfaces | `ChangeResolvers` | ✅³ | ✅ | ✅ | ❌⁴¹ | ❌⁴¹ |
| Change the DNS servers of some domains alone on other interfaces | `ChangeDomainResolvers` | ✅³² | ✅ | ✅ | ❌⁴¹ | ❌⁴¹ |
| Change whether the system forwards packets | `ChangeForwarding` | ✅ | ✅ | ✅ | ❌⁴¹ | ❌⁴¹ |
| Change the MTU of a route through other interfaces | `ChangeRouteMtus` | ✅ | ❌⁴² | ❌⁴³ | ❌⁴¹ | ❌⁴¹ |
| Use Linux's routing rules and tables | `UseRoutingRules` | ✅ | ❌⁴⁴ | ❌⁴⁴ | ❌⁴⁴ | ❌⁴⁴ |

1. Through the tunnel the system makes for a VPN app: `VpnService` on
   Android, a packet tunnel provider on iOS.
2. Over a TUN interface, so it cannot join a bridge of the system's.
   `Tap::create` takes a native TAP interface instead where
   `CreateNativeTap` is supported, unless told otherwise. Through an
   emulated one, a route in a table of its own, or scoped, fails with
   `Unsupported`, since the emulator finds next hops by destination
   alone.
3. Where `/etc/resolv.conf` is not a link or systemd-resolved runs:
   through systemd-resolved where it runs, and otherwise through the
   file. A link there is a resolver manager's, which Nethertun leaves
   alone. In the machine's own network namespace alone.
4. By binding it to the interface of the system's first default route
   that leaves by another interface.
5. By binding it to the interface of the system's first default route
   that leaves by another interface. In a program set up with a Network
   Extension's packet tunnel, the provider's own sockets leave outside
   the tunnel already.
6. The socket enters the interface for any IPv4 destination, whatever
   routes it has.
7. To the system's network on that interface. A socket bound to the
   program's own tunnel enters it for any IPv4 destination, whatever
   routes it has, from Linux 5.7; before that, one no route of the
   tunnel leads to leaves by the network beneath.
8. A socket bound to a tunnel enters it for any destination, whatever
   routes the tunnel has.
9. Nethertun puts the route in place of the system's route to the same
   destination while it lives, and puts the system's back.
10. Windows adds an interface's own metric to its routes'. Where a route
    of the program's through an interface would not come first,
    Nethertun raises the metrics of the routes after it just enough, and
    puts the system's back when it goes.
11. Nethertun follows the routing socket, and puts the route in place
    when the system's route goes.
12. A tunnel takes every route of its own over the system's, so
    Nethertun holds the route out of it while the system has a route to
    its destination through another interface, and puts it in when the
    system has none.
13. Through a routing table and rule of Nethertun's own for the
    interface.
14. Where the program is not set up with a Network Extension's packet
    tunnel, every route of whose tunnel serves every socket. Through the
    primary interface, the one of the system's first default route,
    sockets bound to no interface take the route too, since macOS looks
    their routes up on that interface.
15. Nethertun gives the route the highest metric, which a socket bound
    to the interface still takes, and where no other route to the
    destination is there, adds a copy of the route other sockets take
    there otherwise. Where that route leaves by the same interface, or
    none covers the destination, other sockets take the scoped route
    too.
16. Of IPv4, from Linux 5.7; one of IPv6 fails with `Unsupported`. Bound
    sockets enter the tunnel with or without this one. Nethertun keeps
    it from every other socket, and `route::list` leaves it out.
17. Bound sockets enter the tunnel by a route of iOS's own, with or
    without this one. Nethertun keeps this one from every other socket,
    and `route::list` shows iOS's in its place.
18. In a program set up with a Network Extension's packet tunnel,
    through the description alone: another set for the same names is
    refused.
19. Nethertun sends a packet that may be fragmented in fragments no
    longer than the MTU, and tells the sender of one that may not, as
    Linux does itself.
20. A running TAP adapter takes a new MAC by restarting beneath the
    program's device.
21. The device's descriptor passes to the engine. Where Nethertun does
    work in the device, for an emulated TAP interface, route MTUs, or
    advertisements the interface ignores or takes routes alone from, the
    helper relays the packets through a pair of sockets instead.
22. The helper relays the packets through a pair of sockets, behind the
    same calls.
23. Wintun lets no session be handed on, so the helper relays the
    packets through a named pipe open to the engine's account alone.
24. Between the processes of one app, which share its user; the helper
    relays the packets through a pair of sockets, since the crate holds
    a tunnel's packets to its route MTUs.
25. Between an app and its extension, in the folder of their app group
    that `Setup::with_handover_folder` names. The extension relays the
    packets.
26. Nethertun keeps the advertisements and redirects the program writes
    from the system, which an app cannot tell to ignore them.
27. Nethertun reads the advertisements the program writes, takes the
    routes they name through the router, and lets nothing else of them
    reach the system.
28. Where the program is not set up with a Network Extension's packet
    tunnel, which carries IP alone: a pair of `feth` interfaces, read
    and written through BPF.
29. Where the package of OpenVPN's `tap-windows6` driver is in the
    driver store and the program runs natively. Windows lets only a
    native process install the package with `install_tap_driver` or make
    an adapter from it. Under x64 emulation on Arm, `TapMode::Auto` uses
    Wintun.
30. The system has no TAP interface; an app gets an IP tunnel alone.
31. The system names the interface itself. Asking for a name is no
    error: the interface tells the one it got.
32. Where systemd-resolved runs, in the machine's own network namespace
    alone.
33. In a program set up with a Network Extension's packet tunnel, not
    beside a default route through the tunnel, where the system asks the
    tunnel's DNS servers for every name.
34. The system gives every name to a network's DNS servers, whatever its
    domain.
35. Not beside a default route through the tunnel, where the system asks
    the tunnel's DNS servers for every name.
36. IPv6 for one interface from Linux 6.17, which forces it; before
    that, IPv6 follows the system's setting.
37. macOS forwards for all interfaces at once; `system::set_forwarding`
    sets it.
38. An app may not change how the system forwards.
39. The system does not tell an app.
40. iOS tells an app only the DNS servers it asks for every name.
    `resolver::list` leaves the others out.
41. An app may change nothing of the system's, nor of another interface.
    What it sets for its own tunnel, and what it reads, are in the parts
    above.
42. macOS keeps the MTU with the route, but holds only TCP to it, and
    UDP on a host route alone.
43. Windows keeps no MTU with a route.
44. No other system has policy routing.

## Examples

Each example in [`examples/`](examples) is short and runs unchanged on
every desktop system; those that make an interface or change the
system's routes need the system's
rights for it.

| Example | What it shows |
|---------|---------------|
| [`capabilities`](examples/capabilities.rs) | What a program can do on this system, asked at run time |
| [`echo`](examples/echo.rs) | A TUN interface that answers pings to an address behind it |
| [`tap`](examples/tap.rs) | A TAP interface, native or emulated, and its Ethernet frames |
| [`full_tunnel`](examples/full_tunnel.rs) | The default routes and every name through a tunnel for three seconds, its own connection on the uplink |
| [`split_tunnel`](examples/split_tunnel.rs) | Some networks and one domain's names through a tunnel |
| [`failover`](examples/failover.rs) | A preferred route through one tunnel and a route in reserve through another |
| [`change`](examples/change.rs) | A running interface changed while another thread reads it, and an error by its kind |
| [`uplink_route`](examples/uplink_route.rs) | A route, a bound socket and resolvers through the machine's uplink |
| [`router`](examples/router.rs) | Forwarding, and the routes alone of router advertisements |
| [`follow_uplink`](examples/follow_uplink.rs) | The default routes, read again whenever they change |
| [`handover`](examples/handover.rs) | A helper hands the device to an engine without its rights, which reads one packet |
| [`async_task`](examples/async_task.rs) | An async task waiting on a device and a route watch, with no runtime |

```sh
cargo run --example capabilities
```

The [guide](GUIDE.md) shows the code of each use, and says which example
to run for it.

## Systems

A TAP interface is native, the system's own, or emulated: Nethertun
runs it over a TUN interface, plays the system's side of the Ethernet
link, answers ARP and neighbour discovery for the system's addresses,
and carries IPv4 and IPv6. `TapMode` chooses; by default a TAP
interface is native where the system has one and emulated elsewhere,
and `Tap::mode` says which it got. An emulated TAP interface's emulator
finds a packet's next hop by its destination alone, so a route in a
table of its own, or scoped, fails with `Unsupported` through it.

On Linux, Nethertun uses the kernel's TUN device and netlink, and runs
no program of the system's but `resolvectl`, for resolvers through
systemd-resolved. It builds for the 64-bit architectures whose kernel
interfaces it checks: x86-64, AArch64, RISC-V and LoongArch, on Linux
and Android alike. On macOS, a TUN interface is a utun, which macOS
names itself, and a native TAP interface is a pair of `feth` interfaces,
read and written through BPF; routes go through the routing socket, and
addresses, the MTU and the MAC through `ifconfig`. macOS has no routing
tables, so a description that names one fails there and says why. A
route changes only the rows of the routing table that Nethertun put
there, and what it cannot hold fails before anything changes: a scoped
route on a row a running program of Nethertun's holds, and a route that
would take the place of a system's route that refuses or drops its
traffic, fail with `Refused`. A row that this process did not add keeps
its MTU, so a route on it with another MTU fails with `Mismatch`, and a
replacement without an MTU leaves the row it changes without a limit.
An address's route to its own network waits scoped behind a route of the
program's to that network, and comes back unscoped when nothing comes
before it. Displacing a direct route marked as a helper fails with
`Refused` unless this process added it for an address. Only that process
can tell when the address goes. A scoped route cannot borrow or replace
a temporary copy of that route. On macOS, `apply` refuses to take an
address the interface holds outside the description.
On every system Nethertun opens no socket that reaches a network.

On Windows, a TUN interface is a Wintun adapter, which needs
`wintun.dll` beside the program or in the system's folder, or a copy the
program carries in its own binary and gives `nethertun::setup`:
Nethertun writes it where only administrators may write, checks its
hash before loading it and uses that path alone. A `wintun.dll`
beside the program or in the system's folder is loaded as it is,
unchecked, from a folder the program's installer keeps as safe as the
program itself. The DLL must match the program's architecture and the
kernel driver must match Windows. Give the crate an embedded DLL before
making the first TUN or emulated TAP interface. The first successful
load lasts for the process. A later attempt to switch copies fails
with `Refused`, even after all adapters close. The system's IP Helper
API sets a Wintun adapter's addresses, MTU and routes.

Under x64 emulation on Windows on Arm, Wintun 0.14.1 runs a native
helper during cleanup. A child that inherits the helper's pipe handles
and opens Wintun can wait indefinitely for its parent. After creating
or closing an adapter, Nethertun waits up to one second for signs of
cleanup to clear. This cannot cover a late worker or a child started
by another thread during cleanup. Start children that need Wintun before
the parent uses it, restrict handle inheritance to the handles the
child needs, or use a native ARM64 build.

On Windows, a native TAP interface needs a program running natively
and OpenVPN's `tap-windows6` package in the system's driver store.
`install_tap_driver` installs the package from the `.inf` a program
ships. Nethertun makes its own adapter and removes it when the
interface drops. It never takes an adapter another program installed.
Without the package, or under emulation, `TapMode::Native` fails with
`Unsupported` and `TapMode::Auto` emulates TAP over Wintun. An x64
program on Windows on Arm gets this behaviour even with the ARM64
TAP driver installed. It also gets `Unsupported` from
`install_tap_driver`.

For native TAP, Nethertun waits for a new adapter to connect
before setting a requested MAC. The driver takes a change of MAC by
restarting beneath the program's device, on creation as well as later.
The system's IP stack has up to 5 s to report the adapter connected on
each occasion. Creation times out if the new adapter never connects.
A restart that leaves it down fails the check of the settings. A
connection does not guarantee delivery of a frame. When Windows
itself restarts the adapter, as `Restart-NetAdapter` does, the program's
device goes on: Nethertun opens the adapter again and gives it the
addresses, routes, MTU and resolvers of the description, and a call that
waits for the device fails only once the adapter has stayed away for
45 s. An adapter in a bridge has no addresses of its own, since Windows
gives them to the bridge. A name another
interface has is refused, on Windows as on Linux. A non-blocking
device's write on Windows fails with `WouldBlock` while an earlier
write still waits for the driver. Where Group Policy has the Name
Resolution Policy Table, even an empty one, the system ignores local
rules, so resolvers there fail with `Refused`, and those set before
have no effect while it is there. Where another program leaves an
incomplete rule in the table, without its names, its servers, its
options or its version, Windows ignores every local rule, those of
Nethertun included, and asks the servers of the adapters instead.
Nethertun does not notice. A route the system or another
program held already when the program added the same route stays: the
system's is only forgotten when the program removes its own, and
another program's goes with the last program that holds it; removing a
route takes away only what this process added. A second route on the
same interface and gateway, of another scope or preference, fails with
`Refused`, and so do a preferred route on a row the system holds
already, since Nethertun sets no metric on the system's rows, and a
route on a row a running program holds in reserve or scoped. A route in
reserve, or a scoped route, fails with `Refused` where the other routes
to its destination compare so high that no metric Nethertun gives puts
it after them: a route in reserve takes one below 9500, and a scoped
route one from 9500. Where they rise that high later, Nethertun leaves
the route as it is. Each setting of an interface changes for every IP
version or for none, and a setting of forwarding for an IP version the
interface lacks fails. `RouterAdvertisements::System` gives back the
router discovery the interface had before Nethertun turned it off. The
crate's folder in Program Files is made open to administrators and the
system alone, with that access from the start. `route::defaults` lists
Windows's default routes in the order of the metric Windows compares.
Nethertun builds for 64-bit Windows alone.

On Android and iOS an app makes no interface itself: the system makes a
tunnel for an app that is a VPN. The app gives `nethertun::setup` what
the system gave it, once at its start: `SystemTunnel::android` with the
app's `VpnService`, or `SystemTunnel::apple` with its
`NEPacketTunnelProvider`, which a Network Extension on macOS uses too.
Nethertun then builds the system's own settings from the description,
through JNI on Android and the Objective-C runtime on Apple's systems,
and reads and writes the tunnel's device. The rest is the same as on any
system: each address routes its own network into the tunnel, as an
interface's address does elsewhere, and `Tun::create` returns once the
system routes the app's traffic into the tunnel. A tunnel takes routes
through itself alone, with no table, and every one over the system's;
Nethertun holds a route in reserve out of it while the system has a
route to its destination, and puts it in when the system has none. A
tunnel holds one route to a destination, so a description that names a
route in reserve beside another route to its destination fails with
`Unsupported`. The routes' gateways, preferences and MTUs are kept as
described, and Nethertun holds the tunnel's packets to the MTUs. On Android an IP version the
description gives no address or route goes around the tunnel, as
without a VPN. A packet tunnel provider holds one interface at a time,
`Tun::create` and `apply` return once the provider has taken the
settings, and an interface that drops takes its settings from the
provider. On Android the setup fails, and changes nothing, where the
`VpnService` gives no context. On Android a change of the
tunnel's settings establishes it anew, as another interface beneath the
same device: `Tun::name` and `Tun::index` give the interface it has now.
A socket that `system::bind` bound to the tunnel stays with the interface
that went, so open a new one and bind it to the new index. `Tun::create`
and `apply` wait up to 5 s for the system to route into the new tunnel,
and fail with `TimedOut` where it does not. The tunnel of a run that was
killed goes a moment after its process, and `Tun::create` waits up to 5 s
for that too.
Once another tunnel replaces it, the old tunnel cannot renew itself.
Drop the old tunnel before giving the new one resolvers. While the old
one holds resolvers, giving the new one a set fails with `Refused`,
even if the sets have different preferences.
On Android, the app needs the permission `ACCESS_NETWORK_STATE`, by
which Nethertun sees the system route into its tunnel and reads the
system's interfaces and routes through Java, from the app's context,
which the setup lends it. Nethertun follows the system's networks
through a callback, a small class it writes and loads in memory, which an
app store's review of loaded code may ask about.

A tunnel needs an address: Android establishes none without one, and a
packet tunnel takes routes of an IP version only beside an address of
that version. Without it, `Tun::create` fails with `InvalidInput`.

## Limitations

- Two programs' routes to one destination keep one order on every
  system: by preference, then the route of the program that came to the
  destination first. On macOS and Windows each process publishes the
  routes it holds, and where those of the programs that run cannot all
  be read, a change that needs them fails rather than take another's
  route for the system's. On Linux the kernel makes one multipath route
  of two IPv6 routes through gateways with the same metric; Nethertun
  gives each of its own IPv6 routes a metric of its own, but a route another
  program adds later with the metric of one of Nethertun's can still
  join it, and a change of that interface then fails with `Mismatch`.
- On Linux and Android, Nethertun builds for 64-bit architectures alone:
  a program for 32-bit ARM or x86 does not build with it.
- On Linux, a route the main table marks `unreachable`, `blackhole` or
  `prohibit` ends the lookup before the program's routes to more
  specific destinations in its range are reached: the order is kept
  through routing rules, which such a route stops.
- Linux removes IPv6 addresses and routes when the MTU drops below
  1280. While the interface holds any, `apply` refuses such a change.
- In a tunnel handed to an app, a route cannot wait in reserve to
  the network of an address of the tunnel. A second Android tunnel
  that asks for resolvers while the first holds a set is refused
  before the first is taken down.
- Processing a router advertisement with `RoutesOnly` changes the
  system's routes synchronously, even on a non-blocking device.
- On Linux, a description changed after its device's descriptor was
  handed to another process reaches that process only through the
  system: routes from advertisements taken from then on do not, as the
  engine writes to the device itself.
- `apply` removes a route the new description changes before it adds
  the new form, so for a moment the interface has no route there.
- On a Linux kernel that keeps no protocol mark on an address, an
  address that a run killed between adding it and recording it left
  stays, since nothing tells it from another's. An untagged IPv6 route
  that an earlier process added above the first metric of its preference
  stays too.
- On Linux without systemd-resolved, resolvers set through an
  `/etc/resolv.conf` that is not UTF-8, or that is a link, fail with
  `Unsupported`; `resolver::list` reads the file all the same.
- On Linux a process makes its changes in one network namespace: that of
  the thread that makes the first. A change from a thread in another
  fails, most with `Refused`, and changes nothing, since an interface's
  index names another interface there. Taking resolvers back fails there
  too, and they stay set until a thread in the first namespace takes them
  back. An interface may drop on any thread, and goes with its routes and
  its own resolvers; a set of another interface's that waited for its
  turn is then not given to the system. Reading routes, addresses and
  interfaces follows the calling thread. Use a process for each network
  namespace to change.
- On Linux, macOS and Windows, a change of routes, a removal included,
  waits at most 5 s for another process's change to end, and then fails
  with `TimedOut`. On macOS and Windows a removal of a route the process
  holds nothing of waits for no other process.

## Rights

Making an interface needs the system's rights for it: on Linux, the
capability `CAP_NET_ADMIN`, which root holds; on macOS, root; on
Windows, an administrator.

Binding a socket on Linux, with `Tun::protect` or `system::bind`, takes
Linux 5.1. Before Linux 5.7 it also needs `CAP_NET_RAW`; from 5.7 only a
socket that is bound to an interface already does.

On Linux, every change of a route, a rule or resolvers, every removal
of an IPv4 address, and every call with a tag, also needs
`/run/nethertun` to be a folder of the process's own account that no
other account may open:
the processes take turns and keep their records there. Nethertun makes
it where it runs as root, and fails with `PermissionDenied` where the
folder is another account's. A service of another account that holds
`CAP_NET_ADMIN` gets it from systemd with `RuntimeDirectory=nethertun`
and `RuntimeDirectoryMode=0700`. `/run` must exist, and `/proc` must be
mounted for every change. Resolvers set through `/etc/resolv.conf` also
need `/var/lib`, where Nethertun makes its folder `nethertun`; it makes
neither `/run` nor `/var/lib`, which a small container may lack. Every process of the account that owns
the folder is trusted with what its records undo.

## Building

Nethertun depends on no other crate. Its `unsafe` code is the calls
safe Rust cannot make, to the kernel, the C library and each system's
own libraries and runtimes, JNI and Objective-C among them, each with a
comment that says why it is sound. [CONTRIBUTING.md](CONTRIBUTING.md) says how to build and
test it.

## Licence

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE)
or the [MIT licence](LICENSE-MIT), at your option. Unless you state
otherwise, any contribution you submit for inclusion in this work, as
defined in the Apache-2.0 licence, is licensed as above, without any
additional terms or conditions.

Maintainers: see [MAINTAINERS.md](MAINTAINERS.md).
