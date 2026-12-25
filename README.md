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
it up. The program then reads and writes one packet or frame per call.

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

It waits for one packet and sends it back. Making an interface takes an
administrator's rights, or an app on a phone: see [Platforms](#platforms).

## What it does

**Describe the interface**

- TUN for IP packets, TAP for Ethernet frames
- Addresses, MTU, routes and DNS servers in one `Config`
- Changes to a running interface with `apply`, which also repairs what
  another program changed, and `close` from any thread

**Direct the traffic**

- Split tunnels and full tunnels
- Routes before the system's own, or in reserve behind them, the
  interface's own networks included
- Connections kept outside the tunnel with `Tun::protect`
- DNS for every name, or for chosen domains where the system allows it

**Leave the system clean**

- Every description read back, and undone if it fails part way
- Everything set up with a `Tag`, undone by one call before the program ends
- What a crashed run left, removed by the next run with the same `Tag`, or by
  `Tag::clean_up`
- Packets handled in a process without the system's rights

**Write it once**

- One API on all five systems, with no `cfg` for each
- What a system lacks, built where it offers a way
- What it cannot do, told beforehand by `nethertun::supported`
- Blocking or async, with any runtime

## Documentation

| Document | What it is for |
|----------|----------------|
| [Guide](GUIDE.md) | Every use with code, the most common first |
| [Examples](#examples) | Short programs to run |
| [A tunnel app to start from](examples/app/README.md) | The parts of an app for Android and Apple's systems, step by step |
| [Reference](REFERENCE.md) | Each platform in detail, with its conditions and limitations |
| [docs.rs](https://docs.rs/nethertun) | Every type and function |
| [Nethertun skill](skills/nethertun/SKILL.md) | For your coding agent: what to know to write a program that leaves the machine's network as it found it |

## The same code on every platform

A VPN client's interface to a company's network:

```rust,no_run
use std::net::UdpSocket;

use nethertun::{Capability, Config, Resolvers, Route, Tag, Tun, supported};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // One domain's names go to the tunnel's DNS server where the system
    // can do that, and every name elsewhere.
    let resolvers = Resolvers::new(["10.9.0.1".parse()?]);
    let resolvers = if supported(Capability::SetDomainResolvers) {
        resolvers.with_domain("corp.example")
    } else {
        resolvers.preferred()
    };
    let mut config = Config::new("tun0")
        // The next run removes what a killed one left.
        .with_tag(Tag::new(201)?)
        .with_address("10.9.0.2/24".parse()?)
        // Taken over any route of the system's own to the same network.
        .with_route(Route::new("10.8.0.0/16".parse()?).preferred())
        // Taken only where the system has no route of its own there.
        .with_route(Route::new("10.0.0.0/8".parse()?).reserve());
    // A few Linux systems let no program set them.
    if supported(Capability::SetResolvers) {
        config = config.with_resolvers(resolvers);
    }
    let tun = Tun::create(&config)?;

    // The connection that carries the tunnel stays on the uplink.
    let uplink = UdpSocket::bind("0.0.0.0:0")?;
    tun.protect(&uplink)?;
    Ok(())
}
```

Each system gets there its own way, and one suite of tests runs the same
scenarios on every system to hold them to the same effect.

## Features by platform

The core comes first and works on every system. Special cases come last.

✅ works, and ❌ fails with the error kind `Unsupported`. A number points to a note
below the table. A program can ask the same at run time with the `Capability` of
the row, as in `supported(Capability::SetResolvers)`.

- **macOS (root)** is a program that runs as root, outside an app's sandbox.
- **macOS (app extension)** is the Network Extension of an app, in its sandbox. It
  is the same build with the same API, and `supported` answers for the way the
  program runs. A root program with a packet tunnel is [between the
  two](REFERENCE.md#three-ways-to-run-on-macos).
- **iOS** stands for iPadOS, tvOS and visionOS too.
- **Two calls succeed at a ❌.** A valid name is ignored where the system names
  interfaces itself, and `resolver::list` leaves out the DNS servers of some
  domains where the system does not tell them.

| Feature | `Capability` | Linux | macOS (root) | macOS (app extension) | Windows | Android | iOS |
|---------|------|:-----:|:-----:|:-----:|:-------:|:-------:|:---:|
| **The core, on every system** | | | | | | | |
| Create a TUN interface, which carries IP packets | `CreateTun` | ✅ | ✅ | ✅¹ | ✅ | ✅¹ | ✅¹ |
| Create an emulated TAP interface, which carries Ethernet frames of IPv4 and IPv6 | `CreateEmulatedTap` | ✅² | ✅² | ✅² | ✅² | ✅² | ✅² |
| Give it IPv4 and IPv6 addresses | `SetAddresses` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Set its MTU | `SetMtu` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Route chosen networks through it, for a split tunnel | `SetRoutes` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Route all traffic through it, for a full tunnel | `RouteAllTraffic` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Set its DNS servers | `SetResolvers` | ✅³ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Update its addresses, routes and DNS servers while it runs | `UpdateWhileRunning` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Close an interface while other threads use it | `CloseInterface` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Keep a connection outside the tunnel | `ProtectSocket` | ✅⁴ | ✅⁴ | ✅ | ✅⁴ | ✅ | ✅ |
| Bind a socket to an interface | `BindSocket` | ✅⁵ | ✅ | ✅⁶ | ✅ | ✅⁷ | ✅⁶ |
| Watch interfaces, addresses and routes for changes | `WatchChanges` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Clean up after a crash | `CleanUpAfterCrash` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Undo everything a program set up, in one call | `UndoRun` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **More, on every system** | | | | | | | |
| Put a route before the system's own | `PreferRoutes` | ✅ | ✅⁸ | ✅ | ✅⁹ | ✅ | ✅ |
| Keep a route in reserve, after the system's own | `ReserveRoutes` | ✅ | ✅¹⁰ | ✅¹¹ | ✅ | ✅¹¹ | ✅¹¹ |
| Choose whether the interface's network comes before the machine's | `PreferNetworks` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Give a route to the sockets bound to the interface alone | `ScopeRoutes` | ✅¹² | ✅¹³ | ✅¹⁴ | ✅¹⁵ | ✅¹⁶ | ✅¹⁴ |
| Put its DNS servers before those of other interfaces | `PreferResolvers` | ✅³ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Give a route an MTU of its own | `SetRouteMtus` | ✅ | ✅¹⁷ | ✅¹⁷ | ✅¹⁷ | ✅¹⁷ | ✅¹⁷ |
| Set the MAC address of a TAP interface | `SetMac` | ✅ | ✅ | ✅ | ✅¹⁸ | ✅ | ✅ |
| Hand the interface over to another process | `HandOverDevice` | ✅¹⁹ | ✅²⁰ | ✅²¹ | ✅²² | ✅²³ | ✅²¹ |
| Ignore IPv6 router advertisements | `IgnoreAdvertisements` | ✅ | ✅ | ✅ | ✅ | ✅²⁴ | ✅ |
| Take only the routes from IPv6 router advertisements | `UseAdvertisedRoutes` | ✅²⁵ | ✅²⁵ | ✅²⁵ | ✅²⁵ | ✅²⁵ | ✅²⁵ |
| Read the system's interfaces | `ReadInterfaces` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Read the addresses of every interface | `ReadAddresses` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Read the system's routes | `ReadRoutes` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Read the DNS servers in use | `ReadResolvers` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **For special cases, where the system allows it** | | | | | | | |
| Create a native TAP interface, which carries frames of every EtherType and can be bridged | `CreateNativeTap` | ✅ | ✅²⁶ | ❌²⁷ | ✅²⁸ | ❌²⁷ | ❌²⁷ |
| Choose the interface's name | `ChooseName` | ✅ | ❌²⁹ | ❌²⁹ | ✅ | ❌²⁹ | ❌²⁹ |
| Set DNS servers for some domains alone, for split DNS | `SetDomainResolvers` | ✅³⁰ | ✅ | ✅³¹ | ✅ | ❌³² | ✅³¹ |
| Set forwarding for the interface alone | `SetInterfaceForwarding` | ✅³³ | ❌³⁴ | ❌³⁵ | ✅ | ❌³⁵ | ❌³⁵ |
| Keep the system's local name lookups (LLMNR, Multicast DNS) off the interface | `DisableLocalNames` | ✅³⁰ | ❌³⁶ | ❌³⁷ | ❌³⁸ | ❌³⁷ | ❌³⁷ |
| Read whether the system forwards packets | `ReadForwarding` | ✅ | ✅ | ✅ | ✅ | ✅ | ❌³⁹ |
| Read the DNS servers of some domains alone | `ReadDomainResolvers` | ✅³⁰ | ✅ | ✅ | ✅ | ❌³² | ❌⁴⁰ |
| Change the routes of other interfaces | `ChangeRoutes` | ✅ | ✅ | ❌⁴¹ | ✅ | ❌⁴¹ | ❌⁴¹ |
| Change the addresses of other interfaces | `ChangeAddresses` | ✅ | ✅ | ❌⁴¹ | ✅ | ❌⁴¹ | ❌⁴¹ |
| Change the DNS servers of other interfaces | `ChangeResolvers` | ✅³ | ✅ | ❌⁴¹ | ✅ | ❌⁴¹ | ❌⁴¹ |
| Change the DNS servers of some domains alone on other interfaces | `ChangeDomainResolvers` | ✅³⁰ | ✅ | ❌⁴¹ | ✅ | ❌⁴¹ | ❌⁴¹ |
| Change whether the system forwards packets | `ChangeForwarding` | ✅ | ✅ | ❌⁴¹ | ✅ | ❌⁴¹ | ❌⁴¹ |
| Change the MTU of a route through other interfaces | `ChangeRouteMtus` | ✅ | ❌⁴² | ❌⁴¹ | ❌⁴³ | ❌⁴¹ | ❌⁴¹ |
| Use Linux's routing rules and tables | `UseRoutingRules` | ✅ | ❌⁴⁴ | ❌⁴⁴ | ❌⁴⁴ | ❌⁴⁴ | ❌⁴⁴ |

<details>
<summary>Notes 1 to 44</summary>

1. Through the tunnel the system makes for a VPN app: `VpnService` on
   Android, a packet tunnel provider on Apple's systems.
2. Over a TUN interface, so it cannot join a bridge of the system's.
   `Tap::create` takes a native TAP interface where `CreateNativeTap` is
   supported, unless told otherwise. Through an emulated one, a scoped
   route or one in a table of its own fails with `Unsupported`: the
   emulator finds next hops by destination alone.
3. Where `/etc/resolv.conf` is not a link or systemd-resolved runs, and
   in the machine's own network namespace alone. Nethertun uses
   systemd-resolved where it runs and `resolvectl` is there, and
   otherwise the file. A link there is another resolver manager's, which
   it leaves alone.
4. By binding it to the interface of the system's first default route
   that leaves by another interface.
5. The socket enters the interface for any IPv4 destination, whatever
   routes it has. It takes Linux 5.1, and before 5.7 another right: see
   [Rights on Linux](REFERENCE.md#rights-on-linux).
6. A socket bound to a tunnel enters it for any destination of an IP
   version the tunnel has an address of, whatever routes the tunnel has.
7. To the system's network on that interface. A socket bound to the
   app's own tunnel enters it for any IPv4 destination from Linux 5.7.
   On an older kernel, a packet that no route of the tunnel covers
   leaves by the network beneath.
8. Nethertun puts the route in place of the system's route to the same
   destination while it lives, and puts the system's back.
9. Windows adds an interface's own metric to its routes'. Where that
   would put a preferred route after others, Nethertun raises the
   metrics of the others just enough, and puts them back when the route
   goes.
10. Nethertun follows the routing socket, and puts the reserve route in
    place when the system's route goes.
11. A tunnel's routes all come before the system's. So Nethertun holds a
    reserve route out of the tunnel while the system reaches its
    destination through another interface, and puts it in when the
    system does not.
12. Through a routing table and rule of Nethertun's own for the
    interface, whose index is at most 65535.
13. Sockets bound to no interface take a scoped route too where it is
    through the primary interface, the one of the system's first default
    route: macOS looks their routes up there.
14. In an app's packet tunnel, bound sockets take a route of the
    system's own, with or without this one, and other sockets never take
    this one. `route::list` shows the system's in its place.
15. Nethertun gives the scoped route the highest metric, which bound
    sockets still take. Where no other route has its destination, it
    adds a copy of the route other sockets take there. Where that one
    leaves by the same interface, or there is none, other sockets take
    the scoped route too.
16. Where the kernel is Linux 5.7 or later, and for IPv4 alone: a scoped
    IPv6 route fails with `Unsupported`. Bound sockets enter the tunnel
    with or without this route, other sockets never take it, and
    `route::list` leaves it out.
17. Nethertun sends a packet that may be fragmented in fragments no
    longer than the MTU, and tells the sender of one that may not, as
    Linux does itself.
18. A running TAP adapter takes a new MAC by restarting beneath the
    program's device.
19. The device's descriptor passes to the engine. The helper relays the
    packets through a pair of sockets instead where Nethertun does work
    in the device: for an emulated TAP interface, and where router
    advertisements are ignored or give routes alone.
20. The helper relays the packets through a pair of sockets, behind the
    same calls.
21. Between an app and its extension, in the folder of their app group
    that `Setup::with_handover_folder` names. The extension relays the
    packets.
22. Wintun lets no session be handed on, so the helper relays the
    packets through a named pipe open to the engine's account alone.
23. Between the processes of one app, which share its user; the helper
    relays the packets through a pair of sockets, since the crate holds
    a tunnel's packets to its route MTUs.
24. Nethertun keeps the advertisements and redirects the program writes
    from the system, which an app cannot tell to ignore them.
25. Nethertun reads the advertisements the program writes, takes the
    routes they name through the router, and lets nothing else of them
    reach the system.
26. A pair of `feth` interfaces, read and written through BPF.
27. An app gets an IP tunnel alone.
28. Where the package of OpenVPN's `tap-windows6` driver is in the
    driver store and the program runs natively. Windows lets only a
    native process install the package with `install_tap_driver` or make
    an adapter from it. Under x64 emulation on Arm, `TapMode::Auto` uses
    Wintun.
29. The system names the interface itself. Asking for a name is no
    error: the interface tells the one it got.
30. Where systemd-resolved runs and `resolvectl` is there, in the
    machine's own network namespace alone.
31. Split DNS fails with `Unsupported` beside a default route through
    the tunnel, since the system then asks the tunnel's DNS servers for
    every name.
32. The system gives every name to a network's DNS servers, whatever its
    domain.
33. IPv6 for one interface from Linux 6.17, which forces it; before
    that, IPv6 follows the system's setting.
34. macOS forwards for all interfaces at once; `system::set_forwarding`
    sets it.
35. An app may not change how the system forwards.
36. macOS has no such setting for one interface.
37. An app may not change how the system looks names up on its tunnel.
38. Windows can turn LLMNR off for one interface, but not Multicast DNS.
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

</details>

## Examples

Each example in [`examples/`](examples) is short and runs unchanged on
every desktop system. Most need the system's rights to make an interface
or change its routes.

| Example | What it shows |
|---------|---------------|
| [`capabilities`](examples/capabilities.rs) | What a program can do on this system, asked at run time |
| [`echo`](examples/echo.rs) | A TUN interface that answers pings to an address behind it |
| [`tap`](examples/tap.rs) | A TAP interface, native or emulated, and its Ethernet frames for a minute |
| [`full_tunnel`](examples/full_tunnel.rs) | The default routes and every name through a tunnel for three seconds, its own connection on the uplink |
| [`split_tunnel`](examples/split_tunnel.rs) | Some networks and one domain's names through a tunnel |
| [`failover`](examples/failover.rs) | A preferred route through one tunnel and a route in reserve through another |
| [`change`](examples/change.rs) | A running interface changed, repaired and closed while another thread reads it, and an error by its kind |
| [`shut_down`](examples/shut_down.rs) | Everything the program set up undone in one call, while a thread still reads |
| [`uplink_route`](examples/uplink_route.rs) | A route, a bound socket and resolvers through the machine's uplink |
| [`router`](examples/router.rs) | An interface set up to forward, and to take routes alone from router advertisements |
| [`follow_uplink`](examples/follow_uplink.rs) | The default routes, read again whenever they change |
| [`handover`](examples/handover.rs) | A helper hands the device to an engine without its rights, which reads one packet |
| [`async_task`](examples/async_task.rs) | An async task waiting on a device and a route watch, with no runtime |

```sh
cargo run --example capabilities
```

An app needs more around it: [`examples/app`](examples/app/README.md) holds the
Rust, Swift and Java to start one for Android, iOS and Apple's other systems.

## Platforms

| Platform | A TUN interface is | A native TAP interface is | What it needs |
|--------|--------------------|---------------------------|---------------|
| Linux | The kernel's TUN device | The kernel's TAP device | `CAP_NET_ADMIN`, which root holds |
| macOS | A utun, or the app's packet tunnel | A pair of `feth` interfaces, as root | root, or a Network Extension |
| Windows | A Wintun adapter | A `tap-windows6` adapter | An administrator, and `wintun.dll` or, for native TAP, the driver |
| Android | The app's `VpnService` tunnel | None, so it is emulated | A VPN app the user allows |
| iOS, iPadOS | The app's packet tunnel | None, so it is emulated | A Network Extension |
| tvOS, visionOS | The app's packet tunnel | None, so it is emulated | A Network Extension, and tvOS 17 or later |

- **Windows.** Ship `wintun.dll` beside the program, or carry it in the
  binary and give it to `nethertun::setup`. A native TAP interface needs
  OpenVPN's driver instead, which `install_tap_driver` installs. The guide
  says [where to get each and what its licence asks](GUIDE.md#windows).
- **Android, iOS and Network Extensions.** The app gives `nethertun::setup` the
  tunnel the system handed it, once at its start. The rest of the code is the
  same. [A tunnel app to start from](examples/app/README.md) has the parts.
- **Linux services.** A service that does not run as root also needs a
  folder of its own, `/run/nethertun`: see
  [Rights on Linux](REFERENCE.md#rights-on-linux).

The [reference](REFERENCE.md) describes each platform in full.

## Limitations

- Nethertun builds for 64-bit systems alone.
- On Android, an IP version the description gives no address or route goes
  around the tunnel.
- An app holds one tunnel at a time, on Android and Apple's systems.
- When `apply` changes a route, the interface has no route there for a
  moment.
- An emulated TAP interface carries IPv4 and IPv6 alone, and cannot join a
  bridge of the system's.
- A process on Linux makes its changes in one network namespace.

The reference lists [the rest](REFERENCE.md#limitations).

## Building

Nethertun depends on no other crate. Its `unsafe` code is the calls to
the system that safe Rust cannot make, each with a comment that says why
it is sound. [CONTRIBUTING.md](CONTRIBUTING.md) says how to build and
test it.

## Licence

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE)
or the [MIT licence](LICENSE-MIT), at your option. Unless you state
otherwise, any contribution you submit for inclusion in this work, as
defined in the Apache-2.0 licence, is licensed as above, without any
additional terms or conditions.

Maintainers: see [MAINTAINERS.md](MAINTAINERS.md).
