# Guide

This guide walks through what programs do with Nethertun, the most
common uses first. Each section shows the code, which is the same on
every system, and says what the crate does with it. The programs in
`examples/` carry each use further; the section names the one to run.

Everything that makes an interface or changes the system's routes needs
the system's administrator rights: the capability `CAP_NET_ADMIN` on
Linux, which root holds; root on macOS; an administrator on Windows. On
Linux, a change of routes, rules or resolvers, the removal of an IPv4
address, and a call with a tag also need `/run/nethertun` to be a
folder of the process's own account that no other account may open; a
service of another account than root gets it from systemd with
`RuntimeDirectory=nethertun` and `RuntimeDirectoryMode=0700`. `/run`
must exist, `/proc` must be mounted, and resolvers set through
`/etc/resolv.conf` need `/var/lib`. On
Android and iOS the app is a VPN, and the system makes the tunnel (see
[Phones](#phones)). On Linux before 5.7, `Tun::protect` and
`system::bind` also need the capability `CAP_NET_RAW`.

**Using a coding agent?** Point it to the
[Nethertun skill](https://github.com/veiledproject/nethertun/blob/main/skills/nethertun/SKILL.md):
what to know to write a program that leaves the machine's network as it
found it. [Coding agents](#coding-agents) says how to have it read every time.

## Setup

Code that uses Nethertun is the same on every system. What a program
carries for its system, it gives `nethertun::setup` once at its start,
and each part takes effect where it applies and is ignored elsewhere:

```rust,no_run
use nethertun::Setup;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Windows makes TUN interfaces with Wintun. A program that carries
    // `wintun.dll` in its binary gives it here; every other system
    // ignores it. A real program writes
    // `include_bytes!("../dist/wintun.dll")` here.
    let wintun: &[u8] = &[];
    nethertun::setup(&Setup::new().with_wintun(wintun))?;
    Ok(())
}
```

- The crate installs and loads the library it is given with an
  administrator's rights, so it comes from the program's own build,
  never from a file another account may write, such as one in the
  working directory.
- A desktop program that ships `wintun.dll` beside itself needs no setup.
- A phone's VPN app gives the setup the tunnel the system handed it, as
  [Phones](#phones) shows. That is the one step a phone needs.
- A later call replaces the tunnel an earlier one gave.

## Making an interface

A program describes the interface it wants in a `Config` and makes it
with `Tun::create`. The crate creates the interface, sets its MTU,
addresses and routes, checks that the system holds them, and brings it
up. Each read gives one IP packet, and each write sends one.

```rust,no_run
use nethertun::{Config, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::new("tun0")
        .with_mtu(1400)
        .with_address("10.7.0.1/24".parse()?)
        .with_route("10.8.0.0/16".parse()?);
    let tun = Tun::create(&config)?;
    println!("{} is up, index {}", tun.name(), tun.index());

    let mut packet = vec![0; 65_535];
    let n = tun.read(&mut packet)?;
    tun.write(&packet[..n])?;
    Ok(())
}
```

- The interface goes when the `Tun` drops, with its addresses and the
  routes through it.
- An address routes its own network into the interface, as on any
  interface: 10.7.0.0/24 above. A route sends more.
- macOS, Android and iOS name the interface themselves, so the name is a
  wish there. `Tun::name`
  reports the name the interface got.
- Name the interface after your program, in lowercase with a number, such
  as `myvpn0`, so an administrator sees what made it. The examples use
  the plain `tun0` and `tap0`, which another VPN may have already. On
  Linux avoid the beginnings `eth`, `en`, `wl` and `ww`, which name
  Ethernet, Wi-Fi and mobile interfaces.
- A packet carries no header of the system's own on any system.

Run `cargo run --example echo` for an interface that answers pings.

## A VPN client

A VPN client takes the machine's default routes into its tunnel and
sends the traffic, sealed, to its server. The description holds the whole
configuration:

```rust,no_run
use std::net::UdpSocket;

use nethertun::{Config, Resolvers, Route, Tag, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::new("tun0")
        .with_tag(Tag::new(201)?)
        .with_address("10.9.0.2/24".parse()?)
        .with_address("fd00:9::2/64".parse()?)
        .with_route(Route::new("0.0.0.0/0".parse()?).preferred())
        .with_route(Route::new("::/0".parse()?).preferred())
        .with_resolvers(Resolvers::new(["10.9.0.1".parse()?]).preferred());
    let tun = Tun::create(&config)?;

    // The socket that carries the tunnel to its server stays on the uplink.
    let uplink = UdpSocket::bind("0.0.0.0:0")?;
    tun.protect(&uplink)?;
    uplink.connect("192.0.2.10:51820")?;
    Ok(())
}
```

- A **preferred** route is taken over the system's own route to the
  same destination. The system's route is kept, on macOS scoped to its
  interface while the preferred one lives, so sockets bound to the uplink
  keep working, and it is the route again when the interface goes.
- `Config::with_resolvers` sets the tunnel's DNS servers, on every
  system. **Preferred**, they answer every name before the system's own.
- Routes more specific than a default route, such as the uplink's own
  network, still take their own way. Making sure nothing leaves outside
  the tunnel, such as with a firewall, is the program's.
- `Tun::protect` keeps a socket out of the tunnel: its connections leave
  by the network the system would use without it. Call it before the
  socket connects or sends.
- The **tag** lets the next run of the program remove what a run that
  was killed left behind. See [A clean start after a
  crash](#a-clean-start-after-a-crash).

Run `cargo run --example full_tunnel`, on a machine whose network you
can afford to lose for a while. Let it run for three seconds and exit.
Interrupting it can leave the machine asking a resolver it cannot reach.

## A split tunnel

A split tunnel sends some networks, and the names under some domains,
through the tunnel, and leaves the rest of the machine's traffic as it
was. Its routes carry no preference: they are more specific than the
default route, so they take their destinations' packets.

```rust,no_run
use nethertun::{Capability, Config, Resolvers, Route, Tun, supported};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Config::new("tun0")
        .with_address("10.10.0.2/24".parse()?)
        .with_route(Route::new("10.20.0.0/16".parse()?))
        .with_route(Route::new("172.20.0.0/14".parse()?).with_mtu(1280));
    if supported(Capability::SetDomainResolvers) {
        let corp = Resolvers::new(["10.20.0.53".parse()?]).with_domain("corp.example");
        config = config.with_resolvers(corp);
    }
    let _tun = Tun::create(&config)?;
    Ok(())
}
```

- A route's MTU holds on every system. Where the system keeps no MTU
  with a route, the crate holds the interface's packets to it.
- Every system takes DNS servers for all names. Some cannot take them for
  some domains alone, and on Linux a process outside the machine's own
  network namespace cannot set any.
  `supported` tells the program so before it asks, and the program
  makes its own choice.
- Two sets of resolvers for different lists of domains that share one
  would both be first for it, so the second fails with `Refused`.

Run `cargo run --example split_tunnel`.

## Reading and writing packets

`read` waits for a packet. `readable` waits at most a given time, which
lets a loop notice that it should stop:

```rust,no_run
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nethertun::{Config, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tun = Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?))?;
    let stop = AtomicBool::new(false);
    let mut packet = vec![0; 65_535];
    while !stop.load(Ordering::Relaxed) {
        if tun.readable(Duration::from_millis(500))? {
            let n = tun.read(&mut packet)?;
            // Handle the packet.
            let _ = &packet[..n];
        }
    }
    Ok(())
}
```

- A `Tun` is shared between threads by reference. One thread can read
  while another writes or changes the interface.
- For an async program, see the next section.
- Give `read` a buffer of 65,535 bytes, or of at least the interface's
  MTU, and 14 bytes more for a TAP interface's frames.

## Reading in an async program

`poll_readable` is the device's side of an async read, the same on every
system and with any runtime: it returns `Ready` where a read will not
wait, and otherwise wakes the task once it will not. With the device
non-blocking, a read that finds nothing returns `ErrorKind::WouldBlock`,
and the task waits again:

```rust,no_run
use nethertun::{Config, ErrorKind, Tun};

async fn run(tun: &Tun) -> nethertun::Result<()> {
    tun.device().set_nonblocking(true)?;
    let mut packet = vec![0; 65_535];
    loop {
        std::future::poll_fn(|cx| tun.poll_readable(cx)).await?;
        match tun.read(&mut packet) {
            Ok(n) => {
                // Handle the packet.
                let _ = &packet[..n];
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tun = Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?))?;
    // Hand `run(&tun)` to the program's runtime.
    let _ = run(&tun);
    Ok(())
}
```

- One thread of the crate's waits for every task that waits on a device
  or a watch, and ends when none waits. One task at a time waits on a
  device.
- Where the crate itself handles packets on their way, holding them to
  a route's MTU or answering for an emulated TAP interface,
  `poll_readable` and `readable` read the packet to see whether the
  program gets it, and keep it for the next read. With more than one
  reader, another may take it first, so a read after `Ready` can still
  find nothing. The crate's own answers, such as one that tells a sender
  a packet is too big for a route's MTU, are written without waiting,
  and lost where the device has no room.
- `route::Watch::poll_changed` does the same for a change of the
  routes, addresses or interfaces.
- `cargo run --example async_task` runs a task that waits on a watch and
  a device with a small executor of its own, and no runtime.
- On Linux, macOS, Android and iOS the device also implements `AsFd`,
  for a runtime that waits on descriptors itself, such as with tokio's
  `AsyncFd`; a program that uses it there needs a `cfg` of its own.

## Changing a running interface

`Tun::apply` changes the interface to a new description. It does only
what differs, and where a step fails it puts back what it changed, so
the interface keeps the description it held. Another thread can read
packets meanwhile.

```rust,no_run
use nethertun::{Config, Route, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tun = Tun::create(&Config::new("tun0").with_address("10.14.0.2/24".parse()?))?;

    let office = Route::new("10.15.0.0/16".parse()?);
    tun.apply(&tun.config().with_mtu(1280).with_route(office))?;
    assert_eq!(tun.config().mtu(), Some(1280));

    // The description the interface holds, less the route.
    tun.apply(&tun.config().without_route(office))?;
    Ok(())
}
```

`Tun::config` returns the description the interface holds, and the
`with_` and `without_` calls of `Config` change one part of it: a route,
an address, the MTU, the resolvers, the forwarding or the tag.

- A running interface keeps its name, and a TAP interface its mode: a
  description that asks for another fails with `InvalidInput`.
- A route the new description changes is removed before its new form is
  added, so for a moment the interface has no route there.
- A description may take in a route the program added with `route::add`
  under the same tag. Another tag gives `Refused`. On Linux the MTU and
  on-link setting must also agree. To change them, remove the separately
  added route first. The same applies to adding the route again with
  `route::add`, since Linux can keep both copies.
- To take over a route learned from a router advertisement, put it in
  the description. A separate `route::add` for it gives `Refused`.

Run `cargo run --example change`.

## Errors

Every error is a `nethertun::Error`. Its `ErrorKind` means the same on
every system, its message says what was being done to which interface,
and its source is what the system reported, where it reported anything.
A program decides by the kind:

```rust,no_run
use nethertun::{Config, ErrorKind, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    match Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?)) {
        Ok(_tun) => println!("up"),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            eprintln!("run it as an administrator: {e}");
        }
        Err(e) if e.kind() == ErrorKind::NameInUse => {
            eprintln!("another interface is called tun0");
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
```

- A wrong description fails with `InvalidInput` before the system is
  asked anything, on every system.
- A change the system does not hold afterwards fails with `Mismatch`,
  since the crate reads back what it set.
- What a system cannot do at all fails with `Unsupported`, as the next
  section shows.
- An error prints what was being done; its `source()` is the system's
  error, and `raw_os_error` its code, so a report that walks the chain,
  as `anyhow` does, names each once.

## What each system supports

Every type and function exists on every system, so a program compiles
the same everywhere. Where a system cannot do something at all, the call
fails with `ErrorKind::Unsupported`, and `supported` says so beforehand:

```rust
use nethertun::{Capability, supported};

for capability in Capability::ALL {
    println!("{capability:?}: {}", supported(*capability));
}
```

Each `Capability` is one thing a program can do, and its name says what
it acts on:

- `Read…` is what the system holds, such as `ReadRoutes`.
- `Change…` is any interface, or the system itself, such as
  `ChangeRoutes`.
- The others are the program's own interface and its sockets, such as
  `CreateTun`, `SetResolvers` and `BindSocket`. A route through that
  interface is in its description and needs `SetRoutes`, never
  `ChangeRoutes`.

The core comes first in the list: the interface with its addresses,
routes and DNS servers, which works on every system. What depends on the
system comes last.

Reading and changing are apart, since a system may allow one alone: an
app on Android or iOS reads the routes of other interfaces and may not
change them.

What a system lacks but offers a way to build, the crate builds: a
route's MTU, scoped routes, routes in reserve, the order of routes to
one destination, TAP interfaces. The README's table of features by
system has one row for each capability, with each system's answer and
the reasons. Run `cargo run --example capabilities` for this system's.

## A clean start after a crash

A program that is killed leaves its interface's routes, and anything it
added with `route::add` or `resolver::set`, behind. A `Tag` marks what a
program adds. The first call of a later run with the same tag, whatever
it adds, removes or sets, removes everything the earlier run left, once
the call's arguments pass their checks and the system supports what it
asks; a call that fails afterwards has still taken the tag. Android and
iOS keep no record, so there is nothing to remove there.

```rust,no_run
use nethertun::{Config, Tag, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tag = Tag::new(201)?;
    let _tun = Tun::create(&Config::new("tun0").with_tag(tag).with_address("10.7.0.1/24".parse()?))?;
    Ok(())
}
```

Pick a number no other program on the machine uses, such as one from 201
to 254. `Tag::new` refuses the numbers the kernel and the routing programs
use on Linux, where the tag is the routes' protocol number.

Give a tag to every program that sets resolvers on Windows. The system
keeps them in the registry, so what a killed run left stays even after
the machine restarts, and without a tag nothing removes it. A set for
every name then sends the machine's lookups to a server that is gone.

On Linux, macOS and Windows, one running process at a time holds a tag:
a second process that starts with it fails with `Refused`, rather than
remove what the first holds. The tag is free again when that process
ends, however it ends. On Linux each network namespace has tags of its
own, and a process makes its changes in one namespace, that of its first:
a change from a thread in another fails.

## Routes

A `Route` is a destination and how the system reaches it. Every part is
the program's to choose, and the crate sets it as described; what the
program leaves unset, the system decides.

```rust
use nethertun::Route;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Through a gateway on the link, in packets of at most 1280 bytes.
    let office = Route::new("10.30.0.0/16".parse()?)
        .with_gateway("10.9.0.1".parse()?)
        .with_mtu(1280);
    // Taken over every other route to the destination.
    let all = Route::new("0.0.0.0/0".parse()?).preferred();
    // Taken only while no other route to the destination is there.
    let backup = Route::new("10.30.0.0/16".parse()?).reserve();
    // Taken only by sockets bound to the interface.
    let scoped = Route::new("0.0.0.0/0".parse()?).with_scope();
    let _ = (office, all, backup, scoped);
    Ok(())
}
```

Of the routes to one destination, every system takes them in the same
order:

1. a preferred route of the program's;
2. a route of the program's with no preference;
3. the system's own route;
4. a route of the program's in reserve.

Between two programs with routes of the same preference to one
destination, the one that came first is taken. A more specific route
still takes its destination's packets whatever the preference, as with
every route. Each system holds this order its own way: Linux in routing
tables and rules of the crate's own, Windows in route metrics, macOS by
putting a preferred route in place of the system's.

A route in reserve keeps a way ready. Run `cargo run --example failover`
for a preferred route through one tunnel and a route in reserve through
another.

Other parts of a route:

- `with_onlink` takes the gateway as a neighbour on the link even where
  it is in no network of the interface's addresses.
- `with_table` puts the route in a routing table of its own. Give it
  a table number other than 0, 254 or 255. Leave it out for the main
  routing rules. Only Linux has tables. Elsewhere the call
  to install the route fails with `Unsupported`.
- A route the system cannot hold as described fails before anything
  changes, such as on macOS a scoped route on a row a running program
  holds, or on Windows a route in reserve behind routes whose metrics
  are already as high as a route in reserve may take.

## Reaching the uplink

Some programs choose for themselves which way to reach their server. The
`route` module reads the system's default routes, watches for changes,
and adds routes through any interface, the uplink included:

```rust,no_run
use std::net::UdpSocket;

use nethertun::{Tag, route, system};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tag = Some(Tag::new(202)?);
    let uplink = route::defaults()?
        .into_iter()
        .find(|d| !d.ipv6)
        .ok_or("no IPv4 default route")?;

    // A socket that leaves by the uplink, whatever the routes say.
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    system::bind(&socket, uplink.index)?;

    // A host route to the server through the uplink's gateway, taken back
    // before anything else can fail.
    let server = uplink.route_to("192.0.2.10/32".parse()?);
    route::add(uplink.index, &server, tag)?;
    route::remove(uplink.index, &server, tag)?;
    Ok(())
}
```

- `route::defaults` lists the default routes in the order the system
  takes them.
- `route::Watch` wakes when the system's routes, addresses or
  interfaces change, so the program can read them again.
- A route through another interface outlives the program: it takes the
  route back on every way out, as `examples/uplink_route.rs` does with a
  guard, and the tag removes what a killed run left.
- `route::replace` puts one route in place of another with no moment
  without a route, but on macOS where a direct route and one through a
  gateway trade places; once the system has taken the new route, the change
  stays even where a later step fails, as its documentation says.
  `resolver::set` gives an interface resolvers, the uplink's included.
  On macOS, change a packet tunnel's resolvers in its description.
  The crate refuses another set for the same names, since it cannot
  change the provider's settings when another interface comes or goes.
- `system::add_address` gives any interface an address, and
  `system::remove_address` takes back only one the program added with
  the same tag. An address the interface held already stays. On macOS
  and Windows, if a tagged address went outside the crate, call
  `system::remove_address` with its original tag before adding it under
  another tag, without a tag or through a description. The record
  survives the process. The first call with the original tag cleans up
  everything the earlier run left under it. A running owner must make
  the removal itself.
  A change that would take another process's tagged address back,
  including a Windows TAP restart for a new MAC, fails with `Refused`.
  Coordinate changes to the same address. An untagged addition leaves
  no record for another process to check, and a change made outside
  the crate can race a check.

Run `cargo run --example uplink_route` and
`cargo run --example follow_uplink`.

## TAP interfaces

A TAP interface carries Ethernet frames instead of IP packets. `Tap` has
the same calls as `Tun`, and the description can give it a MAC:

```rust,no_run
use nethertun::{Config, Tap};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::new("tap0")
        .with_address("10.8.0.1/24".parse()?)
        .with_mac([0x02, 0x56, 0x54, 0, 0, 1]);
    let tap = Tap::create(&config)?;
    println!("{} is {:?}, {:02x?}", tap.name(), tap.mode(), tap.mac()?);

    let mut frame = vec![0; 65_535];
    let n = tap.read(&mut frame)?;
    tap.write(&frame[..n])?;
    Ok(())
}
```

A TAP interface is native, the system's own, or emulated: the crate
runs it over a TUN interface, answers ARP and neighbour discovery for
the system's addresses, and carries IPv4 and IPv6. `TapMode::Auto`, the
default, takes the native one where the system has it. A program that
needs frames of every EtherType, or the interface in a bridge of the
system's, asks for `TapMode::Native` with `Config::with_tap_mode`, which
fails with `Unsupported` where the system has none: `CreateNativeTap`
says so beforehand. On Windows a native TAP interface is an adapter the crate
makes of OpenVPN's `tap-windows6` driver, whose package must be in the
system's driver store, where `install_tap_driver` puts it from the
package a program ships. Only a program running natively on Windows
can install the driver or make a native TAP adapter.

Through an emulated one the system is a single host on the program's
Ethernet, with a MAC of its own. The program can switch frames between
that host and its peers. The system cannot bridge the interface with a
network port or a virtual machine, since it has a TUN interface there.

An emulated TAP interface finds a packet's next hop by its destination
alone, so a route in a table of its own, or scoped, fails with
`Unsupported` through it.

Run `cargo run --example tap`.

## Phones

On Android and iOS an app makes no interface itself: the system makes a
tunnel for an app that is a VPN. The app gives the setup what the system
handed it, once, and the rest is the same as on any system:

```rust,no_run
use std::ffi::c_void;

use nethertun::{Config, Setup, SystemTunnel, Tun};

/// Called from the app's `VpnService` through JNI, which gets `java_vm`
/// from `GetJavaVM` and passes the service's `this`.
///
/// # Safety
///
/// `java_vm` is the process's `JavaVM *`, valid while the process lives,
/// and `service` a JNI reference to the app's `VpnService`, valid on this
/// thread for the length of the call: a global reference, or a local one
/// of the JNI call the thread is in.
unsafe fn start(
    java_vm: *mut c_void,
    service: *mut c_void,
) -> Result<Tun, Box<dyn std::error::Error>> {
    // SAFETY: as the function's contract states; the crate takes its own
    // reference to the service.
    let tunnel = unsafe { SystemTunnel::android(java_vm, service) }?;
    nethertun::setup(&Setup::new().with_system_tunnel(tunnel))?;

    // From here on, the code is the same on every system.
    let config = Config::new("tun0")
        .with_address("10.9.0.2/32".parse()?)
        .with_route("0.0.0.0/0".parse()?);
    Ok(Tun::create(&config)?)
}

fn main() {
    let _ = start;
}
```

- On iOS, and in a Network Extension on macOS, `SystemTunnel::apple`
  takes the app's `NEPacketTunnelProvider`.
- An Xcode project that links your Rust code into an iOS app as a static
  library also needs the linker flag `-lresolv`.
- The crate builds the system's own tunnel settings from the
  description, and `Tun::create` returns once the system routes the
  app's traffic into the tunnel.
- `Tun::protect` is `VpnService.protect` on Android. On iOS a packet
  tunnel provider's own connections leave outside the tunnel already.
- On Android the app needs the permission `ACCESS_NETWORK_STATE`, and
  the setup fails, changing nothing, where the `VpnService` gives no
  context.
- Without the setup, `Tun::create` on a phone fails with
  `PermissionDenied`, since an app may not make an interface itself. On
  Android so does reading the system's routes, interfaces and addresses.
- On Android the user allows the VPN first: start the intent that
  `VpnService.prepare` returns, and create the interface once it returns
  none. `Tun::create` fails with `PermissionDenied` until then, and once
  the user takes the permission back.
- On Android a change with `Tun::apply` that the tunnel's settings hold,
  such as its addresses, routes or MTU, makes another interface beneath
  the same device. Read `Tun::name` and `Tun::index` again after it, and
  replace each socket bound with `system::bind`: the old one stays with
  the interface that went.
- On Android `Tun::create` and `apply` wait up to five seconds for the
  system to route into the tunnel, and fail with `TimedOut` where it does
  not.
- A tunnel needs an address: Android establishes none without one, and
  a packet tunnel takes routes of an IP version only beside an address
  of that version. Without it, `Tun::create` fails with `InvalidInput`.
- On Android an IP version the description gives no address or route
  goes around the tunnel, as without a VPN.
- On Android and iOS, a scoped route lets the sockets bound to the
  tunnel with `system::bind`, the app's own among them, enter it while
  everything else keeps its way. The tunnel needs an address of the
  route's IP version. A socket bound to the tunnel enters it for any
  destination, with or without such a route. On Android that holds for
  IPv4 alone, from Linux 5.7, and a scoped route of IPv6 fails with
  `Unsupported`. In a Network Extension on macOS every scoped route does.
- A tunnel holds one route to a destination, so a route in reserve
  beside another route to its destination fails with `Unsupported`.
- A packet tunnel provider holds one interface at a time. `Tun::create`
  and `apply` return once the provider has taken the settings, waiting
  up to five seconds, and an interface that drops takes its settings
  from the provider. Make those calls on a thread or dispatch queue of
  the program's own, never on one where the system may deliver the
  provider's callbacks.
- A packet tunnel gives its resolvers every name once it carries a
  default route, so resolvers for some domains alone beside one fail
  with `Unsupported` there.

## Splitting a program by its rights

A program can keep the part that handles packets from the outside apart
from the part with the system's rights. A helper with the rights makes
the interface and hands its device to an engine that runs as an account
of its own. The engine reads and writes packets with no rights at all.
The two find each other by a name:

```rust,no_run
use std::time::Duration;

use nethertun::{Config, Handover, Tun};

/// Runs with the system's rights.
fn helper() -> Result<(), Box<dyn std::error::Error>> {
    let tun = Tun::create(&Config::new("tun0").with_address("10.11.0.1/24".parse()?))?;
    let handover = Handover::listen("tun0", "engine-account")?;
    handover.send(tun.device(), Duration::from_secs(60))?;
    Ok(())
}

/// Runs as `engine-account`.
fn engine() -> Result<(), Box<dyn std::error::Error>> {
    let device = Handover::receive("tun0", Duration::from_secs(60))?;
    let mut packet = vec![0; 65_535];
    let n = device.read(&mut packet)?;
    device.write(&packet[..n])?;
    Ok(())
}

fn main() {
    let _ = (helper, engine);
}
```

- Nethertun picks where each system listens for the name: a folder of
  its own that only root may write on Linux and macOS, an abstract
  socket on Android, and a named pipe on Windows. On iOS both the packet
  tunnel provider and the app name the folder of their app group with
  `Setup::with_handover_folder`, and the account is `mobile`, the user of
  every app: only the group's folder keeps other apps out. Listen in the
  provider and receive in the app, and give a folder whose path is at
  most 86 bytes. Without a folder both calls fail with
  `PermissionDenied`.
- Only the named account may take the device, given by its name, or on
  Linux, macOS and Android by its user id; Windows looks every account
  up by its name. The engine takes the device only from a helper it can
  trust: root on Linux and macOS, on Android a process of its own app's
  user or of the system's account, and on Windows a helper whose pipe
  belongs to the administrators.
- A helper without root on Linux or macOS listens with
  `Handover::listen_at` at a path in a folder of its own that no one else
  may write, such as one it made with mode 0700, and names its own
  account, the only one it can give the socket to; the engine receives
  with `Handover::receive_at`. Any other case fails with `InvalidInput`.
  A folder of root's serves only a helper that runs as root. Neither
  side takes a folder its group or others may write, so `/tmp` serves no
  helper, and nor does a folder made with a mask that leaves it open to
  its group.
- One helper at a time listens at a name or path, and a second fails
  with `NameInUse`. On Linux and macOS a lock file named after the
  socket, with a dot before it and `.lock` after, stays beside it.
- `send` returns once the engine closes its device, on every system, so
  the helper keeps the interface while the engine uses it. Call it on a
  thread of its own where the helper has more to do, and
  `Handover::stop` from another thread ends it sooner. A stop is final:
  a later `send` on the same listener fails at once. One `send` of a
  handover runs at a time, and a second fails with `Refused`.
- On Linux the engine gets the device's descriptor itself, and whether
  it blocks is one setting for both processes, so only one of them
  reads it. Where the crate does work in the device, as for an emulated
  TAP interface, route MTUs, or advertisements the interface ignores or
  takes routes alone from, and on the other systems, the helper relays the packets, and the relay is then
  the device's only reader. The helper reads it no more meanwhile.
  A device without room for a relayed packet may drop it.
- On Linux the interface goes when the helper's drops, even where the
  engine still holds the descriptor or made the interface persistent.
  After a helper that was killed, the engine keeps the interface while
  it holds the descriptor.
- The documentation of `Handover` gives each system's rules.

Run `cargo run --example handover -- helper <account>` as root, then
`cargo run --example handover -- engine` as that account. Send a packet
to `10.11.0.2` within a minute. The engine reads one packet and exits,
then the helper takes down the interface.

## A router

A router's interface forwards packets between itself and the machine's
other interfaces:

```rust,no_run
use nethertun::{Capability, Config, Forwarding, RouterAdvertisements, Tun, supported};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Config::new("tun0")
        .with_address("10.17.0.1/24".parse()?)
        .with_address("fd00:17::1/64".parse()?)
        .with_router_advertisements(RouterAdvertisements::RoutesOnly { shortest: 48 });
    if supported(Capability::SetInterfaceForwarding) {
        config = config.with_forwarding(Forwarding::new(true, true));
    }
    let _tun = Tun::create(&config)?;
    Ok(())
}
```

- Where a system forwards for all interfaces at once, the program sets
  it with `system::set_forwarding`.
- On Linux an interface forwards IPv6 by its `force_forwarding`, from
  Linux 6.17; before that, IPv6 follows the system's setting.
- `RouterAdvertisements::RoutesOnly` takes from the advertisements the
  program writes into the interface the routes they name, and nothing
  else: no address and no default route.

Run `cargo run --example router`.

## Linux's routing rules

Linux picks the routing table a packet's route is looked up in by its
routing rules. The `rule` module adds and removes them, with a tag like
routes. Other systems have no rules, and fail with `Unsupported`.

```rust,no_run
use nethertun::{Route, Tag, Tun, Config, rule::{self, Rule}};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tag = Tag::new(203)?;
    let config = Config::new("tun0")
        .with_tag(tag)
        .with_address("10.7.0.1/24".parse()?)
        .with_route(Route::new("0.0.0.0/0".parse()?).with_table(100));
    let _tun = Tun::create(&config)?;
    // The packets of user IDs 1000 to 1999 look in table 100.
    let users = Rule::new(1000, 100).with_users(1000..=1999);
    rule::add(&users, Some(tag))?;
    // A rule outlives the interface: the program removes it, or the next
    // run with the same tag does.
    rule::remove(&users, Some(tag))?;
    Ok(())
}
```

## Windows

- A TUN interface on Windows is a Wintun adapter, which needs
  `wintun.dll`. A program either ships the file beside itself, or leaves
  one in the system's folder, or
  carries it in its own binary and gives it to the setup with
  `Setup::with_wintun`, which writes it where only administrators may
  write and checks its hash before loading it. Supply the DLL at
  startup. Once loaded, it stays in use for the life of the process.
  Repeating setup with the same embedded bytes succeeds. Switching
  copies fails with `Refused`.
- A native TAP interface needs the package of the `tap-windows6` driver
  in the system's driver store, which `install_tap_driver` puts there.
  Without it, or under emulation, `TapMode::Native` fails with
  `Unsupported` and `TapMode::Auto` uses Wintun. An x64 program on
  Windows on Arm needs the x64 DLL and the ARM64 Wintun driver.
  It cannot install the TAP package, even as an administrator.
  Under x64 emulation, restrict which handles a child inherits or
  start children that need Wintun before the parent opens its first
  adapter. The crate waits briefly for cleanup after creating and
  closing adapters. It cannot prevent a child from inheriting a pipe
  that Wintun opens on another thread.
  Every other system has nothing to install, and the call does nothing
  there, so a program's installer makes it the same way on every system.

## Reading the system

The `route` and `resolver` modules read the system's state, which a
program can show or act on:

```rust,no_run
use nethertun::{resolver, route, system};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for i in system::interfaces()? {
        println!("{} {:?}", i.name, i.kind);
    }
    for r in route::list()? {
        println!("{:?} on {}", r.route.destination(), r.interface);
    }
    for a in system::addresses()? {
        println!("{a:?}");
    }
    for s in resolver::list()? {
        println!("{s:?}");
    }
    Ok(())
}
```

Each list is bounded, and every entry is checked before the crate reads
it, since what the system gives is treated as untrusted input.

## Coding agents

The crate's package carries a skill for coding agents, in the format of
[agentskills.io](https://agentskills.io): the mistakes that compile and
still harm the user's network, and a tunnel client without them. An agent
seldom looks for it by itself. Add these lines to the instructions your
project gives its agents, such as its `AGENTS.md`:

```text
Before writing code that uses `nethertun`, read
`skills/nethertun/SKILL.md` in the crate's folder.
`cargo metadata --format-version 1` gives that folder, in the
`manifest_path` of `nethertun`.
```

The agent then reads the skill of the version your project uses. If your
agent has a folder for skills, you can copy `skills/nethertun` there
instead, and again after an update of the crate.
