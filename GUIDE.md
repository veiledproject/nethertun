# Guide

This guide walks through what programs do with Nethertun, the most common
uses first. The code is the same on every system.

| I want to | Section |
|-----------|---------|
| Make an interface and read its packets | [Making an interface](#making-an-interface) |
| Send all traffic through a tunnel | [A VPN client](#a-vpn-client) |
| Send some networks and domains through it | [A split tunnel](#a-split-tunnel) |
| Write the packet loop | [Blocking](#reading-and-writing-packets), [async](#reading-in-an-async-program) |
| Change the interface while it runs, or repair it | [Changing a running interface](#changing-a-running-interface) |
| Stop the packet loop and close the interface | [Closing an interface](#closing-an-interface) |
| End the program on Ctrl-C or a signal | [Ending the program](#ending-the-program) |
| Handle errors and what a system lacks | [Errors](#errors), [What each platform supports](#what-each-platform-supports) |
| Clean up after a crash | [A clean start after a crash](#a-clean-start-after-a-crash) |
| Choose which route wins | [Routes](#routes) |
| Reach a server around the tunnel | [Reaching the uplink](#reaching-the-uplink) |
| Carry Ethernet frames | [TAP interfaces](#tap-interfaces) |
| Write a VPN app | [Making a tunnel app](#making-a-tunnel-app) |
| Run the packet loop without rights | [Splitting a program by its rights](#splitting-a-program-by-its-rights) |
| Forward packets | [A router](#a-router), [Linux's routing rules](#linuxs-routing-rules) |
| Ship on Windows | [Windows](#windows) |
| Show the system's network | [Reading the system](#reading-the-system) |

Most sections name a program in `examples/` that carries the use further. The
[reference](https://github.com/veiledproject/nethertun/blob/main/REFERENCE.md)
gives every condition and limitation of each system.

## Rights

Making an interface or changing the system's routes needs rights:

| Platform | What the program needs |
|----------|------------------------|
| Linux | `CAP_NET_ADMIN`, which root holds |
| macOS | root, or to be a Network Extension (see [Making a tunnel app](#making-a-tunnel-app)) |
| Windows | An administrator |
| Android, iOS, iPadOS, tvOS, visionOS | To be a VPN app: the system makes the tunnel (see [Making a tunnel app](#making-a-tunnel-app)) |

On Linux, a service that does not run as root also needs the folder
`/run/nethertun` for itself. systemd makes it with
`RuntimeDirectory=nethertun` and `RuntimeDirectoryMode=0700`. The
reference lists [every right on
Linux](https://github.com/veiledproject/nethertun/blob/main/REFERENCE.md#rights-on-linux).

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
- A phone's VPN app, or a Network Extension on macOS, gives the setup the tunnel
  the system handed it, as [Making a tunnel app](#making-a-tunnel-app) shows.
  That is the one step a phone needs.
- A later call replaces the tunnel an earlier one gave, and
  `Setup::without_system_tunnel` takes it away.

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
- **Ask `supported(Capability::SetResolvers)` first on Linux**: a few systems let
  no program set DNS servers, and `Tun::create` then fails with `Unsupported`.
- Routes more specific than a default route, such as the uplink's own
  network, still take their own way. Making sure nothing leaves outside
  the tunnel, such as with a firewall, is the program's.
- `Tun::protect` keeps a socket out of the tunnel: its connections leave
  by the network the system would use without it. Call it before the
  socket connects or sends.
- The **tag** lets the next run of the program remove what a run that
  was killed left behind. See [A clean start after a
  crash](#a-clean-start-after-a-crash).
- **A server given by name** is looked up before the interface is there, and
  after `Tag::clean_up`: the DNS server a killed run left would answer nothing.
- **A client that runs on** makes a new protected socket each time the machine
  changes networks. The
  [Nethertun skill](https://github.com/veiledproject/nethertun/blob/main/skills/nethertun/SKILL.md#a-tunnel-client)
  has a whole one that does.

### Keeping the system's default route

A preferred default route stands before the system's, and on macOS in its place.
To leave the system's as it is, even if the program is killed, take the routes of
`Route::beside_default` instead: several that together take the same packets, but
for two ranges [no host of the internet
has](https://github.com/veiledproject/nethertun/blob/main/REFERENCE.md#leaving-the-systems-default-route-alone).

```rust
use nethertun::{Config, Route};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Config::new("tun0")
        .with_address("10.9.0.2/24".parse()?)
        .with_address("fd00:9::2/64".parse()?);
    for destination in ["0.0.0.0/0", "::/0"] {
        for route in Route::new(destination.parse()?).beside_default() {
            config = config.with_route(route);
        }
    }
    println!("{} routes", config.routes().len());
    Ok(())
}
```

Run `cargo run --example full_tunnel`, on a machine whose network you
can afford to lose for a while. Let it run for three seconds and exit.
Interrupting it can leave the machine asking a resolver it cannot reach.

## A split tunnel

A split tunnel sends some networks, and the names under some domains,
through the tunnel, and leaves the rest of the machine's traffic as it
was. Its routes carry no preference: they are more specific than the
default route, so they take their destinations' packets.

```rust,no_run
use nethertun::{Capability, Config, Resolvers, Route, Tag, Tun, supported};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Config::new("tun0")
        .with_tag(Tag::new(204)?)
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

- **Keep the tag.** On Windows, the DNS servers a killed run left stay without
  one, and the names under the domain go unanswered.
- A route's MTU holds on every system. Where the system keeps no MTU
  with a route, the crate holds the interface's packets to it.
- **Ask `supported` first**, and choose what to do without:
  - `SetDomainResolvers` for the names under some domains. Android and some Linux
    systems lack it.
  - `SetResolvers` for every name. Only Linux may lack it: where another manager
    writes `/etc/resolv.conf`, and outside the machine's own network namespace.
- **On an Apple packet tunnel**, DNS servers for some domains need a tunnel without
  a default route, one in reserve included.
- **One set for a domain.** Two sets for different lists that share a domain would
  both be first for it, so the second fails with `Refused`.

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

- **One task at a time** waits on a device. One thread of the crate's waits
  for all of them, and ends when none waits.
- **A read after `Ready` can find nothing**, where another reader took the
  packet first. Wait again on `WouldBlock`, as above.
- **For changes of the network**, `route::Watch::poll_changed` does the same
  for the routes, addresses and interfaces.
- **For route MTUs and emulated TAP interfaces**, the crate reads each packet
  to see whether the program gets it, and keeps it for the next read. Its own
  answers, such as one that says a packet is too big, are written without
  waiting, and lost where the device has no room.
- `cargo run --example async_task` runs a task that waits on a watch and
  a device with a small executor of its own, and no runtime.
- On Linux, macOS, Android and iOS the device also implements `AsFd`,
  for a runtime that waits on descriptors itself, such as with tokio's
  `AsyncFd`; a program that uses it there needs a `cfg` of its own.

## Changing a running interface

`Tun::apply` changes the interface to a new description. It does only
what differs. Where a step fails, it puts back what it changed; where that fails
too, the error says so, and [part of the change may
remain](https://github.com/veiledproject/nethertun/blob/main/REFERENCE.md#descriptions-and-changes).
Another thread can read packets meanwhile.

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

- **To repair the interface**, apply the description it holds:
  `tun.apply(&tun.config())?`. That puts right an address, route, MTU or
  forwarding that another program removed or changed, and on Linux the routing
  rules its routes need. It gives DNS servers again that the system lost.
- **An app's tunnel is not repaired**: the system keeps it.
- **The name stays**, and a TAP interface keeps its mode. A description that
  asks for another fails with `InvalidInput`.
- **A changed route goes first.** It is removed before its new form is added,
  so for a moment the interface has no route there.
- **A network preference** given for the first time, or taken back, takes the
  addresses with such a network away for a moment.
- **A route you added with `route::add`** can move into the description under
  the same tag. Another tag gives `Refused`. On Linux the MTU and on-link
  setting must agree too: to change them, remove the route first.
- **A route learned from a router advertisement** can move into the
  description too. A separate `route::add` for it gives `Refused`.

Run `cargo run --example change`.

## Closing an interface

An interface goes when it drops. Where several threads share it, `close`
takes it away without waiting for them to let go: a read in progress ends
with `ErrorKind::Stopped`, and so does every later one.

```rust,no_run
use std::time::Duration;

use nethertun::{Config, ErrorKind, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tun = Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?))?;
    std::thread::scope(|threads| {
        threads.spawn(|| {
            let mut packet = vec![0; 65_535];
            loop {
                match tun.read(&mut packet) {
                    Ok(n) => println!("{n} bytes"),
                    Err(e) if e.kind() == ErrorKind::Stopped => break,
                    // The device is gone, or failed.
                    Err(e) => break eprintln!("{e}"),
                }
            }
        });
        std::thread::sleep(Duration::from_secs(60));
        tun.close()
    })?;
    Ok(())
}
```

- **When `close` succeeds**, the routes and DNS servers are taken back, and
  the interface's name is free for another.
- **When it fails**, the error says what the system refused to give back. Call it
  again to try the rest again. Dropping the interface cannot tell you.
- **A wait on the device**, in a thread or an async task, ends too: with `Stopped`,
  or as ready, and the read after it gives `Stopped`.
- **In an app's tunnel** on iOS, or a Network Extension on macOS, the tunnel
  itself stays the provider's, with its settings cleared.

Run `cargo run --example change`, which ends its reader this way.

## Ending the program

The machine's network is as before once every interface has dropped. These end a
program without dropping anything:

- a signal, such as Ctrl-C;
- `std::process::exit`;
- a return from `main` while another thread still holds the interface.

What stays then can be a DNS server that is gone, above all on Windows. So let the
threads end and join them, or call `Tag::undo`. It takes back everything the program
set up with the tag, in one call and from any thread:

```rust,no_run
use nethertun::{Config, Tag, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tag = Tag::new(201)?;
    let config = Config::new("tun0").with_tag(tag).with_address("10.7.0.1/24".parse()?);
    let tun = Tun::create(&config)?;
    std::thread::spawn(move || {
        let mut packet = vec![0; 65_535];
        while let Ok(n) = tun.read(&mut packet) {
            println!("{n} bytes");
        }
    });
    wait_for_the_signal();
    // The interface goes, though the thread still reads from it.
    let undone = tag.undo();
    if let Err(e) = &undone {
        eprintln!("{e}");
    }
    std::process::exit(undone.is_err().into());
}

fn wait_for_the_signal() {
    // Such as with a crate for signals.
}
```

- **It covers** interfaces, routes, addresses, DNS servers, routing rules and
  forwarding, through any interface. What has no tag, or another, stays.
- **Call it from a thread**, never in the signal handler itself: it takes locks.
- **The tag has ended** for this process. A later call with it fails with
  `Stopped`. To take one interface away and make another, use `close`.
- **When it fails**, it has still undone all it could. Another call tries the
  rest again, and so does the next run with the tag.

Run `cargo run --example shut_down`.

## Errors

Every error is a `nethertun::Error`. Decide by its `ErrorKind`, which means the
same on every platform:

```rust,no_run
use nethertun::{Config, ErrorKind, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    match Tun::create(&Config::new("tun0").with_address("10.7.0.1/24".parse()?)) {
        Ok(_tun) => println!("up"),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            eprintln!("it needs an administrator, or in an app the setup: {e}");
        }
        Err(e) if e.kind() == ErrorKind::NameInUse => {
            eprintln!("another program has tun0, or this app has a tunnel: {e}");
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
```

- **`InvalidInput`**: the description is wrong. Nothing was changed.
- **`Refused`**: the system refused a change, or the description breaks a rule the
  crate holds every system to, such as a gateway outside the interface's networks.
- **`Mismatch`**: the system does not hold what was set. The crate reads back what
  it changed.
- **`Unsupported`**: this system cannot do it, as the next section shows.
- **To report an error**, print it and its causes. It says what was being done, to
  which interface. `source()` is the system's error, and `raw_os_error` its code. A
  report that walks the chain, as `anyhow` does, names each once.

## What each platform supports

Every type and function exists on every system, so a program compiles
the same everywhere. Where a system cannot do something at all, the call
fails with `ErrorKind::Unsupported`, and `supported` says so beforehand:

```rust
use nethertun::{Capability, supported};

fn main() {
    for capability in Capability::ALL {
        println!("{capability:?}: {}", supported(*capability));
    }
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

The interface with its addresses, routes and DNS servers works on every
system. Reading and changing are apart, since a system may allow one alone: an
app on Android or iOS, or in a Network Extension on macOS, reads the routes of
other interfaces and may not change them.

Two calls succeed where the capability is missing. A valid name is ignored where
the system names interfaces itself, without `ChooseName`. `resolver::list` leaves
out the servers of some domains, without `ReadDomainResolvers`.

The README's [table of features by
platform](https://github.com/veiledproject/nethertun#features-by-platform) has
one row for each capability, with each system's answer and the reasons. Run
`cargo run --example capabilities` for this system's.

## A clean start after a crash

A program that is killed leaves things behind: its interface's routes, and
anything it added with `route::add` or `resolver::set`. Give what it adds a
`Tag`, and the next run with the same tag removes them all at its first call:

```rust,no_run
use nethertun::{Config, Tag, Tun};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tag = Tag::new(201)?;
    let _tun = Tun::create(&Config::new("tun0").with_tag(tag).with_address("10.7.0.1/24".parse()?))?;
    Ok(())
}
```

- **Pick a number** no other program on the machine uses, such as one from 201
  to 254, and keep it. `Tag::new` refuses the numbers the kernel and the
  routing programs use on Linux.
- **Always give one on Windows** when you set resolvers. They outlast even a
  restart of the machine, and without a tag nothing removes them: the machine
  would go on asking a server that is gone.
- **One running process at a time** holds a tag on Linux, macOS and Windows. A
  second fails with `Refused`, rather than remove what the first holds. The tag
  is free again when that process ends, however it ends.
- **In an app's tunnel**, on Android, iOS or macOS, the system keeps nothing of a
  killed run. So there is nothing to remove, and a tag keeps no other process out.
- **To clean up alone**, without making an interface, call
  `Tag::new(201)?.clean_up()?`: in a command that puts the machine right after
  the program was killed, or before the program looks up its server's name.

The reference covers [containers and network
namespaces](https://github.com/veiledproject/nethertun/blob/main/REFERENCE.md#containers-and-namespaces-on-linux).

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
    // For the sockets bound to the interface.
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

- **A scoped route** can take other sockets too, on macOS and Windows: see
  [where](https://github.com/veiledproject/nethertun/blob/main/REFERENCE.md#scoped-routes).
- **A more specific route** still takes its destination's packets whatever the
  preference, as with every route.
- **Between two programs** with routes of the same preference to one
  destination, the one that came first is taken.

A route in reserve keeps a way ready. Run `cargo run --example failover`
for a preferred route through one tunnel and a route in reserve through
another. It takes a desktop system, since an app holds one tunnel.

### The interface's own networks

An address brings a route to its network: `192.168.1.200/24` one to
`192.168.1.0/24`. Where the machine is in that network already, say which
interface takes its traffic:

```rust
use nethertun::{Config, Preference};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The machine's own interface keeps the network while it is there.
    let config = Config::new("tun0")
        .with_address("192.168.1.200/24".parse()?)
        .with_network_preference(Preference::Reserve);
    let _ = config;
    Ok(())
}
```

- Without a preference, the system's own rules say which comes first.
- `with_advertised_preference` chooses the same for the routes taken from router
  advertisements. Without it, they come before the system's own.

### Other parts of a route

- `with_onlink` takes the gateway as a neighbour on the link, even where it is
  in no network of the interface's addresses.
- `with_table` puts the route in a routing table of its own, on Linux alone.
  Elsewhere making the route fails with `Unsupported`.

A route the system cannot hold as described fails before anything changes.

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

### Routes through other interfaces

- `route::defaults` lists the default routes in the order the system
  takes them.
- `route::Watch` wakes when the system's routes, addresses or interfaces
  change, so the program can read them again.
- A route through another interface outlives the program. Take it back on
  every way out, as `examples/uplink_route.rs` does with a guard. The tag
  removes what a killed run left.
- `route::replace` puts one route in place of another with no moment
  without a route, but where a direct route and one through a gateway meet on
  [macOS and Windows](https://github.com/veiledproject/nethertun/blob/main/REFERENCE.md#routes-through-other-interfaces).
  Once the system has taken the new route, the
  change stays even where a later step fails, as its documentation says.

### DNS servers of other interfaces

`resolver::set` gives an interface resolvers, the uplink's included. On
macOS, change a packet tunnel's resolvers in its description. The crate
refuses another set for the same names there, since it cannot change the
provider's settings when another interface comes or goes.

### Names on the local network

A system may also ask everyone on an interface for a name, over LLMNR and
Multicast DNS, and tell them its own. On Linux with systemd-resolved,
`Config::without_local_names` keeps both off the interface:

```rust
use nethertun::{Capability, Config, supported};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Config::new("tun0").with_address("10.7.0.1/24".parse()?);
    if supported(Capability::DisableLocalNames) {
        config = config.without_local_names();
    }
    let _ = config;
    Ok(())
}
```

To allow them again on a running interface, apply a description made without the
call. A program that must keep its name to itself checks the capability, and says
so where it is missing.

### Addresses of other interfaces

`system::add_address` gives any interface an address, and
`system::remove_address` takes back only one the program added with the
same tag. An address the interface held already stays.

- **Between processes**, coordinate changes to the same address. A change that
  would take another's tagged address back fails with `Refused`, but an
  untagged one leaves no record to check.
- **After a change outside the crate**, on macOS and Windows, a tagged address
  may need its record removed first. The reference says
  [how](https://github.com/veiledproject/nethertun/blob/main/REFERENCE.md#addresses-of-other-interfaces).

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

A TAP interface is one of two kinds:

| | Native | Emulated |
|---|--------|----------|
| What it is | The system's own | Run by the crate over a TUN interface |
| Where | Linux, macOS, and Windows with a driver | Every system |
| Frames | Every EtherType | IPv4 and IPv6, with ARP and neighbour discovery answered for you |
| In a bridge of the system's | Yes | No: the system has a TUN interface there |

**You need not choose.** `TapMode::Auto`, the default, takes the native one where
there is one, and emulates it elsewhere. `Tap::mode` says which you got.

**If other machines are on the interface's network**, ask
`Tap::answers_only_for_itself`. It is false where Linux refused the settings that
keep the machine's other addresses from them, as in an ordinary container.

**If you need a bridge, or other EtherTypes**, ask for `TapMode::Native` with
`Config::with_tap_mode`. It fails with `Unsupported` where the system has none,
and `supported(Capability::CreateNativeTap)` says so beforehand. On Windows it
needs [a driver](#native-tap-needs-a-driver).

Through an emulated interface:

- The system is a single host on the program's Ethernet, with a MAC of its own.
  The program can switch frames between that host and its peers.
- A route in a table of its own, or scoped, fails with `Unsupported`: the
  emulator finds a packet's next hop by its destination alone.

Run `cargo run --example tap`. It prints frames for a minute and ends. A native
interface on macOS or Windows outlives a run that is killed: give the
description a tag, as the example does, and the next run removes it.

<a id="phones"></a>

## Making a tunnel app

On a phone, and in the sandbox of a Mac app, the system makes the tunnel, for an app
that is a VPN. A Mac program that runs as root needs none of this.

> **Start from
> [`examples/app`](https://github.com/veiledproject/nethertun/tree/main/examples/app).**
> It holds the least such an app needs, in Rust, Swift and Java, with the steps in
> Xcode and Android Studio.

| Part | On Apple platforms | On Android |
|------|--------------------|------------|
| **The app** asks the user | `NETunnelProviderManager` | `VpnService.prepare` |
| **The provider** has the tunnel | A Network Extension, in a process of its own | A `VpnService` |
| **The engine**, your Rust code, carries the packets | A static library | A shared library |

1. The user turns the tunnel on, and allows the VPN the first time.
2. The system starts the provider, which calls the engine on a thread of its own.
3. The engine gives the provider to `nethertun::setup`, then calls `Tun::create`,
   and reads and writes packets.
4. The user turns it off, and the provider has the engine close the interface.

### The engine's start

This is the one step that differs. On Android:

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

On Apple platforms the provider is all it takes, and nothing can fail before the
setup:

```rust,no_run
use std::ffi::c_void;

use nethertun::{Setup, SystemTunnel};

/// Called from the app's `NEPacketTunnelProvider`, with itself.
///
/// # Safety
///
/// `provider` is an `NEPacketTunnelProvider *`, valid for the call.
unsafe fn start(provider: *mut c_void) -> nethertun::Result<()> {
    // SAFETY: as the function's contract states; the crate retains it.
    let tunnel = unsafe { SystemTunnel::apple(provider) };
    nethertun::setup(&Setup::new().with_system_tunnel(tunnel))
    // Then the same as above.
}

fn main() {
    let _ = start;
}
```

- **When it is ready.** `Tun::create` returns once the system has taken the tunnel's
  settings. The [reference](https://github.com/veiledproject/nethertun/blob/main/REFERENCE.md#vpn-apps-on-android-and-apple-platforms)
  says what each platform shows of it.
- **When it ends.** Close the interface on every way out, a lost server included. A
  tunnel that stays takes the traffic to an engine that no longer carries it.
- **Forgot the setup?** `Tun::create` then fails with `PermissionDenied`. On Android
  so does reading the system's routes, interfaces and addresses.

### On every platform

- **An address is required.** Android makes no tunnel without one, and a
  packet tunnel takes routes of an IP version only beside an address of
  that version. Otherwise `Tun::create` fails with `InvalidInput`.
- **One route to a destination.** A route in reserve beside another to its
  destination, or to the network of an address, fails with `Unsupported`. Scoped
  routes do not count.
- **Scoped routes** let the sockets bound to the tunnel with
  `system::bind` enter it while everything else keeps its way. The tunnel
  needs an address of the route's IP version.

### On Android

- **Permission.** The app needs `ACCESS_NETWORK_STATE`. The setup fails,
  changing nothing, where the `VpnService` gives no context.
- **Consent.** The user allows the VPN first: start the intent that
  `VpnService.prepare` returns, and create the interface once it returns
  none. `Tun::create` fails with `PermissionDenied` until then, and once
  the user takes the permission back.
- **One tunnel.** An app holds one at a time, and a second fails with
  `NameInUse` while the first carries on. Change it with `apply`, or close it
  first.
- **Changes.** An `apply` that changes the tunnel's settings, such as its
  addresses, routes or MTU, makes another interface beneath the same
  device. Read `Tun::name` and `Tun::index` again after it, and replace
  each socket bound with `system::bind`: the old one stays with the
  interface that went.
- **Waiting.** `Tun::create` and `apply` wait up to five seconds for the
  system to route into the tunnel, and fail with `TimedOut` where it does
  not.
- **IP versions.** One the description gives no address or route goes
  around the tunnel, as without a VPN.
- **Bound sockets** enter the tunnel where one of its routes leads to the
  destination. Without one, those of IPv4 do from Linux 5.7. A scoped route of
  IPv6 fails with `Unsupported`.
- **The uplink.** `Tun::protect` is `VpnService.protect`.

### On Apple platforms

This holds on iOS, iPadOS, tvOS from 17 and visionOS, and in a Network Extension on
macOS.

- **Linking.** An app that links your Rust code as a static library also needs the
  linker flag `-lresolv`.
- **Threads.** `Tun::create`, `apply`, `close` and dropping the interface wait up to
  five seconds for the provider's answer. Call them on a thread of the program's
  own, never on one where the system may deliver the provider's callbacks.
- **One interface.** A provider holds one at a time, and a second fails with
  `NameInUse`. When it drops, it takes its settings from the provider.
- **DNS.** Beside a default route, one in reserve included, DNS servers for some
  domains alone fail with `Unsupported`: the system asks the tunnel's for every name.
- **The uplink.** The provider's own connections leave outside the tunnel already,
  and `Tun::protect` has nothing to do.
- **Its own tunnel alone.** An app changes nothing else: `supported` answers `false`
  for changing other interfaces' routes, addresses and DNS servers, and the system's
  forwarding.
- **Reading.** Every platform reads routes, addresses and the DNS servers for every
  name. macOS alone also reads the forwarding and the DNS servers of some domains.

## Splitting a program by its rights

Keep the part that handles packets from the outside apart from the part with
the system's rights:

- a **helper** with the rights makes the interface and hands its device on;
- an **engine**, running as an account of its own, reads and writes the packets
  with no rights at all.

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

### How long it runs

- `send` returns once the engine closes its device, so the helper keeps
  the interface while the engine uses it. Call it on a thread of its own
  where the helper has more to do.
- `Handover::stop` from another thread ends it sooner. A stop is final: a
  later `send` on the same listener fails at once.
- One `send` of a handover runs at a time, and a second fails with
  `Refused`.
- One helper at a time listens at a name or path, and a second fails with
  `NameInUse`. On Linux and macOS a lock file named after the socket, with
  a dot before it and `.lock` after, stays beside it.

### Who may take the device

Only the account the helper names, by its name or, on Linux, macOS and
Android, by its user id. The engine in turn trusts only some helpers:

| Platform | Where the two meet | The helper the engine trusts |
|----------|--------------------|------------------------------|
| Linux, macOS outside an app's sandbox | A folder only root may write | root |
| Android | An abstract socket | A process of its own app's user, or of the system's account |
| Windows | A named pipe | One whose pipe belongs to the administrators |
| Apple platforms, in an app | The folder of the app group | One of the app's own user, or root |

### A helper without root, on Linux or macOS

- It listens with `Handover::listen_at`, and the engine receives with
  `Handover::receive_at`.
- The path is in a folder of its own that no one else may write, such as
  one it made with mode 0700. Neither side takes a folder its group or
  others may write, so `/tmp` serves no helper.
- It names its own account, the only one it can give the socket to. Any
  other case fails with `InvalidInput`.
- A folder of root's serves only a helper that runs as root.

### From a Network Extension

- The packet tunnel provider listens, and the app receives.
- Both name the folder of their app group with
  `Setup::with_handover_folder`, whose path is at most 86 bytes. Without
  it both calls fail with `PermissionDenied`. On macOS that is so in an app's sandbox.
- **The account** is `mobile` on every Apple platform but macOS, the user of
  every app: only the group's folder keeps other apps out. On macOS it is the
  user who runs the app.
- **An app without a sandbox** on macOS does not look in that folder by name.
  Use `Handover::listen_at` and `Handover::receive_at` with a path in it.

### Who reads the device

**The engine alone.** The helper leaves the device to it while `send` runs.

- **On Linux** the engine gets the device's descriptor itself. Whether it blocks
  is one setting for both processes.
- **Elsewhere**, and on Linux where the crate does work in the device, the
  helper relays the packets behind the same calls. A device without room for a
  relayed packet may drop it.

The reference says [when it is a
relay](https://github.com/veiledproject/nethertun/blob/main/REFERENCE.md#the-descriptor-or-a-relay),
and what becomes of the interface when the helper ends.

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

Run `cargo run --example router`, which sets such an interface up and prints
whether it forwards. It writes no advertisement of its own.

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

Windows has no TUN or TAP driver of its own, so a program ships one. Neither comes
with the crate.

| The program makes | Ship | From |
|-------------------|------|------|
| TUN interfaces, or emulated TAP | `wintun.dll` | [wintun.net](https://www.wintun.net) |
| Native TAP interfaces | The `tap-windows6` package | [OpenVPN's releases](https://github.com/OpenVPN/tap-windows6/releases) |

Most programs need `wintun.dll` alone.

### TUN needs `wintun.dll`

1. Download the ZIP archive from wintun.net and check it against the SHA-256 shown
   there.
2. Take the DLL of each architecture you build for: `bin/amd64` for
   `x86_64`, and `bin/arm64` for `aarch64`.
3. Install it in the folder of your `.exe`, and keep that folder writable by
   administrators alone, as Program Files is.

The DLL carries its driver and installs it when the program makes its first
interface. There is no separate driver to install, and the program needs no code
for it. While developing, put the DLL beside the built program, in
`target\debug`, or in `target\debug\examples` for an example.

**A program that is one file** carries the DLL in its binary instead:

```rust,ignore
#[cfg(all(windows, target_arch = "x86_64"))]
const WINTUN: &[u8] = include_bytes!("../wintun/bin/amd64/wintun.dll");
#[cfg(all(windows, target_arch = "aarch64"))]
const WINTUN: &[u8] = include_bytes!("../wintun/bin/arm64/wintun.dll");
#[cfg(not(windows))]
const WINTUN: &[u8] = &[];

nethertun::setup(&Setup::new().with_wintun(WINTUN))?;
```

- Call `setup` at startup. It writes the DLL where only administrators may write,
  and the crate checks its hash before loading it.
- Once loaded, a DLL stays in use for the life of the process. Repeating the setup
  with the same bytes succeeds, and switching copies fails with `Refused`.

### Native TAP needs a driver

Ship this only if the program needs `TapMode::Native`, such as to join a bridge.

1. Download `dist.win10.zip` from the newest release.
2. Ship the folder of the machine's architecture, `amd64` or `arm64`, with its
   `.inf`, `.cat` and `.sys` files together and unchanged. `devcon.exe` is not
   needed.
3. Call `install_tap_driver` with the path of the `.inf`, once, from your installer.
   It runs as an administrator, and does nothing on other systems.

Without the driver, `TapMode::Native` fails with `Unsupported`, and `TapMode::Auto`
emulates TAP over Wintun.

### The licences of the drivers

Both let you ship the driver in your product's installer, open source or not. Their
terms are not those of Nethertun, and this is a summary, so read them before you
ship.

| | `wintun.dll` | `tap-windows6` |
|-|--------------|----------------|
| Licence | Its own, `LICENSE.txt` in the archive | [GPL version 2](https://github.com/OpenVPN/tap-windows6/blob/master/COPYING) |
| You may ship it | Beside software that uses it only through the API of `wintun.h`, as Nethertun does | Beside software that is a separate work; Nethertun only opens the driver's device |
| You must | Leave the file as it is, notices included | Include the licence, and give or offer the driver's source for the version you ship |
| Don't | Offer the DLL by itself, or promote your product with the names of Wintun or its authors | Put the driver under terms stricter than the GPL's |

- **Don't sign the DLL again.** It is signed already, and a new signature changes
  the file. Leave it out where your build signs every binary.
- **Name what you ship in your third-party notices**, with the text of its licence.

### Uninstalling

- Call `Tag::clean_up` with each of the program's tags, then remove your own files,
  the DLL among them.
- Leave the drivers and the folder `nethertun` in Program Files: other programs may
  use them.

### When it fails

| What you see | Why |
|--------------|-----|
| "wintun.dll was not found" | The DLL is not in the folder of the `.exe` that runs |
| Windows' error 193 | The DLL is of another architecture than the program |
| `PermissionDenied` | The program does not run as an administrator |
| `Unsupported` for native TAP | The TAP driver is not installed, or the program runs under emulation |

### An x64 program on Windows on Arm

- It needs the x64 DLL and the ARM64 Wintun driver.
- It cannot install the TAP package, even as an administrator.
- Restrict which handles a child inherits, or start children that need
  Wintun before the parent opens its first adapter. The crate waits
  briefly for cleanup after creating and closing adapters, but cannot
  prevent a child from inheriting a pipe that Wintun opens on another
  thread.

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
it, since what the system gives is treated as untrusted input. Where a list cannot be
read, the call fails: show the error, and try again at the next change. On Linux, a
route or address of a form the crate does not know is left out.

`SystemResolvers::own` is true for the DNS servers this process set. A program
that looks for the machine's own leaves those out. Where the machine asks the
same servers itself, macOS and iOS do not tell the two apart.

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
