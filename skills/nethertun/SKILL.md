---
name: nethertun
description: Read before writing or changing a Rust program that depends on the `nethertun` crate, which makes virtual network interfaces (TUN and TAP), including a new option, another transport, a move to async or a port to another system. Such a program changes the network of the whole machine, so code that compiles can leave the machine without a network after Ctrl-C, let IPv6 or DNS past a VPN, or send the tunnel into itself. Also use when adding a VPN, a tunnel, a virtual network, routes or DNS settings with it.
license: MIT OR Apache-2.0
---

# Using Nethertun

Nethertun makes a TUN or TAP interface from a description, `Config`, and
sets its addresses, routes and DNS servers. The code is the same on
Linux, macOS, Windows, Android and iOS. It changes the network of the
whole machine, so code that compiles can still take that network away.

## Rules

They hold for the whole program, not only for the lines you add. If the
program you change breaks one, fix that too, or tell the user.

1. **Drop the `Tun` on every way out.** The drop takes back the routes
   and DNS servers. Ctrl-C, `SIGTERM` and `std::process::exit` end a
   program without it, which can leave the machine without its own
   default route or with a DNS server that is gone. Handle the signals,
   let the loops end, and return from `main`. Where the program cannot
   return, such as before `std::process::exit`, call `tag.undo()` first: it
   takes back everything set up with the tag, whichever thread holds it. Call
   it from a thread, not in the signal handler.
2. **Give the description a tag**, `with_tag(Tag::new(201)?)`, with a
   number of the program's own from 201 to 254. The next run then removes what
   a killed run left. One running process at a time holds a tag.
3. **Protect every socket that carries the tunnel**, before it connects
   or sends: `tun.protect(&socket)?`. Without it, a route through the
   tunnel sends the tunnel's own packets back into the tunnel. That
   includes the socket of each reconnection. A library that opens its own
   connection cannot be protected: use its function that takes a stream.
4. **To take all traffic, route both `0.0.0.0/0` and `::/0`**, each
   `.preferred()`, and give the interface an IPv4 and an IPv6 address.
   Otherwise IPv6 goes around the tunnel. If the server carries no IPv6,
   route it all the same and drop the packets. Set the tunnel's DNS
   servers too, or names may still be asked outside it.
5. **Clean up, look up the server's name, then make the interface**, in that
   order, and keep the address. A killed run may have left a DNS server that
   is gone, which `tag.clean_up()?` removes. Once the interface is there, the
   lookup may go to the tunnel's DNS server, which the tunnel does not reach
   yet.
6. **Follow the uplink.** `protect` ties the socket to the network of
   that moment. When `route::Watch` reports a change, make a new socket,
   protect it and connect again. Do it at every change: `route::defaults`
   can read the same after one that matters. Keep the `Tun`: dropping it
   would send traffic outside the tunnel meanwhile.
7. **Retry only what waiting mends.** While the machine has no network, wait
   and try again. End the program on any other error, such as a missing
   right: its routes would lead all traffic nowhere.
8. **Let the description do the set-up.** Don't run `ip`, `ifconfig`,
   `route`, `netsh` or `resolvectl`, and don't write `/etc/resolv.conf`.
   Use `Config`, and `Tun::apply` to change a running interface.
9. **Don't run the program to try it** on a machine whose network is in
   use, unless the user agrees. It needs administrator rights, and a
   mistake can cut the machine off. Compile it, and test it in a virtual
   machine or a container.

## A tunnel client

This has every part above. It carries packets over UDP until `stop` is
set, and follows the machine from one network to another. `server` is a name
and a port:

```rust,no_run
use std::error::Error;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread;
use std::time::Duration;

use nethertun::{Config, ErrorKind, Resolvers, Route, Tag, Tun, route};

const WAIT: Duration = Duration::from_millis(500);

fn run(server: &str, stop: &AtomicBool) -> Result<(), Box<dyn Error>> {
    let tag = Tag::new(201)?;
    // A killed run may have left DNS servers that answer no more: they go
    // before the lookup.
    tag.clean_up()?;
    let server = server.to_socket_addrs()?.next().ok_or("no address")?;
    let config = Config::new("myvpn0")
        .with_tag(tag)
        // Room for the outer headers in a packet of 1500 bytes.
        .with_mtu(1400)
        .with_address("10.9.0.2/24".parse()?)
        .with_address("fd00:9::2/64".parse()?)
        .with_route(Route::new("0.0.0.0/0".parse()?).preferred())
        .with_route(Route::new("::/0".parse()?).preferred())
        .with_resolvers(Resolvers::new(["10.9.0.1".parse()?]).preferred());
    let watch = route::Watch::new()?;
    let tun = Tun::create(&config)?;
    // No thread waits in a write, so each sees that it is to end.
    tun.device().set_nonblocking(true)?;

    while !stop.load(Relaxed) {
        // An error that waiting does not mend ends the program, and with it
        // the routes that would lead nowhere.
        match connect(&tun, server)? {
            Some(socket) => carry(&tun, &socket, &watch, stop)?,
            None => thread::sleep(WAIT),
        }
    }
    // The interface drops here, and the machine's network is as before.
    Ok(())
}

/// Returns a socket to the server on the uplink of this moment, or `None`
/// while the machine has no network.
fn connect(tun: &Tun, server: SocketAddr) -> Result<Option<UdpSocket>, Box<dyn Error>> {
    let any = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(any)?;
    match tun.protect(&socket) {
        // No other default route.
        Err(e) if e.kind() == ErrorKind::Refused => return Ok(None),
        protected => protected?,
    }
    match socket.connect(server) {
        Err(e) if no_network(&e) => return Ok(None),
        connected => connected?,
    }
    socket.set_read_timeout(Some(WAIT))?;
    socket.set_write_timeout(Some(WAIT))?;
    Ok(Some(socket))
}

/// Carries packets until `stop` is set, the network changes or the socket
/// fails.
fn carry(
    tun: &Tun,
    socket: &UdpSocket,
    watch: &route::Watch,
    stop: &AtomicBool,
) -> Result<(), Box<dyn Error>> {
    let over = AtomicBool::new(false);
    let done = || stop.load(Relaxed) || over.load(Relaxed);
    thread::scope(|s| {
        let out = s.spawn(|| -> nethertun::Result<()> {
            let mut packet = vec![0; 65_535];
            while !done() {
                if !tun.readable(WAIT)? {
                    continue;
                }
                let n = match tun.read(&mut packet) {
                    Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                    read => read?,
                };
                // Encrypt the packet here.
                if socket.send(&packet[..n]).is_err_and(|e| !passes(&e)) {
                    break;
                }
            }
            Ok(())
        });
        let back = s.spawn(|| -> nethertun::Result<()> {
            let mut datagram = vec![0; 65_535];
            while !done() {
                let n = match socket.recv(&mut datagram) {
                    Ok(n) => n,
                    Err(e) if passes(&e) => continue,
                    Err(_) => break,
                };
                // Decrypt and check the datagram here.
                match tun.write(&datagram[..n]) {
                    // No room, or not a packet: it is dropped.
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::InvalidInput) => {}
                    written => written?,
                }
            }
            Ok(())
        });
        let mut watched = Ok(false);
        while !done() && !out.is_finished() && !back.is_finished() && matches!(watched, Ok(false)) {
            watched = watch.changed(WAIT);
        }
        // One change of network is many of routes: let them settle, which
        // also keeps a socket that fails from being replaced at once.
        if !stop.load(Relaxed) {
            thread::sleep(WAIT);
            while matches!(watch.changed(Duration::ZERO), Ok(true)) {}
        }
        over.store(true, Relaxed);
        out.join().expect("the thread does not panic")?;
        back.join().expect("the thread does not panic")?;
        watched?;
        Ok(())
    })
}

/// Whether the machine has no way to the server now.
fn no_network(e: &io::Error) -> bool {
    use io::ErrorKind::{AddrNotAvailable, HostUnreachable, NetworkDown, NetworkUnreachable};
    matches!(
        e.kind(),
        AddrNotAvailable | HostUnreachable | NetworkDown | NetworkUnreachable
    )
}

/// Whether the socket goes on after `e`: nothing came, there was no room,
/// or the server did not listen.
fn passes(e: &io::Error) -> bool {
    use io::ErrorKind::{ConnectionRefused, ConnectionReset, Interrupted, TimedOut, WouldBlock};
    matches!(
        e.kind(),
        ConnectionRefused | ConnectionReset | Interrupted | TimedOut | WouldBlock
    )
}
```

- Set `stop` from a signal handler, such as the `ctrlc` crate's with its
  feature `termination`, which covers `SIGTERM` too.
- For some networks only, a split tunnel, give their routes without
  `.preferred()` and leave out the default routes. To send only some
  names to the tunnel's DNS server, use
  `Resolvers::new([…]).with_domain("corp.example")` where
  `supported(Capability::SetDomainResolvers)`.
- Choose addresses the user's networks do not have. Where they may meet,
  `with_network_preference(Preference::Reserve)` keeps the user's own first.
- When the interface goes, traffic leaves by the machine's own network
  again. A program that must prevent that needs a firewall rule of its
  own: Nethertun has none.

## Reading and writing

- One `read` gives one IP packet, and one `write` takes one, with no
  header before it on any system. Don't add or strip the four bytes that
  a macOS utun or Linux's packet information has.
- Give `read` a buffer of 65,535 bytes. A longer packet is cut to the
  buffer without an error.
- `Tun` is `Sync`: share it by reference or in an `Arc`. One thread can
  read while another writes. Keep it in a variable: `let _ =
  Tun::create(…)` removes the interface at once.
- To end a loop that waits in `read`, call `tun.close()` from another thread:
  the read fails with `ErrorKind::Stopped`. It takes the routes and DNS
  servers back, as a drop does, and returns what the system refused to give
  back, which a drop cannot. Another call tries again.
- Ask `tun.name()` for the name. macOS, Android and iOS choose their own.
- `read` waits, so in async code never call it on a blocking device. This
  works with any runtime and on every system, unlike tokio's `AsyncFd`,
  which Windows lacks:

```rust,no_run
use nethertun::{ErrorKind, Tun};

/// Call `tun.device().set_nonblocking(true)?` once first. One task at a
/// time may wait to read.
async fn read(tun: &Tun, packet: &mut [u8]) -> nethertun::Result<usize> {
    loop {
        std::future::poll_fn(|cx| tun.poll_readable(cx)).await?;
        match tun.read(packet) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            result => return result,
        }
    }
}
```

  A `write` to a non-blocking device fails with `WouldBlock` where it has
  no room. Drop the packet, as a network does.

## Systems

Write no `cfg` for the interface, its routes or its DNS servers. What a
system cannot do fails with `ErrorKind::Unsupported`, and
`supported(Capability::…)` says so beforehand. Each capability is one
thing a program can do: `Read…` for what the system holds, `Change…` for
any interface or the system, and the others, such as `SetResolvers` and
`ScopeRoutes`, for the program's own interface.

Android and iOS support no `Change…` capability. Put the routes,
addresses and DNS servers of the tunnel in its `Config`, which needs
none.

| System | What the program needs |
|--------|------------------------|
| Linux | `CAP_NET_ADMIN`, and before Linux 5.7 `CAP_NET_RAW` for `protect`; as another account than root, also the folder `/run/nethertun`, from systemd's `RuntimeDirectory=nethertun` and `RuntimeDirectoryMode=0700` |
| macOS | root, or a Network Extension, which gives its provider to `nethertun::setup` |
| Windows | An administrator, and `wintun.dll` beside the program or given to `Setup::with_wintun`; a native TAP interface needs its own driver instead |
| Android, iOS | A VPN app, which gives its service to `nethertun::setup` before `Tun::create` |

A program can also keep these rights in a small helper and hand the
device to an unprivileged process with `Handover`.

## Errors

Decide by `Error::kind`, not by the message:

- `PermissionDenied`: the program lacks the rights above. Tell the user.
- `NameInUse`: another interface has the name. Name yours after the
  program, not `tun0`.
- `Refused`: for a tag, another process that still runs holds it. For
  `protect`, the machine has no other default route now: wait for one.
- `Unsupported`: this system cannot do it. Leave the part out and tell
  the user. Don't replace it with a system command.

## Find out more

Don't guess an item's name or signature. The crate's folder holds
documents that match the version in use. `cargo metadata --format-version
1` gives it, in the `manifest_path` of `nethertun`:

- `GUIDE.md` walks through each use with code, and `examples/` holds
  complete programs.
- `src/lib.rs` is the crate's front page and lists the public items.

The same documents online describe the latest development version:

| Question | Read |
|----------|------|
| How do routes order themselves, and what are reserve and scope? | [Routes](https://github.com/veiledproject/nethertun/blob/main/GUIDE.md#routes) |
| How does a socket or a route use the uplink? | [Reaching the uplink](https://github.com/veiledproject/nethertun/blob/main/GUIDE.md#reaching-the-uplink) |
| How do Ethernet frames work? | [TAP interfaces](https://github.com/veiledproject/nethertun/blob/main/GUIDE.md#tap-interfaces) |
| How do I make an app for a phone, or a Network Extension on macOS? | [Making a tunnel app](https://github.com/veiledproject/nethertun/blob/main/GUIDE.md#making-a-tunnel-app), and the files in [`examples/app`](https://github.com/veiledproject/nethertun/tree/main/examples/app) |
| How does a helper hand on the device? | [Splitting a program by its rights](https://github.com/veiledproject/nethertun/blob/main/GUIDE.md#splitting-a-program-by-its-rights) |
| What can each system do? | [Features by platform](https://github.com/veiledproject/nethertun/blob/main/README.md#features-by-platform) |
| What does it not do? | [Limitations](https://github.com/veiledproject/nethertun/blob/main/REFERENCE.md#limitations) |

Each item's documentation is on [docs.rs](https://docs.rs/nethertun).
