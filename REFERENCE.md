# Reference

This document says in detail what Nethertun does on each system, which
conditions apply and what fails. Read the
[README](https://github.com/veiledproject/nethertun#readme) for what the
crate is, and the
[guide](https://github.com/veiledproject/nethertun/blob/main/GUIDE.md) for
how to use it, with code.

- [Descriptions and changes](#descriptions-and-changes)
- [Tags and cleanup after a crash](#tags-and-cleanup-after-a-crash)
- [Routes](#routes)
- [DNS servers](#dns-servers)
- [Addresses of other interfaces](#addresses-of-other-interfaces)
- [Sockets and the uplink](#sockets-and-the-uplink)
- [Forwarding](#forwarding)
- [Router advertisements](#router-advertisements)
- [Handing a device on](#handing-a-device-on)
- [Threads and sockets](#threads-and-sockets)
- [TAP interfaces](#tap-interfaces)
- [Linux](#linux)
- [macOS](#macos)
- [Windows](#windows)
- [VPN apps on Android and Apple platforms](#vpn-apps-on-android-and-apple-platforms)
- [Limitations](#limitations)

## Descriptions and changes

A `Config` describes an interface. `Tun::create` and `Tap::create` make
the interface from it, and `apply` changes a running interface to a new
one, doing only what differs.

- **Read back.** After every change, Nethertun reads what the system holds, and
  fails with `Mismatch` where it differs from what was set. In an Apple packet
  tunnel it takes the provider's word for a route the system does not show.
- **Undone.** A description that fails part way is undone. Where the undoing
  itself falls short, the error says so, and part of the change may remain.
  What another program had removed already is not given back. A call that makes
  one change, such as `route::replace`, says itself what stays after an error.
- **A changed route goes first.** `apply` removes it before it adds the new
  form, so for a moment the interface has no route there.
- **A wrong argument** fails with `InvalidInput` on every system, before anything
  changes. A gateway outside the interface's networks fails with `Refused`, unless
  its route is on-link or another route leads to it.
- **One prefix length for an address.** To change it, remove the old prefix
  first.

### Repairing what another program changed

`apply` also puts right what another program changed of the interface. With the
description the interface holds, `tun.apply(&tun.config())`, it does that alone.

- **What it repairs**: an address, route, MTU, MAC address or forwarding of the
  description that is gone or different, and local names turned on again.
- **Routing rules on Linux** that the routes of the process need. They stay
  where the call then fails.
- **DNS servers** that are gone from the system are given again. Those another
  program changed or put in their place stay as they are. So does
  `/etc/resolv.conf` on Linux, and what the program itself took back with
  `resolver::remove` stays away.
- **An app's tunnel** is not repaired: the system or the provider holds its
  settings, and is given them again only where they change.

### Limits

| Part | Limit |
|------|-------|
| Name of an interface | 15 bytes: ASCII letters, digits, `_` and `-`, with no `-` first |
| MTU | 576 to 65,535, and at least 1,280 with IPv6 |
| Addresses and routes | 1,024 of each in a description |
| DNS servers | 16 different ones in a set, named at most 1,024 times |
| Domains | 64 in a set, of up to 253 bytes each and 63 between two dots |
| Name of a handover | 64 bytes |

A description past a limit is refused whole, even after a later removal: build a
new one.

One process holds at most 4,096 routes with an order of their own, 1,024 sets of
DNS servers and 4,096 async tasks that wait.

### Closing

`close` and dropping the interface take the same things back. `close` also
works while other threads hold it, and returns once the system has the
interface no longer.

- **What the system refuses.** `close` fails where a route, DNS servers or a
  provider's settings could not be taken back, and another call tries that
  again. Dropping the interface tries once, and tells nobody.
- **How long it takes.** Once the device is closed, the interface has 3 s to go
  from the system. Then `close` fails with `TimedOut`, and another call waits
  again.
- **Readers.** A read in progress fails with `Stopped`. A wait in progress fails
  with it too, or says that the device is ready, and the read after it fails.
- **On Linux**, a process that gave up `CAP_NET_ADMIN` cannot remove the
  interface. It goes when the last holder of the device lets go, so `close`
  times out while another process holds the descriptor.
- **A device handed on.** An engine in another process loses the interface
  too, and its reads fail.
- **An Apple packet tunnel** stays the provider's, with its settings cleared. The
  provider has 5 s to answer. Until it has cleared them, it holds no other interface.

### Routes added beside the description

- `route::add`, `route::replace` and `route::remove` run one at a time in a
  process.
- **Another tag.** A description that names a route the program added beside it
  under another tag fails with `Refused`.
- **On Linux**, remove a separately added route before changing its tag, MTU or
  on-link setting. Otherwise the kernel may keep both copies, so Nethertun
  refuses the change.
- **Other processes.** On Linux, macOS and Windows, a change of routes, a
  removal included, waits at most 5 s for another process's change to end, and
  then fails with `TimedOut`. On macOS and Windows a removal of a route the
  process holds nothing of waits for no other process.

### Undoing everything at once

`Tag::undo` takes back all that the process set up with the tag: interfaces,
routes, addresses, DNS servers, routing rules and forwarding.

- **Interfaces** close as `close` does it, whichever thread holds them.
- **The tag has ended** for the process. Every later call with it fails with
  `Stopped`, `Tag::clean_up` included, so nothing is added behind the undoing.
- **A call in progress** with the tag on another thread ends first. After 30 s
  `undo` fails with `TimedOut`.
- **What the system refuses.** Every other step is still taken, and the first
  failure is returned. Another call tries again what is left.
- **Forwarding** of the system goes back to what it was before the tag changed
  it, even where the program asked for the same with another tag since.
- **What stays** is what the process set up without a tag or with another one,
  and what an earlier run left where this process never used the tag.
- **On Linux**, a thread in another network namespace than the one the process
  changes gets `Refused`.

## Tags and cleanup after a crash

Routes carry the program's `Tag`, and the next run with the same tag
removes what a run that was killed left behind.

**In an app's tunnel** none of this is needed: what the app set goes with it. On
Android, iOS, tvOS and visionOS, and in an app's extension on macOS, a tag has no
record and keeps no other process out. `Tag::undo` works as everywhere.

- **One process.** On Linux, macOS and Windows, one running process at a time
  holds a tag. A second process with it fails with `Refused` rather than remove
  the first one's routes. The tag is free again when the process ends, however
  it ends.
- **When it is taken.** A process takes the tag at its first tagged call,
  removals included, once the call's arguments pass their checks and the
  system supports what it asks.
- **What goes.** That call first removes everything an earlier run left under
  the tag, not only what the call names. If it then fails, or finds nothing to
  do, it has still taken the tag.
- **`Tag::clean_up`** takes the tag and removes what is under it, and makes
  nothing. It does not say whether there was anything to remove. Call it before
  the program's first lookup of a name, which would go to the DNS server a
  killed run left.
- **Of any run, on Linux.** The first call with a tag also ends what a killed
  run of the crate left half done: an interface's `promote_secondaries`, and
  routing rules that no route uses.
- **On Windows** the resolvers a killed run left outlast a restart of the
  machine, and without a tag nothing removes them.

### Where the records are

- On Linux they are in `/run/nethertun`, in a folder for each network
  namespace.
- On macOS they are in `/var/db/nethertun`, in a folder for each start of
  the machine.

So no run acts on the records of another namespace or of an earlier start
of the machine. The folder must belong to the process's own account.
Where it does not, a tagged call fails with `PermissionDenied` before it
changes anything.

If a tag's record is longer than Nethertun writes, a call with that tag
moves it aside as `tag-<n>.long` and fails. The next call starts without
it. Checking another tag's record for an address fails in that case and
leaves the record in place.

### Containers and namespaces on Linux

- **`/run` on disk.** A container whose `/run` is kept on disk needs a
  `tmpfs` there: its records would outlive the machine's restart.
- **One tag, two namespaces.** A tag held in one network namespace is free
  in another.
- **Shared networks.** Let the processes of one network namespace share
  `/run/nethertun` and a process namespace. The crate cannot see a process of
  another process namespace, as of another container.
- **Resolvers in a container that shares the machine's network.** Give the
  program a tag. Where the crate cannot see the process that set an interface's
  resolvers, it takes it as running while the system has the interface, and only
  the next run with the same tag takes them back.
- **Before Linux 5.14** the kernel does not tell a network namespace from an
  earlier one that had its number. A run that cannot see that it is in the
  machine's own, as in a container, then removes the routes and rules a killed
  run left, and leaves the addresses and the forwarding.

## Routes

A route is a destination with the gateway, preference, table and MTU the
program sets. Nethertun sets it as it is and decides nothing of it.

### The order of routes

Each system compares metrics its own way, so Nethertun has preferences in
their place. Routes to one destination are taken in one order on every
system:

1. the program's `preferred` route;
2. the program's route without a preference;
3. the system's own;
4. the program's route in `reserve`.

The program gives one of each. Each system holds the order its own way:

- **Linux**, with tables and rules of Nethertun's own and the highest
  metric.
- **Windows**, with the metrics it compares. Nethertun raises those of
  the routes after a route of the program's where the interface's own
  metric would put it after them, and puts the system's back when it goes.
- **macOS**, by putting the first route in the place of the system's
  route and scoping the others to their interfaces.
- **Android and iOS**: a tunnel takes all its routes over the system's,
  and Nethertun holds a route in reserve out of it while the system has
  its own.

### Leaving the system's default route alone

A preferred default route changes the system's own on macOS and, by its metric,
sometimes on Windows. If the program is killed, that stays until the next run
with the tag. `Route::beside_default` gives routes that change nothing of it,
since each is more specific.

- **What they take.** All of IPv4 but `0.0.0.0/8`, in 8 routes, and all of IPv6
  but `::/10`, in 10. No host of the internet is in the two ranges left out.
- **What they leave** follows the system's default route. A program that must
  let nothing past the tunnel blocks it.
- **Why not two halves.** On macOS a socket bound to the uplink finds the
  uplink's default route by the address zero. A route of the tunnel's to that
  address, such as `0.0.0.0/1`, leaves the socket with no route.
- **Another program's default route** comes after these, preferred or not.
- **`route::defaults`** does not list them.

### Networks of the interface's addresses

The system makes a route to the network of each address, and its own rules
order that route among others. `Config::with_network_preference` has
Nethertun make it, with a preference, in the order above.

- Each such route counts towards the 1,024 of a description.
- A route of the description to the same destination, without a gateway,
  table or scope, takes its place.
- IPv6 link-local networks, and addresses alone in their network such as a
  `/32`, are left as they are.
- **On a running interface**, giving the first such preference or taking it back
  takes each such address away for a moment. Changing one for another does not.
- **Without a preference**, on macOS, the first interface in an IPv4 network
  has the route to it, and a second one in the same network has none.

### Routing rules on Linux

For the order of routes, Nethertun adds routing rules of its own, all with
priorities from 29000 to 30292. A program can place its own rules around that
range:

- **A rule below 29000** is looked at first. A default route in its table takes
  every packet before Nethertun's routes are seen.
- **A rule above 30292** is looked at after Nethertun's preferred and scoped
  routes, and before the system's main table where it is below 32766.

**Rules another program removes.** A network manager may remove rules it did
not make. Packets then no longer take Nethertun's routes, except those in
reserve. `apply` adds the missing rules again, for every route of the process.
Nethertun does not watch for this: call `apply` after such a change.

### Routes of several programs

Two programs' routes to one destination keep one order on every system:
by preference, then the route of the program that came to the destination
first.

On macOS and Windows each process publishes the routes it holds. Where
those of the programs that run cannot all be read, a change that needs
them fails rather than take another's route for the system's.

**IPv6 routes on Linux.** The kernel makes one multipath route of two through
gateways with the same metric. Nethertun gives each of its own a metric of its
own. A route another program adds later with that metric can still join it, and a
change of that interface then fails with `Mismatch`.

### Route MTUs

A route's MTU holds on every system: a packet that may be fragmented is
sent in fragments no longer than it, and the sender of one that may not
is told it. Linux does this itself. Elsewhere Nethertun does it on the
interfaces it made. It cannot tell there which socket sent a packet: where a scoped
route and a wider one both lead to a destination, it holds to the smaller MTU.

### Scoped routes

A scoped route serves only the sockets bound to its interface. It chooses
the sockets that use it, and does not limit where they can go: see
`system::bind`.

- **Linux**: through a table and rule of Nethertun's own. The interface's index
  is at most 65535, past which it fails with `InvalidInput`.
- **Windows**: through the highest metric and a copy of the other
  sockets' route.
- **macOS**: through the primary interface, sockets bound to no interface
  take the route too.
- **An Apple packet tunnel**: bound sockets take the route the system
  keeps for them, with or without this one.
- **Android**: for IPv4 alone, from Linux 5.7.

**Scope alone does not keep other sockets away on Windows.** Where the route they
would take leaves by the same interface, or none covers the destination, there is
nothing to copy, and they take the scoped route too.

### Routes through other interfaces

`route::add` sets a route through any interface, such as a host route
through the machine's uplink. `route::replace` puts one in place of the
system's, such as a default route through another gateway, with no moment
without a route but these:

- **On macOS**, where a direct route and one through a gateway trade places.
- **On Windows**, where the program has a route through a gateway, and a direct
  one to the same destination comes beside it on the same interface, with
  `route::add` or in a description too. Windows takes the direct one only while
  the other is away. Where the other is another program's, the call fails with
  `Refused`.

Once the system has taken a replacement, what it replaced stays gone, even where
a later step of the call fails.

- A gateway of the other IP version, or one that is unspecified,
  multicast or broadcast, fails with `InvalidInput`.
- Routing tables `0x5654_0000` to `0x5657_ffff` are Nethertun's own. A
  route or rule that names one fails with `InvalidInput`.
- A route cannot name table 0, the main table (254) or the local table
  (255). Leave the table unset for normal routing.

### Reading and watching routes

`route::list`, `route::defaults` and `route::Watch` show the system's
routes, its default routes and their changes. The `system` module shows
its interfaces with their MTU and kind, its addresses and its forwarding.

- **Where it works.** Reading routes, interfaces and addresses works on
  every system. An app
  on Android reads them through the `VpnService` it gives the setup, and
  one on iOS may not read forwarding.
- **Watching.** `route::Watch` tells a change at once where the system
  tells of it. On a phone that gives no source of changes, it compares
  what the system holds every 250 ms, and a change undone between two
  looks goes unseen.
- **Next hop objects on Linux.** The routes, the default ones included, are
  listed with the interfaces and gateways such an object names. Reading fails
  where an object is still missing after three tries, or where the routes name
  more than 1,048,576 hops together.

## DNS servers

The API calls DNS servers resolvers. `Config::with_resolvers` sets the
interface's on every system. The system asks them while the interface is
up, for every name or, with `Resolvers::with_domain`, for the names under
some domains alone. Nethertun takes them back when the interface drops.

A server must name a host. An unspecified or multicast address or the
IPv4 limited broadcast fails with `InvalidInput`.

| Platform | Where Nethertun sets them |
|----------|---------------------------|
| Linux | systemd-resolved, through `/usr/bin/resolvectl`, or `/etc/resolv.conf` where either is missing and the file is no link |
| macOS | An entry of its own in the configuration store, or the settings of a packet tunnel |
| Windows | The Name Resolution Policy Table |
| Android, iOS, tvOS, visionOS | The tunnel's own settings |

On macOS and Windows a process without a tag has entries of its own.

### The order of resolvers

For the same names, the system asks one set, in one order on every
system: the program's `preferred` resolvers, then its resolvers without a
preference, then the system's own.

- The program gives one set of each. Nethertun gives the system the first
  alone, and the next when it goes.
- Sets for other domains stand apart. One that shares a domain with
  another fails with `Refused`, since that domain would have two first
  sets.
- On Linux one running process at a time holds an interface's resolvers,
  and another's set fails with `Refused`.

### Resolvers of other interfaces

`resolver::set` gives resolvers to an interface such as the uplink. It
takes a tag for cleanup after a crash. On macOS a packet tunnel takes its
resolvers through its description alone, and cannot share a set of names
with another interface.

`resolver::list` reads the servers the system asks for every name on
every system: on Android each network's, and on iOS the system's. It
reads those for some domains alone on Linux, macOS and Windows.

- **A server it cannot read** makes it fail, so that none is missing from
  the list without a word.
- **On Linux with systemd-resolved** the list also has the servers of
  `/etc/resolv.conf` that no link has, but for `127.0.0.53` and `127.0.0.54`,
  systemd-resolved's own. Programs that read the file themselves ask those.
- **On macOS** it leaves out what is scoped to one interface, which only sockets
  bound there ask.
- **On Windows** the rules are those of Group Policy where it has the Name
  Resolution Policy Table, since Windows then ignores the local ones.
- **A link asked for every name and for some domains** is there twice.
- **The program's own** are marked in `SystemResolvers::own`: those this process
  set, in a description or with `resolver::set`. Those of another process are
  not marked, even with the same tag. On macOS, on iOS and in
  `/etc/resolv.conf` the system does not say whose a server is: an entry with
  the same servers and domains as the program's counts as its own.

It also fails for a source past these bounds:

| Platform | Bound |
|----------|-------|
| Linux | A file of 64 KiB, 256 servers in it, and 4,096 lines from systemd-resolved |
| macOS | 4,096 lines |
| Windows | 4,096 rules, each of 1,024 names and 1,024 servers |

### Names on the local network

Beside DNS, a system can look names up by asking everyone on a network,
over LLMNR and Multicast DNS, and answer others that ask for its own
name. `Config::without_local_names` keeps that off the interface.

- **Order.** It takes effect before the interface has its first address,
  and holds whatever resolvers the interface has.
- **Without it**, the interface follows the system's own settings. A change
  to a description without it puts those back, but for one another program
  changed since.
- **Where.** On Linux where systemd-resolved runs and `resolvectl` is there, in
  the machine's own network namespace. Elsewhere it fails with `Unsupported`:
  ask `supported(Capability::DisableLocalNames)`.
- **Other programs** that answer for the machine, such as Avahi, have
  settings of their own.

### systemd-resolved

Nethertun puts back the link's lists of servers and domains and its DNS
default-route setting, each only where the link still holds what Nethertun set.

If another program changed those settings, `apply` cannot change the resolvers
and a set cannot move between links: both fail with `Refused`. Take the sets
back with `resolver::remove`, waiting sets first.

While systemd-resolved is stopped, `apply` still changes everything else of
an interface whose DNS servers or local names it holds:

| The new description | While systemd-resolved is stopped |
|---------------------|-----------------------------------|
| Keeps `without_local_names` and the same DNS servers | Succeeds. systemd-resolved keeps both, and uses them again when it starts |
| Adds or drops `without_local_names` | Fails with `Unsupported`, before anything changes |
| Gives other DNS servers, or the same under another tag | Needs what `Capability::SetResolvers` and `Capability::SetDomainResolvers` say |
| Drops the DNS servers | Starts systemd-resolved to take them back, and fails where the system cannot start it |

### `/etc/resolv.conf`

Without systemd-resolved, Nethertun writes the servers in
`/etc/resolv.conf`, for every name. It puts the file back as it was from
a copy kept in `/var/lib/nethertun`, which outlives a restart of the
machine, unless another program has written the file since. Nethertun
never writes over such a file.

After another program's edit:

- A change that would write servers fails with `Refused` until the last
  set goes. A set may still wait its turn.
- If taking back the first set would put a waiting one in its place,
  remove the waiting set first.
- Release the last set with `resolver::remove`. An `apply` that would
  release it fails with `Refused`, since undoing a later step could
  overwrite the edit.

Setting resolvers fails with `Unsupported` through a file that is a link,
as `supported` says, that is over 64 KiB or that is not UTF-8.
`resolver::list` can still read through a link, and reads a file that is
not UTF-8.

### Resolvers in a network namespace

systemd-resolved and `/etc/resolv.conf` serve the machine's own network
namespace. In another, such as one of `ip netns` or a container that
shares the machine's files, setting resolvers fails with `Unsupported`,
and `supported` says so.

How Nethertun tells the machine's own namespace:

1. by the machine's first process;
2. by systemd's sockets, where it may not read that process;
3. where systemd does not run either, it takes the process to be in the
   machine's own.

A container's first process is its own, so a container with a network of its own
sets the resolvers of its own `/etc/resolv.conf`.

## Addresses of other interfaces

`system::add_address` gives an address to an interface such as the
uplink. It takes a tag for cleanup after a crash. `system::remove_address`
takes back only an address the program added with the same tag. An
address the interface held already stays.

On macOS and Windows, if a tagged address went outside the crate, remove
its record with the same tag before adding it under another tag, without
a tag or through a description. The check includes records left by
processes that have exited.

## Sockets and the uplink

`system::bind` binds a socket to an interface whatever the routes say,
such as a connection that must keep to the uplink while a route through a
gateway takes everything else. On Android it binds to the network on that
interface.

Where no route of the interface leads to a packet's destination, the
packet leaves by no other. An Android device with a kernel before Linux 5.7
is the exception.

- **It enters the interface** in an Apple packet tunnel, and for IPv4 on Linux and
  in an app's tunnel on Android.
- **Sending it fails** elsewhere, as `system::bind` lists.

`Tun::protect` keeps a socket out of the interface:

- **On Android**, through the `VpnService`.
- **In an Apple packet tunnel** there is nothing to do: the provider's own
  connections leave outside it.
- **Elsewhere**, by binding it to the interface of the system's first default route
  that leaves by another.

Any socket that gives its descriptor or handle will do, such as one a
networking library hands a program.

## Forwarding

`Config::with_forwarding` sets forwarding for one interface where the
system has it. `system::set_forwarding` sets it for the system, reads the
result back and fails with `Mismatch` where it differs. With a tag, a
later run puts back what a killed run changed.

- **Both IP versions.** Where one fails, the other is put back.
- **On Windows** the system's forwarding changes on every interface or on none.
- **On Linux**, asking for an IP version the system lacks fails with `Unsupported`
  before anything changes.
- **IPv6 for one interface on Linux** is its `force_forwarding`, from Linux 6.17.
  Nethertun never writes the interface's IPv6 `forwarding`: alone it forwards
  nothing, and each write drops the default routes that every interface learned
  from router advertisements.
- **What else changes** with the system's forwarding, each interface's setting
  included, is put back with it. A name of an interface that cannot be recorded has
  the change refused before it is made. An interface that gets such a name later
  is left out when forwarding is put back, and takes the system's setting.

## Router advertisements

With `RouterAdvertisements::RoutesOnly`, an interface takes the routes
named in the advertisements the program writes into it, to prefixes at
least as long as the program allows, through the router. It takes nothing
else of them: no address, no default route and no route of their
prefixes.

Nethertun reads each advertisement itself and sets its routes, removing
each when its lifetime ends, since most systems take all of an
advertisement or none of it.

- **Limits.** One advertisement gives at most 32 routes, and withdraws at most
  256.
- **A longer shortest prefix** set later takes back the routes it then leaves
  out.
- **A change that fails** puts back a route it withdrew as the advertisements
  written since left it: with the lifetime the last of them gave it, or
  not at all where the last withdrew it.
- **Order.** The routes come before the system's own to the same destination,
  unless `Config::with_advertised_preference` says otherwise. A change of it
  holds for the routes taken already, too.
- **To take over a learned route**, put it in the description. A separate
  `route::add` for it fails with `Refused`.
- **It waits.** Processing an advertisement changes the system's routes synchronously,
  even on a non-blocking device.

## Handing a device on

A helper with the system's rights makes the interface and hands its
device, with `Handover`, to an engine running as an account of its own,
which alone may take it. The engine reads and writes the packets with no
rights of its own.

### Where the two meet

The two find each other by a name, and Nethertun picks where each system
listens for it:

| Platform | Place |
|----------|-------|
| Linux | A socket in `/run/nethertun-handover`, which only root may write |
| macOS outside an app's sandbox | A socket in `/var/db/nethertun-handover`, which only root may write |
| Every other Apple platform, and an app's sandbox on macOS | A socket in the folder of the app group that `Setup::with_handover_folder` names |
| Android | An abstract socket, which no file holds |
| Windows | The named pipe `\\.\pipe\nethertun-` and the name |

On Linux and macOS both sides refuse such a folder where another account
made it or may write it. On Windows the pipe belongs to the
administrators, and the engine refuses one that does not.

A helper without root hands over to its own account, at a path in a
folder of its own:

- **Whose folder.** It belongs to root or to the helper. A folder of root's
  serves only a helper running as root.
- **Who may write it.** Only its owner. Both sides refuse a folder its group or
  others may write, with the sticky bit or without, so `/tmp` serves no helper:
  anyone else who may write there could put a socket in the helper's place.
- **Its mode.** Make it with mode 0700. One made with the process's mask is
  often open to its group.
- **The folders above it** are not checked. Put the path where no other
  account may change any of them, since one who may rename a folder above
  it can put another socket there.
- **On Android** an app's own folder may be open to its group, since the
  system keeps every other app out of it.
- **On Windows** a path names the pipe of its file name, so two paths with
  one file name name one pipe.

### Whom the engine trusts

| How they meet | The helper runs as |
|---------------|--------------------|
| By name on Linux, or on macOS outside an app's sandbox | root |
| By name in the folder of an app group | the app's user, or root |
| By name on Android | the app's user, or the system's account |
| By name on Windows | an elevated administrator, or the system |
| By path | root, or the owner of the socket's folder |

One helper at a time listens at a name or path, and a second fails with
`NameInUse`. One `send` of a handover runs at a time, and a second fails
with `Refused`.

### The descriptor or a relay

On Linux the device's descriptor passes over a Unix socket:

- Whether it blocks is one setting for the helper and the engine.
- The interface goes when the helper's interface drops, even where the
  engine still holds the descriptor or made the interface persistent. A helper
  that gave up `CAP_NET_ADMIN` cannot remove it, and leaves it to the engine.
- After a helper that was killed, the engine keeps the interface while it
  holds the descriptor, and may make the interface persistent.

In the other cases the helper relays the packets behind the same calls:

- where Nethertun does work in the device, for an emulated TAP interface, or
  advertisements the interface ignores or takes routes alone from;
- on macOS, where whoever holds a native TAP interface's BPF device could
  bind it to any interface;
- on iOS, between an app and its extension;
- on Android, between the processes of one app;
- on Windows, where Wintun lets no session be handed on.

A relay is the device's only reader while it runs. A full device can drop
a relayed packet. What the engine writes reaches the interface as the
helper's own writes would: where the interface takes routes from router
advertisements, the engine's give it routes, at most 256 of the shortest
prefix allowed.

## Threads and sockets

Every handle is `Send` and `Sync`, and is shared between threads by
reference. Changes to an interface are made one at a time, and two reads
at once each take a different packet. A `route::Watch` and a `Handover`
can be waited on from another thread than the one that made them.

Nethertun starts a few threads of its own, each only while it has work:

- one that wakes async tasks;
- those that follow the system's routes, where a route waits behind them
  or a route taken from an advertisement ends;
- those of a handover's relay, and of the output of a system program;
- on Windows, one that gives a TAP adapter its settings again after
  Windows restarted it, and one that restarts it for a new MAC.

It opens no socket that reaches a network:

- **On Linux**, it sets up networking through the TUN device and netlink
  sockets to the kernel alone.
- **Elsewhere**, it also uses unbound sockets that carry a request to the
  kernel, such as a setting of an interface, and never a packet.
- **A handover** adds a socket on the machine alone between the helper and
  the engine: a Unix socket, and a pair of them for a relay, or a named
  pipe on Windows.

## TAP interfaces

A TAP interface is native, the system's own, or emulated. For an emulated
one, Nethertun runs it over a TUN interface, plays the system's side of
the Ethernet link, answers ARP and neighbour discovery for the system's
addresses, and carries IPv4 and IPv6.

`TapMode` chooses. By default a TAP interface is native where the system
has one and emulated elsewhere, and `Tap::mode` says which it got.

**A native one on Linux** can tell other machines on its network of the addresses
this machine has elsewhere, since Linux answers ARP on any interface for all of
them. Nethertun sets `arp_ignore` to 1 and `arp_announce` to 2, so that the
interface answers and asks for its own addresses alone. An ordinary container, whose
`/proc/sys` is read-only, refuses that. The interface is made all the same, and
`Tap::answers_only_for_itself` is false.

The emulator finds a packet's next hop by its destination alone, so a
route in a table of its own, or scoped, fails with `Unsupported` through
it.

## Linux

Nethertun uses the kernel's TUN device and netlink, and runs no program
of the system's but `resolvectl`, for resolvers through systemd-resolved.
It builds for the 64-bit architectures whose kernel interfaces it checks:
x86-64, AArch64, RISC-V and LoongArch, on Linux and Android alike.

### Rights on Linux

Making an interface needs the capability `CAP_NET_ADMIN`, which root
holds. Binding a socket, with `Tun::protect` or `system::bind`, takes
Linux 5.1. Before Linux 5.7 it also needs `CAP_NET_RAW`; from 5.7 only a
socket that is bound to an interface already does.

Every change of a route, a rule or resolvers, every removal of an IPv4
address, and every call with a tag, also needs `/run/nethertun` to be a
folder of the process's own account that no other account may open. The
processes take turns and keep their records there.

- Nethertun makes the folder where it runs as root, and fails with
  `PermissionDenied` where it is another account's.
- A service of another account that holds `CAP_NET_ADMIN` gets it from
  systemd with `RuntimeDirectory=nethertun` and
  `RuntimeDirectoryMode=0700`.
- `/run` must exist, and `/proc` must be mounted for every change.
- Resolvers set through `/etc/resolv.conf` also need `/var/lib`, where
  Nethertun makes its folder `nethertun`. It makes neither `/run` nor
  `/var/lib`, which a small container may lack.
- Every process of the account that owns the folder is trusted with what
  its records undo.

### Network namespaces

A process makes its changes in one network namespace: that of the thread
that makes the first. Use a process for each network namespace to change.

- A change from a thread in another fails, most with `Refused`, and
  changes nothing, since an interface's index names another interface
  there.
- Taking resolvers back fails there too, and they stay set until a thread
  in the first namespace takes them back.
- An interface may drop on any thread, and goes with its routes and its
  own resolvers. A set of another interface's that waited for its turn is
  then not given to the system.
- Reading routes, addresses and interfaces follows the calling thread.

## macOS

| Part | What Nethertun uses |
|------|---------------------|
| TUN interfaces | A utun, which macOS names itself |
| Native TAP interfaces | A pair of `feth` interfaces, read and written through BPF |
| Routes | The routing socket |
| Addresses, the MTU and the MAC | `ifconfig` |

macOS has no routing tables, so a description that names one fails there and
says why.

A route changes only the rows of the routing table that Nethertun put
there, and what it cannot hold fails before anything changes:

- **Rows in use.** A scoped route on a row a running program of
  Nethertun's holds fails with `Refused`. So does a route that would
  take the place of a system's route that refuses or drops its traffic.
- **MTUs.** A row that this process did not add keeps its MTU. A route
  on it with another MTU fails with `Mismatch`, and a replacement
  without an MTU leaves the row it changes without a limit.
- **An address's own network.** Its route waits scoped behind a route of
  the program's to that network, and comes back unscoped when nothing
  comes before it.
- **Helper routes.** Displacing a direct route marked as a helper fails
  with `Refused` unless this process added it for an address, since only
  that process can tell when the address goes. A scoped route cannot
  borrow or replace a temporary copy of that route.

`apply` refuses to take an address the interface holds outside the
description.

## Windows

Nethertun builds for 64-bit Windows alone. The system's IP Helper API
sets a Wintun adapter's addresses, MTU and routes. The crate's folder in
Program Files is made open to administrators and the system alone, with
that access from the start.

### `wintun.dll`

A TUN interface is a Wintun adapter, which needs `wintun.dll`. The
[guide](https://github.com/veiledproject/nethertun/blob/main/GUIDE.md#windows)
says where to get it and how to ship it.

- **In the program's own binary**, given to `nethertun::setup`. Nethertun
  writes it where only administrators may write, checks its hash before
  loading it and uses that path alone. Give it before making the first
  TUN or emulated TAP interface.
- **Beside the program or in the system's folder.** It is loaded as it
  is, unchecked, from a folder the program's installer keeps as safe as
  the program itself.

The DLL must match the program's architecture and the kernel driver must
match Windows. The first successful load lasts for the process. A later
attempt to switch copies fails with `Refused`, even after all adapters
close.

### x64 emulation on Arm

Under x64 emulation on Windows on Arm, Wintun 0.14.1 runs a native helper
during cleanup. A child that inherits the helper's pipe handles and opens
Wintun can wait indefinitely for its parent.

After creating or closing an adapter, Nethertun waits up to one second for signs
of cleanup to clear. This cannot cover a late worker or a child started by
another thread during cleanup. To be safe, do one of these:

- start children that need Wintun before the parent uses it;
- let a child inherit only the handles it needs;
- use a native ARM64 build.

### Native TAP interfaces

A native TAP interface needs a program running natively and OpenVPN's
`tap-windows6` package in the system's driver store.
`install_tap_driver` installs the package from the `.inf` a program
ships. Nethertun makes its own adapter and removes it when the interface
drops. It never takes an adapter another program installed.

Without the package, or under emulation, `TapMode::Native` fails with
`Unsupported` and `TapMode::Auto` emulates TAP over Wintun. An x64
program on Windows on Arm gets this behaviour even with the ARM64 TAP
driver installed. It also gets `Unsupported` from `install_tap_driver`.

The driver takes a change of MAC by restarting beneath the program's
device, on creation as well as later:

- Nethertun waits for a new adapter to connect before setting a requested
  MAC. The system's IP stack has up to 5 s to report the adapter
  connected on each occasion.
- Creation times out if the new adapter never connects. A restart that
  leaves it down fails the check of the settings.
- A connection does not guarantee delivery of a frame.

When Windows itself restarts the adapter, as `Restart-NetAdapter` does, the
program's device goes on:

- Nethertun opens the adapter again and gives it the addresses, routes, MTU and
  resolvers of the description.
- A call that waits for the device fails only once the adapter has stayed away
  for 45 s.

An adapter in a bridge has no addresses of its own, since Windows gives them to
the bridge.

### Names and writes

A name another interface has is refused, on Windows as on Linux. A
non-blocking device's write on Windows fails with `WouldBlock` while an
earlier write still waits for the driver.

### Resolvers on Windows

- **Group Policy.** Where it has the Name Resolution Policy Table, even
  an empty one, the system ignores local rules. Resolvers there fail
  with `Refused`, and those set before have no effect while it is there.
- **Broken rules.** Where another program leaves an incomplete rule in
  the table, without its names, its servers, its options or its version,
  Windows ignores every local rule, those of Nethertun included, and
  asks the servers of the adapters instead. Nethertun does not notice.

### Routes on Windows

- **Routes that were there.** Removing a route takes away only what this
  process added. One the system held already stays, and one another program
  held goes with the last program that holds it.
- **One row, one route.** These fail with `Refused`:
  - a second route on the same interface and gateway, of another scope or
    preference;
  - a preferred, reserve or scoped route on a row the system holds already, since
    Nethertun does not make another's row its own;
  - a direct route where another program has one through a gateway, to the same
    destination on the same interface;
  - a route on a row a running program holds in reserve or scoped.
- **Metrics.** A route in reserve takes a metric below 9500, and a
  scoped route one from 9500. Either fails with `Refused` where the
  other routes to its destination compare so high that no such metric
  puts it after them. Where they rise that high later, Nethertun leaves
  the route as it is.
- **Reading.** `route::defaults` lists the default routes in the order of
  the metric Windows compares.

### Settings by IP version

Each setting of an interface changes for every IP version or for none,
and a setting of forwarding for an IP version the interface lacks fails.
`RouterAdvertisements::System` gives back the router discovery the
interface had before Nethertun turned it off.

## VPN apps on Android and Apple platforms

The system makes the tunnel, for an app that is a VPN. The app gives
`nethertun::setup` what the system gave it, once at its start and before any other
call.

| Platform | What the app gives |
|----------|--------------------|
| Android | Its `VpnService`, with `SystemTunnel::android` |
| iOS, iPadOS, tvOS from 17, visionOS, and a Network Extension on macOS | Its `NEPacketTunnelProvider`, with `SystemTunnel::apple` |
| watchOS | Nothing: it lets no app make a tunnel, and Nethertun does not serve it |

What this document says of iOS holds on iPadOS, tvOS and visionOS too. The oldest
supported Rust has no standard library for tvOS and visionOS, so build for those two
with a newer one.

The rest is the same as on any system. Each address routes its own network into the
tunnel. `Tun::create` returns once:

- **on Android**, the system's network of the app is the new tunnel;
- **on Apple platforms**, the provider has taken the settings, and the tunnel's
  device has the addresses and the MTU. A scoped route is waited for as well, up to
  5 s each, and fails with `Mismatch` where the system has none for it.

### What a tunnel holds

- **An address.** A tunnel needs one: Android establishes none without
  one, and a packet tunnel takes routes of an IP version only beside an
  address of that version. Without it, `Tun::create` fails with
  `InvalidInput`.
- **Its own routes.** A tunnel takes routes through itself alone, with
  no table, and every one over the system's. Nethertun holds a route in
  reserve out of it while the system has a route to its destination, and
  puts it in when the system has none.
- **One route to a destination.** A description that names a route in reserve
  beside another to its destination, or to the network of an address, fails with
  `Unsupported`. Scoped routes do not count: they stay out of the settings.
- **Its end.** On Apple platforms the tunnel stays the provider's when the
  interface drops, with the settings Nethertun gave it cleared. On Android it goes.
- **Route settings.** The routes' gateways, preferences and MTUs are
  kept as described, and Nethertun holds the tunnel's packets to the
  MTUs.

### Apple platforms

- **One interface.** A packet tunnel provider holds one at a time, and another fails
  with `NameInUse`. `Tun::create` fails too where the process has no tunnel device
  of the system's, or more than one.
- **Waiting.** `Tun::create` and `apply` give the provider up to 5 s to take the
  settings, and the system up to 5 s more to show them. `close` and dropping the
  interface give it 5 s to clear them.
- **Threads.** The provider's answer may come on any dispatch queue. Make these
  calls on a thread of the program's own, never on a queue where that answer
  would wait for them.
- **DNS servers for some domains alone** fail with `Unsupported` beside a default
  route, one in reserve and one of an address's network included.
- **The remote end** the system shows for the tunnel is `127.0.0.1`, unless
  `SystemTunnel::with_remote` names another.
- **Linking.** An app that links the Rust code as a static library needs the linker
  flag `-lresolv`.
- **The folder of a handover**, `Setup::with_handover_folder`, has a path of at
  most 86 bytes.

### Three ways to run on macOS

| | root | root, with a packet tunnel | An app's extension |
|---|------|----------------------------|--------------------|
| Column in the [README's table](README.md#features-by-platform) | macOS (root) | macOS (root), without `CreateNativeTap` | macOS (app extension) |
| The interface, with its routes, DNS servers and sockets | As this document says of macOS | As a packet tunnel | As a packet tunnel |
| Changes to other interfaces and forwarding | Yes | Yes | No: `Unsupported` |
| Records of tags on the disk | Yes | Yes | None needed |

- **What decides.** A program with a packet tunnel counts as an app's extension where
  it does not run as root, or the sandbox keeps it out of `/var/db`.
- **What an extension still reads.** The routes, addresses and DNS servers of every
  interface, those for some domains included, and the forwarding.
- **Handing on by name** goes by the sandbox alone. A process in one needs
  `Setup::with_handover_folder`, the extension and the app alike. An app of the same
  group without a sandbox uses a path in that folder, with `Handover::listen_at` and
  `Handover::receive_at`.

### Android

- **IP versions.** One the description gives no address or route goes
  around the tunnel, as without a VPN.
- **Permission.** The app needs `ACCESS_NETWORK_STATE`, by which Nethertun
  sees the system route into its tunnel and reads the system's interfaces
  and routes through Java, from the app's context, which the setup lends
  it. The setup fails, and changes nothing, where the `VpnService` gives
  no context.
- **Loaded code.** Nethertun follows the system's networks through a
  callback, a small class it writes and loads in memory, which an app
  store's review of loaded code may ask about.
- **Addresses.** Android sends from the tunnel's first address of an IP
  version, whichever network a packet goes to. With
  `Config::with_network_preference`, the system shows an address as alone in
  its network, such as `10.7.0.1/32`.
- **Changes.** A change of the tunnel's settings establishes it anew, as
  another interface beneath the same device. `Tun::name` and
  `Tun::index` give the interface it has now. A socket that
  `system::bind` bound to the tunnel stays with the interface that went,
  so open a new one and bind it to the new index.
- **Waiting.** `Tun::create` and `apply` wait up to 5 s for the system
  to route into the new tunnel, and fail with `TimedOut` where it does
  not. The tunnel of a run that was killed goes a moment after its
  process, and `Tun::create` waits up to 5 s for that too.
- **One tunnel.** A process holds one at a time, and another fails with
  `NameInUse`, before anything changes.
- **A tunnel taken down.** Android takes the tunnel down when the user turns
  the VPN off or starts another app's, or when another process of the app makes
  one. It cannot come back: `apply` fails, and `Tun::create` makes a new one.
  Drop the old one first: until then it holds its routes and DNS servers. The
  same route for the new tunnel fails with `Refused`, and so do DNS servers for
  the same names, whatever their preference.

## Limitations

Besides the features the README's table marks as unsupported, and the
conditions above:

- **64-bit alone.** On Linux and Android, Nethertun builds for 64-bit
  architectures alone: a program for 32-bit ARM or x86 does not build
  with it.
- **Routes that refuse.** On Linux, a route the main table marks
  `unreachable`, `blackhole` or `prohibit` ends the lookup before the
  program's routes to more specific destinations in its range are
  reached: the order is kept through routing rules, which such a route
  stops.
- **Small MTUs.** Linux removes IPv6 addresses and routes when the MTU
  drops below 1280. While the interface holds any, `apply` refuses such
  a change.
- **Reserve routes in an app's tunnel.** An unscoped route cannot wait in reserve
  to the network of an address of the tunnel, unless
  `Config::with_network_preference` gives the networks that preference.
- **A device handed on.** On Linux, a description changed after its
  device's descriptor was handed to another process reaches that process
  only through the system: routes from advertisements taken from then on
  do not, as the engine writes to the device itself.
- **Leftover addresses on Linux.** On a kernel that keeps no protocol mark on an
  address, one stays where the run was killed between adding it and recording it:
  nothing tells it from another program's.
- **Leftover IPv6 routes on Linux.** One without a tag, which an earlier process
  added above the first metric of its preference, stays.
