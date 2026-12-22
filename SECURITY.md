# Security

## What counts as a vulnerability

- Memory unsafety in the crate's `unsafe` code, or anything else that
  lets the kernel or another process write memory the crate does not
  own.
- A change to an interface, route or rule that the program did not
  describe, or a route the crate added without the tag the program gave
  it. The changes the documentation names, which serve what the program
  described and are put back, are not:
  - on Linux, the routing tables and rules of Nethertun's own that give
    a preferred or scoped route its effect; the interface settings a
    change of the system's forwarding also changes; and
    `promote_secondaries` on an interface for the moment its first
    address of a network is removed;
  - on macOS, a preferred route in place of the system's route to its
    destination, and a host route to a gateway that a route through it
    needs;
  - on Windows, more metric on the system's routes after one of the
    program's, and a copy of the other sockets' route beside a scoped
    route.
- A socket that reaches a network, opened by the crate.
- A value passed to the public API, a packet or frame, or an
  answer from the system that makes the crate panic, hang without
  end, grow without bound or make a system change the program did
  not ask for. This includes acting on part of an oversized request
  as if the program had asked for that part alone.
- A handover that gives a device, or more than the device, to a process
  of another account than the one named, or that gives the engine a
  device from anyone but the helper where the documented folder rules
  are kept. Those rules refuse a path given to `Handover::listen_at` or
  `Handover::receive_at` in a folder its group or others may write. They
  check the mode of that folder alone, not the folders above it nor an
  access control list, so such a path belongs in a folder that no other
  account may change at any level. On Linux, macOS and Android an account given by
  name is looked up through the system's name service, which the
  machine's administrator configures, and one given by number is not
  looked up; Windows looks every account up by its name. On Linux the
  engine holds the device's descriptor itself, with which the kernel
  lets it make the interface persistent: the helper removes the
  interface when its own interface drops, persistent or not, but after
  a helper that was killed the engine keeps the interface, and one it
  makes persistent then stays, which is not counted.
- A file the crate writes with the system's rights, such as
  `/etc/resolv.conf`, a ledger, the record of the routes a process holds
  or `wintun.dll`, that another local user can redirect, replace or have
  loaded. On macOS the crate's folders are in `/var/db`, where root alone
  may make or move a folder, and not in `/var/run`, which the group
  `daemon` may write. Every process of the account that owns the crate's
  folders, `/run/nethertun` and `/var/lib/nethertun` on Linux and
  `/var/db/nethertun` on macOS, is trusted with what their records undo: such a process can change
  what a later run with a tag removes or puts back, so a program with
  the system's rights shares its account with no process it does not
  trust.
- Text that reaches a system program, such as `netsh` or `ifconfig`,
  and changes what the program does, or a way for an account without the
  program's rights to have such a program run code of its own. On Windows
  the crate starts them with an environment of the system's values alone.

## Reporting

Report a vulnerability privately, through GitHub's private vulnerability
reporting: on the repository's **Security** tab, choose **Report a
vulnerability**
([direct link](https://github.com/veiledproject/nethertun/security/advisories/new)).
Only you and the maintainers see the report. Don't report a vulnerability
in a public issue, pull request or discussion, where it would be known
before it is fixed.

If private reporting does not work for you, open a public issue that
asks for another private channel and says nothing about the problem
itself. Both ways need a GitHub account.

The maintainers acknowledge the report, work out the fix with you in a
private draft advisory, and publish the advisory with the release that
fixes it, crediting you unless you ask them not to. Where it applies, the
advisory gets a CVE identifier and is filed with the RustSec advisory
database, so `cargo audit` and `cargo deny` warn the crate's users.

A report is most useful with the version, the system, a short program
that shows the problem, and what was observed.

## Supported versions

Only the latest release receives fixes.
