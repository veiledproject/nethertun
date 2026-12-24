# Security

## Reporting

Report a vulnerability privately: on the repository's **Security** tab, choose
**Report a vulnerability**, or use the
[direct link](https://github.com/veiledproject/nethertun/security/advisories/new).
Only you and the maintainers see it.

- **Not in public.** Don't describe it in an issue, pull request or
  discussion, where it would be known before it is fixed.
- **If private reporting does not work for you**, open a public issue that asks
  for another private channel and says nothing about the problem itself. Both
  ways need a GitHub account.
- **What helps most:** the version, the system, a short program that shows the
  problem, and what you saw.

What happens next:

1. The maintainers acknowledge the report.
2. They work out the fix with you in a private draft advisory.
3. They publish the advisory with the release that fixes it, and credit you
   unless you ask them not to.

Where it applies, the advisory gets a CVE identifier and is filed with the
RustSec advisory database, so `cargo audit` and `cargo deny` warn the crate's
users.

## Supported versions

Only the latest release receives fixes.

## What counts as a vulnerability

- **Memory unsafety** in the crate's `unsafe` code, or anything else that lets
  the kernel or another process write memory the crate does not own.
- **A change the program did not ask for**: to an interface, route or rule it
  did not describe, or a route added without the tag the program gave it. See
  [the changes that are documented](#changes-that-are-documented).
- **A socket that reaches a network**, opened by the crate.
- **Input that breaks it**: a value passed to the public API, a packet or
  frame, or an answer from the system that makes the crate panic, hang without
  end, grow without bound or change what the program did not ask for. Acting on
  part of an oversized request, as if that part alone had been asked for,
  counts too.
- **A device in the wrong hands**: a handover that gives a device, or more than
  the device, to a process of another account than the one named, or that gives
  the engine a device from anyone but the helper. See
  [handovers](#handovers).
- **A file another user can turn against the program**: one the crate writes
  with the system's rights, such as `/etc/resolv.conf`, its records or
  `wintun.dll`, that another local user can redirect, replace or have loaded.
  See [the crate's folders](#the-crates-folders).
- **A system program misused**: text that reaches one, such as `netsh` or
  `ifconfig`, and changes what it does, or a way for an account without the
  program's rights to have it run code. On Windows the crate starts them with an
  environment of the system's values alone.

## What does not count

### Changes that are documented

These serve what the program described, and are put back:

- **On Linux**: the crate's own routing tables and rules, which give a preferred
  or scoped route its effect; the interface settings that a change of the
  system's forwarding also changes; and `promote_secondaries` on an interface,
  for the moment its first address of a network is removed.
- **On macOS**: a preferred route in place of the system's route to its
  destination, and a host route to a gateway that a route through it needs.
- **On Windows**: more metric on the system's routes after one of the program's,
  and a copy of the other sockets' route beside a scoped route.

### Handovers

- **Folders the rules do not cover.** But on Windows, whose pipes are in no
  folder, `Handover::listen_at` and `Handover::receive_at` refuse a path in a
  folder its group or others may write. On Android an app's own folder may be
  open to its group. They check the mode of that folder alone, not the folders
  above it nor an access control list. Put the path where no other account may
  change a folder at any level.
- **The system's name service.** On every system but Windows an account given by
  name is looked up through it, and the machine's administrator configures it.
  One given by number is not looked up. Windows looks every account up by its
  name.
- **An interface made persistent.** On Linux, where the helper relays nothing,
  the engine holds the device's descriptor, with which the kernel lets it make
  the interface persistent. The helper still removes the interface when its own
  drops, while it has the right to. After a helper that was
  killed, the engine keeps the interface, and one it made persistent stays.

### The crate's folders

Every process of the account that owns these folders is trusted with what their
records undo:

- `/run/nethertun` and `/var/lib/nethertun` on Linux;
- `/var/db/nethertun` on macOS, where root alone may make or move a folder,
  unlike `/var/run`, which the group `daemon` may write.

Such a process can change what a later run with a tag removes or puts back. A
program with the system's rights should share its account with no process it does
not trust.
