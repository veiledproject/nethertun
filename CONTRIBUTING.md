# Contributing to Nethertun

Nethertun gives Rust programs virtual network interfaces, TUN and TAP,
with the same API on every system. This file explains how to build and test
it, how the repository is laid out, and the rules every change follows.

## Building

The crate is developed with the Rust toolchain named in
`rust-toolchain.toml`, which `rustup` installs automatically. It must also
build with the `rust-version` in `Cargo.toml`, the oldest supported Rust.

```sh
cargo build
cargo test
```

## Checks

`tests/suite.rs` runs the same scenarios for every system, which
`tests/suite/scenarios.rs` holds as plain functions written against the
public API alone:

- interfaces, packets and frames of both IP versions, and TAP in each
  mode;
- descriptions changed while running, and what the system holds read
  back;
- routes through any interface, their order by preference, scoped
  routes, route MTUs and routes from router advertisements;
- resolvers and their order, binding and protecting sockets, forwarding,
  the watch, rules and handover;
- cleanup after a killed run, the errors, and the README's table of
  features by platform.

Each behaves the same on every system, or fails with `Unsupported`
exactly where `nethertun::supported` says it does; the helper `told`
holds every call that needs a capability to that. A scenario checks the
effect on the system, such as where a packet comes out, not only the
call's result. Where a system lacks something, emulate it in the crate
where the system offers a way, before you make it a capability. A change
to any system is ready when the suite passes on each of them, by the
commands below. The files `tests/linux.rs`, `tests/macos.rs` and
`tests/windows.rs` keep only what cannot be said the same way
everywhere.

The README's table of features by platform has one row for each capability
and no other. What works on every system comes first, starting with the
core that every user expects, in plain words. What some system lacks goes
in the last part, so that no reader takes a special case for a missing
basic. It gives what `supported` answers on each system, and a
note where the crate emulates, a condition applies or a system cannot.
The scenario
`the_readme_table_tells_what_is_supported` fails where the table and
`supported` disagree, so a change of what a system supports changes the
table in the same commit. The table is written by `cargo xtask table`
from the rows and notes in `xtask/src/table.rs`, which numbers each note
by its first use: change them there, never the table by hand, and
`cargo xtask ci` fails where the README's table is not the one written
there. A note that starts "Where " makes its cell conditional; the suite
knows each such condition from its own fixture, in `condition()` in
`tests/suite/scenarios.rs`, which a new condition needs.

On Android and iOS a tunnel exists only inside a VPN app, so there the
scenarios run in such an app: it hands them its tunnel with
`hand_over`, and calls each of `ALL`, which the test
`every_scenario_runs_on_the_phones` holds to every scenario this suite
runs. Outside one, the tests built for a phone run on it, an emulator or
a simulator with only the scenarios that need no interface. The Android
app is in `tests/android`, and `cargo xtask android` builds and runs it.
The iOS app is in `tests/ios`, and `cargo xtask ios` builds it and runs it
on a device, which needs a team of the Apple Developer Program to sign it:
the simulator runs no packet tunnel, only the tests that need no
interface. `tests/tunnel.rs` runs the same scenarios on macOS with a
stand-in for the system's provider, through the code macOS and iOS share
for a packet tunnel, so that the pipeline covers it without a device. The
stand-in does not show what only the system does, such as keeping the
provider's own sockets out of the tunnel: what a run on a device finds in
the crate gets a test there or in the unit tests.
`tests/suite/host.rs` runs the scenarios in all three. A scenario that
can test nothing, or only part of what it names, where it runs, such as
one that needs two interfaces in an app that holds one tunnel, says so
with `skip()` or `skip_part()`, and the app reports it as skipped, or
as passed in part with each part it left untested, rather than passed.

A contributor runs `cargo xtask ci`, `cargo xtask linux` and
`cargo xtask mingw` where Docker is there, and `cargo xtask android`
where an Android device or emulator is. The rest needs a machine whose
network may change: the suite as root on macOS and as an administrator on
Windows, each in a virtual machine kept for it. A pull request runs all
of them on GitHub's runners, and the iOS simulator's part too, by
`.github/workflows/pipeline.yml`.

| Command | What it does | Needs |
|---------|--------------|-------|
| `cargo xtask ci` | Checks the formatting; runs clippy with every warning denied, for this system and for each other system's target; runs the tests; builds the documentation with its warnings denied, for each of those targets as docs.rs does; checks that the README's table is the one `cargo xtask table` writes; checks the formatting of the libraries of the phones' apps, in `tests/android` and `tests/ios`, and lints them; and builds the crate with the oldest supported Rust, for each target. It fails where a target is not installed; `cargo xtask ci --host` checks this system alone. A change is ready when the full form passes. | The oldest supported Rust and the targets, which `cargo xtask targets` installs |
| `cargo xtask targets` | Installs the oldest supported Rust, and the targets `cargo xtask ci` checks for it and for the current one. | `rustup` |
| `sudo NETHERTUN_ROOT=1 cargo test --lib --test macos --test suite --test tunnel -- --include-ignored --test-threads=1` | On macOS, the unit tests, the tests in `tests/macos.rs`, the suite, and the suite again in a stand-in packet tunnel, as root. They change the machine: run them in a virtual machine kept for them. | macOS, root |
| `cargo xtask mingw` | Builds and links the tests for Windows with MinGW-w64 in a container, so that every function taken from the system's libraries is found. Run it after any change to the Windows code. | Docker |
| `$env:NETHERTUN_ROOT=1; cargo test --lib --test windows --test suite -- --include-ignored --test-threads=1` | On Windows, in PowerShell as an administrator, with `wintun.dll` beside each test, the unit tests, the tests in `tests/windows.rs` and the suite. The test of `install_tap_driver` installs `tap-windows6` from the `.inf` named by `NETHERTUN_TAP_INF`, which the native TAP tests then use; the test of `Setup::with_wintun` takes the `wintun.dll` named by `NETHERTUN_WINTUN`. The checks use Wintun 0.14.1, from wintun.net, and `tap-windows6` 9.27.0, from OpenVPN's releases of it on GitHub, with the DLL built for the program and the drivers built for Windows. For an x64 build on Windows on Arm, use the x64 DLL, keep the ARM64 Wintun driver installed and leave `NETHERTUN_TAP_INF` unset. The suite checks that automatic TAP is emulated and native TAP is refused. Run the tests together under x64 emulation. The embedded DLL test starts a child immediately after the parent closes an adapter, even when run alone with `--exact`. See the README on Wintun cleanup. Test native TAP and driver installation in a native build. | Windows |
| `cargo xtask linux` | Runs clippy and every test on Linux in a container that may make interfaces and has no network, the suite and the tests in `tests/linux.rs` included, and every example; then the suite's resolver scenarios, the resolver, network namespace and service tests of `tests/linux.rs` and the test of the README's table again in a container whose first process is systemd, with systemd-resolved. Run it after any change to the Linux code or an example. The build stays in the Docker volume `nethertun-linux-target`, or the one `NETHERTUN_LINUX_VOLUME` names, so that two checkouts can run at once. | Docker |
| `cargo xtask android` | On the Android device or emulator `adb` reaches, or the one `ANDROID_SERIAL` names, runs the unit tests and the suite as `adb`'s shell user, then builds the VPN app of `tests/android` with the SDK's own tools, installs it, runs the whole suite in it with the tunnel the system makes for it, prints each scenario's result, and runs the checks of a change of network, of sleep and, on an emulator, of a tunnel the system takes away in it. For those it switches the device's networks over `adb`, and it ends with airplane mode off, Wi-Fi on and the device awake; then it uninstalls the app. The runner takes one device at its start and names it in every command. Each run carries a name of its own, and only that run's lines in the system's log count: it passes where every line is one the app writes, every scenario of `tests/suite.rs` starts once and has one result after its start, none failed and at least one passed whole, and it prints how many passed, passed in part and were skipped. An emulator takes the VPN consent over `adb`. A device is taken only where `ANDROID_SERIAL` names it, and its user accepts the app's request on it. Run it after any change to the Android code. | The Android SDK in `ANDROID_HOME` with its platform tools, build tools, a platform and an NDK (`ANDROID_NDK_HOME`, or the newest in the SDK); Java 17; `zip`; the target of the device's ABI (`aarch64-linux-android` or `x86_64-linux-android`) |
| `cargo xtask ios` | On the iPhone or iPad whose UDID `NETHERTUN_IOS_DEVICE` holds, runs the whole suite in the VPN app of `tests/ios`, signed for the team `NETHERTUN_IOS_TEAM` names, and uninstalls it. The run passes as Android's does. `cargo xtask ios --build` builds the app unsigned and runs nothing. `--network` runs in its place the checks of a change of network and of sleep, which ask you to act on the device. `tests/ios/README.md` says how to set up the device. Run it after any change to the iOS code, or the build alone where you have no device. | macOS with Xcode; the target `aarch64-apple-ios`; for a run, a device in Developer Mode and an Apple developer team |
| `cargo xtask table` | Writes the README's table of features by platform from `xtask/src/table.rs`. | |
| `cargo xtask rehearse` | Packages the crate as crates.io would take it, unpacks it outside the repository, runs the package's unit tests and builds its documentation there, and builds a small program that depends on it. Run it before a release, on a clean tree. | |
| `cargo xtask gate <tag>` | Refuses a release unless the tag is `v` and the version, the changelog's entry for it is dated, and the package omits `publish` or sets it to `true`. | |
| `cargo xtask notes` | Prints the changelog's entry for the version, the release's notes. | |

The macOS and Windows unit tests of address cleanup start a child
process with `NETHERTUN_ADDRESS_CHILD` set to the test interface's
index and a tag. Leave it unset when running the tests.

The parsers of what the system gives and of the crate's own files have
tests that cut their input at every length, and randomised tests: those
of the kernel's answers and of packets, in `netlink.rs` (with the
promotion record), `rtsock.rs`, `fdpass.rs` (a received control
message), `emulate.rs`, `clamp.rs` and `advert.rs` (behind IPv6
extension headers too, and the routes taken and put back), and
`device.rs` (what a device writes and a relay reads); of the crate's own files and records, in `resolvconf.rs` (the list
and the record of each write), `resolved.rs` (which process holds a
link, with what the link held before it and what it set), the Linux
`mod.rs` (the forwarding and process records), the macOS `mod.rs` (the
record of what a run changed of the system's routes), the Unix
`ledger.rs`, `peers.rs`, and the Windows `ledger.rs` and `mod.rs` (the
scoped routes each process publishes); of the resolver rules in
Windows' registry, in `nrpt.rs`, and its list of adapters, in `iphlp.rs`;
and of system programs' output, in the macOS `resolver.rs` (its listing of the
configuration store). The message beside a handed device, in
`handover.rs`, and the addresses the iOS resolver library writes, in
`ios/resolv.rs`, have tests that cut them at every length and change
each byte or length that decides how they are read. The randomised
tests take the generator in `src/fuzz.rs`
and run 20,000 rounds each by default; set `NETHERTUN_FUZZ_ROUNDS` for
more, such as
`NETHERTUN_FUZZ_ROUNDS=5000000 cargo test --lib --release` before a
release.

A capability is one thing a program can do, named from the program's
side and not from how the crate does it: a verb and what it acts on,
`Read…` for what the system holds, `Change…` for any interface or the
system, and another verb for the program's own interface. In the table,
say it in the words a user would search for, such as "DNS servers". Where a system
could support one part of it and not another, such as reading and
changing, make each part a capability. One that every system supports is
listed as well.

To add a capability: add it to `Capability` and to `Capability::ALL`,
which a test in `src/lib.rs` holds to the enum; answer it in each
system's `supported`; give it its row in `xtask/src/table.rs` and run
`cargo xtask table`; and add it to `CAPABILITIES` in
`tests/suite/scenarios.rs`. Give it a test of its own as well: a
function in `tests/suite/capabilities.rs` that does what the capability
names and looks for the effect in the system, or checks the refusal where
the system lacks it, listed in `ALL` and in `capability_tests!` of
`tests/suite.rs` as `capability_` and its name.
`every_capability_has_a_test` fails without one. To add a scenario: write it as a function in
`tests/suite/scenarios.rs`, add it to `ALL` there, and add its test in
`tests/suite.rs`, `#[ignore]`d where it changes the machine.

The targets `cargo xtask ci` lints are listed in `xtask/src/main.rs`, one
for each system the crate serves and FreeBSD, which it does not serve,
where every type and function still builds and fails with `Unsupported`;
add them with `cargo xtask targets`.

## Examples

`examples/` holds one short program for each major use: what a system
supports, a TUN and a TAP interface, a full and a split tunnel, a
failover, a change while running, routes through the uplink, a router,
following the uplink, a handover, and an async task. They use the public
interface alone, so they build for every system, and `cargo xtask ci`
lints them for each target. `cargo xtask linux` runs them in its
container, as `xtask/linux/examples.sh` describes. It checks that the
full tunnel restores the default routes and resolver file, and that
the handover engine reads a packet and both processes exit successfully.
Keep each one short
enough to read at a glance, with a first comment that says what it shows
and how to run it, and add one, and its line in the README, for a new
major feature.

`GUIDE.md` walks through each use with code, the most common first, and
is the crate's `guide` module on docs.rs, so its code runs as documentation
tests. Write each snippet as a whole program, with no hidden lines, since
the file is read on its own too, and give it plain code names rather than
intra-doc links, which would not resolve there. A new major feature gets a
section, beside its example.

## Layout

| Path | What it holds |
|------|---------------|
| `src/lib.rs` | The crate's root: its capabilities and their check, and the README's code as documentation tests |
| `src/config.rs` | The description of an interface: `Config`, `Prefix`, `Route`, `Tag` |
| `src/iface.rs` | What every system shares: making an interface from its description, changing it, and checking what the system holds |
| `src/tun.rs`, `src/tap.rs`, `src/handle.rs`, `src/device.rs` | The public types, the methods they share, written once in `handle.rs`, and their device |
| `src/emulate.rs` | A TAP interface over TUN: the system's side of an Ethernet link, with ARP and neighbour discovery |
| `src/error.rs` | The crate's errors, the same on every system |
| `src/route.rs`, `src/rule.rs` | Routes of any interface, the system's routes, default routes and their watch, and Linux's routing rules |
| `src/system.rs` | The system's interfaces and addresses, forwarding, and binding a socket to an interface |
| `src/state.rs` | What the crate keeps for the process in one record: each interface it made, with its emulator where it emulates a TAP interface, and the program's routes, resolver sets, addresses and routes taken from advertisements, with the one place where an interface's index changes or goes |
| `src/notify.rs` | The thread that wakes an async task waiting on a device or a watch |
| `src/prefer.rs` | The routes the crate added, with their preferences, and the order the system takes routes to one destination in |
| `src/reserve.rs` | Routes in reserve in a tunnel the system hands an app, held out of it while the system has its own |
| `src/order.rs` | The order the system asks the program's resolvers for the same names in |
| `src/clamp.rs` | Route MTUs the crate holds to on its own interfaces, where the system does not |
| `src/advert.rs` | Routes alone from the router advertisements the program writes |
| `src/fuzz.rs` | The generator of the randomised tests, which mutates valid inputs into malformed ones |
| `src/resolver.rs` | Resolvers of any interface, and those the system uses |
| `src/handover.rs` | Handing a device to another process: `Handover`, the message beside a device, and the relay every system shares; each system's half is in `src/sys/` |
| `src/setup.rs` | `Setup` and `setup`: what a program gives the crate for its system once, at its start |
| `src/tunnel.rs` | `SystemTunnel`: the tunnel Android and Apple's systems hand a VPN app |
| `src/sys/` | Each system's side, behind one internal API: `linux/` (netlink, the process's network namespace, systemd-resolved and `/etc/resolv.conf`; `android.rs` and `android/`, JNI for `VpnService`, the system's networks and their watch), `apple/` (the routing socket, the utun, and a packet tunnel's settings through the Objective-C runtime, for both Apple systems), `macos/` (`feth` pairs and the resolvers), `ios/`, `windows/` (Wintun, `tap-windows6`, the IP Helper API and the Name Resolution Policy Table). Shared by several: `handed.rs`, a handed tunnel's settings; `ledger.rs`, what a tagged run left; `peers.rs`, the routes each process holds, so that two programs keep one order on macOS and Windows; `bind.rs`, binding a socket; `handover.rs` and `fdpass.rs`, the handover's Unix socket and passing a descriptor over it, with `windows/handover.rs` for the named pipe and `nohandover.rs` for the systems without one; `poll.rs`, the phones' watch; `wait.rs` and `waker.rs`, waiting on a device and draining a watch, with `nowaker.rs` for Windows; `notify.rs`, waiting on many devices and watches at once for `src/notify.rs`; `command.rs`, running a system program; and `unsupported.rs`, which stands in for any other system |
| `tests/suite.rs`, `tests/suite/` | The same tests on every system, against the public API, which a phone's VPN app also runs: `scenarios.rs`, the scenarios; `capabilities.rs`, one test for each capability; `host.rs`, which runs them on each kind of host; and `network.rs`, the phones' checks of a change of network and of sleep |
| `tests/android/`, `tests/ios/` | The VPN apps that run the suite on Android and iOS, which `cargo xtask android` and `cargo xtask ios` build |
| `tests/linux.rs` | What only Linux has: its `ip` output, kernel settings, rules and default routes |
| `tests/macos.rs` | What only macOS has: its routing table, scoped routes and `feth` pairs |
| `tests/tunnel.rs` | The suite on macOS in a packet tunnel, with a stand-in for the system's provider |
| `tests/windows.rs` | What only Windows has: the drivers' install and the library a program carries |
| `GUIDE.md` | The guide to each use, which is also the `guide` module's documentation |
| `REFERENCE.md` | What the crate does on each system in detail, its conditions and limitations. The README keeps to what a reader needs first and links here |
| `skills/nethertun/SKILL.md` | The skill for the users' coding agents: the mistakes that compile and still harm a machine's network, and a tunnel client without them. The documentation tests compile its code, and a test in `xtask/src/skill.rs` checks its form and links. Change it with the API it shows |
| `examples/` | Short programs for each major use |
| `xtask/` | The checks, with the containers' images in `xtask/linux/`, `xtask/systemd/` and `xtask/mingw/`, the examples' run in `xtask/linux/examples.sh`, the README's table in `xtask/src/table.rs`, the release's rehearsal, gate and notes in `xtask/src/release.rs`, the phones' runs in `xtask/src/android.rs` and `xtask/src/ios.rs`, whose lines `xtask/src/records.rs` checks, and the check of the skill in `xtask/src/skill.rs` |
| `.github/workflows/` | `pipeline.yml`, every check on GitHub's runners, on each system; `ci.yml`, which runs it for `main`, pull requests and once a week; and `release.yml`, which runs it for a version tag, publishes the crate, makes the GitHub release and has the website rebuilt |

## Rules

- **The same API on every system.** Every public type and function
  exists on every system. What a system lacks, the crate builds where
  the system offers a way; what a system cannot do at all fails with
  `ErrorKind::Unsupported`, and `supported` reports it. A wrong argument
  fails with `ErrorKind::InvalidInput` before the system is asked. A
  program needs no `cfg` for Nethertun: what a system needs that the
  program carries goes through `setup`, which takes each part where it
  applies and ignores it elsewhere, and every call that has nothing to do
  on a system, such as `install_tap_driver` where no driver is needed,
  does nothing there. The one exception is a device's descriptor for an
  async runtime, there on the systems that have one.
- **Only the kernel.** The crate opens only sockets that reach the
  kernel, such as netlink on Linux, never one that reaches a network, and
  takes no third-party crate for its calls to the system.
- **`unsafe` by hand, and small.** Every `unsafe` block holds one unsafe
  operation and says in a `SAFETY` comment why it is sound; the lints
  deny anything else.
- **It decides nothing.** It changes only what the program describes:
  the interfaces it made or was handed, and the routes and rules the
  program asked for, each route carrying the program's tag. It makes no
  routing or addressing decision of its own: it sets every address and
  route as described, never rewrites one, never picks a gateway, and
  leaves what the program does not set to the system. `Tun::protect`,
  which the program calls, binds a socket on a desktop to the interface
  of the system's own first default route that leaves by another
  interface, and changes no route. The crate changes a route of the
  system's only to give the program's preference and scope their
  effect, and puts it back: on macOS a preferred route takes the place
  of the system's route to its destination while it lives; on Windows
  the routes after one of the program's get just enough metric to come
  after it, and a scoped route gets a copy of the other sockets' route
  beside it.
- **The same effect on every system.** An action gives the same effect
  on the device's networking on every system, not only the same result:
  the same routes taken in the same order, the same resolvers asked,
  the same packets let through. The interface may take from any system,
  or be designed for all of them at once.
- **Check input from the caller and the system.** Bound each table
  as it grows. Refuse an oversized request whole before changing the
  system. Check names for the use made of them, including as arguments
  to system programs. Check arithmetic on lengths, offsets and times.
  Bound waits on the kernel and check returned counts against the
  actual buffer, even after a successful call. Test both sides of each
  bound. Every parser has tests that cut and corrupt its input, and
  those named under Checks have randomised tests with the generator
  in `src/fuzz.rs`.
- **Check what the system holds.** A change is read back after it is
  made, and a change that fails part way is undone. No system refuses
  one step after another the same way, so the unit test of that undoing
  makes the crate's own steps fail, through a point that exists only in
  its test build: `FAIL_AT` and `REFUSED` in `iface.rs`,
  `FAIL_WRITE` in the Linux `mod.rs` and the Windows `iphlp.rs`,
  `FAIL_CHECK` in the macOS `resolver.rs`, `REFUSE` in `advert.rs`,
  `handover.rs` and the macOS `mod.rs`, `FAIL_SPAWN` in `notify.rs`,
  `REFUSE_AFTER` in `command.rs`, and `KILLED_AFTER` and `BETWEEN` in
  `resolvconf.rs`, which stop a write of `/etc/resolv.conf` part way as a
  killed run would.
- **Tests pass with no network.** A test that makes an interface, route
  or rule changes the machine: it is `#[ignore]`d, runs only where
  `NETHERTUN_CONTAINER` or `NETHERTUN_ROOT` is set, and runs in the
  container of `cargo xtask linux` or a virtual machine kept for it.

## Commit messages

The first line is `area: what the change does`, in the imperative,
lowercase after the colon, with no full stop and within about 72
characters, such as `linux: read the MTU back after setting it`. The
areas are `config`, `iface`, `tun`, `tap`, `device`, `emulate`,
`error`, `route`, `rule`, `resolver`, `system`, `handover`, `setup`, `advert`, `sys`,
`linux`, `macos`, `windows`, `android`, `ios`, `docs`, `examples`,
`tests`, `xtask`, `deps` and `ci`; a change to the order of routes, a
route's MTU or a reserve in a tunnel is `route`, and to the order of
resolvers `resolver`. A change to the whole crate names no area. After a
blank line, the body says why, where the first line does not.
