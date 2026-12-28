# Contributing to Nethertun

This guide says how to build and test the crate, where things are, and the
rules every change follows.

- [Quick start](#quick-start)
- [What to run after a change](#what-to-run-after-a-change)
- [Commands](#commands)
- [Running the tests on each platform](#running-the-tests-on-each-platform)
- [How the tests work](#how-the-tests-work)
- [Common tasks](#common-tasks)
- [Documentation](#documentation)
- [Layout](#layout)
- [Rules](#rules)
- [Commit messages](#commit-messages)

## Quick start

```sh
cargo build
cargo test
cargo xtask targets   # once: the oldest supported Rust, and every target
cargo xtask quick     # between two edits: formatting, lints and unit tests
cargo xtask ci        # what every change must pass
```

- `rustup` installs the toolchain named in `rust-toolchain.toml` by itself.
- The crate must also build with `rust-version` in `Cargo.toml`, the oldest
  supported Rust.
- None of these change your machine's network, and the tests need none.

## What to run after a change

Start with the narrowest test that can fail, and run the wide ones once,
when the change is ready.

| When | Run |
|------|-----|
| After an edit | `cargo xtask quick <area>`, in seconds |
| When a piece works | `cargo xtask quick`, and [the one test](#one-test-on-a-real-interface) that shows it on a real interface |
| Before you commit | `cargo xtask ci`, and the whole run of each system you changed, once |

A change to the documents alone needs `cargo xtask ci --host`, which compiles
their code. Don't repeat a run that passed for code that has not changed since.
Where a whole run fails, reproduce the failure with the one test, and then repeat
that run.

### By area

`quick` takes any part of a unit test's name, and a module's name is the most
useful. The name of a system, such as `windows`, runs every unit test and
lints for that system.

| You changed | `quick` | Before you commit, besides `ci` |
|-------------|---------|---------------------------------|
| Interfaces: `config.rs`, `iface.rs`, `device.rs` | `config`, `iface`, `device` | `cargo xtask linux` |
| Routes: `route.rs`, `prefer.rs`, `clamp.rs`, `reserve.rs`, `advert.rs` | `route`, `prefer`, `clamp`, `reserve`, `advert` | `cargo xtask linux`, and the macOS or Windows run where the change concerns how either orders routes |
| Resolvers: `resolver.rs`, `order.rs` | `resolver`, `order` | `cargo xtask linux` |
| The emulated TAP: `emulate.rs` | `emulate` | `cargo xtask linux` |
| The handover, or undoing a run | `handover`, `undo` | `cargo xtask linux`, and [Windows](#windows) for the handover |
| The Linux code, or an example | `linux` | `cargo xtask linux` |
| The Windows code | `windows` | `cargo xtask mingw`, and [the tests on Windows](#windows) |
| The macOS code | `macos` | [The tests on macOS](#macos) |
| The Android code | `android` | `cargo xtask android` |
| The iOS code | `ios` | `cargo xtask ios`, or `cargo xtask ios --build` without a device. Where the change is in how the tunnel follows the system's routes, `cargo xtask ios --network` too, with someone at the device |
| What a system supports | | `cargo xtask table` first |

Run what your machine can: `ci` everywhere, `linux` and `mingw` with
Docker, and `android` with a device or an emulator. GitHub's runners do the
rest:

| Event | What runs |
|-------|-----------|
| A pull request | Every check that is the same everywhere, and the suite on one machine of each system |
| A push to `main`, and once a week | The same on every architecture, and the build with MinGW-w64 |
| A release | Nothing again where `main` passed for the same commit, and otherwise what `main` runs |

Two runs need a signed app and stay with you: `cargo xtask ios` on an iPhone, and
`cargo xtask macos` in a Network Extension. GitHub builds both apps unsigned.

A change to any system is ready when the suite passes on every one.

### One test on a real interface

Each takes a part of the test's name:

- **Linux:** `cargo xtask linux <test>`, in the first container alone. The
  tests that need systemd-resolved or a read-only `/proc/sys` skip themselves
  there.
- **macOS and Windows:** the commands [below](#running-the-tests-on-each-platform),
  with the name after `--`.

## Commands

| Command | What it does | Needs |
|---------|--------------|-------|
| `cargo xtask quick` | Formatting, clippy and the unit tests on this system, with fewer rounds of the randomised ones | |
| `cargo xtask quick <area>` | The same with the unit tests of that name alone, or with clippy for the system it names | The system's target |
| `cargo xtask ci` | Formatting and the tests on this system, and clippy and the documentation for every target, and the oldest Rust where it has the target | The targets |
| `cargo xtask ci --host` | The same for this system alone | The oldest Rust |
| `cargo xtask targets` | Installs the oldest Rust and the targets | `rustup` |
| `cargo xtask linux` | Clippy, every test and every example on Linux, in containers | Docker |
| `cargo xtask linux <test>` | The tests of that name alone, in the first container | Docker |
| `cargo xtask mingw` | Builds and links the Windows tests with MinGW-w64 | Docker |
| `cargo xtask android` | The suite on an Android device or emulator | [The Android SDK](#android) |
| `cargo xtask ios` | The suite on an iPhone or iPad | [Xcode and a device](#ios) |
| `cargo xtask macos` | The suite in a Network Extension on a Mac | [A signed app and a virtual machine](#macos) |
| `cargo xtask table` | Writes the README's table of features by platform | |
| `cargo xtask rehearse` | Tests, documents and uses the package as crates.io would take it | A clean tree |
| `cargo xtask gate <tag>` | Refuses a release that is not ready | |
| `cargo xtask notes` | Prints the release notes, the changelog's entry for the version | |

What `cargo xtask ci` checks:

- the formatting, and that of the test apps' libraries in `tests/android`
  and `tests/ios`;
- clippy on the crate and those libraries, with every warning denied;
- the tests on this system;
- the documentation of each target, with its warnings denied;
- that the README's table is the one `cargo xtask table` writes;
- a build with the oldest supported Rust, for each target but those of tvOS and
  visionOS, which it has no standard library for.

It fails where a target is not installed. The targets are listed in
`xtask/src/main.rs`: one or more for each system the crate serves, and FreeBSD. The
crate does not serve FreeBSD, but every type and function still builds there, and
what needs the system fails with `Unsupported`. docs.rs builds the shorter list in
`Cargo.toml`.

What `cargo xtask gate` asks for: a tag that is `v` and the version, a dated
entry in the changelog, and a package that omits `publish` or sets it to
`true`.

## Running the tests on each platform

> **Use a virtual machine for macOS and Windows.** With `NETHERTUN_ROOT`
> set, the tests change the machine's interfaces, routes and DNS servers.

### Linux

```sh
cargo xtask linux
```

It needs no more than Docker, and runs in three containers without a network:

1. One that may make interfaces runs clippy, every test and every example.
2. An ordinary one, whose `/proc/sys` is read-only, runs the tests of what
   still works there.
3. One whose first process is systemd, with systemd-resolved, runs the tests
   of resolvers, network namespaces, services and the README's table again.

The build stays in the Docker volume `nethertun-linux-target`. To run two
checkouts at once, give each a volume of its own with
`NETHERTUN_LINUX_VOLUME`.

### macOS

```sh
sudo NETHERTUN_ROOT=1 cargo test --lib --test macos --test suite --test tunnel -- --include-ignored --test-threads=1
```

This runs the unit tests, the tests that only macOS has, and the suite
twice: on real interfaces, and in a stand-in for a packet tunnel.

#### In a Network Extension

`cargo xtask macos` runs the suite a third time, in a real Network Extension that
Apple's sandbox confines, by the same app as on iOS.

> **It changes this Mac's network, without `NETHERTUN_ROOT` too.** Run it in a
> virtual machine: name a launcher of your own in `NETHERTUN_MACOS_LAUNCH` that takes
> the app there.

[`tests/ios/README.md`](tests/ios/README.md#on-a-mac) says how to set up the team and
the Mac. In a virtual machine set up so, the script here installs and launches the app:

```sh
NETHERTUN_MACOS_LAUNCH=xtask/macos/launch.sh NETHERTUN_IOS_TEAM=<team> cargo xtask macos
```

| Option | What it does |
|--------|--------------|
| none | Signs the app, and runs the whole suite in it |
| `--build` | Builds the app unsigned, and runs nothing |
| `--keep` | Leaves the VPN allowed for the next run |

### Windows

In PowerShell, as an administrator:

```powershell
$env:NETHERTUN_ROOT=1; cargo test --lib --test windows --test suite -- --include-ignored --test-threads=1
```

The tests need two drivers. The checks use these versions, each built for
Windows itself, with the DLL built for the program:

| Driver | From | How the tests find it |
|--------|------|-----------------------|
| Wintun 0.14.1 | wintun.net | `wintun.dll` beside each test, and in `NETHERTUN_WINTUN` for the test of `Setup::with_wintun` |
| `tap-windows6` 9.27.0 | OpenVPN's releases of it on GitHub | The `.inf` in `NETHERTUN_TAP_INF`, which the test of `install_tap_driver` installs |

For an x64 build on Windows on Arm:

- Use the x64 DLL, keep the ARM64 Wintun driver installed, and leave
  `NETHERTUN_TAP_INF` unset.
- The suite then checks that automatic TAP is emulated and native TAP is
  refused. Test native TAP and the driver's installation in a native build.
- Run the tests together. The test of the embedded DLL starts a child right
  after its parent closes an adapter, even when run alone with `--exact`:
  the [reference](REFERENCE.md#x64-emulation-on-arm) says why that matters.

### Android

```sh
cargo xtask android
```

It runs the unit tests and the suite as `adb`'s shell user, then the whole
suite in the VPN app of `tests/android`, and last the checks of a change of
network, of sleep and, on an emulator, of a tunnel the system takes away.

You need:

- the Android SDK in `ANDROID_HOME`, with its platform tools, build tools, a
  platform and an NDK: `ANDROID_NDK_HOME`, or the newest in the SDK;
- Java 17 and `zip`;
- the Rust target of the device: `aarch64-linux-android` or
  `x86_64-linux-android`.

Which device it takes:

- **An emulator** that `adb` reaches. It takes the VPN's consent over `adb`.
- **A real device** only where `ANDROID_SERIAL` names it. Accept the app's
  request on its screen. The command then also tries, as root through `su`, to take
  the suite's own tunnel away. Where the device refuses, that check is skipped.

It switches the device's networks, and ends with airplane mode off, Wi-Fi on,
the device awake and the app uninstalled.

### iOS

```sh
NETHERTUN_IOS_DEVICE=<udid> NETHERTUN_IOS_TEAM=<team> cargo xtask ios
```

| Option | What it does |
|--------|--------------|
| none | Runs the whole suite in the VPN app of `tests/ios`, then uninstalls it |
| `--build` | Builds the app unsigned, and runs nothing |
| `--network` | Runs the checks of a change of network and of sleep instead, which ask you to act on the device |
| `--keep` | Leaves the app on the device after the run |

You need macOS with Xcode and the target `aarch64-apple-ios`. A run also
needs a device in Developer Mode and a team of the Apple Developer Program:
[`tests/ios/README.md`](tests/ios/README.md) says how to set them up.

The simulator runs no packet tunnel, so only the tests that need no
interface run there. Those of iPadOS, tvOS and visionOS run the same tests:

```sh
CARGO_TARGET_AARCH64_APPLE_TVOS_SIM_RUNNER="xcrun simctl spawn <simulator>" cargo test --target aarch64-apple-tvos-sim --lib --test suite -- --test-threads=1
```

No test shows a real tunnel on tvOS or visionOS: its packets, routes and DNS
servers, the memory the system leaves an extension, and a handover to the app.

## How the tests work

One suite, `tests/suite.rs`, runs the same scenarios on every system. They
are plain functions in `tests/suite/scenarios.rs`, written against the
public API alone, and cover:

- interfaces, packets and frames of both IP versions, and TAP in each mode;
- descriptions changed while running, and what the system holds read back;
- routes: through any interface, their order, scope and MTU, and those from
  router advertisements;
- resolvers and their order, sockets, forwarding, the watch, rules and
  handover;
- cleanup after a killed run, the errors, and the README's table.

What holds for every scenario:

- **The same everywhere, or `Unsupported`.** It behaves the same on every
  system, or fails with `Unsupported` exactly where `nethertun::supported`
  says so. The helper `told` holds every call to that.
- **The effect, not the result.** It checks what the system does, such as
  where a packet comes out, not only what the call returns.
- **No silent gaps.** Where it can test nothing, or only a part, it says so
  with `skip()` or `skip_part()`, and is reported that way rather than as
  passed.

Beside the scenarios, `tests/suite/` holds `capabilities.rs`, with one test
for each capability, and `network.rs`, with the phones' checks of a change of
network and of sleep.

`tests/linux.rs`, `tests/macos.rs` and `tests/windows.rs` keep only what
cannot be said the same way everywhere.

### On phones

A tunnel exists only inside a VPN app there, so an app runs the scenarios.
It hands them its tunnel with `hand_over`, and calls each one in `ALL`. The
test `every_scenario_runs_on_the_phones` fails where `ALL` lacks one.

Outside the app, on a device, an emulator or a simulator, the tests run only
the scenarios that need no interface.

A run passes where every scenario starts once and has one result, none
failed and at least one passed whole. Each run has a name of its own, and
only its own lines count.

### A packet tunnel without a phone

**Found a fault on a device or in a Network Extension?** Add a test that shows it
without one, in `tests/tunnel.rs` or the unit tests.

- **The stand-in.** `tests/tunnel.rs` runs the suite on macOS with a stand-in for the
  system's provider, through the code that macOS and iOS share.
- **What it does not show.** It runs as root outside an app's sandbox, and leaves out
  what only the system does, such as keeping the provider's own sockets out of the
  tunnel.
- **The runner.** `tests/suite/host.rs` runs the scenarios in every tunnel: on phones,
  in a Mac's Network Extension and in the stand-in.

### Malformed input

Every parser has tests that cut its input at every length. The parsers of
these also have randomised tests, with the generator in `src/fuzz.rs`:

| Input | Where |
|-------|-------|
| The kernel's answers | `netlink.rs`, with the promotion record, `rtsock.rs`, and `fdpass.rs` for a received control message |
| Packets and frames | `emulate.rs`, `clamp.rs`, `advert.rs`, behind IPv6 extension headers too and with the routes taken and put back, and `device.rs` for what a device writes and a relay reads |
| `/etc/resolv.conf` and its record | `resolvconf.rs` |
| Records of runs and processes | `resolved.rs`, `ledger.rs` on Unix and on Windows, `peers.rs`, and `mod.rs` of Linux, macOS and Windows |
| Windows' resolver rules and adapters | `nrpt.rs`, `iphlp.rs` |
| The output of system programs | The macOS `resolver.rs` |

The message beside a handed device, in `handover.rs`, and the addresses the
iOS resolver library writes, in `ios/resolv.rs`, have tests that cut them at
every length and change each byte that decides how they are read.

Each randomised test runs 20,000 rounds, and 1,000 in `cargo xtask quick`. Before
a release, run more:

```sh
NETHERTUN_FUZZ_ROUNDS=5000000 cargo test --lib --release
```

### Variables the tests set themselves

Leave `NETHERTUN_ADDRESS_CHILD` unset. The macOS and Windows unit tests of
address cleanup set it for a child process they start.

## Common tasks

### Add a scenario

1. Write it as a function in `tests/suite/scenarios.rs`, and add it to `ALL`
   there.
2. Add its test in `tests/suite.rs`, `#[ignore]`d where it changes the
   machine.

### Add a capability

First see whether the crate can emulate what a system lacks. Then give each thing a
program can do a capability of its own, those that every system supports too. Where a
system could support one part and not another, such as reading and changing, each part
is one. Name it from the program's side:

- `Read…` for what the system holds;
- `Change…` for any interface or the system;
- another verb for the program's own interface.

1. Add it to `Capability` and `Capability::ALL`, which a test in
   `src/lib.rs` compares.
2. Answer it in each system's `supported`.
3. Give it a row in `xtask/src/table.rs`, and run `cargo xtask table`.
4. Add it to `CAPABILITIES` in `tests/suite/scenarios.rs`.
5. Write its test in `tests/suite/capabilities.rs`: do what it names and look for the
   effect in the system, or check the refusal where the system lacks it.
6. List the test in `ALL` of `tests/suite/scenarios.rs`, and in `capability_tests!` of
   `tests/suite.rs` as `capability_` and its name, such as
   `capability_close_interface`. `every_capability_has_a_test` fails without one.

### Change the table of features by platform

Change the rows and notes in `xtask/src/table.rs` and run
`cargo xtask table`. Never edit the table by hand: `cargo xtask ci` fails
where the README's differs.

- **One row for each capability**, in the words a user would search for,
  such as "DNS servers".
- **The core first.** What works on every system comes first, and what some
  system lacks goes in the last part, so that no reader takes a special
  case for a missing basic.
- **A note** where the crate emulates, where a condition applies, or where a
  system cannot. The command numbers each by its first use.
- **A note that starts "Where "** makes its cell conditional. Add the
  condition to `condition()` in `tests/suite/scenarios.rs`.
- **In the same commit** as the change to `supported`:
  `the_readme_table_tells_what_is_supported` fails where the two disagree.

### Add a major feature

Give it an example with its line in the README, and a section in the guide.

## Documentation

| Document | For | What goes there |
|----------|-----|-----------------|
| `README.md` | Someone who looks at the crate for the first time | One-line points and small tables |
| `GUIDE.md` | Someone who writes a program with it | Each use with code, the most common first |
| `REFERENCE.md` | Someone who needs the details | Every condition, exception and limit, by subject |
| Item documentation | Someone who calls the function | What it does, what to watch for, and its errors |

- **Make it easy to scan.** Keep paragraphs to about three sentences. Put
  conditions, systems and errors in a list with a bold lead on each point,
  or in a table.
- **What the reader needs first comes first.** Say what to do before how the
  crate does it, and put rare cases last.
- **Look at it rendered** before you commit: `cargo doc --open`.
- **The guide and the reference are pages on docs.rs too**, the modules
  `guide` and `reference`. Link from them with whole addresses, and use
  plain code names rather than intra-doc links.
- **The guide's snippets are whole programs**, with no hidden lines, since
  the file is read on its own too. They run as documentation tests.

Each program in `examples/` shows one major use:

- It is short enough to read at a glance.
- It starts with a comment that says what it shows and how to run it.
- It uses the public API alone, so that it builds for every system.

`cargo xtask linux` runs them all, as `xtask/linux/examples.sh` describes. It
checks that the full tunnel puts the default routes and the resolver file
back, and that the handover's engine reads a packet and both processes end
well.

`examples/app/` holds the parts of a tunnel app, for a developer to copy. **After a
change to one, run the app on a device.** The checks compile each part, and none shows
that the tunnel comes up:

- the engine in Rust: `cargo xtask ci`, for every target;
- the Swift: `cargo xtask ios` and `cargo xtask macos`;
- the Java: `cargo xtask android`.

## Layout

| Path | What it holds |
|------|---------------|
| `src/` | The crate: the public types, and what every system shares |
| `src/sys/` | Each system's side, behind one internal API |
| `tests/suite.rs`, `tests/suite/` | The tests that run on every system |
| `tests/linux.rs`, `tests/macos.rs`, `tests/windows.rs` | What only that system has |
| `tests/tunnel.rs` | The suite on macOS in a stand-in packet tunnel |
| `tests/android/`, `tests/ios/` | The VPN apps that run the suite on phones, and the latter in a Mac's Network Extension |
| `examples/` | Short programs for each major use, and in `examples/app/` a tunnel app to start from |
| `skills/nethertun/SKILL.md` | The skill for the users' coding agents. Change it with the API it shows: the documentation tests compile its code |
| `xtask/` | The commands above, and the containers' images |
| `.github/workflows/` | `pipeline.yml` holds every check. `ci.yml` runs it for `main`, pull requests and once a week. `release.yml` publishes a version tag, and runs it first where `main` has not passed for that commit |

### In `src/`

| File | What it holds |
|------|---------------|
| `lib.rs` | The front page, the capabilities and `supported` |
| `config.rs` | The description of an interface: `Config`, `Prefix`, `Route`, `Resolvers`, `Tag` |
| `tun.rs`, `tap.rs`, `device.rs` | The interfaces and the device they read and write |
| `handle.rs` | The methods `Tun` and `Tap` share, written once |
| `iface.rs` | Making an interface from its description, changing it, and checking what the system holds |
| `route.rs`, `rule.rs` | Routes of any interface, default routes and their watch, and Linux's routing rules |
| `resolver.rs` | Resolvers of any interface, and those the system uses |
| `system.rs` | Interfaces, addresses, forwarding, and binding a socket |
| `handover.rs` | Handing a device to another process, and the relay |
| `setup.rs`, `tunnel.rs` | What a program gives the crate for its system, and an app's tunnel |
| `error.rs` | The errors, the same on every system |
| `undo.rs` | Undoing everything set up with a tag, and the calls in progress with each |
| `state.rs` | The process's one record of its interfaces, routes, resolvers and addresses |
| `prefer.rs`, `order.rs` | The order of routes to one destination, and of resolvers for the same names |
| `reserve.rs` | Routes in reserve in an app's tunnel |
| `clamp.rs` | Route MTUs, where the system does not hold to them |
| `advert.rs` | Routes alone from router advertisements |
| `emulate.rs` | A TAP interface over TUN |
| `notify.rs` | The thread that wakes async tasks |
| `fuzz.rs` | The generator of the randomised tests |

### In `src/sys/`

| Path | What it holds |
|------|---------------|
| `linux/` | Netlink, network namespaces, systemd-resolved and `/etc/resolv.conf` |
| `linux/android.rs`, `linux/android/` | JNI for `VpnService`, the system's networks and their watch |
| `apple/` | What macOS and iOS share: the routing socket, the utun, and a packet tunnel's settings through the Objective-C runtime |
| `macos/`, `ios/` | `feth` pairs and resolvers on macOS, and what only iOS, tvOS and visionOS have |
| `windows/` | Wintun, `tap-windows6`, the IP Helper API and the Name Resolution Policy Table |
| `unsupported.rs` | Any other system |

Several systems share these:

| File | What it holds |
|------|---------------|
| `handed.rs` | The settings of a tunnel the system handed over |
| `ledger.rs` | What a tagged run left |
| `peers.rs` | The routes each process holds, so that programs keep one order on macOS and Windows |
| `bind.rs` | Binding a socket |
| `handover.rs`, `fdpass.rs` | The handover's Unix socket, and passing a descriptor over it. `windows/handover.rs` has the named pipe, and `nohandover.rs` serves the systems without one |
| `wait.rs`, `waker.rs`, `poll.rs` | Waiting on a device, draining a watch, and the phones' watch. `nowaker.rs` is for Windows |
| `notify.rs` | Waiting on many devices and watches at once |
| `command.rs` | Running a system program |

### In `xtask/`

| Path | What it holds |
|------|---------------|
| `src/main.rs` | The commands and the targets |
| `src/quick.rs` | The check between two edits |
| `src/table.rs` | The README's table |
| `src/release.rs` | The rehearsal, the gate and the notes |
| `src/android.rs`, `src/ios.rs`, `src/macos.rs`, `src/records.rs` | The runs in the VPN apps, and the check of the lines they print |
| `src/skill.rs` | The check of the skill's form and links |
| `macos/launch.sh` | Launches the suite's app on a Mac |
| `linux/`, `systemd/`, `mingw/` | The containers' images, and the examples' run in `linux/examples.sh` |

## Rules

### The same on every platform

- **One API.** Every public type and function exists on every system. What a
  system lacks, the crate builds where the system offers a way.
- **One effect.** An action has the same effect on the device's networking:
  the same routes in the same order, the same resolvers asked, the same
  packets let through. The API may be designed for all systems at once, and
  need not follow any one of them.
- **`Unsupported` where a system cannot**, and `supported` reports it.
- **`InvalidInput` for a wrong argument**, before the system is asked.
- **No `cfg` in the user's program.** What a program carries for its system
  goes through `setup`, which ignores what does not apply. A call with
  nothing to do on a system, such as `install_tap_driver` where no driver is
  needed, does nothing there. The one exception is a device's descriptor
  for an async runtime.

### It decides nothing

The crate changes only what the program describes: the interfaces it made or
was handed, and the routes and rules the program asked for, each route with
the program's tag.

- It never rewrites an address or a route, and never picks a gateway. What
  the program leaves unset, the system decides.
- `Tun::protect`, which the program calls, binds a socket on a desktop to the
  interface of the system's own first default route that leaves by another
  interface. It changes no route. In an app's tunnel the system does it.
- It changes a route of the system's only to give the program's preference
  and scope their effect, and puts it back:
  - on macOS, a preferred route takes the place of the system's route to its
    destination while it lives;
  - on Windows, the routes after one of the program's get just enough metric
    to come after it, and a scoped route gets a copy of the other sockets'
    route beside it.

### Safe by construction

- **Only the kernel.** Open only sockets that reach the kernel, such as
  netlink on Linux, never one that reaches a network. Take no third-party
  crate for the calls to the system.
- **`unsafe` by hand, and small.** Each `unsafe` block holds one unsafe
  operation, with a `SAFETY` comment that says why it is sound. The lints
  deny anything else.
- **Trust no input**, from the caller or the system:
  - Bound each table as it grows, and each wait on the kernel.
  - Refuse an oversized request whole, before changing the system.
  - Check returned counts against the actual buffer, even after a successful
    call, and arithmetic on lengths, offsets and times.
  - Check names for the use made of them, as arguments to system programs
    too.
  - Test both sides of each bound, and cut and corrupt the input of every
    parser.

### Check, and undo

Read a change back after making it, and undo one that fails part way. No
system refuses one step after another the same way, so the unit tests make
the crate's own steps fail, at points that exist only in the test build:

| Point | Where |
|-------|-------|
| `FAIL_AT`, `REFUSED` | `iface.rs` |
| `FAIL_WRITE` | The Linux `mod.rs`, the Windows `iphlp.rs` |
| `FAIL_CHECK` | The macOS `resolver.rs` |
| `REFUSE` | `advert.rs`, `handover.rs`, the macOS `mod.rs` |
| `REFUSE_AFTER` | `command.rs` |
| `FAIL_SPAWN` | `notify.rs` |
| `KILLED_AFTER`, `BETWEEN` | `resolvconf.rs`, which stop a write of `/etc/resolv.conf` part way, as a killed run would |

### Tests that change the machine

Tests pass with no network. One that makes an interface, a route or a rule is
`#[ignore]`d, and runs only where one of these is set:

| Variable | Where it is set |
|----------|-----------------|
| `NETHERTUN_CONTAINER` | The container of `cargo xtask linux` |
| `NETHERTUN_ROOT` | A virtual machine kept for the tests |
| `NETHERTUN_READ_ONLY_SETTINGS` | The ordinary container of `cargo xtask linux`, whose `/proc/sys` is read-only, for the tests named `an_ordinary_container_…` |

## Commit messages

```text
linux: read the MTU back after setting it

Why the change is made, where the first line does not say it.
```

- **The first line** is `area: what the change does`: in the imperative,
  lowercase after the colon, with no full stop, and within about 72
  characters.
- **The area** is one of:
  - the API: `config`, `iface`, `tun`, `tap`, `device`, `emulate`, `error`,
    `route`, `rule`, `resolver`, `system`, `handover`, `setup`, `advert`;
  - the systems: `sys`, `linux`, `macos`, `windows`, `android`, `ios`;
  - the rest: `docs`, `examples`, `tests`, `xtask`, `deps`, `ci`.
- **The order of routes**, a route's MTU and a reserve in a tunnel are
  `route`. The order of resolvers is `resolver`.
- **`handle.rs`** is `tun` or `tap` where it concerns one, and `iface`
  otherwise. **`notify.rs`** is `device`.
- **A change to the whole crate** names no area.
