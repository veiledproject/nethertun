# The suite's Android app

On Android a program makes an interface only from the tunnel the system
hands a VPN app, so the shared suite of `tests/suite/scenarios.rs` runs
in full only inside one. This folder is that app, built with the SDK's
own tools and no build system of its own:

| Path | What it does |
|------|--------------|
| `AndroidManifest.xml` | Declares the parts below |
| `java/` | An activity that asks for the VPN permission, stops where it is refused, and starts the service |
| `SuiteService` in `java/` | The `VpnService`, which loads the library and hands itself to it, once in a process |
| `SuitePeer` in `java/` | The app's second process, `:peer`, for what a scenario needs from outside the one that holds the tunnel |
| `src/lib.rs` | The library `libsuite.so`, which includes the scenarios by path, sets the crate up with the app's tunnel, and runs each |

`SuitePeer` sends datagrams, bound to the tunnel or not, looks names up, is
the engine of a handover, and takes the tunnel and is killed with it. The
service starts it again where it ended.

## Running it

`cargo xtask android` builds the app, runs it on the emulator or the device
`ANDROID_SERIAL` names, and uninstalls it. [CONTRIBUTING](../../CONTRIBUTING.md#android)
says what it needs.

## Results

The library logs each result to logcat under the tag `nethertun-suite`. A
scenario:

- passes;
- passes in part, where it leaves a part of what it names untested on a phone;
- is skipped, with the reason, where it tests nothing of what it names;
- or fails.

The runner names each run, and the activity takes the name as the extra `run`.
Every line starts with it, so that the runner reads that run's lines alone, and
holds them to the scenarios of `tests/suite.rs`. The rustdoc of
[`tests/suite/host.rs`](../suite/host.rs) gives the lines.

## The checks of the network

After the suite, the app runs once more with the checks of
`tests/suite/network.rs`: airplane mode, a change from Wi-Fi to mobile data and
back, sleep, and a tunnel the system takes away.

1. The library asks for each step with a line `DO <n> <step>`.
2. The runner takes it over `adb`, and answers with a file in the app's cache.
3. The check looks at what the tunnel does.

At the end the runner turns airplane mode off and Wi-Fi on, and wakes the
device, whatever it had before. A tunnel is taken away only on an emulator,
which gives `adb` the rights to do so.
