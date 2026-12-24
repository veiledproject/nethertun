# The suite's app for iOS and macOS

On iOS a program makes an interface only from the packet tunnel the
system gives an app's Network Extension, and the simulator runs none, so
the shared suite of `tests/suite/scenarios.rs` runs in full only inside
such an extension on a device. On macOS the same extension runs in a
sandbox, which lets it change nothing but its own tunnel. This folder is
that app, for both systems:

- `App/` starts the packet tunnel with the run's name, asks the extension
  for its records, prints each to its standard output, and ends with the
  run. Where the extension dies, it says so with what the system gives as
  the reason. On iOS it prints at the end the least memory the system had left
  to the extension, which has a small limit there. It also sends the
  datagrams and looks up the names a scenario asks of another app, since
  the extension's own traffic leaves outside its tunnel, and it is the
  engine that takes the tunnel's device from the extension by a handover;
- `Tunnel/` is the packet tunnel extension. It brings the tunnel up, runs
  the suite on a thread of its own, and keeps the records;
- `src/lib.rs` is the library both link, declared in `Suite.h`. It hands the provider
  to `tests/suite/host.rs`, which runs every scenario, for this app and
  Android's alike, and whose rustdoc gives the records;
- `Group.swift` finds the folder that the app and the extension share;
- `Suite.xcodeproj` builds and signs them, each part with the same entitlements: a
  packet tunnel provider's, and the app group whose folder the two share. Any
  member of the Apple Developer Program can sign for them.

| | Entitlements | The app group |
|---|--------------|---------------|
| iOS | `Suite.entitlements` | `group.` and the app's identifier, registered with the team |
| macOS | `Suite-macOS.entitlements`, with the sandbox | The team's identifier, then the app's; no registration |

## On an iPhone or iPad

`cargo xtask ios --build` builds the app unsigned. To run it, connect the
device by cable, turn on its Developer Mode, add your Apple account to
Xcode, and name the device and your team:

```sh
NETHERTUN_IOS_DEVICE=<udid> NETHERTUN_IOS_TEAM=<team> cargo xtask ios
```

Xcode then registers the device and the app's two identifiers with the
team, but its command line registers no app group. Before the first run,
register `group.org.nethertun.suite` once: open a copy of
`Suite.xcodeproj` in Xcode with your team set in Signing & Capabilities
of both targets, or add the group and assign it to both identifiers on
Apple's developer site. No two teams can hold the same identifier:
`NETHERTUN_IOS_BUNDLE_ID` names another where `org.nethertun.suite` is
taken. Keep the device unlocked, and allow the VPN when the app asks. The
command uninstalls the app at the end, and the VPN's configuration goes
with it.

`cargo xtask ios --network` runs the checks of `tests/suite/network.rs`
in place of the suite. They need you: the app shows in large letters when
to turn airplane mode or Wi-Fi on or off, and when to lock the device.
`--keep` leaves the app installed and the VPN allowed for the next run.

## On a Mac

`cargo xtask macos --build` builds the app unsigned, for Apple silicon and
macOS 13 or later. To run it:

1. Register the Mac with your team on Apple's developer site, by its
   provisioning UDID, which System Information shows under Hardware.
2. Add your Apple account to Xcode.
3. Sign in to the Mac's desktop.
4. Run the command, and allow the VPN when the app asks.

```sh
NETHERTUN_MACOS_LAUNCH=xtask/macos/launch.sh NETHERTUN_IOS_TEAM=<team> cargo xtask macos
```

`launch.sh` puts the signed app in `/Applications`, launches it, and prints its records
until it ends.

**The run changes the Mac's network, so run it in a virtual machine.** Name a launcher
of your own that copies the app and `launch.sh` there, runs `launch.sh` with the same
arguments, and prints what it prints.
