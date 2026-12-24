# A tunnel app to start from

The least an app needs to bring up a tunnel with Nethertun: an engine in Rust,
and the app around it for Apple's systems and for Android. Turn it on, and the
engine answers pings to `10.9.0.2`, an address behind the tunnel.

[The guide](../../GUIDE.md#making-a-tunnel-app) explains the parts and the order
things happen in. These are source files alone: Xcode and Android Studio make the
project around them.

| I want | Go to |
|--------|-------|
| The Rust library both load | [1. The engine](#1-the-engine) |
| An app for iOS, iPadOS, tvOS, visionOS or macOS | [2. Apple's systems](#2-apples-systems) |
| An app for Android | [3. Android](#3-android) |
| To carry real traffic | [4. From here to a VPN](#4-from-here-to-a-vpn) |

## 1. The engine

[`engine.rs`](engine.rs) makes the tunnel, carries its packets and takes it down.

```sh
cargo new --lib app
cd app
cargo add nethertun
```

Copy `engine.rs` over `src/lib.rs`, and add to `Cargo.toml`:

```toml
[lib]
crate-type = ["staticlib", "cdylib"]
```

## 2. Apple's systems

**You need** a Mac with Xcode, a membership of the Apple Developer Program, and a
device. The simulator runs no tunnel.

| File | What it is |
|------|------------|
| [`TunnelApp.swift`](apple/TunnelApp.swift) | The app, with a button for on and one for off |
| [`Provider.swift`](apple/Provider.swift) | The Network Extension, which calls the engine |
| [`Engine.h`](apple/Engine.h) | The engine's functions, for Swift |
| [`Extension-Info.plist`](apple/Extension-Info.plist) | What the extension's `Info.plist` holds |
| [`Tunnel.entitlements`](apple/Tunnel.entitlements) | What both may do, and on macOS [`Tunnel-macOS.entitlements`](apple/Tunnel-macOS.entitlements) |

### Steps

1. **Build the engine.** The library is
   `target/aarch64-apple-ios/release/libapp.a`.

   ```sh
   rustup target add aarch64-apple-ios
   cargo build --release --target aarch64-apple-ios
   ```

2. **Make the app** in Xcode, with SwiftUI. Replace the file that holds `@main`
   with `TunnelApp.swift`.
3. **Add the extension**: File, New, Target, Network Extension, with the provider
   type Packet Tunnel. Replace its provider with `Provider.swift`, and name its
   class `Provider` in its `Info.plist`.
4. **Check its identifier**: the app's own, then `.tunnel`.
5. **Link the engine** in the extension's build settings:

   | Setting | Value |
   |---------|-------|
   | Objective-C Bridging Header | The path of `Engine.h` |
   | Library Search Paths | The folder of `libapp.a` |
   | Other Linker Flags | `-lapp -lresolv` |

6. **Allow both to make a tunnel**: in Signing & Capabilities of the app and of
   the extension, add Network Extensions and choose Packet Tunnel.
7. **Run it** on the device, turn it on, and allow the VPN. Then ping `10.9.0.2`
   from another app.

For another system, build the engine for its target:

| System | Target |
|--------|--------|
| tvOS, from 17 | `aarch64-apple-tvos` |
| visionOS | `aarch64-apple-visionos` |
| macOS | `aarch64-apple-darwin` |

On macOS, step 6 also adds the App Sandbox to both, with incoming and outgoing
connections.

### If it does not work

| What you see | Look at |
|--------------|---------|
| Saving the VPN fails | The entitlement of the app, or the user refused |
| It goes off at once, with no reason | The extension never started: its identifier, its class in `Info.plist`, or its entitlement |
| It goes off with a reason | The reason is the engine's own error |
| The linker misses symbols | `-lapp` and `-lresolv`, on the extension's target |

## 3. Android

**You need** Android Studio with its NDK, and a device or an emulator.

| File | What it is |
|------|------------|
| [`TunnelActivity.java`](android/TunnelActivity.java) | The screen, which asks the user to allow the VPN |
| [`TunnelService.java`](android/TunnelService.java) | The `VpnService`, which loads and calls the engine |
| [`AndroidManifest.xml`](android/AndroidManifest.xml) | The service and the permissions |

### Steps

1. **Make the app** in Android Studio, with the package `org.example.tunnel`.
2. **Copy the files** in: the two Java files, and what the manifest holds.
3. **Build the engine** into the app, with
   [`cargo-ndk`](https://crates.io/crates/cargo-ndk), which finds the NDK's
   linker:

   ```sh
   rustup target add aarch64-linux-android x86_64-linux-android
   cargo ndk -t arm64-v8a -t x86_64 -o <the app>/app/src/main/jniLibs build --release
   ```

4. **Run it**, turn it on, and allow the VPN. Then:

   ```sh
   adb shell ping -c 3 10.9.0.2
   ```

**A package of your own?** Rename the functions of `engine.rs` that start with
`Java_` after it: `com.acme.vpn` makes `Java_com_acme_vpn_TunnelService_start`.

### If it does not work

| What you see | Look at |
|--------------|---------|
| `UnsatisfiedLinkError` | `libapp.so` for the device's processor, and the names that start with `Java_` |
| `PermissionDenied` in the log | The user has not allowed the VPN: `VpnService.prepare` comes first |
| Nothing at all | `adb logcat -s tunnel`, where the engine writes its errors |

## 4. From here to a VPN

1. **Carry the packets.** In `run`, encrypt each packet and send it to your
   server, in place of `answer`. A second thread writes what comes back.
2. **Keep that connection outside the tunnel.** Call `Tun::protect` on its socket
   before it connects.
3. **Take all traffic.** Add the routes `0.0.0.0/0` and `::/0`, an address of each
   IP version, and resolvers.
4. **Follow the network.** A phone moves between Wi-Fi and mobile, and the
   connection may need a new socket: `route::Watch` tells when.
5. **Before you publish,** read the rules of the App Store and Google Play for VPN
   apps.

[A VPN client](../../GUIDE.md#a-vpn-client) in the guide has the code for the first
three.
