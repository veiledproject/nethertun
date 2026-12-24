# A tunnel app to start from

The least an app needs to bring up a tunnel with Nethertun: an engine in Rust,
and the app around it for Apple platforms and for Android. Turn it on, and the
engine answers pings to `10.9.0.2`, an address behind the tunnel.

[The guide](../../GUIDE.md#making-a-tunnel-app) explains the parts and the order
things happen in. These are source files alone: Xcode and Android Studio make the
project around them.

| I want | Go to |
|--------|-------|
| The Rust library both load | [1. The engine](#1-the-engine) |
| An app for iOS, iPadOS, tvOS, visionOS or macOS | [2. Apple platforms](#2-apple-platforms) |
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

## 2. Apple platforms

**You need** a Mac with Xcode, a membership of the Apple Developer Program, and a
device: the simulator runs no tunnel.

| File | What it is |
|------|------------|
| [`TunnelApp.swift`](apple/TunnelApp.swift) | The app, with a button for on and one for off |
| [`Provider.swift`](apple/Provider.swift) | The Network Extension, which calls the engine |
| [`Engine.h`](apple/Engine.h) | The engine's functions, for Swift |
| [`Extension-Info.plist`](apple/Extension-Info.plist) | What the extension's `Info.plist` holds |
| [`Tunnel.entitlements`](apple/Tunnel.entitlements) | What both may do, and on macOS [`Tunnel-macOS.entitlements`](apple/Tunnel-macOS.entitlements) |

### Steps

1. **Build the engine** for your platform:

   | Platform | Target |
   |----------|--------|
   | iOS, iPadOS | `aarch64-apple-ios` |
   | tvOS, from 17 | `aarch64-apple-tvos` |
   | visionOS | `aarch64-apple-visionos` |
   | macOS | `aarch64-apple-darwin`, and `x86_64-apple-darwin` for Intel |

   ```sh
   target=aarch64-apple-ios
   rustup target add "$target"
   cargo build --release --target "$target"
   ```

2. **Make the app** in Xcode, with SwiftUI. Replace the file that holds `@main`
   with `TunnelApp.swift`.
3. **Add the extension**: File, New, Target, Network Extension, with the provider
   type Packet Tunnel, embedded in the app.
   - Replace its provider with `Provider.swift`.
   - Its `Info.plist` names the class as `$(PRODUCT_MODULE_NAME).Provider`.
   - Its bundle identifier is the app's own, then `.tunnel`.
4. **Link the engine** in the extension's build settings:

   | Setting | Value |
   |---------|-------|
   | Objective-C Bridging Header | The path of `Engine.h` |
   | Other Linker Flags | The path of `target/<target>/release/libapp.a`, and `-lresolv` |

   Give the file itself, not `-lapp`: that can pick the `libapp.dylib` beside it,
   which the app does not carry.
5. **Sign both targets** in Signing & Capabilities:
   - the same team, with automatic signing;
   - Network Extensions, with Packet Tunnel;
   - on macOS also App Sandbox, with incoming and outgoing connections.
6. **Run it** on the device, turn it on, and allow the VPN. On macOS, put the app in
   `/Applications` first.
7. **Ping `10.9.0.2`** from another app: on a Mac with `ping`, on a phone with any app
   that pings.

### If it does not work

| What you see | It may be |
|--------------|-----------|
| Saving the VPN fails | The app's entitlement, or the user refused |
| It goes off at once, with no reason | The extension did not start: its identifier, its class in `Info.plist`, or its entitlement |
| It goes off with a reason such as `PermissionDenied: …` | The engine's own error, with its cause |
| The linker misses `_engine_start` | The path of `libapp.a`, on the extension's target |
| The linker misses `_res_9_…` | `-lresolv`, on the extension's target |

## 3. Android

**You need** Android Studio with its NDK, and a 64-bit device or emulator.

| File | What it is |
|------|------------|
| [`TunnelActivity.java`](android/TunnelActivity.java) | The screen, which asks the user to allow the VPN |
| [`TunnelService.java`](android/TunnelService.java) | The `VpnService`, which loads and calls the engine |
| [`AndroidManifest.xml`](android/AndroidManifest.xml) | The service and the permissions |

### Steps

1. **Make the app** in Android Studio, from the template No Activity, with the package
   `org.example.tunnel` and a minimum SDK of 24.
2. **Copy the files** in:
   - both Java files to `app/src/main/java/org/example/tunnel/`;
   - the permissions, the activity and the service of `AndroidManifest.xml` into the
     app's own. Its package and SDK versions are in Gradle already.
3. **Build the engine** into the app, in the folder of the engine:

   ```sh
   rustup target add aarch64-linux-android x86_64-linux-android
   cargo install cargo-ndk
   jni=../tunnel/app/src/main/jniLibs  # in your app's folder
   cargo ndk --platform 24 -t arm64-v8a -t x86_64 -o "$jni" build --release
   ```

4. **Run it**, turn it on, and allow the VPN. Then:

   ```sh
   adb shell ping -c 3 10.9.0.2
   ```

**A package of your own?** Before you build, rename the three functions of `engine.rs`
that start with `Java_` after it: `com.acme.vpn` makes
`Java_com_acme_vpn_TunnelService_start`.

### If it does not work

| What you see | Look at |
|--------------|---------|
| `UnsatisfiedLinkError` | `libapp.so` for the device's processor, and the names that start with `Java_` |
| `the tunnel did not start: PermissionDenied: …` in the log | The user has not allowed the VPN: `VpnService.prepare` comes first |
| Nothing at all | `adb logcat -s tunnel`, where the engine writes its errors |

## 4. From here to a VPN

1. **Carry the packets.** In `carry`, encrypt each packet and send it to your
   server, in place of `answer`. A second thread writes what comes back.
2. **Keep that connection outside the tunnel.** Look up the server first, then call
   `Tun::protect` on each socket before it connects.
3. **Take all traffic.** Add the routes `0.0.0.0/0` and `::/0`, an address of each
   IP version, and resolvers.
4. **Follow the network.** A phone moves between Wi-Fi and mobile, and the
   connection may need a new socket: `route::Watch` tells when.
5. **End the tunnel when the connection ends for good.** Return from `carry`, whichever
   thread sees it: a tunnel that stays takes all traffic to an engine that carries
   none.
6. **Keep the service running on Android.** This one is a demonstration for an app on
   the screen. For the background, make it a foreground service with a notification,
   and handle the start the system makes for an always-on VPN.
7. **Before you publish,** read the rules of the App Store and Google Play for VPN
   apps.

[A VPN client](../../GUIDE.md#a-vpn-client) in the guide has the code for the first
three.
