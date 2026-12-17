# Rust rewrite

This directory begins the Rust migration for ByeByeDPI.

## Migration status

The Rust workspace now contains three migration slices: a platform-independent
configuration crate, pure HTTP/TLS and desynchronization parsing/packet-sender
modules, and an Android UI crate using eframe/egui. The Android UI is only a
visual scaffold; actions, persistence, VPN service and full DPI networking are
not wired together yet.

**This is not yet a replacement DPI engine and is not yet wired into the APK.**
The Android APK continues to use the existing native implementation until
the Rust engine reaches feature parity and passes matching tests.

## Required end state

- DPI proxy and packet/stream desynchronization implemented in Rust.
- Configuration parsing, validation, domain-list expansion, history and test
  orchestration moved to Rust.
- UI rebuilt with egui/eframe in Rust, preserving the existing screens and
  visual layout as closely as possible.
- Android system integration reduced to the smallest possible adapter.
- The current VPN mode, proxy mode, per-app routing, IPv4/IPv6, DNS handling,
  UDP behavior, command-line options, strategy testing, import/export,
  autostart, notifications, and diagnostics retained.
- A signed release APK published only after parity, device testing, and
  upgrade compatibility are verified.

## Android limitation

Android discovers VPN providers through a manifest-declared service that
inherits from android.net.VpnService. A Rust native library cannot itself
declare that Android class inheritance relationship. The VPN entry point
therefore needs a tiny Java/Kotlin adapter (or a separately packaged Android
service component); it should only call into Rust and must not contain DPI
logic.

Reference: Android VpnService API:
https://developer.android.com/reference/android/net/VpnService

## Build host tests

From the repository root:

    cargo fmt --manifest-path rust/Cargo.toml --all -- --check
    cargo test --manifest-path rust/Cargo.toml --workspace
    cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings

The native Rust DPI engine is the next major migration milestone. Do not remove
the current C engine or publish an APK until the Rust implementation has
demonstrated behavioral parity.


## Android UI scaffold

The `byedpi-android` crate contains the initial eframe/egui NativeActivity UI.
It is written in Rust and uses the existing primary colors and home-screen
layout (connection circle, status, local proxy address, strategy card and
bottom action cards). The settings, editor, test and domain-list pages are
currently visual scaffolds; their actions are not connected to persistence or
the Rust proxy yet.

The current Android application still launches its legacy Kotlin Activity.
Do not replace it until the Rust engine, JNI bridge and VpnService adapter are
complete and tested on-device.
