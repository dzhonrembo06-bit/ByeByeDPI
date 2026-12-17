# Rust rewrite

This directory begins the Rust migration for ByeByeDPI.

## Migration status

The first migration slice moves the existing UI-settings-to-ByeDPI-arguments
logic out of Kotlin and into the platform-independent byedpi-core crate.
It includes compatibility tests for default settings, host filters, desync
mode flags, TLS record split, and command-string tokenization.

**This is not yet a replacement DPI engine and is not yet wired into the APK.**
The Android APK continues to use the existing native implementation until
the Rust engine reaches feature parity and passes matching tests.

## Required end state

- DPI proxy and packet/stream desynchronization implemented in Rust.
- Configuration parsing, validation, domain-list expansion, history and test
  orchestration moved to Rust.
- UI rebuilt with a Rust UI layer while preserving current screens and
  interaction model as closely as possible.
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
