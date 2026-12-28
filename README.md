<p align="center">
  <img src="assets/logo.png" alt="apple-ship" width="720" />
</p>

<p align="center">
  Minimal CLI to sign, deploy, and ship macOS &amp; iOS apps (GPUI, NSH, native Xcode) — locally or via GitHub Actions.
</p>

All signing assets (API key, certificates, provisioning profiles) live in your own **private Git Vault** and are loaded into a disposable temporary keychain, never touching macOS `login.keychain`.

## Install

```bash
cargo install apple-ship --git https://github.com/meritozh/apple-ship --locked
```

## Usage

### 1. Connect your Apple account & Vault (once)

```bash
# First time: initialize an empty private Git repo as your vault
apple-ship account add personal \
  --vault git@github.com:you/apple-ship-vault.git \
  --issuer <ISSUER_UUID> \
  --key ~/Downloads/AuthKey_XXXXXXXXXX.p8

# On another Mac: restore automatically from the vault
apple-ship account add personal --vault git@github.com:you/apple-ship-vault.git
```

> Have an existing `.p12` certificate (e.g. Developer ID)? Import it once with `apple-ship cert import <path/to/cert.p12>`.

### 2. Develop, deploy & ship locally

Run inside your app repo (certs, devices, and profiles are synced automatically):

```bash
apple-ship dev                                                    # run with hot reload
apple-ship deploy                                                 # build, sign & run on connected iOS device (--platform macos,ios for both)
apple-ship ship --platform macos --channel developer-id           # build, sign & package locally (add --install to install to /Applications)
apple-ship ship --platform macos,ios --channel app-store --upload # build, sign & upload both platforms to TestFlight / App Store
```

### 3. Ship via GitHub Actions

```bash
apple-ship setup --platform macos --channel developer-id    # configure vault deploy key, secrets & CI workflow
apple-ship release patch                                    # bump version, tag & push to trigger CI
```

Run `apple-ship --help` for full commands (`account`, `cert`, `device`, `profile`, `refresh`, `completions`, etc.) and options.

## Embed a macOS helper

In `apple-ship.toml`, select `location = "helpers"` for a macOS asset to place it
under `Contents/Helpers`. The default remains `Contents/Resources`. Destinations
are relative to the selected directory and cannot contain `..`. Embedded Mach-O
executables are signed before the enclosing app.

```toml
[hooks]
pre_build_macos = ["cargo build --locked --release --bin worker"]

[assets]
macos = [{ src = "target/release/worker", dest = "worker", location = "helpers" }]
```
