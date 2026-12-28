# shipit

Unified CLI to sign, package, and ship **NSH macOS & iOS apps** and **backend services** from one private Git vault, one interface, and one `shipit.toml` manifest.

All signing assets (App Store Connect API key, certificates, provisioning profiles) and service secrets live in your own **private Git Vault** (`~/.vault/shipit/<account>`). Apple signing always uses a disposable temporary keychain and never touches macOS `login.keychain`.

## Install

```bash
cargo install shipit --git https://github.com/meritozh/shipit --locked
```

## 1. Connect your account & Vault (once)

```bash
# Connect a private GitHub vault (for services + optional Apple signing)
shipit account add personal --vault owner/shipit-vault

# Or initialize with Apple App Store Connect credentials immediately
shipit account add personal \
  --vault owner/shipit-vault \
  --issuer <ISSUER_UUID> \
  --key ~/Downloads/AuthKey_XXXXXXXXXX.p8

# Add Apple credentials later to an existing vault
shipit auth login apple --issuer <ISSUER_UUID> --key ~/Downloads/AuthKey_XXXXXXXXXX.p8
```

Vault & secrets management:

```bash
shipit vault status | sync | backup
shipit secret list | get <key> | set <key> | import <key> --file <path> | export <key> --file <path> | delete <key>
shipit auth login|logout|status <gcp|cloudflare|apple>
```

## 2. Ship NSH Apps (macOS & iOS)

```bash
shipit dev                                                    # run with hot reload
shipit ship --platform ios --channel development --install    # build, sign & install on connected iOS device
shipit ship --platform macos --channel developer-id           # build, sign & package locally (add --install for /Applications)
shipit ship --platform macos,ios --channel app-store --upload # build, sign & upload to TestFlight / App Store
shipit setup --platform macos --channel developer-id          # configure GitHub Actions workflow & vault deploy key
shipit release patch                                          # bump version, commit, tag & push to trigger CI
```

## 3. Ship Backend Services

```bash
shipit setup                 # install locked tools (shipit.lock), sync vault, check auth, terraform init
shipit doctor                # verify tools, provider auth & terraform validate
shipit changed               # show services whose inputs changed since last ship
shipit ship --dry-run        # preview changed services to deploy
shipit ship [service]        # incrementally deploy changed services (or one explicit service)
shipit plan | status | logs | restart | ssh | destroy [service]
shipit <service> <cmd> [...] # run a custom service command
shipit tools list|install|update|clean
shipit exec <cmd...>         # run a command with workspace locked tools & provider env
```

## Unified `shipit.toml`

One manifest describes workspace defaults, providers, NSH app packaging, and inline service definitions:

```toml
[workspace]
account = "personal"
shared = ["shipit.toml", "shipit.lock"]

[providers.gcp]
project = "my-project"
zone = "us-central1-a"

[providers.cloudflare]
token_secret = "providers/cloudflare/api-token"
account_id = "your-account-id"

[app]
dir = "."

[app.hooks]
pre_build_macos = ["cargo build --locked --release --bin worker"]

[app.assets]
macos = [{ src = "target/release/worker", dest = "worker", location = "helpers" }]

[services.web]
dir = "web"
watch = ["common"]
infra = "infra"

[services.web.commands]
deploy = ["echo", "publish web"]
status = ["echo", "ready"]
```
