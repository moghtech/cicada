# Development

This page is a launching point for setting up a Cicada development environment.

## Dependencies

Running Cicada from [source](https://github.com/moghtech/cicada) requires the following.

- Backend (Cicada Core / Periphery)
  - [Rust](https://www.rust-lang.org/) stable via [rustup installer](https://rustup.rs/)
  - [Postgres](https://www.postgresql.org/) 15 or newer available locally (preferably 18).
  - On Debian and Ubuntu, `apt install build-essential pkg-config libssl-dev` is required to build the rust source.
  - [typeshare](https://github.com/1password/typeshare) for type generation
- Web UI
  - [Node](https://nodejs.org/en) 20.19 or newer (on Node 22: 22.12 or newer) + NPM

### runnables-cli

[mbecker20/runnables-cli](https://github.com/mbecker20/runnables-cli) runs the commands in `runfile.toml`. The specific commands can be referenced there directly.

## Initial setup

Clone the repository and create the local config directory and keys folder.

```sh
git clone https://github.com/moghtech/cicada
cd cicada
mkdir -p .dev/keys
```

Add `.dev/core.config.toml` with the following contents.

```toml title=".dev/core.config.toml"
host = "http://localhost:9220"
port = 9220
jwt_secret = "dev-only-secret-of-at-least-32-bytes"  # openssl rand -base64 48
key_directory = ".dev/keys"

database.uri = "postgres://localhost:5432/cicada"
database.username = "cicada"
database.password = "cicada"

local_auth = true
init_admin_username = "cicada"
init_admin_password = "cicada-dev"

cors_allowed_origins = ["http://localhost:3220"]
cors_allow_credentials = true
```

Add `.dev/periphery.config.toml` with these contents.

```toml title=".dev/periphery.config.toml"
address = "http://localhost:9220"
private_key = "file:.dev/keys/periphery.key"
device_name = "local"
# Periphery stops after onboarding if it has no mount.
# Add a mount, or keep this line.
run_without_mounts = true
# set once an onboarding key exists (see "Starting the services")
# onboarding_key = "O_XXXXXXXXXXXXXXXXXXXXXXXXXXXX_O"
```

Create `ui/.env.development` with the following contents.

```ini title="ui/.env.development"
VITE_CICADA_HOST=http://localhost:9220
```

Make sure your Rust toolchain is up to date and install the CLI tools.

```sh
rustup update
cargo install typeshare-cli runnables-cli
```

## Starting the services

Start a Postgres instance in Docker.

```sh
docker run -d --name cicada-postgres \
  -p 5432:5432 \
  -v cicada-postgres-data:/var/lib/postgresql \
  -e POSTGRES_USER=cicada \
  -e POSTGRES_PASSWORD=cicada \
  -e POSTGRES_DB=cicada \
  postgres:18
```

:::info
Postgres 18+ images keep their data under `/var/lib/postgresql`, not `/var/lib/postgresql/data` like 17 and older. They refuse to start with a volume mounted at the old path. If an earlier run with the old path exited on startup, `docker rm -v cicada-postgres` and run the command again. The volume it left behind is empty and can be reused.
:::

### Cicada Core

Cicada runs migrations automatically on startup.

```sh
run dev-core       # CICADA_CONFIG_PATH=.dev/core.config.toml cargo run -p cicada_core
```

### Cicada UI

The UI depends on the typescript client. It must be generated once before the UI will run.

```sh
run gen-client # Install deps, build TS client. Only needed once.
run dev-ui     # Start the UI in dev (watch) mode
```

After any API changes, regenerate the typescript types / client.

```bash
run gen-client
```

### Access the UI

Once both are running, open `http://localhost:3220` and login with the `init_admin` credentials from the dev config file (Username: `cicada`, Password: `cicada-dev`).

### Periphery

Periphery registers itself with an [onboarding key](./setup/connect-devices.mdx#onboard-with-an-onboarding-key). Create one on the Onboarding Keys page, copy the value, and use it with `onboarding_key` in `.dev/periphery.config.toml`. Then run Periphery in another terminal.

```sh
run dev-periphery  # CICADA_CONFIG_PATH=.dev/periphery.config.toml cargo run -p cicada_periphery
```

### Docsite

Just one command to install any dependencies and start the [Docusaurus](https://docusaurus.io/) documentation site in development mode.

```sh
run dev-docsite
```

## Running tests

There is a suite per part of the project.

### Cicada Core

This includes unit tests plus the database test suite. The database suite needs a live Postgres.

```sh
DATABASE_URL=postgres://cicada:cicada@localhost:5432/cicada cargo test -p cicada_core
```

The database tests are one big `#[sqlx::test]` called `full_db_suite`. It runs its ~115 suites in sequence against a scratch database, so **ordering should be preserved**, with new suites always added onto the end of their section. Never run **two `full_db_suite`s at once** against the same Postgres. They compete for the connection pool and often fail erroneously with `PoolTimedOut`.

`CICADA_DB_SUITE` can be used to trim down which database suites are run in the test.

```sh
CICADA_DB_SUITE=logs_suite DATABASE_URL=postgres://cicada:cicada@localhost:5432/cicada cargo test -p cicada_core full_db_suite
```

### Periphery

Unit tests. Some tests need privileges, because they mount a tmpfs or make files of a different user. `cargo test` skips these tests. `run test-periphery-privileged` runs them in a user namespace (`unshare`), and as root in a throwaway container (docker).

```sh
cargo test -p cicada_periphery
run test-periphery-privileged
```

### Rust Client

Covers both sync and async rust clients, plus the websocket connection and the device runtime. They don't require any external services and run against in-process fakes of Cicada Core. Real end to end tests are covered in [End to end](#end-to-end)

```sh
cargo test -p cicada_client --all-features
```

### Application loader

Unit tests and doctests.

```sh
cargo test -p cicada_loader --all-targets && cargo test -p cicada_loader --doc
```

### Web UI

Types, formatting, and the vitest suite. UI dependencies must be installed prior to running.

```sh
run test-ui
```

### Terraform provider

The Terraform suite. Requires Go to be installed.

```sh
run test-terraform-provider-local
```

### End to end

Tests Cicada Core, Periphery, the Vault API, the Terraform provider, and the Kubernetes / Docker Swarm integrations all against live dependencies. The run needs a live Postgres, docker, and an internet connection for the images and charts. The Kubernetes module also requires kubectl and helm, and the Terraform module requires Go and openssl. See [`e2e/README.md`](https://github.com/moghtech/cicada/blob/main/e2e/README.md) for more information.

```sh
run test-e2e
```
