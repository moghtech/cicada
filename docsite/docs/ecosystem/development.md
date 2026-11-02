# Development

A launching point for setting up a Cicada development environment.

## Dependencies

Running Cicada from [source](https://github.com/moghtech/cicada) requires the following.

- Backend (Cicada Core / Periphery)
  - [Rust](https://www.rust-lang.org/) stable via [rustup installer](https://rustup.rs/)
  - [Postgres](https://www.postgresql.org/) 15 or newer available locally (preferably 18).
  - On Debian and Ubuntu, `apt install build-essential pkg-config libssl-dev` is required to build the rust source.
  - [typeshare](https://github.com/1password/typeshare) for type generation
- Web UI
  - [Node](https://nodejs.org/en) >= 18.18 + NPM

### runnables-cli

[mbecker20/runnables-cli](https://github.com/mbecker20/runnables-cli) runs the commands in `runfile.toml`. The specific commands can be referenced there directly.

## Local setup

### Initial one-time setup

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
init_admin_password = "cicada"

cors_allowed_origins = ["http://localhost:3220"]
cors_allow_credentials = true
```

Add `.dev/periphery.config.toml` with these contents.

```toml title=".dev/periphery.config.toml"
address = "http://localhost:9220"
private_key = "file:.dev/keys/periphery.key"
device_name = "local"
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

### Starting the services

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

Cicada runs migrations automatically on startup. In separate terminals, run Cicada Core and the UI.

```sh
run dev-core       # CICADA_CONFIG_PATH=.dev/core.config.toml cargo run -p cicada_core
```

```sh
run gen-client # Install deps, build TS client. Only needed once.
run dev-ui     # Start the UI in dev (watch) mode
```

Once both are running, open `http://localhost:3220` and login with the [`init_admin`](../setup/index.mdx#init-admin) credentials from the config file.

Periphery registers itself with an [onboarding key](../setup/connect-devices.mdx#onboard-with-an-onboarding-key). Create one on the Onboarding Keys page, copy the value, and use it with `onboarding_key` in `.dev/periphery.config.toml`. Then run Periphery in another terminal.

```sh
run dev-periphery  # CICADA_CONFIG_PATH=.dev/periphery.config.toml cargo run -p cicada_periphery
```

### Rebuilding the typescript client

After any API changes, regenerate the typescript types / client.

```bash
run gen-client
```

### Running tests

There is a suite per part of the project.

| Part                                                                                                                                 | Command                                                                                                                                     | Needs                                                                                                                                       |
| ------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| Cicada Core: unit tests plus the database suite                                                                                      | `DATABASE_URL=postgres://cicada:cicada@localhost:5432/cicada cargo test -p cicada_core`                                                     | A live Postgres                                                                                                                             |
| Cicada Core: some database suites only, comma separated                                                                              | `CICADA_DB_SUITE=logs_suite DATABASE_URL=postgres://cicada:cicada@localhost:5432/cicada cargo test -p cicada_core full_db_suite`            | A live Postgres                                                                                                                             |
| Periphery: unit tests                                                                                                                | `cargo test -p cicada_periphery`                                                                                                            | No services. A mount test is `#[ignore]`d, since it needs root                                                                              |
| Client: both clients, the websocket and the device runtime                                                                           | `cargo test -p cicada_client --all-features`                                                                                                | Nothing. They run against in-process fakes of Cicada                                                                                        |
| Client: each client alone                                                                                                            | `cargo test -p cicada_client` (async) and `cargo test -p cicada_client --no-default-features --features sync` (blocking)                    | Nothing                                                                                                                                     |
| Application loader: unit tests and doctests                                                                                          | `cargo test -p cicada_loader --all-targets && cargo test -p cicada_loader --doc`                                                            | Nothing                                                                                                                                     |
| Web UI: types, formatting, and the vitest suite                                                                                      | `cd ui && npm run typecheck && npm run format:check && npx vitest --run`                                                                    | `npm install` in `ui/`                                                                                                                      |
| Terraform provider                                                                                                                   | `cd terraform && go vet ./... && go test ./...`                                                                                             | Go                                                                                                                                          |
| End to end: Cicada Core, Periphery, the Vault API, the Terraform provider, and the Kubernetes integrations against live dependencies | `CICADA_E2E=1 cargo test -p cicada_e2e -- --ignored --test-threads=1` (`run e2e`; one module with `--test kubernetes`, see `e2e/README.md`) | A live Postgres and docker. kubectl and helm for the Kubernetes module, Go for the Terraform module, and internet for the images and charts |

Cicada Core's database tests are one big `#[sqlx::test]` called `full_db_suite`. It runs its ~115 suites in sequence against a scratch database, so **suite order is a contract**. New coverage appends to the end of the suite it belongs to rather than slotting into the middle. Never run **two `full_db_suite`s at once** against the same Postgres. They compete for the connection pool and flake with `PoolTimedOut`.

- A failing suite does not stop the run. The suites after it still run, and the test fails at the end listing every failed suite with its panic message.
- `CICADA_DB_SUITE` runs only the named suites, plus the two whose results other suites take (`encryption_keys_suite`, `nodes_suite`). A suite relying on rows an earlier one leaves needs that one named too, eg. `CICADA_DB_SUITE=users_suite,groups_suite`.

The docs build is worth running before touching [docsite/](#docsite-development). `cd docsite && npm run build` fails on broken links, which nothing else catches.

## Docsite Development

From `docsite/` (it has its own `runfile.toml`), `run dev-docsite` starts the [Docusaurus](https://docusaurus.io/) site in development mode, reloading on changes.
