# Development

A launching point for setting up a Cicada development environment.

## Dependencies

Running Cicada from [source](https://github.com/moghtech/cicada) requires the following.

* Backend (Core / Periphery)
    * [Rust](https://www.rust-lang.org/) stable via [rustup installer](https://rustup.rs/)
    * [Postgres](https://www.postgresql.org/) 15 or newer available locally.
    * On Debian and Ubuntu, `apt install build-essential pkg-config libssl-dev` is required to build the rust source.
* Web UI
    * [Node](https://nodejs.org/en) >= 18.18 + NPM
    * [typeshare](https://github.com/1password/typeshare)
    * [Deno](https://deno.com/) >= 2.0.2

### runnables-cli

[mbecker20/runnables-cli](https://github.com/mbecker20/runnables-cli) runs the common project tasks in `runfile.toml`. Otherwise, reference the `cmd`s there directly.

## Local setup

### Initial one-time setup

Create the local config directory and keys folder.

```sh
mkdir -p .dev/keys
```

Add `.dev/core.config.toml` with the following contents.

```toml title=".dev/core.config.toml"
host = "http://localhost:9220"
port = 9220
jwt_secret = "dev-only-secret-of-at-least-32-bytes"  # openssl rand -base64 48
private_key = "file:.dev/keys/core.key"

database.uri = "postgres://localhost:5432/cicada"
database.username = "cicada"
database.password = "cicada"

local_auth = true

cors_allowed_origins = ["http://localhost:3220"]
cors_allow_credentials = true
```

Add `.dev/periphery.config.toml` with these contents.

```toml title=".dev/periphery.config.toml"
core_address = "http://localhost:9220"
private_key = "file:.dev/keys/periphery.key"
device_name = "local"
# set once an onboarding key exists (see "Starting the services")
# onboarding_key = "O_XXXXXXXXXXXXXXXXXXXXXXXXXXXX_O"
```

Why these values:

- Periphery signs its requests for its `core_address`, which is Core's `host` here. Any other address it should reach Core at, such as `http://127.0.0.1:9220`, goes in Core's `extra_hosts` (see [Signed request hosts](../setup/advanced.mdx#signed-request-hosts)).
- A `jwt_secret` under 32 bytes works, but Core logs a warning about it.
- The UI dev server (port `3220`) is another origin than Core, hence the CORS options, but the same site (`localhost`), so the login flows' session cookie reaches Core without `session_allow_cross_site` (see [Login sessions](../setup/advanced.mdx#login-sessions)).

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
Postgres 18+ images keep their data under `/var/lib/postgresql`, not `/var/lib/postgresql/data` like 17 and older, and refuse to start with a volume mounted at the old path. If an earlier run with the old path exited on startup, `docker rm -v cicada-postgres` and run the command again. The volume it left behind is empty and can be reused.
:::

Core runs migrations automatically on startup. In separate terminals, run Core and the UI.

```sh
run dev-core       # CICADA_CONFIG_PATH=.dev/core.config.toml cargo run -p cicada_core
```

```sh
cd ui && npm install && npm run dev  # Start the UI in dev (watch) mode
```

Once both are running, open `http://localhost:3220` and create a user account. The first user becomes a super admin.

Periphery registers itself with an [onboarding key](../setup/connect-devices.mdx#create-an-onboarding-key), and without one it retries authentication forever. Create one on the Onboarding Keys page (it is shown once), set `onboarding_key` to it in `.dev/periphery.config.toml`, then run Periphery in another terminal.

```sh
run dev-periphery  # CICADA_CONFIG_PATH=.dev/periphery.config.toml cargo run -p cicada_periphery
```

Once the device exists, it authenticates with its own key and the onboarding key is no longer needed.

### Rebuilding the frontend client

After API changes, regenerate the TypeScript types and rebuild the client.

```bash
run gen-client
```

### Running tests

There is a suite per part of the project.

| Part | Command | Needs |
|---|---|---|
| Core: unit tests plus the database suite | `DATABASE_URL=postgres://cicada:cicada@localhost:5432/cicada cargo test -p cicada_core` | A live Postgres |
| Periphery: unit tests | `cargo test -p cicada_periphery` | No services (a mount test is `#[ignore]`d, since it needs root) |
| Client: the shared device runtime (blocking client) | `cargo test -p cicada_client --features device` | Nothing |
| Client: the async websocket tests | `cargo test -p cicada_client --features ws` | Nothing: they run against an in-process fake Core |
| Application loader: unit tests and doctests | `cargo test -p cicada_loader --all-targets && cargo test -p cicada_loader --doc` | Nothing |
| Web UI: types, formatting, and the vitest suite | `cd ui && npm run typecheck && npm run format:check && npx vitest --run` | `npm install` in `ui/` |
| Terraform provider | `cd terraform && go vet ./... && go test ./...` | Go |

Core's database tests are one big `#[sqlx::test]` called `full_db_suite`, running ~50 suites in sequence against a scratch database, so **suite order is a contract**: new coverage appends to the end of the suite it belongs to rather than slotting into the middle. Never run **two `full_db_suite`s at once** against the same Postgres, since they compete for the connection pool and flake with `PoolTimedOut`.

The docs build is worth running before touching [docsite/](#docsite-development), since `cd docsite && npm run build` fails on broken links, which nothing else catches.

## Docsite Development

From `docsite/` (it has its own `runfile.toml`), `run dev-docsite` starts the [Docusaurus](https://docusaurus.io/) site in development mode, reloading on changes.
