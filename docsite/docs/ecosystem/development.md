# Development

A launching point for setting up a Cicada development environment.

## Dependencies

Running Cicada from [source](https://github.com/moghtech/cicada) requires the following.

- Backend (Cicada Core / Periphery)
  - [Rust](https://www.rust-lang.org/) stable via [rustup installer](https://rustup.rs/)
  - [Postgres](https://www.postgresql.org/) 15 or newer available locally.
  - On Debian and Ubuntu, `apt install build-essential pkg-config libssl-dev` is required to build the rust source.
- Web UI
  - [Node](https://nodejs.org/en) >= 18.18 + NPM
  - [typeshare](https://github.com/1password/typeshare)
  - [Deno](https://deno.com/) >= 2.0.2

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
key_directory = ".dev/keys"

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

- Periphery signs its requests for its `core_address`, which is Cicada's `host` here. Any other address it should reach Cicada at, such as `http://127.0.0.1:9220`, goes in Cicada's `extra_hosts`. See [Signed request hosts](../setup/advanced.mdx#signed-request-hosts).
- A `jwt_secret` under 32 bytes is refused. Cicada does not start with it.
- `key_directory` puts the [first encryption key](../encryption.md#the-first-key)'s file, and every other Disk key file, beside the dev keys. Its default, `/config/keys`, is the container's directory. Outside a container Cicada usually cannot write there, and starts without an encryption key until you create one.
- The UI dev server (port `3220`) is another origin than Cicada, hence the CORS options. It is the same site (`localhost`), so the login flows' session cookie reaches Cicada without `session_allow_cross_site`. See [Cross-site UI](../setup/authentication.mdx#cross-site-ui).

Create `ui/.env.development` with the following contents.

```ini title="ui/.env.development"
VITE_CICADA_HOST=http://localhost:9220
```

Only the UI dev server (`npm run dev`) reads this file. A `npm run build` from the same checkout still calls the Cicada that serves the UI. So do the Docker images, whose build context leaves `.env*` files out.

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
cd ui && npm install && npm run dev  # Start the UI in dev (watch) mode
```

Once both are running, open `http://localhost:3220` and create a user account. The first user becomes an admin.

Periphery registers itself with an [onboarding key](../setup/connect-devices.mdx#onboard-with-an-onboarding-key). Without one it retries authentication forever. Create one on the Onboarding Keys page (it is shown once), set `onboarding_key` to it in `.dev/periphery.config.toml`, then run Periphery in another terminal.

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

## Releasing

Cicada Core reads its own configuration through [`mogh_config`](https://crates.io/crates/mogh_config) with its `cicada` feature (the `cicada://` config paths). That feature depends on the **published** `cicada_loader`, which depends on the published `cicada_client`. The workspace's `[patch.crates-io]` points both at their local copies (`lib/loader`, `client/rs`). Cargo applies a patch only while the local version still satisfies `mogh_config`'s requirement. A new version of the client and the loader is released in this order:

| Step | Release                                                                                    | Because                                                         |
| ---- | ------------------------------------------------------------------------------------------ | --------------------------------------------------------------- |
| 1    | `cicada_client` (`client/rs`)                                                              | `cicada_loader` depends on it                                   |
| 2    | `cicada_loader` (`lib/loader`)                                                             | `mogh_config`'s `cicada` feature depends on it                  |
| 3    | `mogh_config`, requiring the new `cicada_loader`                                           | A loader minor (`0.x`) version is a `mogh_config` major release |
| 4    | The workspace: the `cicada_client` and `mogh_config` requirements in the root `Cargo.toml` | `mogh_config`'s loader is the local one again                   |

- After step 4, `cargo tree -i cicada_loader` shows the one local copy (`lib/loader`) under `mogh_config`. `Cargo.lock` lists `cicada_client` and `cicada_loader` once each, with no `source =` line.
- `client/rs`, `lib/loader`, and the TypeScript client (`client/ts`, released to npm) carry one version. `cargo test -p cicada_client --test versions` fails while they differ.
- The client's features are additive, and each user enables its own. The loader, and with it `mogh_config`'s `cicada` feature, enables only `device`, which brings the blocking client and not the async one. Before releasing the client, test the feature sets its users build: `cargo test -p cicada_client` (the async client), with `--no-default-features --features sync`, with `--features device`, and with `--all-features`.

<details>
<summary>The workspace before step 4, and Periphery's unified feature</summary>

- Until step 4, a workspace whose `client/rs` and `lib/loader` already carry the new version builds `mogh_config` with the previous **published** loader and client, next to the local client. The `cicada://` config source inside Cicada then runs the old client code. The only sign is cargo's warning that the patch "was not used in the crate graph".
- Periphery's manifest leaves the feature out, since its configuration never comes from Cicada. A workspace build still unifies Cicada Core's feature into the one `mogh_config` both binaries link, so Periphery refuses a `cicada:` source itself. The release images build each binary on its own, so Periphery's carries no loader.

</details>

### The UI's release date

The supporter badge compares a supporter key's coverage with the date of the release the UI belongs to, never with the clock. That date is the `releaseDate` of `ui/package.json`, a `YYYY-MM-DD` date. A production build of the UI (`npm run build`, as the images' UI stage runs it) fails without one. The dev server and the tests fall back to today. The release commit that bumps the version sets `releaseDate` to the day of the release, in that same commit. The version is the workspace `version` of the root `Cargo.toml`, while `ui/package.json`'s own `version` stays `0.0.0`. A later rebuild of the release (a refreshed base image, a self built image) then keeps the date its supporters' keys were checked against, rather than taking the day it was rebuilt.

## Docsite Development

From `docsite/` (it has its own `runfile.toml`), `run dev-docsite` starts the [Docusaurus](https://docusaurus.io/) site in development mode, reloading on changes.
