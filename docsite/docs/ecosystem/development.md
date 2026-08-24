# Development

If you are looking to contribute to Cicada, this page is a launching point for setting up your Cicada development environment.

## Dependencies

Running Cicada from [source](https://github.com/moghtech/cicada) requires:

* Backend (Core / Periphery)
    * [Rust](https://www.rust-lang.org/) stable via [rustup installer](https://rustup.rs/)
    * [Postgres](https://www.postgresql.org/) available locally.
    * On Debian/Ubuntu: `apt install build-essential pkg-config libssl-dev` required to build the rust source.
* Web UI
    * [Node](https://nodejs.org/en) >= 18.18 + NPM
        * [Yarn](https://yarnpkg.com/) - (Tip: use `corepack enable` after installing `node` to use `yarn`)
    * [typeshare](https://github.com/1password/typeshare)
    * [Deno](https://deno.com/) >= 2.0.2

### runnables-cli

[mbecker20/runnables-cli](https://github.com/mbecker20/runnables-cli) can be used as a convenience CLI for running common project tasks found in `runfile.toml`. Otherwise, you can create your own project tasks by referencing the `cmd`s found in `runfile.toml`.

## Local setup

### Initial one-time setup

Create the local config directory and keys folder:

```sh
mkdir -p .dev/keys
```

Add `.dev/core.config.toml` with the following contents:

```toml
host = "http://localhost:9120"
jwt_secret = "a_random_secret"
private_key = "file:.dev/keys/core.key"

database.uri = "postgres://localhost:5432/cicada"
database.username = "cicada"
database.password = "cicada"

local_auth = true

cors_allowed_origins = ["http://localhost:5173"]
cors_allow_credentials = true
```

Add `.dev/periphery.config.toml`:

```toml
core_address = "http://localhost:9120"
core_public_key = "file:.dev/keys/core.pub"
private_key = "file:.dev/keys/periphery.key"
device_name = "local"
```

Create `ui/.env.development` with the following:

```
VITE_CICADA_HOST=http://localhost:9120
```

Make sure your Rust toolchain is up to date and install the CLI tools:

```sh
rustup update
cargo install typeshare-cli runnables-cli
```

### Starting the services

Start a Postgres instance in Docker:

```sh
docker run -d --name cicada-postgres \
-p 5432:5432 \
-v cicada-postgres-data:/var/lib/postgresql/data \
-e POSTGRES_USER=cicada \
-e POSTGRES_PASSWORD=cicada \
-e POSTGRES_DB=cicada \
postgres
```

Core runs migrations automatically on startup. In separate terminals, run Core, Periphery, and the UI:

```sh
run dev-core       # CICADA_CONFIG_PATH=.dev/core.config.toml cargo run -p cicada_core
```

```sh
run dev-periphery  # CICADA_CONFIG_PATH=.dev/periphery.config.toml cargo run -p cicada_periphery
```

```sh
cd ui && yarn dev  # Start the UI in dev (watch) mode
```

Once everything is running, open `http://localhost:5173` and create a user account.

### Rebuilding the frontend client

After API changes, regenerate the TypeScript types and rebuild the client:

```bash
run gen-client
```

### Running tests

The database tests need a live Postgres to run against:

```bash
DATABASE_URL=postgres://cicada:cicada@localhost:5432/cicada cargo test -p cicada_core
```

## Docsite Development

Use `run dev-docsite` to start the [Docusaurus](https://docusaurus.io/) Cicada docs site in development mode. Changes made to files in `./docsite` will be automatically reloaded by the server.
