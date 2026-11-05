# End to end suite

Cicada against live dependencies: a throwaway Core on a fresh database, Periphery processes, and containers (k3s, OpenBao, OpenTofu). One test binary per module under `tests/`, sharing the harness in `src/`:

| Module | Covers | Needs |
|---|---|---|
| `kubernetes` (`native`) | Kubernetes Secret and ConfigMap mounts with `rollout=` hooks from a Periphery on the host; onboarding with a service account token and ephemeral devices; Periphery as a pod from a locally built image | docker, kubectl, internet for the k3s and base images |
| `kubernetes` (`vault`) | External Secrets Operator and the Secrets Store CSI driver reading the Vault API with the Kubernetes auth login | docker, kubectl, helm, internet for the charts and their images |
| `vault_api` | The Vault API dialect with OpenBao as a mapping's upstream and the `bao` CLI as a client: mappings, derived versions, `cas`, LIST, the hop guard; versions, soft delete, undelete and destroy; AppRole logins, tokens and the failure rate limit; a Vault provider holding an External key | docker |
| `terraform` | The provider built from the tree, through OpenTofu in docker: apply, clean re-plan, drift, a configuration change, a split key's part and the split key itself rotated by version, destroy; signing key authentication | docker, go |
| `periphery` | Env file, secret directory and tmpfs mounts, `exec=` and `http=` hooks, key rotation, the clearing shutdown, on a plain host; a Core restart, a disabled device, a revoked grant, an upstream change caught by the reconcile interval, the http transport, auto shutdown | docker (OpenBao) for the resilience test |
| `loader` | The application loader through its `watch` example: loading a file and an environment stack, change notifications, exit on change | nothing beyond Postgres |
| `split_keys` | Split encryption keys across Core restarts: a key over a Memory part and an OpenBao part leaves no key on the database, reads nothing until the Memory part is initialized, and fails while the OpenBao part does; a key over self-loading parts loads by itself; unloading a part unloads the key; a re-split and a bulk move off a part keep the data under the new parts | docker (OpenBao) |

Every test is `#[ignore]` and returns unless `CICADA_E2E` is set, so `cargo test --workspace` never touches a container or a database. Postgres is the one the database tests use (`DATABASE_URL`, the dev compose's by default); each module creates and drops a database of its own. The binaries under test are built by the suite (`cargo build -p cicada_core -p cicada_periphery`, and `go build` of the provider).

```sh
# everything, one module, or one test of it
CICADA_E2E=1 cargo test -p cicada_e2e -- --ignored --test-threads=1
CICADA_E2E=1 cargo test -p cicada_e2e --test kubernetes -- --ignored --test-threads=1
CICADA_E2E=1 cargo test -p cicada_e2e --test kubernetes -- --ignored --test-threads=1 --nocapture native::token
```

Conventions:

- A module brings its dependencies up and tears them down whatever the test did (the harness types do it on drop); scratch files stay under `target/e2e/<module>` for a look afterwards (`core.log`, each Periphery's `periphery.log`, the kubeconfig), and are cleared when the module's next run starts.
- Checks are reported as they are made (`PASS` / `FAIL` lines, with `--nocapture`) and failed together at the end, so one failed check never hides the rest.
- A long wait, like the ten minute window of an ephemeral device, starts its clock at the beginning of the module and is asserted at the end: a module's wall time is its longest wait, not the sum.
- Names (databases, containers, devices, ports) carry the module's name, so a module's leftovers never collide with another's. Each Kubernetes test brings up its own k3s, so the images its consumers need are pulled again per test.
- A Core that containers must reach (pods, the OpenBao container running the CLI) binds every interface and takes the docker bridge gateway as an extra host; the others bind the loopback.
- The k3s API is published on a port docker picks, and its root mount is made shared so CSI drivers can run in it. The Periphery pod image is `debian:trixie-slim` with the host-built debug binary copied in, so a host whose glibc is newer than trixie's needs the binary built against an older glibc (or a musl target) for the in-cluster test.
- A harness killed outright (not a panic, which tears down) still takes its Core and Periphery processes with it: they get SIGTERM when the test's thread is gone.
