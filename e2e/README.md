# End to end suite

Cicada against live dependencies: a throwaway Core on a fresh database, Periphery processes, and containers (k3s, OpenBao, OpenTofu). One test binary per module under `tests/`, sharing the harness in `src/`:

| Module | Covers | Needs |
|---|---|---|
| `kubernetes` (`native`) | Kubernetes Secret and ConfigMap mounts with `rollout=` hooks from a Periphery on the host; onboarding with a service account token and ephemeral devices; Periphery as a pod from a locally built image | docker, kubectl, internet for the k3s and base images |
| `kubernetes` (`vault`) | External Secrets Operator and the Secrets Store CSI driver reading the Vault API with the Kubernetes auth login | docker, kubectl, helm, internet for the charts and their images |
| `vault_api` | The Vault API dialect with OpenBao as a mapping's upstream and the `bao` CLI as a client: mappings, derived versions, `cas`, LIST, the hop guard; versions, soft delete, undelete and destroy; AppRole logins, tokens and the failure rate limit; a Vault provider holding an External key | docker |
| `terraform` | The provider built from the tree, through OpenTofu in docker: apply, clean re-plan, drift, a configuration change, a split key's part and the split key itself rotated by version, destroy; signing key authentication; a device created with its own key pair whose Periphery rotates it (the plan stays clean, another change keeps the rotated key), a device prepared without keys which its recovery key (a resource too) gives its first, an onboarded device imported and managed without keys, and a changed configured key replacing a device's keys | docker, go, openssl |
| `periphery` | Env file, secret directory and tmpfs mounts, `exec=` and `http=` hooks, key rotation, the clearing shutdown, on a plain host; a device granted one folder by a path entry (the whole filesystem mounted and the folder directly: the folder's files land, the ones beside it do not); a Core restart, a disabled device, a revoked grant, an upstream change caught by the reconcile interval, the http transport, auto shutdown, a Periphery without mounts exiting, and a `run_without_mounts` reviewer staying up and connected | docker (OpenBao) for the resilience test |
| `loader` | The application loader through its `watch` example: loading a file and an environment stack, change notifications, exit on change | nothing beyond Postgres |
| `split_keys` | Split encryption keys across Core restarts: a key over a Memory part and an OpenBao part leaves no key on the database, reads nothing until the Memory part is initialized, and fails while the OpenBao part does; a key over self-loading parts loads by itself; unloading a part unloads the key; a re-split and a bulk move off a part keep the data under the new parts | docker (OpenBao) |

Every test is `#[ignore]` and returns unless `CICADA_E2E` is set, so `cargo test --workspace` never touches a container or a database. Postgres is the one the database tests use (`DATABASE_URL`, the dev compose's by default); each module creates and drops a database of its own. The binaries under test are built by the suite (`cargo build -p cicada_core -p cicada_periphery`, and `go build` of the provider).

```sh
# everything (--no-fail-fast: a failed module never hides the
# ones after it), one module, or one test of it
CICADA_E2E=1 cargo test -p cicada_e2e --no-fail-fast -- --ignored --test-threads=1
CICADA_E2E=1 cargo test -p cicada_e2e --test kubernetes -- --ignored --test-threads=1
CICADA_E2E=1 cargo test -p cicada_e2e --test kubernetes -- --ignored --test-threads=1 --nocapture native::token
```

Conventions:

- A module brings its dependencies up and tears them down whatever the test did (the harness types do it on drop); scratch files stay under `target/e2e/<module>` for a look afterwards (`core.log`, each Periphery's `periphery.log`, the kubeconfig), and are cleared when the module's next run starts.
- Checks are reported as they are made (`PASS` / `FAIL` lines, with `--nocapture`) and failed together at the end, so one failed check never hides the rest.
- A long wait, like the ten minute window of an ephemeral device, starts its clock at the beginning of the module and is asserted at the end: a module's wall time is its longest wait, not the sum.
- Names (databases, containers, devices, ports) carry the module's name, so a module's leftovers never collide with another's. Each Kubernetes test brings up its own k3s, so the images its consumers need are pulled again per test.
- One run per module per host: those names are the module's on the whole host (the database on the shared Postgres, the containers, the ports), so a Core takes a host-wide lock of its module (`/tmp/cicada-e2e-<module>.lock`, and `/tmp/cicada-e2e-k3s.lock` for a cluster) and a second run, from another checkout say, fails at its start naming the holder. A Core whose port another process answers fails its start too.
- A Core that containers must reach (pods, the OpenBao container running the CLI) binds the docker bridge gateway address, its `host`, which the containers and the host itself reach; the others bind the loopback. None binds every interface (the admin password is in the repository), and none takes sign ups (`disable_user_registration`).
- The k3s API is published on a port docker picks, and its root mount is made shared so CSI drivers can run in it. The Periphery pod image is `debian:trixie-slim` with the host-built debug binary copied in, so a host whose glibc is newer than trixie's needs the binary built against an older glibc (or a musl target) for the in-cluster test.
- A harness killed outright (not a panic, which tears down) still takes its Core and Periphery processes with it: they get SIGTERM when the test's thread is gone.
- The `periphery` module's tmpfs mounts sit on `/dev/shm`, an existing tmpfs, so Periphery adopts them rather than mounting one (mounting takes root): the mount itself, its symlink and namespace refusals, and the directories of another uid are covered by Periphery's ignored unit tests, `run test-periphery-privileged` (a user namespace and a throwaway root container).
