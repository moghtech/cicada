# End to end suite

Cicada against live dependencies: a throwaway Core on a fresh database, Periphery processes, and containers (k3s, OpenBao, OpenTofu). One test binary per module under `tests/`, sharing the harness in `src/`:

| Module | Covers | Needs |
|---|---|---|
| `kubernetes` (`native`, `vault`) | Secret and ConfigMap mounts, rollout hooks, token onboarding, ephemeral devices, Periphery as a pod; External Secrets Operator and the CSI driver against the Vault API | docker, kubectl, internet for the images and charts |
| `vault_api` | The Vault API dialect with the OpenBao CLI | docker |
| `terraform` | The provider through OpenTofu in docker | docker, go |
| `periphery` | Mounts, hooks, rotation and the loader on a plain host | nothing beyond Postgres |

Every test is `#[ignore]` and returns unless `CICADA_E2E` is set, so `cargo test --workspace` never touches a container or a database. Postgres is the one the database tests use (`DATABASE_URL`); each module creates and drops a database of its own.

```sh
# one module, or one test of it
CICADA_E2E=1 cargo test -p cicada_e2e --test kubernetes -- --ignored --test-threads=1
CICADA_E2E=1 cargo test -p cicada_e2e --test kubernetes -- --ignored --test-threads=1 native::token
```

Conventions:

- A module brings its dependencies up and tears them down whatever the test did (the harness types do it on drop); scratch files stay under `target/e2e/<module>` for a look afterwards.
- Checks are reported as they are made (`PASS` / `FAIL` lines) and failed together at the end, so one failed check never hides the rest.
- A long wait, like the ten minute window of an ephemeral device, starts its clock at the beginning of the module and is asserted at the end: a module's wall time is its longest wait, not the sum.
- Names (databases, containers, devices, ports) carry the module's name, so a module's leftovers never collide with another's.

Status: the harness and the modules are stubs (`todo!`) with the checks they will make in their doc comments, ported from the scratchpad recipes the memory notes describe.
