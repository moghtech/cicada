# Cicada Terraform / OpenTofu provider

A [Terraform](https://www.terraform.io) and [OpenTofu](https://opentofu.org) provider for
[Cicada](https://docs.mogh.tech/cicada). Use it to manage filesystems, files, secrets, providers, policies, roles,
devices, keys, users, login providers, trusted issuers, and the supporter badge as code.

The provider is `moghtech/cicada` on the [Terraform Registry](https://registry.terraform.io/providers/moghtech/cicada)
and the [OpenTofu Registry](https://search.opentofu.org/provider/moghtech/cicada). Its source is the `terraform/`
folder of [moghtech/cicada](https://github.com/moghtech/cicada). Each release copies that folder to
[moghtech/terraform-provider-cicada](https://github.com/moghtech/terraform-provider-cicada), a read-only mirror. Open
issues and pull requests in moghtech/cicada.

```hcl
terraform {
  required_providers {
    cicada = { source = "moghtech/cicada" }
  }
}

provider "cicada" {
  address     = "https://cicada.example.com"
  signing_key = var.cicada_signing_key # or CICADA_SIGNING_KEY
}

resource "cicada_environment" "app" {
  name = "app"
}

resource "cicada_secret" "db_password" {
  name        = "DB_PASSWORD"
  environment = cicada_environment.app.id
  data        = var.db_password
}
```

## Documentation

- [Terraform Provider](https://docs.mogh.tech/cicada/docs/integrations/terraform) on the Cicada docs: the provider
  configuration, the authentication, and examples for each resource.
- The registry pages: one page for each resource and each data source. They come from the `docs/` folder.
- [examples/](examples/): one configuration that uses each resource and most data sources.

## Development

You must have Go 1.27 or a subsequent version (refer to `go.mod`), and Terraform or OpenTofu. In this folder, build the
provider:

```sh
go build -o ~/go/bin/terraform-provider-cicada .
```

To use the local build, add a `dev_overrides` block to the configuration of the CLI. Then `init` is not necessary:

```hcl
# ~/.terraformrc or ~/.tofurc
provider_installation {
  dev_overrides {
    "moghtech/cicada" = "/home/you/go/bin"
  }
  direct {}
}
```

Then apply the examples to Cicada:

```sh
export CICADA_ADDRESS=http://localhost:9220
export CICADA_API_KEY=... CICADA_API_SECRET=...
cd examples && tofu apply
```

With `CICADA_SIGNING_KEY`, the address must agree with the `host` of Cicada or an entry of its `extra_hosts`. Refer
to [Signed request hosts](https://docs.mogh.tech/cicada/docs/setup/advanced#signed-request-hosts).

To start the unit tests, use `go test ./...`.

### Registry docs

The registries show the pages in `docs/`. `tfplugindocs` generates them from the schema descriptions and from the
examples in `examples/provider`, `examples/resources/<resource>` (`resource.tf`, `import.sh`) and
`examples/data-sources/<data source>`. After a change to a description or an example, generate the pages again and
commit them. In this folder, use this command:

```sh
go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs@v0.25.0 generate --provider-name cicada --rendered-provider-name Cicada
```

The runfile command `generate-terraform-docs` (`gtd`) does the same. `examples/main.tf` is not part of the docs. It
is one configuration that uses each resource and data source.

Keep each description short. Write the full information on the [Cicada docs](https://docs.mogh.tech/cicada/docs/intro).
Each resource and each data source has a link to the applicable section. `TestDescriptions` examines the descriptions.

### Releasing

The registries read signed releases from a public GitHub repository named `terraform-provider-cicada`. That
repository is a mirror of this folder. Start the release from the root of moghtech/cicada:

```sh
run release-terraform-provider             # the version of cicada_client (client/rs/Cargo.toml)
VERSION=0.32.1 run release-terraform-provider
```

The command stops if `terraform/` has changes that are not committed, or if the mirror has the tag. It also stops
if a test has an error, or if `docs/` is not up to date. Then it uses `git subtree split` to make the history of
`terraform/` at `HEAD`. It pushes that history to the `main` branch of the mirror, with the tag `v<version>`. The tag
starts `.github/workflows/release.yml` in the mirror. GoReleaser (`.goreleaser.yml`) builds the zips, the
`SHA256SUMS` file, its GPG signature and the manifest (`terraform-registry-manifest.json`). Then the registries read
the new release. GitHub ignores `.github/` in this folder, because it is not at the root of moghtech/cicada.

A published version is permanent. Do not move or delete a tag. To correct a release, release a new version.
