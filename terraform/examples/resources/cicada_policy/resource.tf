resource "cicada_environment" "prod" {
  name = "prod"
}

resource "cicada_filesystem" "app" {
  name = "app"
}

# The members of app-servers can read the secrets of prod and the files of app.
resource "cicada_policy" "app_servers" {
  name         = "app-servers"
  groups       = ["app-servers"]
  roles        = ["reader"]
  environments = [cicada_environment.prod.id]
  filesystems  = [cicada_filesystem.app.id]
}

# A user for Terraform: all capabilities on all scopes. An admin must apply this
# policy.
resource "cicada_policy" "terraform" {
  name            = "terraform"
  groups          = ["terraform"]
  roles           = ["manager"]
  environments    = ["*"]
  filesystems     = ["*"]
  encryption_keys = ["*"]
  providers       = ["*"]
  managed_groups  = ["*"]
}
