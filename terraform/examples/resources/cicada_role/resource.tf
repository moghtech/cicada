resource "cicada_role" "release_manager" {
  name         = "release-manager"
  description  = "Manage checkpoints and purge archived files."
  capabilities = ["checkpoint:update", "checkpoint:delete", "file:purge"]
}

# A policy gives a custom role by its id and a built-in role by its name.
resource "cicada_policy" "release" {
  name         = "release"
  groups       = ["release-managers"]
  roles        = ["writer", cicada_role.release_manager.id]
  environments = ["*"]
  filesystems  = ["*"]
}
