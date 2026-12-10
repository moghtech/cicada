resource "cicada_filesystem" "app" {
  name = "app"
}

# Sync the local folder "config" to the folder "config" of the filesystem.
resource "cicada_filesystem_folder" "config" {
  filesystem = cicada_filesystem.app.id
  path       = "config"
  files = {
    for f in fileset("${path.module}/config", "**") :
    f => file("${path.module}/config/${f}")
  }
  permissions = { "renew.sh" = "0755" }
  # Delete the files in the folder that are not in the local folder.
  delete_unlisted = true
}
