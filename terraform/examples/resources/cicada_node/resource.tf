resource "cicada_filesystem" "app" {
  name          = "app"
  interpolation = "CurlyBrackets"
}

resource "cicada_node" "config" {
  filesystem = cicada_filesystem.app.id
  name       = "config"
}

# Devices get the file with {{DB_PASSWORD}} replaced by the value of the
# secret.
resource "cicada_node" "env" {
  filesystem = cicada_filesystem.app.id
  parent     = cicada_node.config.inode
  name       = "app.env"
  kind       = "File"
  perm       = "0600"
  data       = "DB_PASSWORD={{DB_PASSWORD}}\n"
}
