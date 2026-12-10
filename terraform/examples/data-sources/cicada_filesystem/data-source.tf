# By id or by name.
data "cicada_filesystem" "app" {
  name = "app"
}

output "app_last_sync" {
  value = data.cicada_filesystem.app.last_sync
}
