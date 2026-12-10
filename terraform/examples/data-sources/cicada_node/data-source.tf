# Read a file with the secrets of app/prod filled in, and give the result
# to another resource.
data "cicada_node" "env" {
  filesystem   = "fs_01j9zq3v6sk2m8f4d0c7b5a3e1"
  path         = "/config/app.env"
  interpolated = true
  environments = ["app/prod"]
}

output "app_env" {
  value     = data.cicada_node.env.data
  sensitive = true
}
