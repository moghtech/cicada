# By id, or by name and environment (an id or a path). The data source does not
# find a secret that the environment inherits from its parent.
data "cicada_secret" "db_password" {
  name        = "DB_PASSWORD"
  environment = "app/prod"
}

output "db_password" {
  value     = data.cicada_secret.db_password.data
  sensitive = true
}
