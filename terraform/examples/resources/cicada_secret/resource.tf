resource "cicada_environment" "prod" {
  name = "prod"
}

resource "cicada_secret" "db_password" {
  name        = "DB_PASSWORD"
  environment = cicada_environment.prod.id
  data        = var.db_password
}

variable "db_password" {
  type      = string
  sensitive = true
}
