# By id, by path, or by name. A name finds a root environment only.
data "cicada_environment" "prod" {
  path = "app/prod"
}

output "prod_parent" {
  value = data.cicada_environment.prod.parent
}
