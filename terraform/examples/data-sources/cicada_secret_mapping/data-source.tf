# By id, or by name and environment. Two environments can have mappings with the
# same name.
data "cicada_secret_mapping" "vault_prod" {
  name        = "vault-prod"
  environment = "app/prod"
}

output "vault_prod_path" {
  value = data.cicada_secret_mapping.vault_prod.path
}
