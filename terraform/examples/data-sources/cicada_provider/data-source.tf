# By id or by name.
data "cicada_provider" "vault" {
  name = "vault"
}

output "vault_serves" {
  value = data.cicada_provider.vault.serves
}
