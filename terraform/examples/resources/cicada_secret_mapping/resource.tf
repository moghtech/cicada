resource "cicada_environment" "prod" {
  name = "prod"
}

resource "cicada_provider" "vault" {
  name       = "vault"
  kind       = "Vault"
  endpoint   = "https://vault.example.com:8200"
  credential = var.vault_token
}

# The KV v2 secret at secret/app/prod holds the secrets of the environment.
resource "cicada_secret_mapping" "vault_prod" {
  name        = "vault-prod"
  environment = cicada_environment.prod.id
  provider_id = cicada_provider.vault.id
  mode        = "Map"
  path        = "secret/app/prod"
}

variable "vault_token" {
  type      = string
  sensitive = true
}
