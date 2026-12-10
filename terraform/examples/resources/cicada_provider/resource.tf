# HashiCorp Vault or OpenBao, with an AppRole login. It supplies encryption keys
# and secrets.
resource "cicada_provider" "vault" {
  name          = "vault"
  kind          = "Vault"
  endpoint      = "https://vault.example.com:8200"
  credential_id = var.vault_role_id
  credential    = var.vault_secret_id
}

# A git host. It supplies filesystems. For a public repository, a credential is
# not necessary.
resource "cicada_provider" "github" {
  name               = "github"
  kind               = "Git"
  endpoint           = "https://github.com"
  credential         = var.github_token
  poll_interval_secs = 600
}

variable "vault_role_id" {
  type = string
}

variable "vault_secret_id" {
  type      = string
  sensitive = true
}

variable "github_token" {
  type      = string
  sensitive = true
}
