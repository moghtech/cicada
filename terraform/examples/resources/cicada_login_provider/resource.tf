# Only admins can use this resource.
resource "cicada_login_provider" "sso" {
  name          = "company-sso"
  kind          = "Oidc"
  provider_url  = "https://sso.example.com/realms/main"
  client_id     = "cicada"
  client_secret = var.sso_client_secret
  groups_claim  = "groups"
}

# Set this callback URL at the identity provider.
output "sso_redirect_uri" {
  value = cicada_login_provider.sso.redirect_uri
}

variable "sso_client_secret" {
  type      = string
  sensitive = true
}
