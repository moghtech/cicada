# By id, by slug, or by name. Only admins can read it.
data "cicada_login_provider" "sso" {
  slug = "company-sso"
}

output "sso_redirect_uri" {
  value = data.cicada_login_provider.sso.redirect_uri
}
