# By id or by name. Only admins can read it.
data "cicada_trusted_issuer" "github_actions" {
  name = "github-actions"
}

output "github_actions_rules" {
  value = data.cicada_trusted_issuer.github_actions.rules[*].name
}
