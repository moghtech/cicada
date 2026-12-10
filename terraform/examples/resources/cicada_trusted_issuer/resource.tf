# Only admins can use this resource. The GitHub Actions workflows of org/app on
# the branch main send their OIDC token to Cicada and get a Cicada token. The
# workload user of the rule gets the group deployers.
resource "cicada_trusted_issuer" "github_actions" {
  name       = "github-actions"
  issuer_url = "https://token.actions.githubusercontent.com"
  audiences  = ["https://cicada.example.com"]
  rules = [{
    name = "deploy"
    claims = [
      { claim = "repository", pattern = "org/app" },
      { claim = "ref", pattern = "refs/heads/main" },
    ]
    groups         = ["deployers"]
    token_ttl_secs = 900
  }]
}
