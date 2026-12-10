resource "cicada_filesystem" "app" {
  name          = "app"
  interpolation = "CurlyBrackets"
}

# A filesystem synced from a folder of a git repository.
resource "cicada_provider" "github" {
  name     = "github"
  kind     = "Git"
  endpoint = "https://github.com"
}

resource "cicada_filesystem" "web" {
  name        = "web"
  provider_id = cicada_provider.github.id
  repo        = "org/configs"
  git_ref     = "main"
  subpath     = "apps/web"
}
