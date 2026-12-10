resource "cicada_environment" "prod" {
  name = "prod"
}

# A comment line directly above an entry is the description of the secret. To
# read a gitignored file: env_file = file("${path.module}/prod.env")
resource "cicada_environment_env_file" "prod" {
  environment = cicada_environment.prod.id
  env_file    = <<-EOT
    API_URL=https://api.example.com

    # Signing key for session tokens
    SESSION_KEY=${var.session_key}
  EOT
}

variable "session_key" {
  type      = string
  sensitive = true
}
