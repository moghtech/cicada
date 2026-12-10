terraform {
  required_providers {
    cicada = {
      source = "moghtech/cicada"
    }
  }
}

# If you do not set an attribute, the provider uses its environment variable:
# CICADA_ADDRESS, CICADA_SIGNING_KEY, CICADA_API_KEY, CICADA_API_SECRET, ...
provider "cicada" {
  address     = "https://cicada.example.com"
  signing_key = var.cicada_signing_key
}

# The private key of a signing key. Make the signing key on your Cicada profile
# page.
variable "cicada_signing_key" {
  type      = string
  sensitive = true
}
