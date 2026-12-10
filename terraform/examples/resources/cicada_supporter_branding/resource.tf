# Only admins can use this resource. The supporter key must be the key of an
# organization or a sponsor.
resource "cicada_supporter_branding" "acme" {
  icon         = "https://acme.example/logo.png"
  icon_height  = 32
  link         = "https://acme.example"
  replace_home = true
  depends_on   = [cicada_supporter_key.mogh]
}

resource "cicada_supporter_key" "mogh" {
  key_wo         = var.supporter_key
  key_wo_version = 1
}

variable "supporter_key" {
  type      = string
  sensitive = true
}
