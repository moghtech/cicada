# Only admins can use this resource. key_wo is for Terraform 1.11 and the
# versions after it. For a previous version, set key.
resource "cicada_supporter_key" "mogh" {
  key_wo         = var.supporter_key
  key_wo_version = 1
}

variable "supporter_key" {
  type      = string
  sensitive = true
}
