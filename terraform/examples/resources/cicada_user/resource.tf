resource "cicada_user" "deployer" {
  username = "deployer"
  password = var.deployer_password
  groups   = ["deployers"]
}

variable "deployer_password" {
  type      = string
  sensitive = true
}
