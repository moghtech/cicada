# By id or by username.
data "cicada_user" "deployer" {
  username = "deployer"
}

output "deployer_groups" {
  value = data.cicada_user.deployer.groups
}
