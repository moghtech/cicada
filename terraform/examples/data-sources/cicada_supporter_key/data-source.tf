# Cicada has one supporter key. This data source has no arguments.
# Only admins can read it.
data "cicada_supporter_key" "current" {}

output "supporter_tier" {
  value = data.cicada_supporter_key.current.tier
}
