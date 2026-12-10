# Cicada has one branding. This data source has no arguments.
data "cicada_supporter_branding" "current" {}

output "supporter_link" {
  value = data.cicada_supporter_branding.current.link
}
