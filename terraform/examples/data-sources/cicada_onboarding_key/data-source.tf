data "cicada_onboarding_key" "app" {
  id = "onbkey_01j9zq3v6sk2m8f4d0c7b5a3e1"
}

output "app_onboarding_groups" {
  value = data.cicada_onboarding_key.app.groups
}
