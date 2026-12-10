# The devices that onboard with this key get the group app-servers.
resource "cicada_onboarding_key" "app" {
  name                    = "app-servers"
  groups                  = ["app-servers"]
  device_key_max_age_secs = 90 * 24 * 60 * 60
}

# Give it to Periphery as CICADA_ONBOARDING_KEY.
output "onboarding_key" {
  value     = cicada_onboarding_key.app.private_key
  sensitive = true
}
