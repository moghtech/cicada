# By id or by name.
data "cicada_policy" "app_servers" {
  name = "app-servers"
}

output "app_servers_capabilities" {
  value = data.cicada_policy.app_servers.effective_capabilities
}
