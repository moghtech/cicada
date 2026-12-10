data "cicada_environments" "all" {}

output "environment_paths" {
  value = data.cicada_environments.all.environments[*].path
}
