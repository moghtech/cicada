# By id or by name.
data "cicada_encryption_key" "main" {
  name = "main"
}

output "main_key_initialized" {
  value = data.cicada_encryption_key.main.initialized
}
