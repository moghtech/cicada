# A built-in role by name, or a custom role by id or by name.
data "cicada_role" "writer" {
  name = "writer"
}

output "writer_capabilities" {
  value = data.cicada_role.writer.capabilities
}
