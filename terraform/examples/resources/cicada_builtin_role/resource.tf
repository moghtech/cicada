# Change a built-in role. Destroy sets the role to its built-in values again.
resource "cicada_builtin_role" "auditor" {
  name        = "auditor"
  description = "Read the audit log and the metadata of every entity. Managed by Terraform."
}
