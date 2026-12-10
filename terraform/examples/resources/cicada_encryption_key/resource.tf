# Increase the version to rotate the key. Terraform makes the new key, moves all
# filesystems and environments to it, and then archives the previous key.
resource "terraform_data" "main_key_version" {
  input = 1
}

# A Disk key: Cicada keeps the key material in a file in its key directory, not
# in the database.
resource "cicada_encryption_key" "main" {
  name = "main-v${terraform_data.main_key_version.input}"
  kind = "Disk"

  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.main_key_version]
  }
}
