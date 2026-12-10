resource "cicada_device" "prepared" {
  name   = "app-server-2"
  groups = ["app-servers"]
}

# Start the Periphery of the device with this key as CICADA_RECOVERY_KEY.
# The key works one time.
resource "cicada_recovery_key" "prepared" {
  device  = cicada_device.prepared.id
  expires = 1830297600000 # 2028-01-01 UTC, in unix milliseconds
}

output "recovery_key" {
  value     = cicada_recovery_key.prepared.private_key
  sensitive = true
}
