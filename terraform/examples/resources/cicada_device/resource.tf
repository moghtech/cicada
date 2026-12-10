# A device that authenticates with its Ed25519 key pair. Make the key pair on
# the device. "openssl pkey -in device.key -pubout" shows the public key.
resource "cicada_device" "app" {
  name             = "app-server-1"
  public_keys      = [var.device_public_key]
  groups           = ["app-servers"]
  key_max_age_secs = 30 * 24 * 60 * 60
}

# A device that you prepare before its computer exists. A cicada_recovery_key
# gives it its first key.
resource "cicada_device" "prepared" {
  name   = "app-server-2"
  groups = ["app-servers"]
}

variable "device_public_key" {
  type = string
}
