data "cicada_device" "app" {
  id = "dev_01j9zq3v6sk2m8f4d0c7b5a3e1"
}

output "app_connected" {
  value = data.cicada_device.app.connected
}
