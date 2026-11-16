#!/bin/bash

## Periphery deps installer.
## Run with bash: any failing step fails the image build,
## rather than shipping an image without its dependencies.

set -euo pipefail

apt-get update
apt-get install -y ca-certificates
rm -rf /var/lib/apt/lists/*

# Fail the build if the bundle SSL_CERT_FILE names is missing.
test -s /etc/ssl/certs/ca-certificates.crt
