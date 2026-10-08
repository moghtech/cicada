#!/bin/bash

## Periphery deps installer

apt-get update
apt-get install -y ca-certificates
rm -rf /var/lib/apt/lists/*
