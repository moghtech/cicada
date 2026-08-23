// Terraform / OpenTofu provider for Cicada.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/moghtech/terraform-provider-cicada/internal/provider"
)

// Set with `-ldflags "-X main.version=x.y.z"` at build time.
var version = "dev"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "run the provider with support for debuggers like delve")
	flag.Parse()

	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/moghtech/cicada",
		Debug:   debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
