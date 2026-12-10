// Terraform / OpenTofu provider for Cicada.
package main

import (
	"context"
	"flag"
	"log"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
	"github.com/moghtech/terraform-provider-cicada/internal/provider"
)

// Set with `-ldflags "-X main.version=x.y.z"` at build time.
var version = "dev"

// revokeTimeout is how long the provider tries to revoke its api tokens
// after Terraform stops it. Terraform (go-plugin) stops the process 2
// seconds after it asks the provider to stop.
const revokeTimeout = 1500 * time.Millisecond

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "run the provider with support for debuggers like delve")
	flag.Parse()

	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/moghtech/cicada",
		Debug:   debug,
	})
	// Terraform has stopped the provider: the api tokens of the token
	// login are revoked, so that none stays usable after it.
	ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
	if revokeErr := client.RevokeTokens(ctx); revokeErr != nil {
		log.Printf("[WARN] Revoking the api tokens of the provider: %v", revokeErr)
	}
	cancel()
	if err != nil {
		log.Fatal(err)
	}
}
