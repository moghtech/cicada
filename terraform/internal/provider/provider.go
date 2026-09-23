package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var _ provider.Provider = &cicadaProvider{}

type cicadaProvider struct {
	version string
}

// New returns a provider constructor for the given version.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &cicadaProvider{version: version}
	}
}

type providerModel struct {
	Address   types.String `tfsdk:"address"`
	ApiKey    types.String `tfsdk:"api_key"`
	ApiSecret types.String `tfsdk:"api_secret"`
	Jwt       types.String `tfsdk:"jwt"`
}

func (p *cicadaProvider) Metadata(_ context.Context, _ provider.MetadataRequest, res *provider.MetadataResponse) {
	res.TypeName = "cicada"
	res.Version = p.version
}

func (p *cicadaProvider) Schema(_ context.Context, _ provider.SchemaRequest, res *provider.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Manage [Cicada](https://mogh.tech/cicada) filesystems, files, secrets, policies, " +
			"devices, keys and users through the Cicada Core API.\n\n" +
			"Authenticate with an API key pair (created on the user profile page) or a JWT, not both. " +
			"Every option can also be set through the environment: `CICADA_ADDRESS`, `CICADA_API_KEY`, " +
			"`CICADA_API_SECRET`, `CICADA_JWT` (an empty value in the provider block counts as unset). A " +
			"credential set in the provider block wins over the environment's other kind (a `CICADA_JWT` in " +
			"the environment does not replace a configured `api_key`, nor `CICADA_API_KEY` a configured " +
			"`jwt`); a key pair and a JWT from the same place are refused.",
		Attributes: map[string]schema.Attribute{
			"address": schema.StringAttribute{
				MarkdownDescription: "Base address of Cicada Core, eg. `https://cicada.example.com`. Env: `CICADA_ADDRESS`.",
				Optional:            true,
			},
			"api_key": schema.StringAttribute{
				MarkdownDescription: "API key (`X-Api-Key`). Env: `CICADA_API_KEY`.",
				Optional:            true,
				Sensitive:           true,
			},
			"api_secret": schema.StringAttribute{
				MarkdownDescription: "API secret (`X-Api-Secret`). Env: `CICADA_API_SECRET`.",
				Optional:            true,
				Sensitive:           true,
			},
			"jwt": schema.StringAttribute{
				MarkdownDescription: "JWT to use instead of an API key pair (not together with one). Env: " +
					"`CICADA_JWT`, which is ignored while `api_key` / `api_secret` are set (non-empty) in the provider block.",
				Optional:  true,
				Sensitive: true,
			},
		},
	}
}

// credentials are the provider's resolved connection settings.
type credentials struct {
	address, apiKey, apiSecret, jwt string
}

// resolveCredentials resolves the provider block against the
// environment (getenv). Every attribute falls back to its variable
// when null or empty (a module passing `jwt = var.jwt` with an empty
// default has not set it), but the credential is picked as a unit:
// the kind set in the provider block wins over the environment's
// other kind (a CICADA_JWT exported for another tool must not replace
// a configured api key, which the client would otherwise send the JWT
// in place of), and a key pair and a JWT from the same place are
// refused rather than one silently winning.
func resolveCredentials(cfg providerModel, getenv func(string) string, diags *diag.Diagnostics) credentials {
	// given: set in the provider block. An unknown value counts, so
	// it is refused by pick rather than replaced by the environment.
	given := func(v types.String) bool { return v.IsUnknown() || (!v.IsNull() && v.ValueString() != "") }
	pick := func(attr string, v types.String, env string) string {
		if v.IsUnknown() {
			diags.AddAttributeError(path.Root(attr), "Unknown provider configuration",
				"The provider cannot be configured with an unknown value for "+attr+
					". Set it statically or through the "+env+" environment variable.")
			return ""
		}
		if given(v) {
			return v.ValueString()
		}
		return getenv(env)
	}

	var c credentials
	c.address = pick("address", cfg.Address, "CICADA_ADDRESS")
	keyInConfig := given(cfg.ApiKey) || given(cfg.ApiSecret)
	jwtInConfig := given(cfg.Jwt)
	switch {
	case keyInConfig && jwtInConfig:
		diags.AddError("Conflicting Cicada credentials",
			"Set either `api_key` + `api_secret` or `jwt` in the provider block, not both.")
	case keyInConfig:
		// A half of the pair may still come from the environment.
		c.apiKey = pick("api_key", cfg.ApiKey, "CICADA_API_KEY")
		c.apiSecret = pick("api_secret", cfg.ApiSecret, "CICADA_API_SECRET")
	case jwtInConfig:
		c.jwt = pick("jwt", cfg.Jwt, "CICADA_JWT")
	default:
		c.apiKey = getenv("CICADA_API_KEY")
		c.apiSecret = getenv("CICADA_API_SECRET")
		c.jwt = getenv("CICADA_JWT")
		if c.jwt != "" && (c.apiKey != "" || c.apiSecret != "") {
			diags.AddError("Conflicting Cicada credentials",
				"Both CICADA_JWT and CICADA_API_KEY / CICADA_API_SECRET are set. Unset one, or set the "+
					"credential to use in the provider block (which then wins over the environment).")
		}
	}
	return c
}

func (p *cicadaProvider) Configure(ctx context.Context, req provider.ConfigureRequest, res *provider.ConfigureResponse) {
	var cfg providerModel
	res.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if res.Diagnostics.HasError() {
		return
	}

	creds := resolveCredentials(cfg, os.Getenv, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}

	if creds.address == "" {
		res.Diagnostics.AddAttributeError(path.Root("address"), "Missing Cicada address",
			"Set `address` in the provider block or the CICADA_ADDRESS environment variable.")
	}
	if creds.apiKey == "" && creds.apiSecret == "" && creds.jwt == "" {
		res.Diagnostics.AddError("Missing Cicada credentials",
			"Set `api_key` + `api_secret` (or CICADA_API_KEY + CICADA_API_SECRET), or `jwt` (CICADA_JWT).")
	}
	if res.Diagnostics.HasError() {
		return
	}

	c, err := client.New(client.Config{
		Address:   creds.address,
		ApiKey:    creds.apiKey,
		ApiSecret: creds.apiSecret,
		Jwt:       creds.jwt,
	})
	if err != nil {
		res.Diagnostics.AddError("Invalid provider configuration", err.Error())
		return
	}

	// Verify the credentials up front so misconfiguration fails at plan time.
	var version client.Version
	if err := c.Read(ctx, "GetVersion", nil, &version); err != nil {
		res.Diagnostics.AddError("Failed to authenticate with Cicada", err.Error())
		return
	}

	res.DataSourceData = c
	res.ResourceData = c
}

func (p *cicadaProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		newFilesystemResource,
		newNodeResource,
		newEnvironmentResource,
		newEnvironmentEnvFileResource,
		newSecretResource,
		newSecretProviderResource,
		newSecretMappingResource,
		newFilesystemProviderResource,
		newPolicyResource,
		newDeviceResource,
		newKeyProviderResource,
		newEncryptionKeyResource,
		newOnboardingKeyResource,
		newUserResource,
		newLoginProviderResource,
		newTrustedIssuerResource,
	}
}

func (p *cicadaProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		newFilesystemDataSource,
		newNodeDataSource,
		newEnvironmentDataSource,
		newSecretDataSource,
		newSecretProviderDataSource,
		newSecretMappingDataSource,
		newFilesystemProviderDataSource,
		newPolicyDataSource,
		newDeviceDataSource,
		newKeyProviderDataSource,
		newEncryptionKeyDataSource,
		newOnboardingKeyDataSource,
		newUserDataSource,
		newEnvironmentsDataSource,
		newLoginProviderDataSource,
		newTrustedIssuerDataSource,
	}
}
