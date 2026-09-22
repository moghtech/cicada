package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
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
			"Authenticate with an API key pair (created on the user profile page) or a JWT. " +
			"Every option can also be set through the environment: `CICADA_ADDRESS`, `CICADA_API_KEY`, " +
			"`CICADA_API_SECRET`, `CICADA_JWT`.",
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
				MarkdownDescription: "JWT to use instead of an API key pair. Env: `CICADA_JWT`.",
				Optional:            true,
				Sensitive:           true,
			},
		},
	}
}

func (p *cicadaProvider) Configure(ctx context.Context, req provider.ConfigureRequest, res *provider.ConfigureResponse) {
	var cfg providerModel
	res.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if res.Diagnostics.HasError() {
		return
	}

	pick := func(attr string, v types.String, env string) string {
		if v.IsUnknown() {
			res.Diagnostics.AddAttributeError(path.Root(attr), "Unknown provider configuration",
				"The provider cannot be configured with an unknown value for "+attr+
					". Set it statically or through the "+env+" environment variable.")
			return ""
		}
		if !v.IsNull() {
			return v.ValueString()
		}
		return os.Getenv(env)
	}

	address := pick("address", cfg.Address, "CICADA_ADDRESS")
	apiKey := pick("api_key", cfg.ApiKey, "CICADA_API_KEY")
	apiSecret := pick("api_secret", cfg.ApiSecret, "CICADA_API_SECRET")
	jwt := pick("jwt", cfg.Jwt, "CICADA_JWT")
	if res.Diagnostics.HasError() {
		return
	}

	if address == "" {
		res.Diagnostics.AddAttributeError(path.Root("address"), "Missing Cicada address",
			"Set `address` in the provider block or the CICADA_ADDRESS environment variable.")
	}
	if apiKey == "" && apiSecret == "" && jwt == "" {
		res.Diagnostics.AddError("Missing Cicada credentials",
			"Set `api_key` + `api_secret` (or CICADA_API_KEY + CICADA_API_SECRET), or `jwt` (CICADA_JWT).")
	}
	if res.Diagnostics.HasError() {
		return
	}

	c, err := client.New(client.Config{
		Address:   address,
		ApiKey:    apiKey,
		ApiSecret: apiSecret,
		Jwt:       jwt,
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
