package provider

import (
	"context"
	"os"
	"strings"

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
	// A signing key's private key, and Core's public key it signs for.
	SigningKey    types.String `tfsdk:"signing_key"`
	CorePublicKey types.String `tfsdk:"core_public_key"`
}

func (p *cicadaProvider) Metadata(_ context.Context, _ provider.MetadataRequest, res *provider.MetadataResponse) {
	res.TypeName = "cicada"
	res.Version = p.version
}

func (p *cicadaProvider) Schema(_ context.Context, _ provider.SchemaRequest, res *provider.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Manage [Cicada](https://mogh.tech/cicada) filesystems, files, secrets, policies, " +
			"devices, keys and users through the Cicada Core API.\n\n" +
			"Authenticate with one of an API key pair or a signing key (both created on the user profile " +
			"page) or a JWT. Every option can also be set through the environment: `CICADA_ADDRESS`, " +
			"`CICADA_API_KEY`, `CICADA_API_SECRET`, `CICADA_JWT`, `CICADA_SIGNING_KEY`, " +
			"`CICADA_CORE_PUBLIC_KEY` (an empty value in the provider block counts as unset). The kind of " +
			"credential set in the provider block wins over the environment's other kinds (a `CICADA_JWT` in " +
			"the environment does not replace a configured `api_key`, nor `CICADA_API_KEY` a configured " +
			"`signing_key`); two kinds from the same place are refused.",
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
			"signing_key": schema.StringAttribute{
				MarkdownDescription: "Private key of a signing key (X25519 pkcs8, PEM or base64 der), as shown once " +
					"when the key is created on the profile page, or the key pair you generated " +
					"(`openssl genpkey -algorithm X25519`). Each request is signed with it (the key itself is never " +
					"sent), so the clock of the machine running Terraform must be within Core's tolerance (a second " +
					"by default) of Core's. Not together with an API key pair or a JWT. Env: `CICADA_SIGNING_KEY`.",
				Optional:  true,
				Sensitive: true,
			},
			"core_public_key": schema.StringAttribute{
				MarkdownDescription: "Public key of Cicada Core (X25519 spki, PEM or base64 der) that requests are " +
					"signed for, as shown on the signing key's creation or served at `{address}/public_key`. Only " +
					"used with `signing_key`. Default: fetched from `{address}/public_key` when the provider is " +
					"configured. Env: `CICADA_CORE_PUBLIC_KEY`.",
				Optional: true,
			},
		},
	}
}

// credentials are the provider's resolved connection settings.
type credentials struct {
	address, apiKey, apiSecret, jwt, signingKey, corePublicKey string
}

// resolveCredentials resolves the provider block against the
// environment (getenv). Every attribute falls back to its variable
// when null or empty (a module passing `jwt = var.jwt` with an empty
// default has not set it), but the credential is picked as a unit:
// the kind set in the provider block (a key pair, a JWT or a signing
// key) wins over the environment's other kinds (a CICADA_JWT exported
// for another tool must not replace a configured api key, which the
// client would otherwise send the JWT in place of), and two kinds
// from the same place are refused rather than one silently winning.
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
	signingInConfig := given(cfg.SigningKey)
	inConfig := 0
	for _, in := range []bool{keyInConfig, jwtInConfig, signingInConfig} {
		if in {
			inConfig++
		}
	}
	switch {
	case inConfig > 1:
		diags.AddError("Conflicting Cicada credentials",
			"Set only one of `api_key` + `api_secret`, `jwt` or `signing_key` in the provider block.")
		return c
	case keyInConfig:
		// A half of the pair may still come from the environment.
		c.apiKey = pick("api_key", cfg.ApiKey, "CICADA_API_KEY")
		c.apiSecret = pick("api_secret", cfg.ApiSecret, "CICADA_API_SECRET")
	case jwtInConfig:
		c.jwt = pick("jwt", cfg.Jwt, "CICADA_JWT")
	case signingInConfig:
		c.signingKey = pick("signing_key", cfg.SigningKey, "CICADA_SIGNING_KEY")
	default:
		c.apiKey = getenv("CICADA_API_KEY")
		c.apiSecret = getenv("CICADA_API_SECRET")
		c.jwt = getenv("CICADA_JWT")
		c.signingKey = getenv("CICADA_SIGNING_KEY")
		var set []string
		if c.apiKey != "" || c.apiSecret != "" {
			set = append(set, "CICADA_API_KEY / CICADA_API_SECRET")
		}
		if c.jwt != "" {
			set = append(set, "CICADA_JWT")
		}
		if c.signingKey != "" {
			set = append(set, "CICADA_SIGNING_KEY")
		}
		if len(set) > 1 {
			diags.AddError("Conflicting Cicada credentials",
				"Several credentials are set in the environment: "+strings.Join(set, ", ")+". Unset all but "+
					"one, or set the credential to use in the provider block (which then wins over the environment).")
			return credentials{address: c.address}
		}
	}
	if c.signingKey != "" {
		c.corePublicKey = pick("core_public_key", cfg.CorePublicKey, "CICADA_CORE_PUBLIC_KEY")
	} else if given(cfg.CorePublicKey) {
		diags.AddAttributeWarning(path.Root("core_public_key"), "Unused core_public_key",
			"`core_public_key` is only used with a signing key, and this configuration authenticates with "+
				"another credential.")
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
	if creds.apiKey == "" && creds.apiSecret == "" && creds.jwt == "" && creds.signingKey == "" {
		res.Diagnostics.AddError("Missing Cicada credentials",
			"Set `api_key` + `api_secret` (or CICADA_API_KEY + CICADA_API_SECRET), `signing_key` "+
				"(CICADA_SIGNING_KEY), or `jwt` (CICADA_JWT).")
	}
	if res.Diagnostics.HasError() {
		return
	}

	c, err := client.New(client.Config{
		Address:   creds.address,
		ApiKey:    creds.apiKey,
		ApiSecret: creds.apiSecret,
		Jwt:       creds.jwt,
		// Core's key is only read with a signing key.
		SigningKey:    creds.signingKey,
		CorePublicKey: creds.corePublicKey,
	})
	if err != nil {
		res.Diagnostics.AddError("Invalid provider configuration", err.Error())
		return
	}

	if c.Signs() && !c.HasCorePublicKey() {
		if err := c.LoadCorePublicKey(ctx); err != nil {
			res.Diagnostics.AddError("Failed to get the public key of Cicada Core",
				err.Error()+"\n\nSet `core_public_key` (or CICADA_CORE_PUBLIC_KEY) to skip fetching it.")
			return
		}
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
		newFilesystemFolderResource,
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
