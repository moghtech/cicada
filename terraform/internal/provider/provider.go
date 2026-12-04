package provider

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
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
	// A signing key's private key.
	SigningKey types.String `tfsdk:"signing_key"`
	// How requests are signed with it: hybrid (default) or ed25519.
	SignatureScheme types.String `tfsdk:"signature_scheme"`
	// How long a request may take, in seconds.
	RequestTimeoutSecs types.Int64 `tfsdk:"request_timeout_secs"`
}

func (p *cicadaProvider) Metadata(_ context.Context, _ provider.MetadataRequest, res *provider.MetadataResponse) {
	res.TypeName = "cicada"
	res.Version = p.version
}

func (p *cicadaProvider) Schema(_ context.Context, _ provider.SchemaRequest, res *provider.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Manage [Cicada](https://docs.mogh.tech/cicada) filesystems, files, secrets, providers, " +
			"policies, roles, devices, keys, users, login providers, trusted issuers and the supporter badge through the " +
			"Cicada Core API.\n\n" +
			"Authenticate with one of an API key pair or a signing key (both created on the user profile " +
			"page) or a JWT. Every option can also be set through the environment: `CICADA_ADDRESS`, " +
			"`CICADA_API_KEY`, `CICADA_API_SECRET`, `CICADA_JWT`, `CICADA_SIGNING_KEY`, `CICADA_SIGNATURE_SCHEME`, " +
			"`CICADA_REQUEST_TIMEOUT_SECS` " +
			"(an empty value in the provider block counts as unset). The kind of " +
			"credential set in the provider block wins over the environment's other kinds (a `CICADA_JWT` in " +
			"the environment does not replace a configured `api_key`, nor `CICADA_API_KEY` a configured " +
			"`signing_key`); two kinds from the same place are refused.",
		Attributes: map[string]schema.Attribute{
			"address": schema.StringAttribute{
				MarkdownDescription: "Base address of Cicada Core, eg. `https://cicada.example.com`: an `http(s)` " +
					"url, without a query or a fragment (a path prefix is fine when a proxy strips it). With a " +
					"`signing_key`, requests are signed for its host. A `user:password@` in it is sent as " +
					"`Authorization: Basic`, for a proxy in front of Core which asks for it (Core passes it over next " +
					"to an api key or a signature), never with a `jwt`, which is sent as that header itself. A redirect " +
					"is reported, never followed. Env: `CICADA_ADDRESS`.",
				Optional: true,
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
					"`CICADA_JWT`, which is ignored while `api_key` / `api_secret` are set (non-empty) in the provider block. " +
					"With `jwt` authentication, Core refuses some writes unless the login is recent: devices and their " +
					"keys, onboarding keys, admin users, users with a password, and a change that enables a credential " +
					"or makes its source IP whitelist larger. A token from a workload identity (for example a token " +
					"exchange in CI) cannot do these writes at all.",
				Optional:  true,
				Sensitive: true,
			},
			"signing_key": schema.StringAttribute{
				MarkdownDescription: "Private key of a signing key (Ed25519 pkcs8, PEM or base64 der), as shown once " +
					"when the key is created on the profile page, or of the key pair you generated " +
					"(`openssl genpkey -algorithm ed25519`, registering its public key, best as its registration " +
					"string `<public key>.<fingerprint>`: see the provider's README). Each request is signed with it (the " +
					"key itself is never sent) for the host of `address`, which has to be one Core is configured " +
					"with (its `host`, or one of its `extra_hosts`), and the clock of the machine running Terraform " +
					"must be within Core's tolerance (a second by default, `signed_request_timestamp_tolerance_ms`) " +
					"of Core's. By default each request carries two signatures, Ed25519 and post-quantum ML-DSA-65 " +
					"(whose key is derived from the private key): see `signature_scheme`. Not together with an API " +
					"key pair or a JWT. Env: `CICADA_SIGNING_KEY`.",
				Optional:  true,
				Sensitive: true,
			},
			"signature_scheme": schema.StringAttribute{
				MarkdownDescription: "How requests are signed with `signing_key`: `hybrid` (the default) signs each " +
					"with both the Ed25519 key and the post-quantum ML-DSA-65 key derived from it, `ed25519` with the " +
					"Ed25519 key alone, for a Cicada Core from before post-quantum signatures (which refuses a hybrid " +
					"signature with `401 X-API-SIGNATURE is not a signature (64 bytes, base64)`). There is no " +
					"automatic fallback. Core enrolls a signing key on its first request signed with both keys " +
					"(or when it is registered with its fingerprint), and from then on refuses its requests signed " +
					"with the Ed25519 key alone: drop `ed25519` once Core is upgraded, and do not go back. Ignored " +
					"without `signing_key`. Env: `CICADA_SIGNATURE_SCHEME`.",
				Optional: true,
				Validators: []validator.String{
					stringvalidator.OneOf(string(client.SignatureHybrid), string(client.SignatureEd25519)),
				},
			},
			"request_timeout_secs": schema.Int64Attribute{
				MarkdownDescription: "How long a request to Core may take, its response included, in seconds " +
					"(`0` counts as unset). Defaults to 60. Core answers some writes only after long inline work, " +
					"so raise it for big repositories or many records: creating a sourced `cicada_filesystem` or " +
					"changing its source (a clone and a full sync), updating a `cicada_provider`'s endpoint or " +
					"credential (which resyncs every filesystem it sources), and changing a filesystem's or an " +
					"environment's `encryption_key` (which rotates every file or secret under it). A request " +
					"that times out may still complete in Core: a create then leaves a record Terraform did not " +
					"record, which the next apply's create collides with (`409`), so import it. " +
					"Env: `CICADA_REQUEST_TIMEOUT_SECS`.",
				Optional:   true,
				Validators: []validator.Int64{int64validator.AtLeast(0)},
			},
		},
	}
}

// credentials are the provider's resolved connection settings.
type credentials struct {
	address, apiKey, apiSecret, jwt, signingKey string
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
	return c
}

// resolveRequestTimeout resolves `request_timeout_secs` like the other
// settings: the provider block, else CICADA_REQUEST_TIMEOUT_SECS, else
// client.DefaultTimeout. 0 counts as unset (a module passing a
// variable defaulting to 0 has not set it).
func resolveRequestTimeout(v types.Int64, getenv func(string) string, diags *diag.Diagnostics) time.Duration {
	if v.IsUnknown() {
		diags.AddAttributeError(path.Root("request_timeout_secs"), "Unknown provider configuration",
			"The provider cannot be configured with an unknown value for request_timeout_secs. Set it "+
				"statically or through the CICADA_REQUEST_TIMEOUT_SECS environment variable.")
		return 0
	}
	if secs := v.ValueInt64(); secs > 0 {
		return time.Duration(secs) * time.Second
	}
	env := strings.TrimSpace(getenv("CICADA_REQUEST_TIMEOUT_SECS"))
	if env == "" {
		return client.DefaultTimeout
	}
	secs, err := strconv.ParseInt(env, 10, 64)
	if err != nil || secs < 0 {
		diags.AddError("Invalid CICADA_REQUEST_TIMEOUT_SECS",
			"CICADA_REQUEST_TIMEOUT_SECS must be a whole number of seconds, eg. 600.")
		return 0
	}
	if secs == 0 {
		return client.DefaultTimeout
	}
	return time.Duration(secs) * time.Second
}

// resolveSignatureScheme resolves `signature_scheme` like the other
// settings: the provider block, else CICADA_SIGNATURE_SCHEME, else
// hybrid (an empty value counts as unset). The attribute's validator
// has checked a configured value; the environment's is checked here.
func resolveSignatureScheme(v types.String, getenv func(string) string, diags *diag.Diagnostics) client.SignatureScheme {
	if v.IsUnknown() {
		diags.AddAttributeError(path.Root("signature_scheme"), "Unknown provider configuration",
			"The provider cannot be configured with an unknown value for signature_scheme. Set it "+
				"statically or through the CICADA_SIGNATURE_SCHEME environment variable.")
		return ""
	}
	if s := v.ValueString(); s != "" {
		return client.SignatureScheme(s)
	}
	switch env := client.SignatureScheme(strings.TrimSpace(getenv("CICADA_SIGNATURE_SCHEME"))); env {
	case "":
		return client.SignatureHybrid
	case client.SignatureHybrid, client.SignatureEd25519:
		return env
	}
	diags.AddError("Invalid CICADA_SIGNATURE_SCHEME",
		"CICADA_SIGNATURE_SCHEME must be `hybrid` (the default) or `ed25519`.")
	return ""
}

func (p *cicadaProvider) Configure(ctx context.Context, req provider.ConfigureRequest, res *provider.ConfigureResponse) {
	var cfg providerModel
	res.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if res.Diagnostics.HasError() {
		return
	}

	creds := resolveCredentials(cfg, os.Getenv, &res.Diagnostics)
	timeout := resolveRequestTimeout(cfg.RequestTimeoutSecs, os.Getenv, &res.Diagnostics)
	scheme := resolveSignatureScheme(cfg.SignatureScheme, os.Getenv, &res.Diagnostics)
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
		Address:         creds.address,
		ApiKey:          creds.apiKey,
		ApiSecret:       creds.apiSecret,
		Jwt:             creds.jwt,
		SigningKey:      creds.signingKey,
		SignatureScheme: scheme,
		Timeout:         timeout,
	})
	if err != nil {
		res.Diagnostics.AddError("Invalid provider configuration", err.Error())
		return
	}

	// Verify the credentials up front so misconfiguration fails at plan time.
	var version client.Version
	if err := c.Read(ctx, "GetVersion", nil, &version); err != nil {
		res.Diagnostics.AddError("Failed to authenticate with Cicada", err.Error()+signedRequestHint(c, err))
		return
	}

	res.DataSourceData = c
	res.ResourceData = c
}

// signedRequestHint says what to change after a 401 answer to a signed
// request. Core says when it is not the key it refuses: the host the
// request is signed for is none of its own (its hosts have to change,
// or the address), or the time it was signed at is too far from its
// clock (the client has sent it twice by then, and says it is the
// clocks). The client's error already says what to change when Core
// refuses the way the request is signed (signature_scheme). A key
// registered without its post-quantum key where Core takes only keys
// which are, or with another one, is registered again: the detail gives
// the registration string (public, not secret). Any other 401 is about
// the key, so the detail names the one that signed. Empty for any other
// error.
func signedRequestHint(c *client.Client, err error) string {
	var apiErr *client.Error
	if !c.Signs() || !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
		return ""
	}
	switch {
	case client.IsSignedForAnotherHost(err):
		return "\n\nRequests are signed for `" + c.SigningHost() + "`, the host of `address`, and Core only takes " +
			"signed requests for the hosts it is configured with: add the address to Core's `extra_hosts` " +
			"(CICADA_EXTRA_HOSTS), or set `address` to Core's `host`. No other signing key would get through."
	case client.IsSignedAtAnotherTime(err):
		return "\n\nSynchronize the clock of the machine running Terraform with Core's (NTP), or raise " +
			"`signed_request_timestamp_tolerance_ms` on Core. No other signing key would get through."
	case client.IsHybridSignatureRefused(err), client.IsPostQuantumHeaderLost(err),
		client.IsPostQuantumSignatureRequired(err):
		return ""
	case client.IsPostQuantumKeyNotRegistered(err):
		return "\n\nCore takes only signing keys registered with the fingerprint of their post-quantum key " +
			"(`post_quantum_signatures = \"required\"`), and the one with the public key `" + c.SigningPublicKey() +
			"` is registered without it. Delete it on the user's profile page and create it again with its " +
			"registration string `" + c.SigningHybridPublicKey() + "` as the public key."
	case client.IsSignedWithAnotherPostQuantumKey(err):
		return "\n\nThe signing key with the public key `" + c.SigningPublicKey() + "` is registered with the " +
			"fingerprint of another post-quantum key than the one derived from `signing_key`, whose registration " +
			"string is `" + c.SigningHybridPublicKey() + "`. Check that the registered fingerprint was made for " +
			"this private key; to change it, delete the signing key on the user's profile page and create it " +
			"again with that registration string."
	}
	return "\n\nThe request was signed with the signing key whose public key is `" + c.SigningPublicKey() +
		"` (registration string `" + c.SigningHybridPublicKey() + "`), for the host `" + c.SigningHost() +
		"`. Core answers a signed request with 401 when it knows no signing key with that public key, or does " +
		"not take the one it knows (disabled, expired): compare it with the signing keys on the user's profile page."
}

func (p *cicadaProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		newFilesystemResource,
		newNodeResource,
		newFilesystemFolderResource,
		newEnvironmentResource,
		newEnvironmentEnvFileResource,
		newSecretResource,
		newProviderResource,
		newSecretMappingResource,
		newPolicyResource,
		newRoleResource,
		newBuiltinRoleResource,
		newDeviceResource,
		newRecoveryKeyResource,
		newEncryptionKeyResource,
		newOnboardingKeyResource,
		newUserResource,
		newLoginProviderResource,
		newTrustedIssuerResource,
		newSupporterKeyResource,
		newSupporterBrandingResource,
	}
}

func (p *cicadaProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		newFilesystemDataSource,
		newNodeDataSource,
		newEnvironmentDataSource,
		newSecretDataSource,
		newProviderDataSource,
		newSecretMappingDataSource,
		newPolicyDataSource,
		newRoleDataSource,
		newDeviceDataSource,
		newEncryptionKeyDataSource,
		newOnboardingKeyDataSource,
		newUserDataSource,
		newEnvironmentsDataSource,
		newLoginProviderDataSource,
		newTrustedIssuerDataSource,
		newSupporterKeyDataSource,
		newSupporterBrandingDataSource,
	}
}
