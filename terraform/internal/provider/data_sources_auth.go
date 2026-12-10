package provider

import (
	"context"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// ---------------------------------------------------------------------------
// cicada_login_provider

type loginProviderDataSource struct{ baseDataSource }

func newLoginProviderDataSource() datasource.DataSource { return &loginProviderDataSource{} }

// loginProviderDataSourceModel is the resource's record attributes,
// with `secret_set` in place of the write-only `client_secret`.
type loginProviderDataSourceModel struct {
	loginProviderRecordModel
	SecretSet types.Bool `tfsdk:"secret_set"`
}

func (d *loginProviderDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_login_provider"
}

func (d *loginProviderDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Reads a login provider by `id`, `slug`, or `name`. Refer to [External " +
			"login](https://docs.mogh.tech/cicada/docs/setup/authentication#external-login).",
		Attributes: map[string]schema.Attribute{
			"id": lookupString("The id of the provider in the auth API, or the id of the Cicada record " +
				"(`loginprov_...`)."),
			"record_id": computedString("The id of the Cicada record (`loginprov_...`)."),
			"name": lookupString("The name of the provider. Two providers can have the same name. Use `slug` to " +
				"find a provider."),
			"slug":    lookupString("The name of the provider in its URLs. Two providers cannot have the same slug."),
			"kind":    computedString("The kind of the provider: `Oidc`, `Github`, or `Google`."),
			"enabled": computedBool("If `true`, users can log in with the provider."),
			"registration_disabled": computedBool("If `true`, only users that have an account can log in with the " +
				"provider."),
			"client_id": computedString("The client id at the provider."),
			"secret_set": computedBool("If `true`, Cicada keeps a client secret for the provider. Cicada does not " +
				"show the secret."),
			"provider_url": computedString("For `Oidc` only. The address of the issuer."),
			"redirect_host": computedString("For `Oidc` only. The address of the provider for the browser of the " +
				"user, if it is not `provider_url`."),
			"use_full_email": computedBool("For `Oidc` only. If `true`, usernames keep the `@domain` of the email."),
			"auto_redirect": computedBool("For `Oidc` only. If `true`, the login page sends users directly to the " +
				"provider."),
			"additional_audiences": computedStringSet("For `Oidc` only. The audiences of the tokens of the " +
				"provider, other than the client id."),
			"additional_scopes": computedStringSet("For `Oidc` only. The scopes to request, together with openid, " +
				"profile, and email."),
			"groups_claim": computedString("For `Oidc` only. The claim that contains the groups of the user."),
			"allowed_groups": computedStringSet("For `Oidc` only. Only the members of these groups can log in. An " +
				"empty set lets all users log in."),
			"token_exchange_enabled": computedBool("If `true`, a client can send a token of this provider to " +
				"Cicada and get a Cicada token."),
			"token_exchange_audiences": computedStringSet("The client ids of other apps at the provider. Cicada " +
				"also accepts their tokens for the token exchange."),
			"token_exchange_max_token_age_secs": computedInt64("For the token exchange, the maximum time in " +
				"seconds after the provider made the token. `0` sets no limit."),
			"encryption_key": computedString("The encryption key (`enckey_...`) of the client secret, or null if " +
				"there is no secret."),
			"redirect_uri": computedString("The redirect URI to set at the provider " +
				"(`{host}/auth/external/{slug}/callback`)."),
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
		},
	}
}

func (d *loginProviderDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return exactlyOneOf("id", "name", "slug")
}

func (d *loginProviderDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m loginProviderDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	var match func(*client.LoginProvider) bool
	var what string
	switch {
	case !m.Id.IsNull():
		match, what = loginProviderIdMatch(m.Id.ValueString()), "with id "+strconv.Quote(m.Id.ValueString())
	case !m.Slug.IsNull():
		slug := m.Slug.ValueString()
		match, what = func(p *client.LoginProvider) bool { return p.Slug == slug }, "with slug "+strconv.Quote(slug)
	default:
		name := m.Name.ValueString()
		match, what = func(p *client.LoginProvider) bool { return p.Name == name }, "named "+strconv.Quote(name)
	}
	records, err := findStored(ctx, d.client, "ListLoginProviders", match)
	if err != nil {
		res.Diagnostics.AddError("Failed to list login providers", err.Error())
		return
	}
	found, ok := exactlyOneMatch(records, "Login provider", what+" among the stored providers",
		func(p *client.LoginProvider) string { return p.Slug },
		"look it up by `slug` or `id`.", &res.Diagnostics)
	if !ok {
		return
	}
	m.fromApi(ctx, found, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	// The effective flag (enabled, and configured enough to work)
	// rather than the configured one the resource tracks.
	m.Enabled = types.BoolValue(found.Enabled)
	m.SecretSet = types.BoolValue(found.SecretSet)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_trusted_issuer

type trustedIssuerDataSource struct{ baseDataSource }

func newTrustedIssuerDataSource() datasource.DataSource { return &trustedIssuerDataSource{} }

type trustedIssuerDataSourceModel struct {
	Id              types.String `tfsdk:"id"`
	RecordId        types.String `tfsdk:"record_id"`
	Name            types.String `tfsdk:"name"`
	Enabled         types.Bool   `tfsdk:"enabled"`
	IssuerUrl       types.String `tfsdk:"issuer_url"`
	KeysSource      types.String `tfsdk:"keys_source"`
	Keys            types.String `tfsdk:"keys"`
	Audiences       types.Set    `tfsdk:"audiences"`
	MaxTokenAgeSecs types.Int64  `tfsdk:"max_token_age_secs"`
	RuleNames       types.List   `tfsdk:"rule_names"`
	// The rules in full (rule_names spells their names alone).
	Rules     []trustedIssuerRuleDataModel `tfsdk:"rules"`
	CreatedAt types.String                 `tfsdk:"created_at"`
	UpdatedAt types.String                 `tfsdk:"updated_at"`
}

// trustedIssuerRuleDataModel is one rule of a trusted issuer, as the
// data source exposes it.
type trustedIssuerRuleDataModel struct {
	Id           types.String             `tfsdk:"id"`
	Name         types.String             `tfsdk:"name"`
	Enabled      types.Bool               `tfsdk:"enabled"`
	Claims       []workloadClaimDataModel `tfsdk:"claims"`
	Groups       types.Set                `tfsdk:"groups"`
	TokenTtlSecs types.Int64              `tfsdk:"token_ttl_secs"`
}

type workloadClaimDataModel struct {
	Claim   types.String `tfsdk:"claim"`
	Pattern types.String `tfsdk:"pattern"`
}

func (d *trustedIssuerDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_trusted_issuer"
}

func (d *trustedIssuerDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Reads a trusted issuer by `id` or `name`. Refer to [Trusted " +
			"issuers](https://docs.mogh.tech/cicada/docs/setup/authentication#trusted-issuers).",
		Attributes: map[string]schema.Attribute{
			"id": lookupString("The id of the issuer in the auth API, or the id of the Cicada record " +
				"(`issuer_...`)."),
			"record_id":  computedString("The id of the Cicada record (`issuer_...`)."),
			"name":       lookupString("The name of the issuer."),
			"enabled":    computedBool("If `true`, the workloads of the issuer can get Cicada tokens."),
			"issuer_url": computedString("The URL of the issuer (`iss`)."),
			"keys_source": computedString("The source of the issuer keys: `Discovery`, `JwksUri`, `Static`, or " +
				"`TokenReview`."),
			"keys":      computedString("The JWKS URL for `JwksUri`, or the JWKS JSON for `Static`."),
			"audiences": computedStringSet("The audiences (`aud`) that the tokens must have."),
			"max_token_age_secs": computedInt64("The maximum time in seconds after the issuer made the token. `0` " +
				"sets no limit."),
			"rule_names": computedStringList("The names of the rules, in sequence."),
			"rules": schema.ListNestedAttribute{
				MarkdownDescription: "The rules, in sequence.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":      computedString("The id of the rule in the auth API."),
					"name":    computedString("The name of the rule."),
					"enabled": computedBool("If `true`, Cicada uses the rule."),
					"claims": schema.ListNestedAttribute{
						MarkdownDescription: "The claims that a token must have.",
						Computed:            true,
						NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
							"claim": computedString("The name of the claim. A nested claim uses a path with dots."),
							"pattern": computedString("The pattern for the value of the claim. In the pattern, `*` " +
								"is a wildcard."),
						}},
					},
					"groups": computedStringSet("The groups of the user of the rule."),
					"token_ttl_secs": computedInt64("The time in seconds that a Cicada token of the rule can " +
						"authenticate."),
				}},
			},
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
		},
	}
}

func (d *trustedIssuerDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return exactlyOneOf("id", "name")
}

func (d *trustedIssuerDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m trustedIssuerDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	var match func(*client.TrustedIssuerRecord) bool
	var what string
	if !m.Id.IsNull() {
		match, what = trustedIssuerIdMatch(m.Id.ValueString()), "with id "+strconv.Quote(m.Id.ValueString())
	} else {
		name := m.Name.ValueString()
		match, what = func(r *client.TrustedIssuerRecord) bool { return r.Issuer.Name == name }, "named "+strconv.Quote(name)
	}
	records, err := findStored(ctx, d.client, "ListTrustedIssuers", match)
	if err != nil {
		res.Diagnostics.AddError("Failed to list trusted issuers", err.Error())
		return
	}
	found, ok := exactlyOneMatch(records, "Trusted issuer", what+" among the stored issuers",
		func(r *client.TrustedIssuerRecord) string { return r.Id },
		"look it up by `id`.", &res.Diagnostics)
	if !ok {
		return
	}
	issuer := found.Issuer
	m.Id = types.StringValue(issuer.Id)
	m.RecordId = types.StringValue(found.Id)
	m.Name = types.StringValue(issuer.Name)
	m.Enabled = types.BoolValue(issuer.Enabled)
	m.IssuerUrl = types.StringValue(issuer.Issuer)
	m.KeysSource = types.StringValue(issuer.Keys.Source)
	m.Keys = types.StringValue(issuer.Keys.Value())
	m.Audiences = stringSetValue(ctx, issuer.Audiences, &res.Diagnostics)
	m.MaxTokenAgeSecs = types.Int64Value(issuer.MaxTokenAgeSecs)
	names := make([]string, 0, len(issuer.Rules))
	for _, rule := range issuer.Rules {
		names = append(names, rule.Name)
	}
	m.RuleNames = stringListValue(ctx, names, &res.Diagnostics)
	m.Rules = make([]trustedIssuerRuleDataModel, 0, len(issuer.Rules))
	for _, rule := range issuer.Rules {
		claims := make([]workloadClaimDataModel, 0, len(rule.Claims))
		for _, claim := range rule.Claims {
			claims = append(claims, workloadClaimDataModel{Claim: types.StringValue(claim.Claim), Pattern: types.StringValue(claim.Pattern)})
		}
		m.Rules = append(m.Rules, trustedIssuerRuleDataModel{
			Id:           types.StringValue(rule.Id),
			Name:         types.StringValue(rule.Name),
			Enabled:      types.BoolValue(rule.Enabled),
			Claims:       claims,
			Groups:       stringSetValue(ctx, rule.Groups, &res.Diagnostics),
			TokenTtlSecs: types.Int64Value(rule.TokenTtlSecs),
		})
	}
	m.CreatedAt = types.StringValue(found.CreatedAt)
	m.UpdatedAt = types.StringValue(found.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}
