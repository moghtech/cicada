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
		MarkdownDescription: "Look up a stored login provider by `id` (its auth id, or its `loginprov_...` " +
			"record id), `slug` or `name`. Names are not unique (slugs are): a name several providers " +
			"share is an error, look those up by `slug`. Providers from the Core config are not stored, " +
			"and not found here. Super admin only (the listing carries the providers' configuration).",
		Attributes: map[string]schema.Attribute{
			"id":                                lookupString("The provider id on the auth api, or the Cicada record id (`loginprov_...`)."),
			"record_id":                         computedString("The Cicada record id (`loginprov_...`)."),
			"name":                              lookupString("The provider name. Not unique: prefer `slug` as a lookup key."),
			"slug":                              lookupString("The slug naming the provider in its urls, unique among the providers."),
			"kind":                              computedString("`Oidc`, `Github` or `Google`."),
			"enabled":                           computedBool("Whether users can log in with the provider: enabled, and configured enough to work (a client id, and for `Oidc` a provider url)."),
			"registration_disabled":             computedBool("Whether sign ups through the provider are disabled."),
			"client_id":                         computedString("The client id registered at the provider."),
			"secret_set":                        computedBool("Whether a client secret is stored (encrypted). The secret itself is never returned."),
			"provider_url":                      computedString("`Oidc` kind: the issuer address."),
			"redirect_host":                     computedString("`Oidc` kind: the provider address users are redirected to, when it differs from `provider_url`."),
			"use_full_email":                    computedBool("`Oidc` kind: whether usernames keep the `@domain`."),
			"auto_redirect":                     computedBool("`Oidc` kind: whether users are sent straight to the provider."),
			"additional_audiences":              computedStringSet("`Oidc` kind: audiences accepted on the provider's tokens other than the client id."),
			"additional_scopes":                 computedStringSet("`Oidc` kind: scopes requested on top of openid, profile and email."),
			"groups_claim":                      computedString("`Oidc` kind: the claim holding the user's groups."),
			"allowed_groups":                    computedStringSet("`Oidc` kind: the groups allowed to log in (empty: everyone)."),
			"admin_groups":                      computedStringSet("`Oidc` kind: the groups whose members are admins."),
			"token_exchange_enabled":            computedBool("Whether the provider's tokens can be exchanged for Cicada tokens."),
			"token_exchange_audiences":          computedStringSet("The other client ids whose tokens are accepted for exchange."),
			"token_exchange_max_token_age_secs": computedInt64("The maximum age of a token accepted for exchange (0: until it expires)."),
			"encryption_key":                    computedString("The encryption key the client secret rests under, when one is stored: the app key (while none is chosen, the key the secret fell back to)."),
			"redirect_uri":                      computedString("The redirect / callback URI registered at the provider."),
			"created_at":                        computedString("Creation time (ISO 8601)."),
			"updated_at":                        computedString("Last update time (ISO 8601)."),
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
	Admin        types.Bool               `tfsdk:"admin"`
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
		MarkdownDescription: "Look up a stored trusted issuer by `id` (its auth id, or its `issuer_...` " +
			"record id) or `name`. Names are not unique: a name several issuers share is an error, look " +
			"those up by `id`. Issuers from the Core config are not stored, and not found here. Super admin only (the " +
			"listing carries the issuers' configuration).",
		Attributes: map[string]schema.Attribute{
			"id":                 lookupString("The issuer id on the auth api, or the Cicada record id (`issuer_...`)."),
			"record_id":          computedString("The Cicada record id (`issuer_...`)."),
			"name":               lookupString("The issuer name."),
			"enabled":            computedBool("Whether the issuer's workloads can exchange tokens (disabled, the users of its rules are disabled too)."),
			"issuer_url":         computedString("The issuer url (`iss`)."),
			"keys_source":        computedString("`Discovery`, `JwksUri` or `Static`."),
			"keys":               computedString("The JWKS url (`JwksUri`) or JWKS json (`Static`); empty for `Discovery`."),
			"audiences":          computedStringSet("The audiences the tokens must carry."),
			"max_token_age_secs": computedInt64("The maximum age of an accepted token (0: until it expires)."),
			"rule_names":         computedStringList("The names of the issuer's rules, in order."),
			"rules": schema.ListNestedAttribute{
				MarkdownDescription: "The issuer's rules, in order: `id`, `name`, `enabled`, `claims` (each a `claim` " +
					"and the `pattern` its value must match), `groups`, `admin` and `token_ttl_secs`.",
				Computed: true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":      computedString("The rule id (its user follows it)."),
					"name":    computedString("The rule name."),
					"enabled": computedBool("Whether the rule's workloads can exchange tokens."),
					"claims": schema.ListNestedAttribute{
						MarkdownDescription: "The claims a token must match, every one.",
						Computed:            true,
						NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
							"claim":   computedString("The claim name; nested claims use a dotted path."),
							"pattern": computedString("The value to match, `*` matching any run of characters."),
						}},
					},
					"groups":         computedStringSet("The groups the rule's user has."),
					"admin":          computedBool("Whether the rule's user is an admin."),
					"token_ttl_secs": computedInt64("The lifetime of the tokens the rule's workloads get, in seconds."),
				}},
			},
			"created_at": computedString("Creation time (ISO 8601)."),
			"updated_at": computedString("Last update time (ISO 8601)."),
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
			Admin:        types.BoolValue(rule.Admin),
			TokenTtlSecs: types.Int64Value(rule.TokenTtlSecs),
		})
	}
	m.CreatedAt = types.StringValue(found.CreatedAt)
	m.UpdatedAt = types.StringValue(found.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}
