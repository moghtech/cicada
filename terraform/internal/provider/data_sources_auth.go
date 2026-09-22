package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// ---------------------------------------------------------------------------
// cicada_login_provider

type loginProviderDataSource struct{ baseDataSource }

func newLoginProviderDataSource() datasource.DataSource { return &loginProviderDataSource{} }

type loginProviderDataSourceModel struct {
	Id                           types.String `tfsdk:"id"`
	RecordId                     types.String `tfsdk:"record_id"`
	Name                         types.String `tfsdk:"name"`
	Slug                         types.String `tfsdk:"slug"`
	Kind                         types.String `tfsdk:"kind"`
	Enabled                      types.Bool   `tfsdk:"enabled"`
	RegistrationDisabled         types.Bool   `tfsdk:"registration_disabled"`
	ClientId                     types.String `tfsdk:"client_id"`
	SecretSet                    types.Bool   `tfsdk:"secret_set"`
	ProviderUrl                  types.String `tfsdk:"provider_url"`
	RedirectHost                 types.String `tfsdk:"redirect_host"`
	UseFullEmail                 types.Bool   `tfsdk:"use_full_email"`
	AutoRedirect                 types.Bool   `tfsdk:"auto_redirect"`
	AdditionalAudiences          types.Set    `tfsdk:"additional_audiences"`
	AdditionalScopes             types.Set    `tfsdk:"additional_scopes"`
	GroupsClaim                  types.String `tfsdk:"groups_claim"`
	AllowedGroups                types.Set    `tfsdk:"allowed_groups"`
	AdminGroups                  types.Set    `tfsdk:"admin_groups"`
	TokenExchangeEnabled         types.Bool   `tfsdk:"token_exchange_enabled"`
	TokenExchangeAudiences       types.Set    `tfsdk:"token_exchange_audiences"`
	TokenExchangeMaxTokenAgeSecs types.Int64  `tfsdk:"token_exchange_max_token_age_secs"`
	EncryptionKey                types.String `tfsdk:"encryption_key"`
	RedirectUri                  types.String `tfsdk:"redirect_uri"`
	CreatedAt                    types.String `tfsdk:"created_at"`
	UpdatedAt                    types.String `tfsdk:"updated_at"`
}

func (d *loginProviderDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_login_provider"
}

func (d *loginProviderDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up a stored login provider by `id` (its auth id, or its `loginprov_...` " +
			"record id) or `name`. Providers from the Core config are not stored, and not found here. " +
			"Super admin only (the listing carries the providers' configuration).",
		Attributes: map[string]schema.Attribute{
			"id":                                lookupString("The provider id on the auth api, or the Cicada record id (`loginprov_...`)."),
			"record_id":                         computedString("The Cicada record id (`loginprov_...`)."),
			"name":                              lookupString("The provider name."),
			"slug":                              computedString("The slug naming the provider in its urls."),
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
			"encryption_key":                    computedString("The encryption key the client secret is encrypted under, when one is stored."),
			"redirect_uri":                      computedString("The redirect / callback URI registered at the provider."),
			"created_at":                        computedString("Creation time (ISO 8601)."),
			"updated_at":                        computedString("Last update time (ISO 8601)."),
		},
	}
}

func (d *loginProviderDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return exactlyOneOf("id", "name")
}

func (d *loginProviderDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m loginProviderDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	var records []client.LoginProvider
	if err := d.client.Read(ctx, "ListLoginProviders", map[string]any{}, &records); err != nil {
		res.Diagnostics.AddError("Failed to list login providers", err.Error())
		return
	}
	var found *client.LoginProvider
	for i := range records {
		p := &records[i]
		if !m.Id.IsNull() && (p.ProviderId == m.Id.ValueString() || p.Id == m.Id.ValueString()) ||
			!m.Name.IsNull() && p.Name == m.Name.ValueString() {
			found = p
			break
		}
	}
	if found == nil {
		res.Diagnostics.AddError("Login provider not found", "No stored login provider matches the lookup.")
		return
	}
	fillLoginProviderDataSource(ctx, &m, found, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

func fillLoginProviderDataSource(ctx context.Context, m *loginProviderDataSourceModel, p *client.LoginProvider, diags *diag.Diagnostics) {
	if p.Config == nil {
		diags.AddError("Login provider configuration withheld",
			"The API only hands a provider's configuration to super admins: use a super-admin key.")
		return
	}
	params := p.Config.Params
	m.Id = types.StringValue(p.ProviderId)
	m.RecordId = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Slug = types.StringValue(p.Slug)
	m.Kind = types.StringValue(p.Config.Kind)
	m.Enabled = types.BoolValue(p.Enabled)
	m.RegistrationDisabled = types.BoolValue(p.RegistrationDisabled)
	m.ClientId = types.StringValue(params.ClientId)
	m.SecretSet = types.BoolValue(p.SecretSet)
	m.ProviderUrl = types.StringValue(params.Provider)
	m.RedirectHost = types.StringValue(params.RedirectHost)
	m.UseFullEmail = types.BoolValue(params.UseFullEmail)
	m.AutoRedirect = types.BoolValue(params.AutoRedirect)
	m.AdditionalAudiences = stringSetValue(ctx, params.AdditionalAudiences, diags)
	m.AdditionalScopes = stringSetValue(ctx, params.AdditionalScopes, diags)
	m.GroupsClaim = types.StringValue(params.GroupsClaim)
	m.AllowedGroups = stringSetValue(ctx, params.AllowedGroups, diags)
	m.AdminGroups = stringSetValue(ctx, params.AdminGroups, diags)
	m.TokenExchangeEnabled = types.BoolValue(p.TokenExchange.Enabled)
	m.TokenExchangeAudiences = stringSetValue(ctx, p.TokenExchange.Audiences, diags)
	m.TokenExchangeMaxTokenAgeSecs = types.Int64Value(p.TokenExchange.MaxTokenAgeSecs)
	m.EncryptionKey = types.StringPointerValue(p.EncryptionKey)
	m.RedirectUri = types.StringValue(p.RedirectUri)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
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
	CreatedAt       types.String `tfsdk:"created_at"`
	UpdatedAt       types.String `tfsdk:"updated_at"`
}

func (d *trustedIssuerDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_trusted_issuer"
}

func (d *trustedIssuerDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up a stored trusted issuer by `id` (its auth id, or its `issuer_...` " +
			"record id) or `name`. Issuers from the Core config are not stored, and not found here. " +
			"Admin only.",
		Attributes: map[string]schema.Attribute{
			"id":                 lookupString("The issuer id on the auth api, or the Cicada record id (`issuer_...`)."),
			"record_id":          computedString("The Cicada record id (`issuer_...`)."),
			"name":               lookupString("The issuer name."),
			"enabled":            computedBool("Whether the issuer's workloads can exchange tokens."),
			"issuer_url":         computedString("The issuer url (`iss`)."),
			"keys_source":        computedString("`Discovery`, `JwksUri` or `Static`."),
			"keys":               computedString("The JWKS url (`JwksUri`) or JWKS json (`Static`); empty for `Discovery`."),
			"audiences":          computedStringSet("The audiences the tokens must carry."),
			"max_token_age_secs": computedInt64("The maximum age of an accepted token (0: until it expires)."),
			"rule_names":         computedStringList("The names of the issuer's rules, in order."),
			"created_at":         computedString("Creation time (ISO 8601)."),
			"updated_at":         computedString("Last update time (ISO 8601)."),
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
	var records []client.TrustedIssuerRecord
	if err := d.client.Read(ctx, "ListTrustedIssuers", map[string]any{}, &records); err != nil {
		res.Diagnostics.AddError("Failed to list trusted issuers", err.Error())
		return
	}
	var found *client.TrustedIssuerRecord
	for i := range records {
		r := &records[i]
		if !m.Id.IsNull() && (r.IssuerId == m.Id.ValueString() || r.Id == m.Id.ValueString()) ||
			!m.Name.IsNull() && r.Issuer.Name == m.Name.ValueString() {
			found = r
			break
		}
	}
	if found == nil {
		res.Diagnostics.AddError("Trusted issuer not found", "No stored trusted issuer matches the lookup.")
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
	m.CreatedAt = types.StringValue(found.CreatedAt)
	m.UpdatedAt = types.StringValue(found.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}
