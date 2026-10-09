package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                   = &loginProviderResource{}
	_ resource.ResourceWithConfigure      = &loginProviderResource{}
	_ resource.ResourceWithImportState    = &loginProviderResource{}
	_ resource.ResourceWithValidateConfig = &loginProviderResource{}
)

// ExternalLoginKind, checked by TestEnumsMatchTheApiTypes.
var loginProviderKinds = []string{"Oidc", "Github", "Google"}

func newLoginProviderResource() resource.Resource { return &loginProviderResource{} }

type loginProviderResource struct{ baseResource }

// loginProviderRecordModel holds the attributes the resource and the
// data source both map from Cicada's record of a provider (fromApi):
// everything but the resource's write-only `client_secret` and the
// data source's `secret_set`.
type loginProviderRecordModel struct {
	Id                           types.String `tfsdk:"id"`
	RecordId                     types.String `tfsdk:"record_id"`
	Name                         types.String `tfsdk:"name"`
	Slug                         types.String `tfsdk:"slug"`
	Kind                         types.String `tfsdk:"kind"`
	Enabled                      types.Bool   `tfsdk:"enabled"`
	RegistrationDisabled         types.Bool   `tfsdk:"registration_disabled"`
	ClientId                     types.String `tfsdk:"client_id"`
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

type loginProviderModel struct {
	loginProviderRecordModel
	ClientSecret types.String `tfsdk:"client_secret"`
	// The write-only twin of `client_secret` (see secretInput).
	ClientSecretWo        types.String `tfsdk:"client_secret_wo"`
	ClientSecretWoVersion types.Int64  `tfsdk:"client_secret_wo_version"`
}

// clientSecretInput is the client secret, in either form.
func (m *loginProviderModel) clientSecretInput() secretInput {
	return secretInput{"client_secret", m.ClientSecret, m.ClientSecretWo, m.ClientSecretWoVersion}
}

func (m *loginProviderModel) writeOnly() map[string]*types.String {
	return map[string]*types.String{"client_secret_wo": &m.ClientSecretWo}
}

// The write-only twin of the client secret (see writeOnlyTwin).
var loginProviderClientSecretWo, loginProviderClientSecretWoVersion = writeOnlyTwin("client_secret",
	"Cicada stores it as it stores `client_secret`, and an update sends it when the version changes (or on a "+
		"switch between `client_secret` and `client_secret_wo`) or with a new `provider_url`, and never otherwise; "+
		"removing it (with its version) clears the stored secret, as removing `client_secret` does")

// fromApi maps Cicada's record of the provider. `enabled` is the
// configured flag. The resource's `client_secret` (or its twin) is
// never returned by the API, so it is kept from config / state.
func (m *loginProviderRecordModel) fromApi(ctx context.Context, p *client.LoginProvider, diags *diag.Diagnostics) {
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
	m.Enabled = types.BoolValue(params.Enabled)
	m.RegistrationDisabled = types.BoolValue(p.RegistrationDisabled)
	m.ClientId = types.StringValue(params.ClientId)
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

func (r *loginProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_login_provider"
}

func (r *loginProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "An external login provider users log in with: an OIDC provider, or a GitHub " +
			"or Google OAuth app, stored on the Cicada database next to the ones from the Core config " +
			"(which are read only and have no resource).\n\n" +
			"Managing login providers needs a **super-admin** api key or signing key (403 otherwise; " +
			"the auth api's own requests, which take a key for these alone): a provider can sign users up and, " +
			"through `admin_groups`, make them admins. The provider's urls name it by " +
			"`slug`, derived from the name unless set; `redirect_uri` is the callback URI to register at " +
			"the provider. The client secret is stored encrypted under the app key (see " +
			"`cicada_encryption_key`'s `app`; never a fallback key, so a secret is refused with 409 until " +
			"an app key is chosen) and never read back; `client_secret_wo` keeps it out of the Terraform state " +
			"too. Only `kind` forces a replacement. " +
			"Destroying deletes the provider and every user's link to it, so users whose only login it " +
			"was can no longer log in.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The provider id the auth api generated (16 characters), stored on the " +
					"users' links. Never reused, and unlike `slug` (which the login urls carry) never changes.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"record_id": schema.StringAttribute{
				MarkdownDescription: "The Cicada record id (`loginprov_...`), which the audit log and the " +
					"encryption key requests name the provider by.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The display name, eg. shown on the login button.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace},
			},
			"slug": schema.StringAttribute{
				MarkdownDescription: "Names the provider in its login and redirect URIs " +
					"(`/auth/external/{slug}/callback`): lowercase letters, digits and single hyphens, " +
					"unique among the providers. Derived from the name when unset (`Company SSO` → " +
					"`company-sso`), and kept across renames. Changing it changes `redirect_uri`.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators: []validator.String{
					stringvalidator.RegexMatches(slugPattern, "lowercase letters, digits and single hyphens"),
					stringvalidator.LengthAtMost(64),
				},
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "`Oidc`, `Github` or `Google`.",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf(loginProviderKinds...)},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether users can log in with the provider. Defaults to `true`. " +
					"`Github` / `Google` providers need a `client_secret` (or `client_secret_wo`) to be enabled.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"registration_disabled": schema.BoolAttribute{
				MarkdownDescription: "Only users who already have an account (or a link to the provider) " +
					"can log in with it: no sign ups. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"client_id": schema.StringAttribute{
				MarkdownDescription: "The client id registered at the provider.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace},
			},
			"client_secret": schema.StringAttribute{
				MarkdownDescription: "The client secret, stored on the Cicada database encrypted under " +
					"the app key (`encryption_key`). Never read back from the API, but kept in the state " +
					"(sensitive, in plain text in the state file): `client_secret_wo` keeps it out. At most one of " +
					"`client_secret` / `client_secret_wo`. Optional for " +
					"`Oidc` providers using PKCE only. Removing it from the config clears the stored secret, " +
					"while a secret Terraform never held (an imported provider's, or one entered on the " +
					"provider's page while the config sets none) is kept. " +
					"An update sends it only when it changes, or with a new `provider_url` (which needs the " +
					"secret again), so a secret rotated outside Terraform (on the provider's page) is not " +
					"reverted by unrelated updates; while Cicada cannot decrypt the stored secret (its " +
					"encryption key unavailable), it refuses an update keeping it (409).",
				Optional:   true,
				Sensitive:  true,
				Validators: []validator.String{stringvalidator.ConflictsWith(path.MatchRoot("client_secret_wo"))},
			},
			"client_secret_wo":         loginProviderClientSecretWo,
			"client_secret_wo_version": loginProviderClientSecretWoVersion,
			"provider_url": schema.StringAttribute{
				MarkdownDescription: "`Oidc` kind (required): the issuer address, as reachable from the " +
					"Cicada Core server. It must serve `/.well-known/openid-configuration`. A change keeps " +
					"every user's link to the provider (users are matched by their subject at the new " +
					"issuer): only repoint it at the same identity provider at a new address, and create " +
					"a new provider for another one.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"redirect_host": schema.StringAttribute{
				MarkdownDescription: "`Oidc` kind: the provider address users are redirected to in their " +
					"browser, if it differs from `provider_url`. Host only, without a path.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"use_full_email": schema.BoolAttribute{
				MarkdownDescription: "`Oidc` kind: keep the `@domain` in usernames. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"auto_redirect": schema.BoolAttribute{
				MarkdownDescription: "`Oidc` kind: send users straight to the provider instead of showing " +
					"the login page. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"additional_audiences": schema.SetAttribute{
				MarkdownDescription: "`Oidc` kind: audiences the provider sets on its tokens other than the " +
					"client id.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
			},
			"additional_scopes": schema.SetAttribute{
				MarkdownDescription: "`Oidc` kind: scopes requested on top of openid, profile and email " +
					"(the `groups` scope is requested automatically when the provider advertises it).",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
			},
			"groups_claim": schema.StringAttribute{
				MarkdownDescription: "`Oidc` kind: the claim holding the user's groups, mapped onto the " +
					"user's groups on every login. Nested claims use a dotted path " +
					"(`realm_access.roles`). Defaults to `groups` when `allowed_groups` or " +
					"`admin_groups` are set.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"allowed_groups": schema.SetAttribute{
				MarkdownDescription: "`Oidc` kind: only members of one of these groups (or an admin group) " +
					"can log in. Empty allows everyone.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
			},
			"admin_groups": schema.SetAttribute{
				MarkdownDescription: "`Oidc` kind: members of these groups are Cicada admins for as long as " +
					"they are members.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
			},
			"token_exchange_enabled": schema.BoolAttribute{
				MarkdownDescription: "Let clients holding a token of a user from this provider (eg. a CLI) " +
					"exchange it for a Cicada token at `POST /auth/token`, without a browser. Not " +
					"available for `Github` providers. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"token_exchange_audiences": schema.SetAttribute{
				MarkdownDescription: "Client ids of other apps at the provider whose tokens are accepted " +
					"for exchange, in addition to `client_id`. Anyone holding a valid token of a user " +
					"issued to one of them can log in as the user.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators: []validator.Set{
					setvalidator.SizeAtMost(16),
					setvalidator.ValueStringsAre(noSurroundingSpace),
				},
			},
			"token_exchange_max_token_age_secs": schema.Int64Attribute{
				MarkdownDescription: "Only accept tokens issued at most this many seconds ago for " +
					"exchange. `0` (the default) accepts them until they expire.",
				Optional:   true,
				Computed:   true,
				Default:    int64default.StaticInt64(0),
				Validators: []validator.Int64{int64validator.AtLeast(0)},
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The encryption key (`enckey_...`) the client secret rests under: the " +
					"app key (see `cicada_encryption_key`'s `app`). A new or changed secret is sealed under " +
					"the app key (while none is chosen, under the default key if it loads by itself, else the " +
					"most recently created key which does), and choosing an app key moves the secret onto " +
					"it. Null while no secret is stored.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{clientSecretKeyModifier{}},
			},
			"redirect_uri": schema.StringAttribute{
				MarkdownDescription: "The redirect / callback URI to register at the provider " +
					"(`{host}/auth/external/{slug}/callback`).",
				Computed: true,
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

// clientSecretKeyModifier plans the computed `encryption_key` as null
// when the apply leaves no client secret stored: none is configured,
// and either state held one (the config dropped it, so the update
// clears it: clearClientSecret) or none is stored (a null key in
// state). Otherwise the framework's plan stands: the state value while
// the provider is unchanged, unknown on any update. That includes a
// secret stored without Terraform holding it (an imported provider's,
// or one entered on the provider's page while the config sets none),
// which an update keeps: nulling the key for it planned a change on
// every plan which no apply made. An update sending the secret
// (clientSecretToSend) has the server seal a changed one under the app
// key, which may not be the key it rested under, and choosing another
// app key in the same apply moves the stored secret onto that key.
type clientSecretKeyModifier struct{}

func (clientSecretKeyModifier) Description(context.Context) string {
	return "Null when no client secret stays stored, else set by the server (the app key)."
}

func (m clientSecretKeyModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (clientSecretKeyModifier) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	// Either form, the twin by its version (a plan or a state never
	// holds the twin); held stays unset at creation, which has no
	// state.
	planned := secretInputOf(ctx, req.Plan, "client_secret", &res.Diagnostics)
	var held secretInput
	if !req.State.Raw.IsNull() {
		held = secretInputOf(ctx, req.State, "client_secret", &res.Diagnostics)
	}
	if res.Diagnostics.HasError() || planned.set() {
		return
	}
	if clearClientSecret(planned, held) || req.StateValue.IsNull() {
		res.PlanValue = types.StringNull()
	}
}

// validateLoginProvider rejects the kind-dependent combinations the
// API would refuse, at plan time and again before a request is sent.
func validateLoginProvider(m *loginProviderModel, diags *diag.Diagnostics) {
	if m.Kind.IsUnknown() {
		return
	}
	oidcOnly := !m.ProviderUrl.IsNull() && !m.ProviderUrl.IsUnknown() && m.ProviderUrl.ValueString() != "" ||
		!m.RedirectHost.IsNull() && !m.RedirectHost.IsUnknown() && m.RedirectHost.ValueString() != "" ||
		m.UseFullEmail.ValueBool() || m.AutoRedirect.ValueBool() ||
		!m.GroupsClaim.IsNull() && !m.GroupsClaim.IsUnknown() && m.GroupsClaim.ValueString() != "" ||
		knownNonEmptySet(m.AdditionalAudiences) || knownNonEmptySet(m.AdditionalScopes) ||
		knownNonEmptySet(m.AllowedGroups) || knownNonEmptySet(m.AdminGroups)
	switch m.Kind.ValueString() {
	case "Oidc":
		if !m.ProviderUrl.IsUnknown() && (m.ProviderUrl.IsNull() || m.ProviderUrl.ValueString() == "") {
			diags.AddAttributeError(path.Root("provider_url"), "Missing OIDC provider url",
				"`Oidc` providers require `provider_url`.")
		}
	default:
		if oidcOnly {
			diags.AddAttributeError(path.Root("kind"), "Config is only valid for Oidc login providers",
				"`provider_url`, `redirect_host`, `use_full_email`, `auto_redirect`, `additional_audiences`, "+
					"`additional_scopes`, `groups_claim`, `allowed_groups` and `admin_groups` only apply to `Oidc` providers.")
		}
		// `enabled` defaults to true, and the raw config ValidateConfig
		// sees holds an omitted attribute as null, not the default.
		enabled := m.Enabled.IsNull() || !m.Enabled.IsUnknown() && m.Enabled.ValueBool()
		if enabled && !m.clientSecretInput().set() {
			diags.AddAttributeError(path.Root("client_secret"), "Missing client secret",
				"`"+m.Kind.ValueString()+"` providers need a `client_secret` (or `client_secret_wo`) to be enabled.")
		}
		if m.Kind.ValueString() == "Github" && m.TokenExchangeEnabled.ValueBool() {
			diags.AddAttributeError(path.Root("token_exchange_enabled"), "Token exchange is not available for Github providers",
				"GitHub issues no signed tokens for user logins.")
		}
	}
}

func knownNonEmptySet(s types.Set) bool {
	return !s.IsNull() && !s.IsUnknown() && len(s.Elements()) > 0
}

func (r *loginProviderResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var config loginProviderModel
	res.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if res.Diagnostics.HasError() {
		return
	}
	validateLoginProvider(&config, &res.Diagnostics)
}

// providerBody is the auth api's provider request body (create and
// update share it): the kind's parameters, the OIDC ones only for
// `Oidc`. `secret` is the client secret to send: the planned one,
// or empty to keep the stored one.
func providerBody(ctx context.Context, m *loginProviderModel, secret string, diags *diag.Diagnostics) map[string]any {
	params := map[string]any{
		"enabled":       m.Enabled.ValueBool(),
		"client_id":     m.ClientId.ValueString(),
		"client_secret": secret,
	}
	if m.Kind.ValueString() == "Oidc" {
		params["provider"] = m.ProviderUrl.ValueString()
		params["redirect_host"] = m.RedirectHost.ValueString()
		params["use_full_email"] = m.UseFullEmail.ValueBool()
		params["auto_redirect"] = m.AutoRedirect.ValueBool()
		params["additional_audiences"] = stringSetToSlice(ctx, m.AdditionalAudiences, diags)
		params["additional_scopes"] = stringSetToSlice(ctx, m.AdditionalScopes, diags)
		params["groups_claim"] = m.GroupsClaim.ValueString()
		params["allowed_groups"] = stringSetToSlice(ctx, m.AllowedGroups, diags)
		params["admin_groups"] = stringSetToSlice(ctx, m.AdminGroups, diags)
	}
	slug := ""
	if !m.Slug.IsNull() && !m.Slug.IsUnknown() {
		slug = m.Slug.ValueString()
	}
	return map[string]any{
		"name":                  m.Name.ValueString(),
		"slug":                  slug,
		"registration_disabled": m.RegistrationDisabled.ValueBool(),
		"token_exchange": map[string]any{
			"enabled":            m.TokenExchangeEnabled.ValueBool(),
			"audiences":          stringSetToSlice(ctx, m.TokenExchangeAudiences, diags),
			"max_token_age_secs": m.TokenExchangeMaxTokenAgeSecs.ValueInt64(),
		},
		"config": map[string]any{
			"kind":   m.Kind.ValueString(),
			"params": params,
		},
	}
}

// clearClientSecret: a secret in state (in either form) which the plan
// no longer has is cleared server side (an empty secret would keep
// it).
func clearClientSecret(plan, state secretInput) bool {
	return !plan.set() && state.set()
}

// clientSecretToSend is the client secret an update sends: the
// configured one when it differs from state (a new secret, a new twin
// version, a switch between the forms, or the first update after an
// import, which state holds none of) or when the OIDC `provider_url`
// changes, which the auth api accepts only with the secret entered
// again (so a stored secret never reaches another issuer); otherwise
// "", which keeps the stored secret. Core never returns the secret, so
// one rotated outside Terraform (on the provider's page) shows no
// drift: re-sending the configured one on every update would revert it
// with any unrelated change.
func clientSecretToSend(plan, state *loginProviderModel) string {
	secret := plan.clientSecretInput()
	if !secret.set() || secret.equal(state.clientSecretInput()) && plan.ProviderUrl.Equal(state.ProviderUrl) {
		return ""
	}
	return secret.configuredString()
}

// undecryptableClientSecret is part of Cicada Core's refusal (409) to
// keep a stored client secret it cannot decrypt (its encryption key
// unavailable) on an update which sends none.
const undecryptableClientSecret = "cannot be decrypted right now"

// loginProviderIdMatch matches a provider by its auth id or its
// record id, either of which identifies it.
func loginProviderIdMatch(id string) func(*client.LoginProvider) bool {
	return func(p *client.LoginProvider) bool { return p.ProviderId == id || p.Id == id }
}

// settle re-reads the record after a create / update and fills the
// model.
func (r *loginProviderResource) settle(ctx context.Context, plan *loginProviderModel, providerId string, diags *diag.Diagnostics) {
	if record := storedAfterWrite(ctx, r.client, "ListLoginProviders", "login provider", providerId, loginProviderIdMatch(providerId), diags); record != nil {
		plan.fromApi(ctx, record, diags)
	}
}

func (r *loginProviderResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan loginProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	configuredWriteOnly(ctx, req.Config, plan.writeOnly(), &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	validateLoginProvider(&plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	body := providerBody(ctx, &plan, plan.clientSecretInput().configuredString(), &res.Diagnostics)
	forgetWriteOnly(plan.writeOnly())
	if res.Diagnostics.HasError() {
		return
	}
	var item client.ExternalLoginProviderListItem
	if err := r.client.Manage(ctx, "CreateExternalLoginProvider", body, &item); err != nil {
		res.Diagnostics.AddError("Failed to create login provider", err.Error())
		return
	}
	r.settle(ctx, &plan, item.Provider.Id, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		// The provider exists: track it (tainted) rather than leave
		// an orphan the next apply collides with.
		plan.fromItem(&item)
		res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// fromItem fills the model from a create / update response alone,
// with placeholders for what only the record knows: enough state to
// keep tracking the provider when the record can't be read.
func (m *loginProviderModel) fromItem(item *client.ExternalLoginProviderListItem) {
	m.Id = types.StringValue(item.Provider.Id)
	m.Slug = types.StringValue(item.Provider.Slug)
	m.RedirectUri = types.StringValue(item.RedirectUri)
	m.RecordId = types.StringValue("")
	m.EncryptionKey = types.StringNull()
	m.CreatedAt = types.StringValue("")
	m.UpdatedAt = types.StringValue("")
}

func (r *loginProviderResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state loginProviderModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	record, err := findStoredOne(ctx, r.client, "ListLoginProviders", loginProviderIdMatch(state.Id.ValueString()))
	if err != nil {
		res.Diagnostics.AddError("Failed to read login provider", err.Error())
		return
	}
	if record == nil {
		res.State.RemoveResource(ctx)
		return
	}
	state.fromApi(ctx, record, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *loginProviderResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state loginProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	configuredWriteOnly(ctx, req.Config, plan.writeOnly(), &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	validateLoginProvider(&plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	// The secret travels only when it (or its twin's version) changes,
	// or with a new provider url (clientSecretToSend); an empty one
	// keeps the stored secret.
	secret := clientSecretToSend(&plan, &state)
	body := providerBody(ctx, &plan, secret, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	body["id"] = state.Id.ValueString()
	body["clear_client_secret"] = clearClientSecret(plan.clientSecretInput(), state.clientSecretInput())
	forgetWriteOnly(plan.writeOnly())
	var item client.ExternalLoginProviderListItem
	if err := r.client.Manage(ctx, "UpdateExternalLoginProvider", body, &item); err != nil {
		detail := err.Error()
		if secret == "" && strings.Contains(detail, undecryptableClientSecret) {
			detail += "\n\nThe provider only sends `client_secret` when it changes (or `client_secret_wo_version` does, " +
				"or with a new `provider_url`), so this update kept the stored secret, which Cicada cannot decrypt: make its " +
				"encryption key available (eg. initialize a `Memory` key) and apply again, or enter the secret " +
				"again on the provider's page in the UI."
		}
		res.Diagnostics.AddError("Failed to update login provider", detail)
		return
	}
	r.settle(ctx, &plan, item.Provider.Id, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *loginProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var id types.String
	res.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("id"), &id)...)
	if res.Diagnostics.HasError() {
		return
	}
	deleteManaged(ctx, r.client, "DeleteExternalLoginProvider", id.ValueString(), "login provider", &res.Diagnostics)
}
