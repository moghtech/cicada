package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                   = &secretProviderResource{}
	_ resource.ResourceWithConfigure      = &secretProviderResource{}
	_ resource.ResourceWithImportState    = &secretProviderResource{}
	_ resource.ResourceWithValidateConfig = &secretProviderResource{}
)

func newSecretProviderResource() resource.Resource { return &secretProviderResource{} }

type secretProviderResource struct{ baseResource }

type secretProviderModel struct {
	Id            types.String `tfsdk:"id"`
	Name          types.String `tfsdk:"name"`
	Kind          types.String `tfsdk:"kind"`
	Endpoint      types.String `tfsdk:"endpoint"`
	AuthEndpoint  types.String `tfsdk:"auth_endpoint"`
	CredentialId  types.String `tfsdk:"credential_id"`
	Credential    types.String `tfsdk:"credential"`
	Password      types.String `tfsdk:"password"`
	EncryptionKey types.String `tfsdk:"encryption_key"`
	TokenPath     types.String `tfsdk:"token_path"`
	CacheTtlSecs  types.Int64  `tfsdk:"cache_ttl_secs"`
	CreatedAt     types.String `tfsdk:"created_at"`
	UpdatedAt     types.String `tfsdk:"updated_at"`
}

// fromApi maps the record. `credential` and `password` are never
// returned by the API, so they are kept from config / state.
func (m *secretProviderModel) fromApi(p *client.SecretProvider) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Kind = types.StringValue(p.Kind)
	m.Endpoint = types.StringValue(p.Endpoint)
	m.AuthEndpoint = types.StringPointerValue(p.AuthEndpoint)
	m.CredentialId = types.StringPointerValue(p.CredentialId)
	m.EncryptionKey = types.StringPointerValue(p.EncryptionKey)
	m.TokenPath = types.StringPointerValue(p.TokenPath)
	m.CacheTtlSecs = types.Int64Value(p.CacheTtlSecs)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
}

func (r *secretProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_secret_provider"
}

func (r *secretProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada secret provider: the connection to an external secret manager — the " +
			"store endpoint and one credential. Which remote locations (mode + path) serve which secret " +
			"environments is configured per `cicada_secret_mapping`, so one credential serves any number " +
			"of paths on the same store.\n\n" +
			"- `Vault` providers read a HashiCorp Vault or OpenBao KV v2 secrets engine, authenticated with " +
			"a token, or via AppRole login when `credential_id` is set.\n" +
			"- `Barbican` providers read secret payloads from an OpenStack Key Manager, authenticated " +
			"against Keystone with an application credential.\n" +
			"- `Bitwarden` providers read items from a Bitwarden or Vaultwarden Password Manager vault, " +
			"logged in with a personal API key (`credential_id` + `credential`) and unlocked with the " +
			"account master password (`password`) — the vault is end-to-end encrypted, so Core decrypts " +
			"items client side.\n\n" +
			"The provider credential is supplied exactly one of two ways: `credential` stores it on the " +
			"Cicada database, envelope encrypted under an encryption key; `token_path` reads it from a " +
			"file on the Cicada Core host on use, so it can be rotated externally. A `Bitwarden` credential " +
			"has two parts: inline as `credential` + `password`, or a `token_path` JSON file holding both.\n\n" +
			"Beyond reading values, Vault credentials should be allowed `list` on `{mount}/metadata/...` " +
			"of Path mode mappings (name enumeration for env file exports and mounts) and `read` on " +
			"`{mount}/metadata/...` (change metadata, so periphery mounts only re-read contents when " +
			"something changed) — see the Credential permissions section of the Secrets docs. Barbican " +
			"needs nothing beyond its standard list + payload read access; Bitwarden needs the account to " +
			"see the items its mappings resolve (own vault, or shared through a collection).\n\n" +
			"Creating the provider verifies the credential against the remote store, so the store must be " +
			"reachable from Cicada Core at apply time. Only `kind` forces a replacement; everything else " +
			"updates in place (updates drop cached values). A destroy archives the provider: resolution " +
			"through its mappings is suspended, but the mappings keep their environment claims until the " +
			"provider is permanently deleted from the Archive page (which deletes them).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The secret provider id (`secprov_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the secret provider. Must be unique.",
				Required:            true,
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "`Vault` (also OpenBao), `Barbican` or `Bitwarden` (also Vaultwarden).",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf(secretProviderKinds...)},
			},
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "`Vault` kind: the server address, eg. `https://vault.example.com:8200`. " +
					"`Barbican` kind: the Key Manager endpoint, eg. `https://keymanager.example.com:9311`. " +
					"`Bitwarden` kind: the server base address serving `/api` and `/identity` — the " +
					"Vaultwarden address, or `https://vault.bitwarden.com` / `https://vault.bitwarden.eu`.",
				Required: true,
			},
			"auth_endpoint": schema.StringAttribute{
				MarkdownDescription: "`Barbican` kind (required): the Keystone identity endpoint " +
					"used to authenticate, eg. `https://keystone.example.com:5000`. `Bitwarden` kind " +
					"(optional): the identity server base address when it differs from " +
					"`{endpoint}/identity`, eg. `https://identity.bitwarden.com`. Not valid for other kinds.",
				Optional: true,
			},
			"credential_id": schema.StringAttribute{
				MarkdownDescription: "`Vault` kind (optional): the AppRole role id; the provider then logs in " +
					"through `auth/approle/login` and `token_path` holds the secret id. " +
					"`Barbican` kind (required): the Keystone application credential id (UUID). " +
					"`Bitwarden` kind (required): the personal API key client id (`user.<uuid>`).",
				Optional: true,
			},
			"credential": schema.StringAttribute{
				MarkdownDescription: "The provider credential, stored on the Cicada database encrypted " +
					"under `encryption_key`. `Vault` kind: the Vault token, or the AppRole secret id when " +
					"`credential_id` is set. `Barbican` kind: the application credential secret. " +
					"`Bitwarden` kind: the API key client secret, with the master password in `password`. " +
					"Write-only: never read back from the API. Exactly one of `credential` / `token_path` " +
					"must be set.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.ExactlyOneOf(path.MatchRoot("token_path")),
				},
			},
			"password": schema.StringAttribute{
				MarkdownDescription: "`Bitwarden` kind only (required alongside `credential`): the account " +
					"master password, stored encrypted together with `credential` — the vault is end-to-end " +
					"encrypted, so the API key alone cannot read it. Write-only: never read back from the " +
					"API. Not used with `token_path` (the file carries both parts).",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.AlsoRequires(path.MatchRoot("credential")),
				},
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The encryption key (`enckey_...`) `credential` is encrypted under. " +
					"Defaults to the last created key. Only valid with `credential`; null when `token_path` " +
					"is used.",
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.AlsoRequires(path.MatchRoot("credential")),
				},
				PlanModifiers: []planmodifier.String{credentialEncryptionKeyModifier{}},
			},
			"token_path": schema.StringAttribute{
				MarkdownDescription: "`Vault` kind: path to a file on the Cicada Core host containing the " +
					"Vault token, or the AppRole secret id when `credential_id` is set. `Barbican` kind: " +
					"path to a file on the Cicada Core host containing the application credential secret. " +
					"`Bitwarden` kind: path to a JSON file on the Cicada Core host holding both parts of the " +
					"credential, `{\"client_secret\": \"...\", \"password\": \"...\"}`. " +
					"The file is read on use, so it can be rotated externally. Exactly one of `credential` " +
					"/ `token_path` must be set.",
				Optional: true,
			},
			"cache_ttl_secs": schema.Int64Attribute{
				MarkdownDescription: "How long fetched values are served from the Cicada Core memory cache " +
					"before being fetched again, in seconds. Defaults to `120`.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

// credentialEncryptionKeyModifier plans the computed `encryption_key`
// to match what the API will store: null in `token_path` mode, the
// key already in state while it stays inline, and unknown when a
// credential is first stored without an explicit key (the server
// picks the default).
type credentialEncryptionKeyModifier struct{}

func (credentialEncryptionKeyModifier) Description(ctx context.Context) string {
	return "Tracks the credential's encryption key across credential source changes."
}

func (m credentialEncryptionKeyModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (credentialEncryptionKeyModifier) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	// An explicit config value stands as planned.
	if !req.ConfigValue.IsNull() {
		return
	}
	var credential types.String
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("credential"), &credential)...)
	if res.Diagnostics.HasError() {
		return
	}
	if credential.IsNull() {
		// token_path mode: the API stores no key.
		res.PlanValue = types.StringNull()
		return
	}
	if !req.StateValue.IsNull() {
		res.PlanValue = req.StateValue
	} else {
		res.PlanValue = types.StringUnknown()
	}
}

// validateSecretProvider rejects the kind-dependent config
// combinations the API would refuse (or, on update, silently drop),
// at plan time (ValidateConfig) and again before the create / update
// request is sent, once every value is known. The kind-independent
// rules are schema validators.
func validateSecretProvider(m *secretProviderModel, diags *diag.Diagnostics) {
	if m.Kind.IsUnknown() {
		return
	}
	kind := m.Kind.ValueString()
	switch kind {
	case "Barbican":
		if m.AuthEndpoint.IsNull() || m.CredentialId.IsNull() {
			diags.AddAttributeError(path.Root("kind"), "Missing Barbican connection config",
				"`Barbican` providers require `auth_endpoint` and `credential_id`.")
		}
	}
	validateBitwardenCredential(kind, m.CredentialId, m.Credential, m.Password, "secret", diags)
	if !kindUsesAuthEndpoint(kind) && !m.AuthEndpoint.IsNull() {
		diags.AddAttributeError(path.Root("auth_endpoint"), "Config is only valid for Barbican and Bitwarden secret providers",
			"`auth_endpoint` only applies to `Barbican` and `Bitwarden` providers.")
	}
}

func (r *secretProviderResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var config secretProviderModel
	res.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if res.Diagnostics.HasError() {
		return
	}
	validateSecretProvider(&config, &res.Diagnostics)
}

func (r *secretProviderResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan secretProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	validateSecretProvider(&plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"name":           plan.Name.ValueString(),
		"kind":           plan.Kind.ValueString(),
		"endpoint":       plan.Endpoint.ValueString(),
		"auth_endpoint":  optString(plan.AuthEndpoint),
		"credential_id":  optString(plan.CredentialId),
		"credential":     optString(plan.Credential),
		"password":       optString(plan.Password),
		"encryption_key": optString(plan.EncryptionKey),
		"token_path":     optString(plan.TokenPath),
		"cache_ttl_secs": optInt64(plan.CacheTtlSecs),
	}
	var provider client.SecretProvider
	if err := r.client.Write(ctx, "CreateSecretProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to create secret provider", err.Error())
		return
	}
	plan.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *secretProviderResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state secretProviderModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	provider, ok := readEntity[client.SecretProvider](ctx, r.client, "GetSecretProvider", map[string]any{"id": state.Id.ValueString()}, "secret provider", res)
	if !ok {
		return
	}
	state.fromApi(provider)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *secretProviderResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state secretProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	// The kind-specific fields below are only sent for their kind, so
	// an invalid combination would otherwise be dropped silently and
	// fail the apply as inconsistent.
	validateSecretProvider(&plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"id":             state.Id.ValueString(),
		"name":           plan.Name.ValueString(),
		"endpoint":       plan.Endpoint.ValueString(),
		"cache_ttl_secs": optInt64(plan.CacheTtlSecs),
	}
	// Exactly one credential source is set (schema validated). The
	// API treats each as a switch to that source, so re-sending the
	// planned one keeps the stored credential in sync and applies
	// source / key changes. `password` (Bitwarden) is the second
	// part of the same inline credential and travels with it.
	if !plan.Credential.IsNull() {
		body["credential"] = plan.Credential.ValueString()
		body["password"] = optString(plan.Password)
		// `encryption_key` may only accompany `credential`.
		body["encryption_key"] = optString(plan.EncryptionKey)
	} else {
		body["token_path"] = optString(plan.TokenPath)
	}
	// Kind specific fields can only be sent for their kind.
	// Only send auth_endpoint when it changed, as a string: an
	// empty string clears the Bitwarden identity override server
	// side (an absent / null field leaves it unchanged, so a value
	// removed from the config would otherwise never clear).
	if kindUsesAuthEndpoint(plan.Kind.ValueString()) && !plan.AuthEndpoint.Equal(state.AuthEndpoint) {
		body["auth_endpoint"] = plan.AuthEndpoint.ValueString()
	}
	// Only send credential_id when it changed. An absent field
	// means unchanged; an empty string (a removed credential_id)
	// clears it server side (Vault only — Barbican and Bitwarden
	// require one).
	if !plan.CredentialId.Equal(state.CredentialId) {
		body["credential_id"] = plan.CredentialId.ValueString()
	}
	var provider client.SecretProvider
	if err := r.client.Write(ctx, "UpdateSecretProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to update secret provider", err.Error())
		return
	}
	plan.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *secretProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteSecretProvider", "secret provider", &res.Diagnostics)
}
