package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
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
	EncryptionKey types.String `tfsdk:"encryption_key"`
	TokenPath     types.String `tfsdk:"token_path"`
	CacheTtlSecs  types.Int64  `tfsdk:"cache_ttl_secs"`
	CreatedAt     types.String `tfsdk:"created_at"`
	UpdatedAt     types.String `tfsdk:"updated_at"`
}

// fromApi maps the record. `credential` is never returned by the API,
// so it is kept from config / state.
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
			"- `Cicada` providers read environments of another Cicada Core (`Map` mode mappings, one remote " +
			"environment each, with everything it resolves: inherited, own and mapped secrets) as a user " +
			"of the remote. With `credential_id` set, that is the remote api key (`K_..._K`) and the " +
			"credential its secret (`S_..._S`), exchanged for short-lived api tokens; without, the " +
			"credential is the private key of a signing key of the remote user (an Ed25519 key), and every " +
			"request is signed (both are created on the remote user's profile page). Requests are signed for " +
			"the host of `endpoint`, which the remote has to know itself by (its `host`, or one of its " +
			"`extra_hosts`). Give it a dedicated non-admin " +
			"user on the remote, granted read on exactly the sourced environments.\n\n" +
			"The provider credential is supplied exactly one of two ways: `credential` stores it on the " +
			"Cicada database, envelope encrypted under an encryption key; `token_path` reads it from a " +
			"file on the Cicada Core host on use, so it can be rotated externally. Core sends what it reads " +
			"there to `endpoint`, so setting or changing `token_path` needs a **super-admin** key (403 " +
			"otherwise); the provider only sends it when it changes, or with a new endpoint (below), so other " +
			"updates work with an admin key.\n\n" +
			"~> Changing `endpoint`, or a `Barbican` provider's `auth_endpoint` (the application credential " +
			"secret is sent to Keystone there), needs the credential again in the same request, so the " +
			"stored one is never sent to a new endpoint (400 otherwise). The provider sends the configured " +
			"credential along with such a change: an inline `credential` works with an admin key, while " +
			"`token_path` counts only from a **super-admin** key, even unchanged. With a plain-admin key, " +
			"repoint a `token_path` provider by switching it to an inline `credential` in the same apply.\n\n" +
			"~> Changing a `Cicada` provider's `credential_id` (another remote api key, or the auth mode) " +
			"needs the credential again in the same request too, since the stored one belongs to the old " +
			"key (400 otherwise): the provider sends the configured credential along, and a `token_path` " +
			"counts only from a **super-admin** key. Rotate a key by creating a new one on the remote, " +
			"setting `credential_id` and the credential to it in one apply, then deleting the old one.\n\n" +
			"Beyond reading values, Vault credentials should be allowed `list` on `{mount}/metadata/...` " +
			"of Path mode mappings (name enumeration for env file exports and mounts) and `read` on " +
			"`{mount}/metadata/...` (change metadata, so periphery mounts only re-read contents when " +
			"something changed) — see the Credential permissions section of the Secrets docs. Barbican " +
			"needs nothing beyond its standard list + payload read access.\n\n" +
			"Creating the provider verifies the credential against the remote store (a `Cicada` provider " +
			"also on every update carrying the credential or changing its endpoint or `credential_id`, " +
			"and never accepts this Core's own address), so the store must be reachable from Cicada " +
			"Core at apply time. The inline `credential` is write-only, so an update only sends it when " +
			"it or the endpoint (or a `Cicada` provider's `credential_id`) changes, or on the switch from " +
			"`token_path`: a credential changed outside Terraform is not restored by unrelated updates. A " +
			"new `encryption_key` alone moves the stored credential onto it " +
			"(`UpdateSecretProviderEncryptionKey`) without sending or verifying it. Only " +
			"`kind` forces a replacement; everything else updates in place (updates drop cached values). " +
			"A destroy archives the provider: resolution through its mappings is suspended, but the " +
			"mappings keep their environment claims until the provider is permanently deleted from the " +
			"Archive page (which deletes them).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The secret provider id (`secprov_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the secret provider. Must be unique.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace},
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "`Vault` (also OpenBao), `Barbican` or `Cicada` (another Cicada Core).",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf(secretProviderKinds...)},
			},
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "`Vault` kind: the server address, eg. `https://vault.example.com:8200`. " +
					"`Barbican` kind: the Key Manager endpoint, eg. `https://keymanager.example.com:9311`. " +
					"`Cicada` kind: the remote Core's address, eg. `https://cicada.example.com`, with no query " +
					"or fragment (`http://` is accepted, but the secret values then travel unencrypted and " +
					"can be forged on the way, and in api key mode the api secret and tokens too). " +
					"Changing it sends the configured credential along (Core refuses a new endpoint " +
					"without it; a `token_path` counts only from a **super-admin** key).",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"auth_endpoint": schema.StringAttribute{
				MarkdownDescription: "`Barbican` kind only (required; refused for the other kinds): the " +
					"Keystone identity endpoint used to authenticate, eg. `https://keystone.example.com:5000` " +
					"(the application credential secret is sent there). Changing it needs the credential " +
					"again, as a new `endpoint` does (Core refuses it otherwise), so the configured " +
					"credential is sent along (a `token_path` counts only from a **super-admin** key).",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"credential_id": schema.StringAttribute{
				MarkdownDescription: "`Vault` kind (optional): the AppRole role id; the provider then logs in " +
					"through `auth/approle/login` and the credential (`credential` / `token_path`) holds the " +
					"secret id (without it, the credential is a token). " +
					"`Barbican` kind (required): the Keystone application credential id (UUID). " +
					"`Cicada` kind (optional): the remote api key (`K_..._K`), selecting api key auth with the " +
					"credential holding its secret (`S_..._S`); null selects signing key auth. Changing it on " +
					"a `Cicada` provider sends the configured credential along (Core needs it again: the " +
					"stored one belongs to the old key; a `token_path` counts only from a **super-admin** key).",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"credential": schema.StringAttribute{
				MarkdownDescription: "The provider credential, stored on the Cicada database encrypted " +
					"under `encryption_key`. `Vault` kind: the Vault token, or the AppRole secret id when " +
					"`credential_id` is set. `Barbican` kind: the application credential secret. " +
					"`Cicada` kind: the remote api key's secret (`S_..._S`) with `credential_id`, else the " +
					"private key of a signing key of the remote user (base64 PKCS#8 der as the remote's " +
					"profile page shows it, or PEM; checked against the mode at plan time, never echoed). " +
					"Write-only: never read back from the API. Exactly one of `credential` / `token_path` " +
					"must be set.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.ExactlyOneOf(path.MatchRoot("token_path")),
				},
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The encryption key (`enckey_...`) `credential` is encrypted under. " +
					"Defaults to the key the credential already rests under, else the default encryption key (the " +
					"one with `default = true`, else the most recently created). Only valid with `credential`; null when `token_path` " +
					"is used. Changing it alone moves the stored credential onto the new key " +
					"(`UpdateSecretProviderEncryptionKey`) without sending it.",
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.AlsoRequires(path.MatchRoot("credential")),
				},
				PlanModifiers: []planmodifier.String{secretEncryptionKeyModifier{attr: "credential", what: "credential"}},
			},
			"token_path": schema.StringAttribute{
				MarkdownDescription: "`Vault` kind: path to a file on the Cicada Core host containing the " +
					"Vault token, or the AppRole secret id when `credential_id` is set. `Barbican` kind: " +
					"path to a file on the Cicada Core host containing the application credential secret. " +
					"`Cicada` kind: path to a file holding the api secret (with `credential_id`) or the " +
					"signing key's private key (a key generated on the Core host, eg. `openssl genpkey " +
					"-algorithm ed25519`, with its public key registered on the remote user's profile). " +
					"The file is read on use, so it can be rotated externally. Exactly one of `credential` " +
					"/ `token_path` must be set. Setting or changing it needs a **super-admin** key (Core " +
					"reads the file and sends it to `endpoint`), and so does changing `endpoint` (or a " +
					"`Barbican` provider's `auth_endpoint`, or a `Cicada` provider's `credential_id`) while " +
					"keeping it (the path is sent again as the credential re-entry).",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"cache_ttl_secs": schema.Int64Attribute{
				MarkdownDescription: "How long fetched values are served from the Cicada Core memory cache " +
					"before being fetched again, in seconds (`0` or more). Defaults to `120`." + keptWhenRemoved,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
				Validators:    []validator.Int64{int64validator.AtLeast(0)},
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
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
	switch m.Kind.ValueString() {
	case "Vault", "Cicada":
		if !m.AuthEndpoint.IsNull() {
			diags.AddAttributeError(path.Root("auth_endpoint"), "Config is only valid for Barbican secret providers",
				"`auth_endpoint` only applies to `Barbican` providers.")
		}
	case "Barbican":
		if m.AuthEndpoint.IsNull() || m.CredentialId.IsNull() {
			diags.AddAttributeError(path.Root("kind"), "Missing Barbican connection config",
				"`Barbican` providers require `auth_endpoint` and `credential_id`.")
		}
	}
	if m.Kind.ValueString() == "Cicada" {
		validateCicadaEndpoint(m.Endpoint, diags)
		validateCicadaAuth(m.CredentialId, m.Credential, diags)
	}
}

func (r *secretProviderResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var config secretProviderModel
	res.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if res.Diagnostics.HasError() {
		return
	}
	validateSecretProvider(&config, &res.Diagnostics)
	if config.Kind.ValueString() == "Cicada" {
		cicadaHttpWarning(config.Endpoint, "secret provider", "The remote's secret values", &res.Diagnostics)
	}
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
	var provider client.SecretProvider
	requests := providerRequests{
		what: "secret provider", update: "UpdateSecretProvider", move: "UpdateSecretProviderEncryptionKey",
		id: state.Id.ValueString(), moveTo: secretProviderCredentialMove(&plan, &state),
		body: secretProviderUpdateBody(&plan, &state), noop: secretProviderUpdateBody(&state, &state),
	}
	if !requests.send(ctx, r.client, &provider, func() {
		moved := state
		moved.fromApi(&provider)
		res.Diagnostics.Append(res.State.Set(ctx, &moved)...)
	}, &res.Diagnostics) {
		return
	}
	plan.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// secretProviderCredentialMove is the encryption key an update moves
// the stored inline credential onto through
// UpdateSecretProviderEncryptionKey, "" when it sends the credential
// itself or leaves it alone: a new `encryption_key` with the
// credential, its target and its source unchanged (see
// movedCredentialKey).
func secretProviderCredentialMove(plan, state *secretProviderModel) string {
	unchanged := !plan.Credential.IsNull() && plan.Credential.Equal(state.Credential) && state.TokenPath.IsNull() &&
		!credentialReentered(plan.target(), state.target()) && plan.CredentialId.Equal(state.CredentialId)
	return movedCredentialKey(plan.EncryptionKey, state.EncryptionKey, unchanged)
}

// secretProviderUpdateBody is the UpdateSecretProvider body for a plan
// over the prior state.
func secretProviderUpdateBody(plan, state *secretProviderModel) map[string]any {
	body := map[string]any{
		"id":             state.Id.ValueString(),
		"name":           plan.Name.ValueString(),
		"endpoint":       plan.Endpoint.ValueString(),
		"cache_ttl_secs": optInt64(plan.CacheTtlSecs),
	}
	// Exactly one credential source is set (schema validated), and the
	// API treats each as a switch to that source. The source travels
	// when it changes, and as the re-entry a new endpoint (or Cicada
	// api key / auth mode) needs (credentialReentered).
	reentered := credentialReentered(plan.target(), state.target())
	if !plan.Credential.IsNull() {
		// The credential is write-only: state holds the one last sent
		// (none after an import, so the configured one is sent once).
		// It also travels on the switch from `token_path`. A new key
		// alone moves the stored credential instead
		// (secretProviderCredentialMove); with the credential or its
		// target changing too, the key goes along with it
		// (`encryption_key` may only accompany `credential`).
		if secretProviderCredentialMove(plan, state) == "" && (reentered || !plan.Credential.Equal(state.Credential) ||
			!plan.EncryptionKey.Equal(state.EncryptionKey) || !state.TokenPath.IsNull()) {
			body["credential"] = plan.Credential.ValueString()
			body["encryption_key"] = optString(plan.EncryptionKey)
		}
	} else if reentered || !plan.TokenPath.Equal(state.TokenPath) || !state.EncryptionKey.IsNull() {
		// `token_path` only travels when it changes, to switch off a
		// stored inline credential (state holds its key), or as the
		// credential re-entry a new endpoint (or Cicada api key / auth
		// mode) needs: setting or changing a file path takes a super
		// admin (Core reads the file), so re-sending an unchanged one
		// would refuse a plain admin's unrelated update. Absent, Core
		// keeps the file.
		body["token_path"] = optString(plan.TokenPath)
	}
	// Kind specific fields can only be sent for their kind
	// (credential_id applies to every kind).
	if plan.Kind.ValueString() == "Barbican" {
		body["auth_endpoint"] = optString(plan.AuthEndpoint)
	}
	// Only send credential_id when it changed. An absent field
	// means unchanged; an empty string (a removed credential_id)
	// clears it server side (Vault, and Cicada, switching to signing
	// key auth — Barbican requires one).
	if !plan.CredentialId.Equal(state.CredentialId) {
		body["credential_id"] = plan.CredentialId.ValueString()
	}
	return body
}

// target is where the provider's stored credential goes (see
// credentialReentered).
func (m *secretProviderModel) target() providerTarget {
	return providerTarget{m.Kind.ValueString(), m.Endpoint, m.AuthEndpoint, m.CredentialId}
}

func (r *secretProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteSecretProvider", "secret provider", &res.Diagnostics)
}
