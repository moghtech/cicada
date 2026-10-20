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

// secretProviderVaultUse is how a `Vault` secret provider uses its
// Vault settings: its mappings' paths are KV locations under them.
// Core takes a change as a plain update (it moves no credential to
// another server, so none is asked for again, and the mappings' cached
// values are dropped as on every update), but rewrites no mapping's
// `path`: every mapping reads its `path` with the new namespace or
// mount from then on. Nothing like a key is lost, so no plan warns.
var secretProviderVaultUse = vaultSettingUse{
	located: "a secret mapping's `path`",
	changed: map[string]string{
		vaultNamespaceAttr: "Changing it is a plain update, but it reinterprets every mapping's `path`: none is " +
			"rewritten, so each mapping of the provider reads its `path` in the new namespace from then on.",
		vaultKvMountAttr: "Changing it (setting or removing it too) is a plain update, but it reinterprets every " +
			"mapping's `path`: none is rewritten, so each mapping of the provider reads its `path` with the new " +
			"mount from then on.",
	},
}

func newSecretProviderResource() resource.Resource { return &secretProviderResource{} }

type secretProviderResource struct{ baseResource }

type secretProviderModel struct {
	Id           types.String `tfsdk:"id"`
	Name         types.String `tfsdk:"name"`
	Kind         types.String `tfsdk:"kind"`
	Endpoint     types.String `tfsdk:"endpoint"`
	AuthEndpoint types.String `tfsdk:"auth_endpoint"`
	CredentialId types.String `tfsdk:"credential_id"`
	Credential   types.String `tfsdk:"credential"`
	// The write-only twin of `credential` (see secretInput).
	CredentialWo        types.String `tfsdk:"credential_wo"`
	CredentialWoVersion types.Int64  `tfsdk:"credential_wo_version"`
	EncryptionKey       types.String `tfsdk:"encryption_key"`
	TokenPath           types.String `tfsdk:"token_path"`
	// The workload identity (see workloadIdentity): the token file and
	// the companions of the kind's login.
	JwtPath            types.String `tfsdk:"jwt_path"`
	Role               types.String `tfsdk:"role"`
	FederationIdp      types.String `tfsdk:"federation_idp"`
	FederationProtocol types.String `tfsdk:"federation_protocol"`
	ProjectId          types.String `tfsdk:"project_id"`
	CacheTtlSecs       types.Int64  `tfsdk:"cache_ttl_secs"`
	Namespace          types.String `tfsdk:"namespace"`
	KvMount            types.String `tfsdk:"kv_mount"`
	AuthMount          types.String `tfsdk:"auth_mount"`
	CreatedAt          types.String `tfsdk:"created_at"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
}

// vault is the provider's Vault settings.
func (m *secretProviderModel) vault() vaultSettings {
	return vaultSettings{m.Namespace, m.KvMount, m.AuthMount}
}

// identity is the provider's workload identity.
func (m *secretProviderModel) identity() workloadIdentity {
	return workloadIdentity{m.JwtPath, m.Role, m.FederationIdp, m.FederationProtocol, m.ProjectId}
}

// credentialInput is the inline credential, in either form.
func (m *secretProviderModel) credentialInput() secretInput {
	return secretInput{"credential", m.Credential, m.CredentialWo, m.CredentialWoVersion}
}

func (m *secretProviderModel) writeOnly() map[string]*types.String {
	return map[string]*types.String{"credential_wo": &m.CredentialWo}
}

// fromApi maps the record. `credential` (or its twin) is never
// returned by the API, so it is kept from config / state.
func (m *secretProviderModel) fromApi(p *client.SecretProvider) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Kind = types.StringValue(p.Kind)
	m.Endpoint = types.StringValue(p.Endpoint)
	m.AuthEndpoint = types.StringPointerValue(p.AuthEndpoint)
	m.CredentialId = types.StringPointerValue(p.CredentialId)
	m.EncryptionKey = types.StringPointerValue(p.EncryptionKey)
	m.TokenPath = types.StringPointerValue(p.TokenPath)
	m.JwtPath = types.StringPointerValue(p.JwtPath)
	m.Role = types.StringPointerValue(p.Role)
	m.FederationIdp = types.StringPointerValue(p.FederationIdp)
	m.FederationProtocol = types.StringPointerValue(p.FederationProtocol)
	m.ProjectId = types.StringPointerValue(p.ProjectId)
	m.CacheTtlSecs = types.Int64Value(p.CacheTtlSecs)
	m.Namespace = types.StringPointerValue(p.Namespace)
	m.KvMount = types.StringPointerValue(p.KvMount)
	m.AuthMount = types.StringPointerValue(p.AuthMount)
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
			"a token, via AppRole login when `credential_id` is set, or via JWT login with a workload identity " +
			"(`jwt_path` + `role`, below). `namespace` reaches a namespaced " +
			"Vault (HCP Vault Dedicated, Vault Enterprise), `kv_mount` a KV mount at a nested path, and " +
			"`auth_mount` an auth method mounted elsewhere than `auth/approle` (AppRole) or `auth/kubernetes` " +
			"(JWT). Changing `namespace` or `kv_mount` reinterprets every mapping's `path` (none is rewritten).\n" +
			"- `Barbican` providers read secret payloads from an OpenStack Key Manager, authenticated " +
			"against Keystone with an application credential, or through Keystone's federated login with a " +
			"workload identity (`jwt_path` + `federation_idp` + `project_id`).\n" +
			"- `Cicada` providers read environments of another Cicada Core (`Map` mode mappings, one remote " +
			"environment each, with everything it resolves: inherited, own and mapped secrets) as a user " +
			"of the remote. With `credential_id` set, that is the remote api key (`K_..._K`) and the " +
			"credential its secret (`S_..._S`), exchanged for short-lived api tokens; without, the " +
			"credential is the private key of a signing key of the remote user (an Ed25519 key), and every " +
			"request is signed (both are created on the remote user's profile page); with `jwt_path` (and no " +
			"`credential_id`), the workload identity token is exchanged at the remote's `/auth/token`, where a " +
			"trusted issuer rule names the workload user. Requests are signed for " +
			"the host of `endpoint`, which the remote has to know itself by (its `host`, or one of its " +
			"`extra_hosts`). Give it a dedicated non-admin " +
			"user on the remote, granted read on exactly the sourced environments.\n\n" +
			"The provider credential is supplied exactly one of three ways: `credential` stores it on the " +
			"Cicada database, envelope encrypted under an encryption key (`credential_wo` does the same as a " +
			"write-only attribute, keeping it out of the Terraform state too); `token_path` reads it from a " +
			"file on the Cicada Core host on use, so it can be rotated externally; `jwt_path` replaces it with " +
			"a workload identity: a JWT the platform issues and rotates in a file on the Core host (a projected " +
			"Kubernetes service account token), which the provider logs in with (`Vault`: the JWT login as " +
			"`role`; `Barbican`: Keystone's federated login; `Cicada`: the remote's token exchange). Core sends " +
			"what it reads there to `endpoint`, so setting or changing `token_path` or `jwt_path` needs a " +
			"**super-admin** key (403 otherwise); the provider only sends them when they change, or with a new " +
			"endpoint (below), so other updates work with an admin key.\n\n" +
			"~> Changing `endpoint`, or a `Barbican` provider's `auth_endpoint` (the application credential " +
			"secret is sent to Keystone there), needs the credential again in the same request, so the " +
			"stored one is never sent to a new endpoint (400 otherwise). The provider sends the configured " +
			"credential along with such a change: an inline `credential` works with an admin key, while " +
			"`token_path` and `jwt_path` count only from a **super-admin** key, even unchanged. With a " +
			"plain-admin key, repoint a `token_path` provider by switching it to an inline `credential` in the " +
			"same apply.\n\n" +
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
			"Core at apply time. Core never returns the inline credential, so an update only sends it when " +
			"it (or `credential_wo_version`) or the endpoint (or a `Cicada` provider's `credential_id`) " +
			"changes, or on the switch from `token_path` / `jwt_path`: a credential changed outside Terraform " +
			"is not restored by unrelated updates. A " +
			"new `encryption_key` alone moves the stored credential onto it " +
			"(`UpdateSecretProviderEncryptionKey`) without sending or verifying it. Only " +
			"`kind` forces a replacement; everything else updates in place (updates drop cached values). " +
			"A destroy archives the provider: resolution through its mappings is suspended, but the " +
			"mappings keep their environment claims until the provider is permanently deleted from the " +
			"Archive page (which deletes them).",
		Attributes: withVaultSettings(withWorkloadIdentity(map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The secret provider id (`secprov_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the secret provider. Must be unique, without control " +
					"characters (line breaks, tabs, escapes).",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, noControlCharacters{}},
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
					"through the AppRole auth method (`auth/approle/login`, or under `auth_mount`) and the " +
					"credential (`credential` / `token_path`) holds the secret id (without it, the credential " +
					"is a token). " +
					"`Barbican` kind (required, unless `jwt_path`): the Keystone application credential id (UUID). " +
					"`Cicada` kind (optional): the remote api key (`K_..._K`), selecting api key auth with the " +
					"credential holding its secret (`S_..._S`); null selects signing key auth. Changing it on " +
					"a `Cicada` provider sends the configured credential along (Core needs it again: the " +
					"stored one belongs to the old key; a `token_path` counts only from a **super-admin** key). " +
					"Never with `jwt_path`: a workload identity replaces it on every kind.",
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
					"Never read back from the API, but kept in the state (sensitive, in plain text in the " +
					"state file): `credential_wo` keeps it out. Exactly one of `credential` / `credential_wo` / " +
					"`token_path` / `jwt_path` must be set.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.ExactlyOneOf(path.MatchRoot("credential_wo"), path.MatchRoot("token_path"),
						path.MatchRoot(jwtPathAttr)),
				},
			},
			"credential_wo":         secretProviderCredentialWo,
			"credential_wo_version": secretProviderCredentialWoVersion,
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The encryption key (`enckey_...`) `credential` is encrypted under. " +
					"Defaults to the key the credential already rests under, else the default encryption key (the " +
					"one with `default = true`, else the most recently created). Only valid with `credential` (or " +
					"`credential_wo`); null when `token_path` or `jwt_path` is used. Changing it alone moves the " +
					"stored credential onto the new key (`UpdateSecretProviderEncryptionKey`) without sending it.",
				Optional:      true,
				Computed:      true,
				Validators:    []validator.String{requiresOneOf{"credential", "credential_wo"}},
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
					"/ `credential_wo` / `token_path` / `jwt_path` must be set. Setting or changing it needs a " +
					"**super-admin** key (Core " +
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
		}, secretProviderIdentityConflicts, "`credential` / `credential_wo`, `token_path`, `encryption_key`", ""),
			secretProviderVaultUse),
	}
}

// secretProviderIdentityConflicts are the attributes a workload identity
// (`jwt_path`) replaces: the credential in either form, its file, its
// key, and the `credential_id` of the kind's other login.
var secretProviderIdentityConflicts = []path.Expression{
	path.MatchRoot("credential"), path.MatchRoot("credential_wo"), path.MatchRoot("token_path"),
	path.MatchRoot("encryption_key"), path.MatchRoot("credential_id"),
}

// validate rejects the kind-dependent config combinations the API
// would refuse (or, on update, silently drop), at plan time
// (ValidateConfig) and again before the create / update request is
// sent, once every value is known. The kind-independent rules are
// schema validators.
func (m *secretProviderModel) validate(diags *diag.Diagnostics) {
	if m.Kind.IsUnknown() {
		return
	}
	kind := m.Kind.ValueString()
	m.vault().validate(kind, "secret providers", diags)
	m.identity().validate(kind, diags)
	switch kind {
	case "Vault", "Cicada":
		if !m.AuthEndpoint.IsNull() {
			diags.AddAttributeError(path.Root("auth_endpoint"), "Config is only valid for Barbican secret providers",
				"`auth_endpoint` only applies to `Barbican` providers.")
		}
	case "Barbican":
		// With a workload identity, Keystone's federated login takes the
		// application credential's place (no `credential_id`).
		if m.AuthEndpoint.IsNull() || (m.CredentialId.IsNull() && !m.identity().set()) {
			diags.AddAttributeError(path.Root("kind"), "Missing Barbican connection config",
				"`Barbican` providers require `auth_endpoint`, and `credential_id` unless they log in with a workload "+
					"identity (`jwt_path`).")
		}
	}
	if kind == "Cicada" {
		validateCicadaEndpoint(m.Endpoint, diags)
		validateCicadaAuth(m.CredentialId, m.JwtPath, m.credentialInput(), diags)
	}
}

func (r *secretProviderResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var config secretProviderModel
	res.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if res.Diagnostics.HasError() {
		return
	}
	config.validate(&res.Diagnostics)
	if config.Kind.ValueString() == "Cicada" {
		cicadaHttpWarning(config.Endpoint, "secret provider", "The remote's secret values", &res.Diagnostics)
	}
}

func (r *secretProviderResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan secretProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	configuredWriteOnly(ctx, req.Config, plan.writeOnly(), &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	plan.validate(&res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"name":           plan.Name.ValueString(),
		"kind":           plan.Kind.ValueString(),
		"endpoint":       plan.Endpoint.ValueString(),
		"auth_endpoint":  optString(plan.AuthEndpoint),
		"credential_id":  optString(plan.CredentialId),
		"credential":     plan.credentialInput().send(),
		"encryption_key": optString(plan.EncryptionKey),
		"token_path":     optString(plan.TokenPath),
		"cache_ttl_secs": optInt64(plan.CacheTtlSecs),
		"namespace":      optString(plan.Namespace),
		"kv_mount":       optString(plan.KvMount),
		"auth_mount":     optString(plan.AuthMount),
	}
	plan.identity().put(body)
	forgetWriteOnly(plan.writeOnly())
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
	updateProvider[secretProviderModel, client.SecretProvider](ctx, r.client, req, res)
}

// requests is what an update of the plan over state sends: a new
// `encryption_key` alone moves the stored credential
// (UpdateSecretProviderEncryptionKey, see credentialMove).
func (m *secretProviderModel) requests(state *secretProviderModel) providerRequests {
	return providerRequests{
		what: "secret provider", update: "UpdateSecretProvider", move: "UpdateSecretProviderEncryptionKey",
		id: state.Id.ValueString(), moveTo: credentialMove(m.credential(), state.credential()),
		body: secretProviderUpdateBody(m, state), noop: secretProviderUpdateBody(state, state),
	}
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
	switch {
	case plan.credentialInput().set():
		// See credentialResent: with the credential, its key or where
		// it goes changing, the key goes along with it
		// (`encryption_key` may only accompany `credential`), while a
		// new key alone moves the stored credential instead.
		if credentialResent(plan.credential(), state.credential()) {
			body["credential"] = plan.credentialInput().configuredString()
			body["encryption_key"] = optString(plan.EncryptionKey)
		}
	case !plan.TokenPath.IsNull():
		// `token_path` only travels when it changes, to switch off a
		// stored inline credential (state holds its key) or a workload
		// identity, or as the credential re-entry a new endpoint (or
		// Cicada api key / auth mode) needs: setting or changing a file
		// path takes a super admin (Core reads the file), so re-sending
		// an unchanged one would refuse a plain admin's unrelated
		// update. Absent, Core keeps the file.
		if reentered || !plan.TokenPath.Equal(state.TokenPath) || !state.EncryptionKey.IsNull() || !state.JwtPath.IsNull() {
			body["token_path"] = plan.TokenPath.ValueString()
		}
	}
	// The workload identity: `jwt_path` when it changes (the switch off
	// a stored credential or `token_path`, which Core then clears), as
	// the re-entry a new endpoint needs, and as "" when the config
	// dropped it (the credential travels above: Core refuses the clear
	// without one); its companions when they change.
	plan.identity().putChanged(body, state.identity(), plan.Kind.ValueString(), reentered)
	// Kind specific fields can only be sent for their kind
	// (credential_id applies to every kind).
	if plan.Kind.ValueString() == "Barbican" {
		body["auth_endpoint"] = optString(plan.AuthEndpoint)
	}
	if plan.Kind.ValueString() == "Vault" {
		plan.vault().putChanged(body, state.vault())
	}
	// Only send credential_id when it changed. An absent field
	// means unchanged; an empty string (a removed credential_id)
	// clears it server side (Vault, and Cicada, switching to signing
	// key auth — Barbican requires one, unless the same request
	// switches it to a workload identity).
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

// credential is the provider's inline credential, for the update rules
// it shares with filesystem providers (credentialMove, credentialResent).
func (m *secretProviderModel) credential() providerCredential {
	return providerCredential{m.credentialInput(), m.EncryptionKey, m.TokenPath, m.JwtPath, m.target()}
}

// The write-only twin of the provider credential (see writeOnlyTwin).
var secretProviderCredentialWo, secretProviderCredentialWoVersion = writeOnlyTwin("credential",
	"Cicada stores it as it stores `credential`, and an update sends it when the version changes (or on a switch "+
		"between `credential` and `credential_wo`), with a new endpoint or `credential_id` (the re-entry Core needs), "+
		"and never otherwise")

func (r *secretProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteSecretProvider", "secret provider", &res.Diagnostics)
}
