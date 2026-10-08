package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                   = &keyProviderResource{}
	_ resource.ResourceWithConfigure      = &keyProviderResource{}
	_ resource.ResourceWithImportState    = &keyProviderResource{}
	_ resource.ResourceWithValidateConfig = &keyProviderResource{}

	// An inline credential cannot be combined with the credential
	// file paths on the Core host.
	keyProviderFilePaths = []path.Expression{
		path.MatchRoot("token_path"),
		path.MatchRoot("certificate_path"),
		path.MatchRoot("certificate_key_path"),
	}
)

func newKeyProviderResource() resource.Resource { return &keyProviderResource{} }

type keyProviderResource struct{ baseResource }

type keyProviderModel struct {
	Id                 types.String `tfsdk:"id"`
	Name               types.String `tfsdk:"name"`
	Kind               types.String `tfsdk:"kind"`
	Endpoint           types.String `tfsdk:"endpoint"`
	AuthEndpoint       types.String `tfsdk:"auth_endpoint"`
	KmsId              types.String `tfsdk:"kms_id"`
	CredentialId       types.String `tfsdk:"credential_id"`
	Credential         types.String `tfsdk:"credential"`
	Certificate        types.String `tfsdk:"certificate"`
	CertificateKey     types.String `tfsdk:"certificate_key"`
	EncryptionKey      types.String `tfsdk:"encryption_key"`
	TokenPath          types.String `tfsdk:"token_path"`
	CertificatePath    types.String `tfsdk:"certificate_path"`
	CertificateKeyPath types.String `tfsdk:"certificate_key_path"`
	CreatedAt          types.String `tfsdk:"created_at"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
}

// fromApi maps the record. The inline credential parts are never
// returned by the API, so they are kept from config / state.
func (m *keyProviderModel) fromApi(p *client.KeyProvider) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Kind = types.StringValue(p.Kind)
	m.Endpoint = types.StringValue(p.Endpoint)
	m.AuthEndpoint = types.StringPointerValue(p.AuthEndpoint)
	m.KmsId = types.StringPointerValue(p.KmsId)
	m.CredentialId = types.StringPointerValue(p.CredentialId)
	m.EncryptionKey = types.StringPointerValue(p.EncryptionKey)
	m.TokenPath = types.StringPointerValue(p.TokenPath)
	m.CertificatePath = types.StringPointerValue(p.CertificatePath)
	m.CertificateKeyPath = types.StringPointerValue(p.CertificateKeyPath)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
}

func (r *keyProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_key_provider"
}

func (r *keyProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada key provider: the connection to an external KMS / secret manager — the " +
			"endpoint and one credential — that `External` kind `cicada_encryption_key`s are reached through; " +
			"the provider's kind (`OvhKms` / `Barbican` / `Vault` / `Cicada`) decides where those keys live. One " +
			"credential serves any number of keys on the same KMS.\n\n" +
			"- `OvhKms` providers connect to an OVHcloud KMS domain (`endpoint` + `kms_id`), authenticated " +
			"with a bearer token or an mTLS access certificate.\n" +
			"- `Barbican` providers connect to an OpenStack Key Manager, authenticated against Keystone " +
			"(`auth_endpoint`) with an application credential (`credential_id` + secret).\n" +
			"- `Vault` providers connect to a HashiCorp Vault or OpenBao, authenticated with a token, or via " +
			"AppRole login when `credential_id` (the role id) is set.\n" +
			"- `Cicada` providers connect to another Cicada Core acting as the KMS through its WrapKey / " +
			"UnwrapKey api: `External` keys are wrapped under a remote encryption key (the key's `key_id`) " +
			"holding the `kms` flag there. They authenticate as a user of the remote, like a `Cicada` " +
			"secret provider: with `credential_id` set, the remote api key (`K_..._K`) and the credential " +
			"its secret (`S_..._S`); without, the credential is the private key of a signing key of the " +
			"remote user (both created on the remote user's profile page, and checked against the mode at " +
			"plan time). A signing key is an Ed25519 key, and its requests are signed for the host of " +
			"`endpoint`, which the remote has to know itself by (its `host`, or one of its `extra_hosts`). " +
			"`kms_id`, `auth_endpoint` and the certificate fields never apply.\n\n" +
			"The credential is supplied exactly one of two ways: `credential` (plus `certificate` / " +
			"`certificate_key` for `OvhKms` mTLS), stored on the Cicada database envelope encrypted under " +
			"an `encryption_key` bootstrap key of any kind (an `External` one chains this provider behind " +
			"its provider; a chain leading back to this provider is refused); or the `token_path` / `certificate_path` / " +
			"`certificate_key_path` files on the Cicada Core host, read on use so they can be rotated " +
			"externally.\n\n" +
			"~> Core reads the credential files and sends what it reads to the KMS, so setting or changing " +
			"`token_path` / `certificate_path` / `certificate_key_path` needs a **super-admin** key (403 " +
			"otherwise). The provider only sends a path when it changes (or is removed, which needs no " +
			"elevation unless encryption keys live on the provider, below), or with a new endpoint (below), " +
			"so other updates work with an admin key.\n\n" +
			"~> Changing `endpoint` (or a `Barbican` provider's `auth_endpoint`) needs the credential again " +
			"in the same request, so the stored one is never sent to a new endpoint (400 otherwise). The " +
			"provider sends the configured credential along with such a change: the inline parts work with " +
			"an admin key while no encryption key lives on the provider (below), while the credential file " +
			"paths count only from a **super-admin** key, even unchanged. With a plain-admin key, repoint a " +
			"file-based provider no key lives on yet by switching it to an inline `credential` in the same " +
			"apply.\n\n" +
			"~> Changing a `Cicada` provider's `credential_id` (another remote api key, or the auth mode) " +
			"needs the credential again in the same request too, since the stored one belongs to the old " +
			"key (400 otherwise): the provider sends the configured credential along, and a `token_path` " +
			"counts only from a **super-admin** key. Rotate a key by creating a new one on the remote, " +
			"setting `credential_id` and the credential to it in one apply, then deleting the old one.\n\n" +
			"~> Every load of the encryption keys living on a provider goes through its endpoint, which is " +
			"handed their location on the KMS (or their wrapped material), so while any key lives on it " +
			"(archived ones included) changing `endpoint`, `auth_endpoint`, `credential_id`, the inline " +
			"credential parts or the credential file paths needs a **super-admin** key (403 otherwise). A " +
			"new `encryption_key` alone moves the stored credential onto it (`UpdateKeyProviderEncryptionKey`) " +
			"without sending it, which an admin key may do. A provider the app key (or a key holding a login " +
			"provider's client secret) loads through, directly or down its chain, decides whether logins " +
			"with TOTP and stored login providers work, so any update to it except a rename needs one. The " +
			"provider sends `endpoint`, `auth_endpoint`, `credential_id` and the inline credential only " +
			"when they change (and the credential with a new endpoint, above), so a rename works with an " +
			"admin key.\n\n" +
			"Creating a `Vault` / `Barbican` / `Cicada` provider verifies the credential against the KMS, so " +
			"it must be reachable from Cicada Core at apply time (`OvhKms` is exercised when its first key is " +
			"created). A `Cicada` provider is verified again on every update carrying the credential or " +
			"changing its endpoint or `credential_id`, and never accepts this Core's own address. " +
			"Only `kind` and `kms_id` force a replacement; everything else " +
			"updates in place (keys already loaded stay cached until Core restarts or they are " +
			"uninitialized), and removing a credential part or file path from the config clears it, eg. " +
			"an `OvhKms` provider dropping `token_path` for mTLS only. The inline credential is write-only, " +
			"so an update sends it only when a part or the endpoint changes (or the provider switches from " +
			"credential files), under the planned `encryption_key`: one changed outside Terraform is not " +
			"restored by unrelated updates. It then sends the `OvhKms` inline credential as exactly the configured " +
			"parts, so a stored part the config leaves out is cleared, including one stored before an " +
			"import. A destroy archives the provider, and " +
			"is refused while an active encryption key lives on it (destroy the keys first — their archived " +
			"records keep pinning the provider until both are permanently deleted from the Archive page).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The key provider id (`keyprov_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the key provider. Must be unique.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace},
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "`OvhKms`, `Barbican`, `Vault` (also OpenBao) or `Cicada` (another Cicada Core).",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf(keyProviderKinds...)},
			},
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind: the regional KMS REST endpoint, eg. `https://eu-west-rbx.okms.ovh.net`. " +
					"`Barbican` kind: the Key Manager endpoint, eg. `https://keymanager.example.com:9311`. " +
					"`Vault` kind: the server address, eg. `https://vault.example.com:8200`. " +
					"`Cicada` kind: the remote Core's address, eg. `https://cicada.example.com`, with no query " +
					"or fragment (`http://` is accepted, but the wrapped key material then travels " +
					"unencrypted on every wrap and unwrap and can be forged on the way, and in api key mode " +
					"the api secret and tokens too). " +
					"Changing it sends the configured credential along (Core refuses a new endpoint " +
					"without it; the credential file paths count only from a **super-admin** key), and " +
					"needs a **super-admin** key while encryption keys live on the provider.",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"auth_endpoint": schema.StringAttribute{
				MarkdownDescription: "`Barbican` kind only (required): the Keystone identity endpoint " +
					"used to authenticate, eg. `https://keystone.example.com:5000` (the application " +
					"credential secret is sent there). Changing it needs the credential again, as a new " +
					"`endpoint` does (Core refuses it otherwise), so the configured credential is sent " +
					"along (the credential file paths count only from a **super-admin** key). Changing it " +
					"needs a **super-admin** key while encryption keys live on the provider.",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"kms_id": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind only (required): the KMS (okms) domain id (UUID). " +
					"Changing it replaces the provider (the wrapped keys are bound to the domain).",
				Optional:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{noSurroundingSpace},
			},
			"credential_id": schema.StringAttribute{
				MarkdownDescription: "`Barbican` kind (required): the Keystone application credential id (UUID). " +
					"`Vault` kind (optional): the AppRole role id; the provider then logs in through " +
					"`auth/approle/login` and the credential holds the secret id. " +
					"`Cicada` kind (optional): the remote api key (`K_..._K`), selecting api key auth with the " +
					"credential holding its secret (`S_..._S`); null selects signing key auth. Changing it on " +
					"a `Cicada` provider sends the configured credential along (Core needs it again: the " +
					"stored one belongs to the old key; a `token_path` counts only from a **super-admin** key). " +
					"Changing it needs a **super-admin** key while encryption keys live on the provider.",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"credential": schema.StringAttribute{
				MarkdownDescription: "The KMS credential, stored on the Cicada database encrypted under " +
					"`encryption_key`. `OvhKms` kind: the bearer token. `Barbican` kind: the application " +
					"credential secret. `Vault` kind: the token, or the AppRole secret id when `credential_id` " +
					"is set. `Cicada` kind: the remote api key's secret (`S_..._S`) with `credential_id`, else " +
					"the private key of a signing key of the remote user (base64 PKCS#8 der as the remote's " +
					"profile page shows it, or PEM; checked against the mode at plan time, never echoed). " +
					"Write-only: never read back from the API. Cannot be combined with the " +
					"credential file path fields. Changing it needs a **super-admin** key while encryption keys " +
					"live on the provider.",
				Optional:   true,
				Sensitive:  true,
				Validators: []validator.String{stringvalidator.ConflictsWith(keyProviderFilePaths...)},
			},
			"certificate": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind only: the mTLS access certificate PEM, stored on the " +
					"Cicada database encrypted under `encryption_key`. May also hold the private key " +
					"(combined PEM) when `certificate_key` is not set. Write-only. Cannot be combined " +
					"with the credential file path fields. Changing it needs a **super-admin** key while " +
					"encryption keys live on the provider.",
				Optional:   true,
				Sensitive:  true,
				Validators: []validator.String{stringvalidator.ConflictsWith(keyProviderFilePaths...)},
			},
			"certificate_key": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind only: the private key PEM for `certificate`, when it is " +
					"not combined into it. Write-only. Changing it needs a **super-admin** key while encryption " +
					"keys live on the provider.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.AlsoRequires(path.MatchRoot("certificate")),
				},
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The bootstrap key (`enckey_...`, any kind) the inline credential is " +
					"encrypted under. An `External` key chains this provider behind its own provider; one whose " +
					"chain leads back to this provider is refused. Required alongside `credential` / " +
					"`certificate`; null when credential files are used. Changing it alone moves the stored " +
					"credential onto the new key (`UpdateKeyProviderEncryptionKey`) without sending it, which " +
					"an admin key may do (a **super-admin** key on a provider the app key, or a key holding a " +
					"login provider's client secret, loads through); with a changed part or endpoint it goes " +
					"along with the credential.",
				Optional: true,
			},
			"token_path": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind (one of `token_path` / `certificate_path` required): " +
					"path to a file on the Cicada Core host containing a bearer token (Personal Access Token " +
					"or service account access token). `Barbican` kind (required): path to a file on the " +
					"Cicada Core host containing the application credential secret. `Vault` kind (required): " +
					"path to a file on the Cicada Core host containing the Vault token, or the AppRole " +
					"secret id when `credential_id` is set. `Cicada` kind (one of `token_path` / `credential` " +
					"required): path to a file holding the api secret (with `credential_id`) or the signing " +
					"key's private key. Alternatively store the credential inline with " +
					"`credential`. Setting or changing it needs a **super-admin** key (removing it too, while " +
					"encryption keys live on the provider), and so does changing `endpoint` / `auth_endpoint` " +
					"(or a `Cicada` provider's `credential_id`) while keeping it (the path is sent again as the " +
					"credential re-entry).",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"certificate_path": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind only (one of `token_path` / `certificate_path` required): " +
					"path to a PEM file on the Cicada Core host containing the mTLS access certificate. " +
					"May also hold the private key (combined PEM) when `certificate_key_path` is not set. " +
					"Setting or changing it needs a **super-admin** key (removing it too, while encryption keys " +
					"live on the provider), and so does changing `endpoint` while keeping it (the path is sent " +
					"again as the credential re-entry).",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"certificate_key_path": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind only (optional): path to a PEM file on the Cicada Core " +
					"host containing the private key for the mTLS access certificate, when it is not " +
					"combined into `certificate_path`. Setting or changing it needs a **super-admin** key " +
					"(removing it too, while encryption keys live on the provider; and it is sent again with " +
					"`certificate_path` when `endpoint` changes).",
				Optional: true,
				Validators: []validator.String{
					noSurroundingSpace,
					stringvalidator.AlsoRequires(path.MatchRoot("certificate_path")),
				},
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

// validateKeyProvider rejects the config combinations the API would
// refuse (or, on update, silently drop) that the schema validators
// cannot express: the bootstrap key going with an inline credential,
// and the kind-dependent fields. Runs at plan time (ValidateConfig)
// and again before the create / update request is sent, once every
// value is known.
func validateKeyProvider(m *keyProviderModel, diags *diag.Diagnostics) {
	inline := !m.Credential.IsNull() || !m.Certificate.IsNull()
	files := !m.TokenPath.IsNull() || !m.CertificatePath.IsNull() || !m.CertificateKeyPath.IsNull()
	if !inline && !files {
		diags.AddAttributeError(path.Root("credential"), "Missing credential",
			"Key providers require a credential: `credential` (stored encrypted on the Cicada database under `encryption_key`) or `token_path` / `certificate_path` (files on the Core host).")
	}
	if inline && m.EncryptionKey.IsNull() {
		diags.AddAttributeError(path.Root("encryption_key"), "Inline credentials require a bootstrap key",
			"Set `encryption_key` to the bootstrap key to encrypt the credential under.")
	}
	if !inline && !m.EncryptionKey.IsNull() {
		diags.AddAttributeError(path.Root("encryption_key"), "Bootstrap key only applies to inline credentials",
			"`encryption_key` requires `credential` / `certificate`.")
	}
	if m.Kind.IsUnknown() {
		return
	}
	switch m.Kind.ValueString() {
	case "OvhKms":
		if m.KmsId.IsNull() {
			diags.AddAttributeError(path.Root("kms_id"), "Missing OvhKms connection config",
				"`OvhKms` providers require `kms_id`.")
		}
		if !m.AuthEndpoint.IsNull() || !m.CredentialId.IsNull() {
			diags.AddAttributeError(path.Root("kind"), "Config is not valid for OvhKms key providers",
				"`auth_endpoint` and `credential_id` do not apply to `OvhKms` providers.")
		}
	case "Barbican":
		if m.AuthEndpoint.IsNull() || m.CredentialId.IsNull() {
			diags.AddAttributeError(path.Root("kind"), "Missing Barbican connection config",
				"`Barbican` providers require `auth_endpoint` and `credential_id`.")
		}
		fallthrough
	case "Vault", "Cicada":
		if !m.KmsId.IsNull() || !m.Certificate.IsNull() || !m.CertificatePath.IsNull() || !m.CertificateKeyPath.IsNull() {
			diags.AddAttributeError(path.Root("kind"), "Config is only valid for OvhKms key providers",
				"`kms_id`, `certificate`, `certificate_path` and `certificate_key_path` only apply to `OvhKms` providers.")
		}
		if m.Kind.ValueString() != "Barbican" && !m.AuthEndpoint.IsNull() {
			diags.AddAttributeError(path.Root("auth_endpoint"), "Config is only valid for Barbican key providers",
				"`auth_endpoint` only applies to `Barbican` providers.")
		}
	}
	if m.Kind.ValueString() == "Cicada" {
		validateCicadaEndpoint(m.Endpoint, diags)
		validateCicadaAuth(m.CredentialId, m.Credential, diags)
	}
}

func (r *keyProviderResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var config keyProviderModel
	res.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if res.Diagnostics.HasError() {
		return
	}
	validateKeyProvider(&config, &res.Diagnostics)
	if config.Kind.ValueString() == "Cicada" {
		cicadaHttpWarning(config.Endpoint, "key provider", "Wrapped keys", &res.Diagnostics)
	}
}

func (r *keyProviderResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan keyProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	validateKeyProvider(&plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"name":                 plan.Name.ValueString(),
		"kind":                 plan.Kind.ValueString(),
		"endpoint":             plan.Endpoint.ValueString(),
		"auth_endpoint":        optString(plan.AuthEndpoint),
		"kms_id":               optString(plan.KmsId),
		"credential_id":        optString(plan.CredentialId),
		"credential":           optString(plan.Credential),
		"certificate":          optString(plan.Certificate),
		"certificate_key":      optString(plan.CertificateKey),
		"encryption_key":       optString(plan.EncryptionKey),
		"token_path":           optString(plan.TokenPath),
		"certificate_path":     optString(plan.CertificatePath),
		"certificate_key_path": optString(plan.CertificateKeyPath),
	}
	var provider client.KeyProvider
	if err := r.client.Write(ctx, "CreateKeyProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to create key provider", err.Error())
		return
	}
	plan.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *keyProviderResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state keyProviderModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	provider, ok := readEntity[client.KeyProvider](ctx, r.client, "GetKeyProvider", map[string]any{"id": state.Id.ValueString()}, "key provider", res)
	if !ok {
		return
	}
	state.fromApi(provider)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *keyProviderResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state keyProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	// The kind-specific fields below are only sent for their kind, so
	// an invalid combination would otherwise be dropped silently and
	// fail the apply as inconsistent.
	validateKeyProvider(&plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	var provider client.KeyProvider
	requests := providerRequests{
		what: "key provider", update: "UpdateKeyProvider", move: "UpdateKeyProviderEncryptionKey",
		id: state.Id.ValueString(), moveTo: keyProviderCredentialMove(&plan, &state),
		body: keyProviderUpdateBody(&plan, &state), noop: keyProviderUpdateBody(&state, &state),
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

// keyProviderCredentialMove is the bootstrap key an update moves the
// stored inline credential onto through UpdateKeyProviderEncryptionKey,
// "" when it sends the credential itself or leaves it alone: a new
// `encryption_key` with every part, the target and the source
// unchanged (see movedCredentialKey).
func keyProviderCredentialMove(plan, state *keyProviderModel) string {
	inline := !plan.Credential.IsNull() || !plan.Certificate.IsNull()
	unchanged := inline && !credentialReentered(plan.target(), state.target()) &&
		plan.CredentialId.Equal(state.CredentialId) && plan.Credential.Equal(state.Credential) &&
		plan.Certificate.Equal(state.Certificate) && plan.CertificateKey.Equal(state.CertificateKey) &&
		state.TokenPath.IsNull() && state.CertificatePath.IsNull() && state.CertificateKeyPath.IsNull()
	return movedCredentialKey(plan.EncryptionKey, state.EncryptionKey, unchanged)
}

// keyProviderUpdateBody is the UpdateKeyProvider body for a plan over
// the prior state. Core takes a change to a connection or credential
// field of a provider encryption keys live on only from a super admin
// (and any such field of a provider the app key, or a key holding a
// login provider's client secret, loads through, whenever the request
// carries it), and a file path from one on any provider. So `endpoint`,
// `auth_endpoint`, `credential_id`, the inline credential and the paths
// only travel when they change (or go along with a new endpoint — or a
// `Cicada` provider's new `credential_id` — as the credential re-entry
// Core requires), and a rename, or any other update leaving them alone,
// works with an admin key. A new bootstrap key alone sends no
// credential either: UpdateKeyProviderEncryptionKey moves the stored
// one (keyProviderCredentialMove).
func keyProviderUpdateBody(plan, state *keyProviderModel) map[string]any {
	kind := plan.Kind.ValueString()
	// A new endpoint (or Cicada credential_id) re-sends the configured
	// source, the `OvhKms` inline parts as exactly the configured set,
	// so the request holds the complete credential.
	reentered := credentialReentered(plan.target(), state.target())
	body := map[string]any{
		"id":   state.Id.ValueString(),
		"name": plan.Name.ValueString(),
	}
	if !plan.Endpoint.Equal(state.Endpoint) {
		body["endpoint"] = plan.Endpoint.ValueString()
	}
	// Kind specific fields can only be sent for their kind.
	if kind == "Barbican" && !plan.AuthEndpoint.Equal(state.AuthEndpoint) {
		body["auth_endpoint"] = optString(plan.AuthEndpoint)
	}
	// The credential source in the plan wins: the API treats each
	// as a switch to that source, so sending the planned one applies
	// source / bootstrap key changes. A part or path the config dropped
	// is sent as "", which clears it: null would keep the stored one
	// in effect.
	if !plan.Credential.IsNull() || !plan.Certificate.IsNull() {
		// The inline parts are write-only: state holds the configured
		// ones last sent (none after an import). They travel when they
		// change (with the planned bootstrap key, which may only go
		// along with a part), on the switch from credential files, and
		// with a new endpoint (or `Cicada` credential_id); a credential
		// changed outside Terraform stays until then. A new bootstrap
		// key alone moves the stored credential instead
		// (keyProviderCredentialMove).
		if keyProviderCredentialMove(plan, state) == "" && (reentered || keyProviderInlineChanged(plan, state)) {
			if kind == "OvhKms" {
				// The planned token / certificate are the whole inline
				// credential: a part the config leaves out is always
				// cleared, since null would merge the stored part back.
				// State cannot tell whether one is stored (these are
				// never read back, so an imported provider holds
				// neither).
				body["credential"] = stringOrClear(plan.Credential)
				body["certificate"] = stringOrClear(plan.Certificate)
			} else {
				body["credential"] = optString(plan.Credential)
				body["certificate"] = optString(plan.Certificate)
			}
			body["certificate_key"] = optString(plan.CertificateKey)
			body["encryption_key"] = optString(plan.EncryptionKey)
		}
	} else {
		// A path only travels when it changes: setting or changing a
		// file path takes a super admin (Core reads the file); absent,
		// Core keeps it. Sending a path also clears any stored inline
		// credential server side, so the switch back from `credential`
		// to files (state holds the bootstrap key) sends them all. So
		// does a new endpoint (or a `Cicada` provider's new
		// `credential_id`): Core refuses either unless the request
		// carries the credential again (the paths count only from a
		// super admin, even unchanged).
		all := !state.EncryptionKey.IsNull() || reentered
		putChangedPath(body, "token_path", plan.TokenPath, state.TokenPath, all)
		if kind == "OvhKms" {
			putChangedPath(body, "certificate_path", plan.CertificatePath, state.CertificatePath, all)
			putChangedPath(body, "certificate_key_path", plan.CertificateKeyPath, state.CertificateKeyPath, all)
		}
	}
	// Only send credential_id when it changed. An absent field
	// means unchanged; an empty string (a removed credential_id)
	// clears it server side (Vault, and Cicada switching to signing
	// key auth — Barbican requires one).
	if kind != "OvhKms" && !plan.CredentialId.Equal(state.CredentialId) {
		body["credential_id"] = plan.CredentialId.ValueString()
	}
	return body
}

// keyProviderInlineChanged reports whether the planned inline
// credential differs from what state last sent: a part or the bootstrap
// key changed, or state reads credential files (a switch from them;
// Core drops the paths when an inline credential is stored).
func keyProviderInlineChanged(plan, state *keyProviderModel) bool {
	return !plan.Credential.Equal(state.Credential) ||
		!plan.Certificate.Equal(state.Certificate) ||
		!plan.CertificateKey.Equal(state.CertificateKey) ||
		!plan.EncryptionKey.Equal(state.EncryptionKey) ||
		!state.TokenPath.IsNull() || !state.CertificatePath.IsNull() || !state.CertificateKeyPath.IsNull()
}

// target is where the provider's stored credential goes (see
// credentialReentered).
func (m *keyProviderModel) target() providerTarget {
	return providerTarget{m.Kind.ValueString(), m.Endpoint, m.AuthEndpoint, m.CredentialId}
}

// putChangedPath adds a credential file path to an UpdateKeyProvider
// body when it changed from state (or `always`), as clearableString
// has it: "" when the config dropped it, else the planned value.
func putChangedPath(body map[string]any, field string, plan, state types.String, always bool) {
	if always || !plan.Equal(state) {
		body[field] = clearableString(plan, state)
	}
}

// clearableString is the update value of an attribute UpdateKeyProvider
// clears on an empty string: "" when the config dropped a value the
// state holds, else the planned value (null leaves it unchanged).
func clearableString(plan, state types.String) *string {
	if plan.IsNull() && !state.IsNull() && !state.IsUnknown() {
		empty := ""
		return &empty
	}
	return optString(plan)
}

// stringOrClear is the update value of an attribute UpdateKeyProvider
// clears on an empty string, when the plan is authoritative: "" for a
// null value, else the planned value.
func stringOrClear(plan types.String) *string {
	if plan.IsNull() {
		empty := ""
		return &empty
	}
	return optString(plan)
}

func (r *keyProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteKeyProvider", "key provider", &res.Diagnostics)
}
