package provider

import (
	"context"
	"slices"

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

	// The write-only twins of the inline credential parts (see
	// writeOnlyTwin): each conflicts with the credential files, as its
	// plain attribute does, and the certificate key goes with a
	// certificate in either form.
	keyProviderCredentialWo, keyProviderCredentialWoVersion = writeOnlyTwin("credential",
		keyProviderTwinSends, stringvalidator.ConflictsWith(keyProviderFilePaths...))
	keyProviderCertificateWo, keyProviderCertificateWoVersion = writeOnlyTwin("certificate",
		keyProviderTwinSends, stringvalidator.ConflictsWith(keyProviderFilePaths...))
	keyProviderCertificateKeyWo, keyProviderCertificateKeyWoVersion = writeOnlyTwin("certificate_key",
		keyProviderTwinSends, requiresOneOf{"certificate", "certificate_wo"})
)

// keyProviderTwinSends is when a key provider's inline credential
// part goes out, in either form.
const keyProviderTwinSends = "Cicada stores it as it stores the plain part, and an update sends the inline " +
	"credential when a part's value or version changes (or a part switches between its plain attribute and its " +
	"twin), with a new endpoint (or `credential_id`), and never otherwise"

// keyProviderVaultUse is how a `Vault` key provider uses its Vault
// settings: its `External` keys' paths are KV locations under them.
// All three are part of the provider's connection, which Core lets
// only a super admin change while encryption keys live on the provider
// (ensure_may_reconnect), like the endpoint, without asking for the
// credential again (it goes to the same server). A new namespace or KV
// mount also relocates every key: Core rewrites no key's stored
// `path`, so the keys are read at their paths with the new setting,
// and the plan warns (keyRelocationWarning).
var keyProviderVaultUse = vaultSettingUse{
	located: "an `External` key's `path`",
	changed: map[string]string{
		vaultNamespaceAttr: keyRelocation("in the new namespace"),
		vaultKvMountAttr:   keyRelocation("with the new mount"),
		vaultAuthMountAttr: "Changing it is a connection change: it needs a **super-admin** key while encryption " +
			"keys live on the provider (archived ones included), though not the credential again.",
	},
	modifiers: map[string][]planmodifier.String{
		vaultNamespaceAttr: {keyRelocationWarning{vaultNamespaceAttr}},
		vaultKvMountAttr:   {keyRelocationWarning{vaultKvMountAttr}},
	},
}

// keyRelocation describes a change of a key provider's namespace or KV
// mount, which has every key read at its `path` `where`.
func keyRelocation(where string) string {
	return "Changing it relocates every encryption key living on the provider, archived ones included: Core " +
		"never rewrites a key's stored `path`, so each is read at its `path` " + where + " from then on, and one " +
		"whose secret is not there fails to load (keys already loaded stay in memory until Core restarts or they " +
		"are uninitialized). Move the keys' secrets in Vault first. The plan warns about such a change, which " +
		"needs a **super-admin** key while encryption keys live on the provider."
}

// keyRelocationWarning warns at plan time about a change of a `Vault`
// key provider's `namespace` or `kv_mount` (attr), which relocates
// every encryption key living on the provider (keyRelocation). Core
// takes the change (from a super admin while keys live on it), and
// moving a mount whose secrets moved is legitimate, so it is a warning,
// not an error. A value known only at apply may change, so it warns
// too. A create has no keys yet, and a replacement (a new `kind`)
// cannot happen while keys live on the provider (a destroy is refused
// then), so neither warns. The provider cannot tell whether keys live
// on it (the record does not say), so the warning says what happens to
// those that do.
type keyRelocationWarning struct{ attr string }

func (w keyRelocationWarning) Description(context.Context) string {
	return "Warns that a change of `" + w.attr + "` relocates every encryption key living on the provider."
}

func (w keyRelocationWarning) MarkdownDescription(ctx context.Context) string {
	return w.Description(ctx)
}

func (w keyRelocationWarning) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() || req.PlanValue.Equal(req.StateValue) {
		return
	}
	var kind, priorKind types.String
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("kind"), &kind)...)
	res.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("kind"), &priorKind)...)
	if res.Diagnostics.HasError() || !kind.Equal(priorKind) {
		return
	}
	change := "`" + w.attr + "` changes from " + relocationValue(w.attr, req.StateValue) + " to " +
		relocationValue(w.attr, req.PlanValue) + "."
	if req.PlanValue.IsUnknown() {
		change = "`" + w.attr + "` is known only at apply, and may differ from " +
			relocationValue(w.attr, req.StateValue) + "."
	}
	res.Diagnostics.AddAttributeWarning(req.Path, "Changing "+w.attr+" relocates the provider's encryption keys",
		change+" Cicada never rewrites a key's stored `path`: once this applies, every encryption key living on "+
			"the provider (archived ones included) is read at its `path` with the new `"+w.attr+"`, and a key "+
			"whose secret is not there fails to load (keys already loaded stay in memory until Core restarts or "+
			"they are uninitialized). Move the keys' secrets in Vault first, or keep the current value. While keys "+
			"live on the provider, the change needs a super-admin key (403 otherwise).")
}

// relocationValue spells a known namespace or KV mount (attr) for
// keyRelocationWarning, an unset one by its default.
func relocationValue(attr string, v types.String) string {
	switch {
	case !v.IsNull():
		return "`" + v.ValueString() + "`"
	case attr == vaultNamespaceAttr:
		return "unset (the root namespace)"
	default:
		return "unset (the first segment of a key's `path` names the mount)"
	}
}

func newKeyProviderResource() resource.Resource { return &keyProviderResource{} }

type keyProviderResource struct{ baseResource }

type keyProviderModel struct {
	Id             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	Kind           types.String `tfsdk:"kind"`
	Endpoint       types.String `tfsdk:"endpoint"`
	AuthEndpoint   types.String `tfsdk:"auth_endpoint"`
	KmsId          types.String `tfsdk:"kms_id"`
	CredentialId   types.String `tfsdk:"credential_id"`
	Credential     types.String `tfsdk:"credential"`
	Certificate    types.String `tfsdk:"certificate"`
	CertificateKey types.String `tfsdk:"certificate_key"`
	// The write-only twins of the three parts (see secretInput).
	CredentialWo            types.String `tfsdk:"credential_wo"`
	CredentialWoVersion     types.Int64  `tfsdk:"credential_wo_version"`
	CertificateWo           types.String `tfsdk:"certificate_wo"`
	CertificateWoVersion    types.Int64  `tfsdk:"certificate_wo_version"`
	CertificateKeyWo        types.String `tfsdk:"certificate_key_wo"`
	CertificateKeyWoVersion types.Int64  `tfsdk:"certificate_key_wo_version"`
	EncryptionKey           types.String `tfsdk:"encryption_key"`
	TokenPath               types.String `tfsdk:"token_path"`
	CertificatePath         types.String `tfsdk:"certificate_path"`
	CertificateKeyPath      types.String `tfsdk:"certificate_key_path"`
	// The workload identity (see workloadIdentity): the token file and
	// the companions of the kind's login.
	JwtPath            types.String `tfsdk:"jwt_path"`
	Role               types.String `tfsdk:"role"`
	FederationIdp      types.String `tfsdk:"federation_idp"`
	FederationProtocol types.String `tfsdk:"federation_protocol"`
	ProjectId          types.String `tfsdk:"project_id"`
	Namespace          types.String `tfsdk:"namespace"`
	KvMount            types.String `tfsdk:"kv_mount"`
	AuthMount          types.String `tfsdk:"auth_mount"`
	CreatedAt          types.String `tfsdk:"created_at"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
}

// vault is the provider's Vault settings.
func (m *keyProviderModel) vault() vaultSettings {
	return vaultSettings{m.Namespace, m.KvMount, m.AuthMount}
}

// identity is the provider's workload identity.
func (m *keyProviderModel) identity() workloadIdentity {
	return workloadIdentity{m.JwtPath, m.Role, m.FederationIdp, m.FederationProtocol, m.ProjectId}
}

// credentialInput, certificateInput and certificateKeyInput are the
// inline credential parts, each in either form.
func (m *keyProviderModel) credentialInput() secretInput {
	return secretInput{"credential", m.Credential, m.CredentialWo, m.CredentialWoVersion}
}

func (m *keyProviderModel) certificateInput() secretInput {
	return secretInput{"certificate", m.Certificate, m.CertificateWo, m.CertificateWoVersion}
}

func (m *keyProviderModel) certificateKeyInput() secretInput {
	return secretInput{"certificate_key", m.CertificateKey, m.CertificateKeyWo, m.CertificateKeyWoVersion}
}

func (m *keyProviderModel) writeOnly() map[string]*types.String {
	return map[string]*types.String{
		"credential_wo": &m.CredentialWo, "certificate_wo": &m.CertificateWo, "certificate_key_wo": &m.CertificateKeyWo,
	}
}

// fromApi maps the record. The inline credential parts (and their
// twins) are never returned by the API, so they are kept from config /
// state.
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
	m.JwtPath = types.StringPointerValue(p.JwtPath)
	m.Role = types.StringPointerValue(p.Role)
	m.FederationIdp = types.StringPointerValue(p.FederationIdp)
	m.FederationProtocol = types.StringPointerValue(p.FederationProtocol)
	m.ProjectId = types.StringPointerValue(p.ProjectId)
	m.Namespace = types.StringPointerValue(p.Namespace)
	m.KvMount = types.StringPointerValue(p.KvMount)
	m.AuthMount = types.StringPointerValue(p.AuthMount)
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
			"with a bearer token, an mTLS access certificate, or a service account: `credential_id` is its " +
			"OAuth2 client id and the credential its client secret, which Core exchanges at `auth_endpoint` " +
			"(the OAuth2 token endpoint, the EU region's when unset) for short-lived access tokens.\n" +
			"- `Barbican` providers connect to an OpenStack Key Manager, authenticated against Keystone " +
			"(`auth_endpoint`) with an application credential (`credential_id` + secret), or through Keystone's " +
			"federated login with a workload identity (`jwt_path` + `federation_idp` + `project_id`).\n" +
			"- `Vault` providers connect to a HashiCorp Vault or OpenBao, authenticated with a token, via " +
			"AppRole login when `credential_id` (the role id) is set, or via JWT login with a workload identity " +
			"(`jwt_path` + `role`). `namespace` reaches a namespaced Vault " +
			"(HCP Vault Dedicated, Vault Enterprise), `kv_mount` a KV mount at a nested path, and " +
			"`auth_mount` an auth method mounted elsewhere than `auth/approle` (AppRole) or `auth/kubernetes` " +
			"(JWT). Changing `namespace` or `kv_mount` relocates every key living on the provider (below).\n" +
			"- `Cicada` providers connect to another Cicada Core acting as the KMS through its WrapKey / " +
			"UnwrapKey api: `External` keys are wrapped under a remote encryption key (the key's `key_id`) " +
			"holding the `kms` flag there. They authenticate as a user of the remote, like a `Cicada` " +
			"secret provider: with `credential_id` set, the remote api key (`K_..._K`) and the credential " +
			"its secret (`S_..._S`); without, the credential is the private key of a signing key of the " +
			"remote user (both created on the remote user's profile page, and checked against the mode at " +
			"plan time); with `jwt_path` (and no `credential_id`), the workload identity token is exchanged at " +
			"the remote's `/auth/token`, where a trusted issuer rule names the workload user. A signing key is " +
			"an Ed25519 key, and its requests are signed for the host of " +
			"`endpoint`, which the remote has to know itself by (its `host`, or one of its `extra_hosts`). " +
			"`kms_id`, `auth_endpoint` and the certificate fields never apply.\n\n" +
			"The credential is supplied exactly one of three ways: `credential` (plus `certificate` / " +
			"`certificate_key` for `OvhKms` mTLS; each part has a write-only twin, `credential_wo` and so on, " +
			"which keeps it out of the Terraform state too), stored on the Cicada database envelope encrypted under " +
			"an `encryption_key` bootstrap key of any kind (an `External` one chains this provider behind " +
			"its provider; a chain leading back to this provider is refused); the `token_path` / `certificate_path` / " +
			"`certificate_key_path` files on the Cicada Core host, read on use so they can be rotated " +
			"externally; or, in place of a credential, a workload identity: `jwt_path` names a file on the Core " +
			"host holding a JWT the platform issues and rotates (a projected Kubernetes service account token), " +
			"which the provider logs in with (`Vault`: the JWT login as `role`; `Barbican`: Keystone's federated " +
			"login; `Cicada`: the remote's token exchange; never `OvhKms`), with no bootstrap key.\n\n" +
			"~> Core reads the credential files and sends what it reads to the KMS, so setting or changing " +
			"`token_path` / `certificate_path` / `certificate_key_path` / `jwt_path` needs a **super-admin** key " +
			"(403 otherwise). The provider only sends a path when it changes (or is removed, which needs no " +
			"elevation unless encryption keys live on the provider, below), or with a new endpoint (below), " +
			"so other updates work with an admin key.\n\n" +
			"~> Changing `endpoint` (or a `Barbican` or `OvhKms` provider's `auth_endpoint`) needs the credential " +
			"again in the same request, so the stored one is never sent to a new endpoint (400 otherwise). The " +
			"provider sends the configured credential along with such a change: the inline parts work with " +
			"an admin key while no encryption key lives on the provider (below), while the credential file " +
			"paths and `jwt_path` count only from a **super-admin** key, even unchanged. With a plain-admin key, " +
			"repoint a file-based provider no key lives on yet by switching it to an inline `credential` in the " +
			"same apply.\n\n" +
			"~> Changing a `Cicada` provider's `credential_id` (another remote api key, or the auth mode) " +
			"needs the credential again in the same request too, since the stored one belongs to the old " +
			"key (400 otherwise): the provider sends the configured credential along, and a `token_path` " +
			"counts only from a **super-admin** key. Rotate a key by creating a new one on the remote, " +
			"setting `credential_id` and the credential to it in one apply, then deleting the old one.\n\n" +
			"~> Every load of the encryption keys living on a provider goes through its endpoint, which is " +
			"handed their location on the KMS (or their wrapped material), so while any key lives on it " +
			"(archived ones included) changing `endpoint`, `auth_endpoint`, `credential_id`, a `Vault` provider's " +
			"`namespace` / `kv_mount` / `auth_mount`, the inline credential parts, the credential file paths or " +
			"the workload identity (`jwt_path` and its companions) " +
			"needs a **super-admin** key (403 otherwise). A new `namespace` or `kv_mount` also relocates every key: " +
			"Core never rewrites a key's stored `path`, so each is read at its `path` with the new setting from " +
			"then on, and one whose secret is not there fails to load (move the secrets in Vault first; the plan " +
			"warns about such a change). A " +
			"new `encryption_key` alone moves the stored credential onto it (`UpdateKeyProviderEncryptionKey`) " +
			"without sending it, which an admin key may do. A provider the app key (or a key holding a login " +
			"provider's client secret) loads through, directly or down its chain, decides whether logins " +
			"with TOTP and stored login providers work, so any update to it except a rename needs one. The " +
			"provider sends `endpoint`, `auth_endpoint`, `credential_id`, the Vault settings, the workload " +
			"identity and the inline credential only when they change (and the credential with a new endpoint, " +
			"above), so a rename works with an admin key.\n\n" +
			"Creating a `Vault` / `Barbican` / `Cicada` provider verifies the credential against the KMS, so " +
			"it must be reachable from Cicada Core at apply time (`OvhKms` is exercised when its first key is " +
			"created). A `Cicada` provider is verified again on every update carrying the credential or " +
			"changing its endpoint or `credential_id`, and never accepts this Core's own address. " +
			"Only `kind` and `kms_id` force a replacement; everything else " +
			"updates in place (keys already loaded stay cached until Core restarts or they are " +
			"uninitialized), and removing a credential part or file path from the config clears it, eg. " +
			"an `OvhKms` provider dropping `token_path` for mTLS only. Core never returns the inline credential, " +
			"so an update sends it only when a part (or a twin's version) or the endpoint changes (or the provider " +
			"switches from credential files or a workload identity), under the planned `encryption_key`: one " +
			"changed outside Terraform is not " +
			"restored by unrelated updates. It then sends the `OvhKms` inline credential as exactly the configured " +
			"parts, so a stored part the config leaves out is cleared, including one stored before an " +
			"import. A destroy archives the provider, and " +
			"is refused while an active encryption key lives on it (destroy the keys first — their archived " +
			"records keep pinning the provider until both are permanently deleted from the Archive page).",
		Attributes: withVaultSettings(withWorkloadIdentity(map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The key provider id (`keyprov_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the key provider. Must be unique, without control " +
					"characters (line breaks, tabs, escapes).",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, noControlCharacters{}},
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
				MarkdownDescription: "`Barbican` kind (required): the Keystone identity endpoint " +
					"used to authenticate, eg. `https://keystone.example.com:5000` (the application " +
					"credential secret is sent there). `OvhKms` kind (optional, with `credential_id`): the OAuth2 " +
					"token endpoint the service account logs in at (the client secret is sent there): unset, " +
					"`https://www.ovh.com/auth/oauth2/token` (the EU region); `https://ca.ovh.com/auth/oauth2/token` " +
					"and `https://us.ovhcloud.com/auth/oauth2/token` for the other regions. Refused for the other " +
					"kinds. Changing it needs the credential again, as a new " +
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
				MarkdownDescription: "`Barbican` kind (required, unless `jwt_path`): the Keystone application " +
					"credential id (UUID). " +
					"`Vault` kind (optional): the AppRole role id; the provider then logs in through the " +
					"AppRole auth method (`auth/approle/login`, or under `auth_mount`) and the credential " +
					"holds the secret id. " +
					"`OvhKms` kind (optional): the OAuth2 client id of a service account; the credential " +
					"(`credential` / `token_path`) then holds its client secret, which Core exchanges at " +
					"`auth_endpoint` for short-lived access tokens, and no certificate can be combined with it. " +
					"`Cicada` kind (optional): the remote api key (`K_..._K`), selecting api key auth with the " +
					"credential holding its secret (`S_..._S`); null selects signing key auth. Changing it on " +
					"a `Cicada` provider sends the configured credential along (Core needs it again: the " +
					"stored one belongs to the old key; a `token_path` counts only from a **super-admin** key). " +
					"Never with `jwt_path`: a workload identity replaces it on every kind. " +
					"Changing it needs a **super-admin** key while encryption keys live on the provider.",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"credential": schema.StringAttribute{
				MarkdownDescription: "The KMS credential, stored on the Cicada database encrypted under " +
					"`encryption_key`. `OvhKms` kind: the bearer token, or the service account's client secret " +
					"when `credential_id` is set. `Barbican` kind: the application " +
					"credential secret. `Vault` kind: the token, or the AppRole secret id when `credential_id` " +
					"is set. `Cicada` kind: the remote api key's secret (`S_..._S`) with `credential_id`, else " +
					"the private key of a signing key of the remote user (base64 PKCS#8 der as the remote's " +
					"profile page shows it, or PEM; checked against the mode at plan time, never echoed). " +
					"Never read back from the API, but kept in the state (sensitive, in plain text in the state " +
					"file): `credential_wo` keeps it out. Cannot be combined with `credential_wo`, the " +
					"credential file path fields or `jwt_path`. Changing it needs a **super-admin** key while " +
					"encryption keys live on the provider.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{stringvalidator.ConflictsWith(
					append([]path.Expression{path.MatchRoot("credential_wo")}, keyProviderFilePaths...)...)},
			},
			"credential_wo":         keyProviderCredentialWo,
			"credential_wo_version": keyProviderCredentialWoVersion,
			"certificate": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind only: the mTLS access certificate PEM, stored on the " +
					"Cicada database encrypted under `encryption_key`. May also hold the private key " +
					"(combined PEM) when `certificate_key` is not set. Never read back from the API, but kept in " +
					"the state: `certificate_wo` keeps it out. Cannot be combined with `certificate_wo`, the " +
					"credential file path fields, `jwt_path` or (a service account login) `credential_id`. " +
					"Changing it needs a **super-admin** key while encryption keys live on the provider.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{stringvalidator.ConflictsWith(
					append([]path.Expression{path.MatchRoot("certificate_wo")}, keyProviderFilePaths...)...)},
			},
			"certificate_wo":         keyProviderCertificateWo,
			"certificate_wo_version": keyProviderCertificateWoVersion,
			"certificate_key": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind only: the private key PEM for `certificate` (or " +
					"`certificate_wo`), when it is not combined into it. Never read back from the API, but kept " +
					"in the state: `certificate_key_wo` keeps it out. Changing it needs a **super-admin** key " +
					"while encryption keys live on the provider.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					requiresOneOf{"certificate", "certificate_wo"},
					stringvalidator.ConflictsWith(path.MatchRoot("certificate_key_wo")),
				},
			},
			"certificate_key_wo":         keyProviderCertificateKeyWo,
			"certificate_key_wo_version": keyProviderCertificateKeyWoVersion,
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The bootstrap key (`enckey_...`, any kind) the inline credential is " +
					"encrypted under. An `External` key chains this provider behind its own provider; one whose " +
					"chain leads back to this provider is refused. Required alongside `credential` / " +
					"`certificate` (or their twins); null when credential files or a workload identity are used. " +
					"Changing it alone moves the stored " +
					"credential onto the new key (`UpdateKeyProviderEncryptionKey`) without sending it, which " +
					"an admin key may do (a **super-admin** key on a provider the app key, or a key holding a " +
					"login provider's client secret, loads through); with a changed part or endpoint it goes " +
					"along with the credential.",
				Optional: true,
			},
			"token_path": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind (one of `token_path` / `certificate_path` required): " +
					"path to a file on the Cicada Core host containing a bearer token (Personal Access Token " +
					"or service account access token), or the service account's client secret when " +
					"`credential_id` is set. `Barbican` kind (required): path to a file on the " +
					"Cicada Core host containing the application credential secret. `Vault` kind (required): " +
					"path to a file on the Cicada Core host containing the Vault token, or the AppRole " +
					"secret id when `credential_id` is set. `Cicada` kind (one of `token_path` / `credential` " +
					"required): path to a file holding the api secret (with `credential_id`) or the signing " +
					"key's private key. Alternatively store the credential inline with `credential`, or (every " +
					"kind but `OvhKms`) authenticate with a workload identity, `jwt_path`. Setting or changing it " +
					"needs a **super-admin** key (removing it too, while " +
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
		}, keyProviderIdentityConflicts, "the inline credential parts (`credential`, `certificate`, "+
			"`certificate_key`, or their twins), the credential file paths, `encryption_key`", keyProviderElevated),
			keyProviderVaultUse),
	}
}

// keyProviderIdentityConflicts are the attributes a workload identity
// (`jwt_path`) replaces: the inline credential parts in either form,
// the credential file paths, the bootstrap key, and the `credential_id`
// of the kind's other login.
var keyProviderIdentityConflicts = append([]path.Expression{
	path.MatchRoot("credential"), path.MatchRoot("credential_wo"), path.MatchRoot("certificate"),
	path.MatchRoot("certificate_wo"), path.MatchRoot("certificate_key"), path.MatchRoot("certificate_key_wo"),
}, append(slices.Clone(keyProviderFilePaths), path.MatchRoot("encryption_key"), path.MatchRoot("credential_id"))...)

// keyProviderElevated closes the descriptions of the workload identity
// attributes: like the credential, a change of them is a super admin's
// while keys live on the provider.
const keyProviderElevated = " Changing it needs a **super-admin** key while encryption keys live on the provider."

// validate rejects the config combinations the API would refuse (or,
// on update, silently drop) that the schema validators cannot express:
// the bootstrap key going with an inline credential, and the
// kind-dependent fields. Runs at plan time (ValidateConfig) and again
// before the create / update request is sent, once every value is
// known.
func (m *keyProviderModel) validate(diags *diag.Diagnostics) {
	inline := m.credentialInput().set() || m.certificateInput().set()
	files := !m.TokenPath.IsNull() || !m.CertificatePath.IsNull() || !m.CertificateKeyPath.IsNull()
	identity := m.identity().set()
	if !inline && !files && !identity {
		diags.AddAttributeError(path.Root("credential"), "Missing credential",
			"Key providers require a credential: `credential` / `credential_wo` (stored encrypted on the Cicada database under `encryption_key`) or `token_path` / `certificate_path` (files on the Core host), or a workload identity (`jwt_path`).")
	}
	if inline && m.EncryptionKey.IsNull() {
		diags.AddAttributeError(path.Root("encryption_key"), "Inline credentials require a bootstrap key",
			"Set `encryption_key` to the bootstrap key to encrypt the credential under.")
	}
	if !inline && !m.EncryptionKey.IsNull() {
		diags.AddAttributeError(path.Root("encryption_key"), "Bootstrap key only applies to inline credentials",
			"`encryption_key` requires `credential` / `certificate` (or their write-only twins): a provider on credential files or a workload identity stores no credential.")
	}
	if m.Kind.IsUnknown() {
		return
	}
	kind := m.Kind.ValueString()
	m.identity().validate(kind, diags)
	switch kind {
	case "OvhKms":
		if m.KmsId.IsNull() {
			diags.AddAttributeError(path.Root("kms_id"), "Missing OvhKms connection config",
				"`OvhKms` providers require `kms_id`.")
		}
		// A service account login: `credential_id` is the OAuth2 client
		// id and the credential (a token, inline or in `token_path`)
		// its client secret, so no certificate alongside (one auth
		// mode), and the token endpoint only applies with it.
		switch {
		case m.CredentialId.IsNull() && !m.AuthEndpoint.IsNull():
			diags.AddAttributeError(path.Root("auth_endpoint"), "Token endpoint without a service account",
				"`auth_endpoint` on an `OvhKms` provider is the OAuth2 token endpoint of a service account login: "+
					"set `credential_id` (the OAuth2 client id).")
		case !m.CredentialId.IsNull() && (m.certificateInput().set() || !m.CertificatePath.IsNull()):
			diags.AddAttributeError(path.Root("credential_id"), "Service account with an mTLS certificate",
				"`credential_id` (the OAuth2 client id of a service account) cannot be combined with `certificate` "+
					"(`certificate_wo`) or `certificate_path`: the provider logs in with the client secret (`credential` "+
					"/ `credential_wo` or `token_path`), or presents the certificate.")
		}
	case "Barbican":
		// With a workload identity, Keystone's federated login takes the
		// application credential's place (no `credential_id`).
		if m.AuthEndpoint.IsNull() || (m.CredentialId.IsNull() && !identity) {
			diags.AddAttributeError(path.Root("kind"), "Missing Barbican connection config",
				"`Barbican` providers require `auth_endpoint`, and `credential_id` unless they log in with a workload "+
					"identity (`jwt_path`).")
		}
		fallthrough
	case "Vault", "Cicada":
		if !m.KmsId.IsNull() || m.certificateInput().set() || !m.CertificatePath.IsNull() || !m.CertificateKeyPath.IsNull() {
			diags.AddAttributeError(path.Root("kind"), "Config is only valid for OvhKms key providers",
				"`kms_id`, `certificate` (`certificate_wo`), `certificate_path` and `certificate_key_path` only apply to `OvhKms` providers.")
		}
		if kind != "Barbican" && !m.AuthEndpoint.IsNull() {
			diags.AddAttributeError(path.Root("auth_endpoint"), "Config is only valid for Barbican and OvhKms key providers",
				"`auth_endpoint` only applies to `Barbican` providers (the Keystone identity endpoint) and `OvhKms` "+
					"providers (a service account's token endpoint).")
		}
	}
	m.vault().validate(kind, "key providers", diags)
	if kind == "Cicada" {
		validateCicadaEndpoint(m.Endpoint, diags)
		validateCicadaAuth(m.CredentialId, m.JwtPath, m.credentialInput(), diags)
	}
}

func (r *keyProviderResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var config keyProviderModel
	res.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if res.Diagnostics.HasError() {
		return
	}
	config.validate(&res.Diagnostics)
	if config.Kind.ValueString() == "Cicada" {
		cicadaHttpWarning(config.Endpoint, "key provider", "Wrapped keys", &res.Diagnostics)
	}
}

func (r *keyProviderResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan keyProviderModel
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
		"name":                 plan.Name.ValueString(),
		"kind":                 plan.Kind.ValueString(),
		"endpoint":             plan.Endpoint.ValueString(),
		"auth_endpoint":        optString(plan.AuthEndpoint),
		"kms_id":               optString(plan.KmsId),
		"credential_id":        optString(plan.CredentialId),
		"credential":           plan.credentialInput().send(),
		"certificate":          plan.certificateInput().send(),
		"certificate_key":      plan.certificateKeyInput().send(),
		"encryption_key":       optString(plan.EncryptionKey),
		"token_path":           optString(plan.TokenPath),
		"certificate_path":     optString(plan.CertificatePath),
		"certificate_key_path": optString(plan.CertificateKeyPath),
		"namespace":            optString(plan.Namespace),
		"kv_mount":             optString(plan.KvMount),
		"auth_mount":           optString(plan.AuthMount),
	}
	plan.identity().put(body)
	forgetWriteOnly(plan.writeOnly())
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
	updateProvider[keyProviderModel, client.KeyProvider](ctx, r.client, req, res)
}

// requests is what an update of the plan over state sends: a new
// bootstrap key alone moves the stored credential
// (UpdateKeyProviderEncryptionKey, see keyProviderCredentialMove).
func (m *keyProviderModel) requests(state *keyProviderModel) providerRequests {
	return providerRequests{
		what: "key provider", update: "UpdateKeyProvider", move: "UpdateKeyProviderEncryptionKey",
		id: state.Id.ValueString(), moveTo: keyProviderCredentialMove(m, state),
		body: keyProviderUpdateBody(m, state), noop: keyProviderUpdateBody(state, state),
	}
}

// keyProviderCredentialMove is the bootstrap key an update moves the
// stored inline credential onto through UpdateKeyProviderEncryptionKey,
// "" when it sends the credential itself or leaves it alone: a new
// `encryption_key` with every part (in the same form, a twin under the
// same version), the target and the source unchanged (see
// movedCredentialKey). A provider on credential files or a workload
// identity (in state, or planned) stores no credential to move.
func keyProviderCredentialMove(plan, state *keyProviderModel) string {
	inline := plan.credentialInput().set() || plan.certificateInput().set()
	unchanged := inline && !credentialReentered(plan.target(), state.target()) &&
		plan.CredentialId.Equal(state.CredentialId) && plan.credentialInput().equal(state.credentialInput()) &&
		plan.certificateInput().equal(state.certificateInput()) &&
		plan.certificateKeyInput().equal(state.certificateKeyInput()) &&
		state.TokenPath.IsNull() && state.CertificatePath.IsNull() && state.CertificateKeyPath.IsNull() &&
		state.JwtPath.IsNull()
	return movedCredentialKey(plan.EncryptionKey, state.EncryptionKey, unchanged)
}

// keyProviderUpdateBody is the UpdateKeyProvider body for a plan over
// the prior state. Core takes a change to a connection or credential
// field of a provider encryption keys live on only from a super admin
// (and any such field of a provider the app key, or a key holding a
// login provider's client secret, loads through, whenever the request
// carries it), and a file path (`jwt_path` included) from one on any
// provider. So `endpoint`, `auth_endpoint`, `credential_id`, the Vault
// settings, the workload identity, the inline credential and the paths
// only travel when they change (the credential, the paths and
// `jwt_path` also go along with a new endpoint — or a `Cicada`
// provider's new `credential_id` — as the credential re-entry Core
// requires; a new Vault setting needs none), and a rename, or any other
// update leaving them alone, works with an admin key. A new bootstrap
// key alone sends no credential either: UpdateKeyProviderEncryptionKey
// moves the stored one (keyProviderCredentialMove).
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
	// Kind specific fields can only be sent for their kind: the
	// Keystone identity endpoint (a `Barbican` provider always has
	// one), the `OvhKms` token endpoint ("" when the config dropped it,
	// back to the default), the Vault settings.
	if kind == "Barbican" || kind == "OvhKms" {
		putChangedPath(body, "auth_endpoint", plan.AuthEndpoint, state.AuthEndpoint, false)
	}
	if kind == "Vault" {
		plan.vault().putChanged(body, state.vault())
	}
	// The credential source in the plan wins: the API treats each
	// as a switch to that source, so sending the planned one applies
	// source / bootstrap key changes. A part or path the config dropped
	// is sent as "", which clears it: null would keep the stored one
	// in effect. A workload identity in the plan travels below.
	switch {
	case plan.credentialInput().set() || plan.certificateInput().set():
		// Core never returns the inline parts: state holds the plain
		// ones last sent, or the twins' versions (neither after an
		// import). They travel when they change (with the planned
		// bootstrap key, which may only go along with a part), on the
		// switch from credential files, and with a new endpoint (or
		// `Cicada` credential_id); a credential changed outside
		// Terraform stays until then. A new bootstrap key alone moves
		// the stored credential instead (keyProviderCredentialMove).
		if keyProviderCredentialMove(plan, state) == "" && (reentered || keyProviderInlineChanged(plan, state)) {
			if kind == "OvhKms" {
				// The planned token / certificate are the whole inline
				// credential: a part the config leaves out is always
				// cleared, since null would merge the stored part back.
				// State cannot tell whether one is stored (these are
				// never read back, so an imported provider holds
				// neither).
				body["credential"] = plan.credentialInput().sendOrClear()
				body["certificate"] = plan.certificateInput().sendOrClear()
			} else {
				body["credential"] = plan.credentialInput().send()
				body["certificate"] = plan.certificateInput().send()
			}
			body["certificate_key"] = plan.certificateKeyInput().send()
			body["encryption_key"] = optString(plan.EncryptionKey)
		}
	case !plan.TokenPath.IsNull() || !plan.CertificatePath.IsNull() || !plan.CertificateKeyPath.IsNull():
		// A path only travels when it changes: setting or changing a
		// file path takes a super admin (Core reads the file); absent,
		// Core keeps it. Sending a path also clears any stored inline
		// credential server side, so the switch back from `credential`
		// to files (state holds the bootstrap key), or from a workload
		// identity, sends them all. So does a new endpoint (or a
		// `Cicada` provider's new `credential_id`): Core refuses either
		// unless the request carries the credential again (the paths
		// count only from a super admin, even unchanged).
		all := !state.EncryptionKey.IsNull() || !state.JwtPath.IsNull() || reentered
		putChangedPath(body, "token_path", plan.TokenPath, state.TokenPath, all)
		if kind == "OvhKms" {
			putChangedPath(body, "certificate_path", plan.CertificatePath, state.CertificatePath, all)
			putChangedPath(body, "certificate_key_path", plan.CertificateKeyPath, state.CertificateKeyPath, all)
		}
	}
	// The workload identity: `jwt_path` when it changes (the switch off
	// a stored credential or the credential files, which Core then
	// clears), as the re-entry a new endpoint needs, and as "" when the
	// config dropped it (the credential travels above: Core refuses the
	// clear without one); its companions when they change.
	plan.identity().putChanged(body, state.identity(), kind, reentered)
	// Only send credential_id when it changed. An absent field
	// means unchanged; an empty string (a removed credential_id)
	// clears it server side (Vault, OvhKms, and Cicada switching to
	// signing key auth — Barbican requires one, unless the same
	// request switches it to a workload identity).
	if !plan.CredentialId.Equal(state.CredentialId) {
		body["credential_id"] = plan.CredentialId.ValueString()
	}
	return body
}

// keyProviderInlineChanged reports whether the planned inline
// credential differs from what state last sent: a part (its value, its
// twin's version, or its form) or the bootstrap key changed, or state
// reads credential files or a workload identity (a switch from them;
// Core drops the paths when an inline credential is stored).
func keyProviderInlineChanged(plan, state *keyProviderModel) bool {
	return !plan.credentialInput().equal(state.credentialInput()) ||
		!plan.certificateInput().equal(state.certificateInput()) ||
		!plan.certificateKeyInput().equal(state.certificateKeyInput()) ||
		!plan.EncryptionKey.Equal(state.EncryptionKey) ||
		!state.TokenPath.IsNull() || !state.CertificatePath.IsNull() || !state.CertificateKeyPath.IsNull() ||
		!state.JwtPath.IsNull()
}

// target is where the provider's stored credential goes (see
// credentialReentered).
func (m *keyProviderModel) target() providerTarget {
	return providerTarget{m.Kind.ValueString(), m.Endpoint, m.AuthEndpoint, m.CredentialId}
}

// putChangedPath adds a credential file path to an UpdateKeyProvider
// body (or a Vault namespace / mount path to a provider update, see
// vaultSettings) when it changed from state (or `always`), as
// clearableString has it: "" when the config dropped it, else the
// planned value.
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

func (r *keyProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteKeyProvider", "key provider", &res.Diagnostics)
}
