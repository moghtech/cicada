package provider

import (
	"context"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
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
	_ resource.Resource                   = &providerResource{}
	_ resource.ResourceWithConfigure      = &providerResource{}
	_ resource.ResourceWithImportState    = &providerResource{}
	_ resource.ResourceWithValidateConfig = &providerResource{}

	// An inline credential cannot be combined with the credential
	// file paths on the Core host.
	providerFilePaths = []path.Expression{
		path.MatchRoot("token_path"),
		path.MatchRoot("certificate_path"),
		path.MatchRoot("certificate_key_path"),
	}

	// The write-only twins of the inline credential parts (see
	// writeOnlyTwin): each conflicts with the credential files, as its
	// plain attribute does, and the certificate key goes with a
	// certificate in either form.
	providerCredentialWo, providerCredentialWoVersion = writeOnlyTwin("credential",
		stringvalidator.ConflictsWith(providerFilePaths...))
	providerCertificateWo, providerCertificateWoVersion = writeOnlyTwin("certificate",
		stringvalidator.ConflictsWith(providerFilePaths...))
	providerCertificateKeyWo, providerCertificateKeyWoVersion = writeOnlyTwin("certificate_key",
		requiresOneOf{"certificate", "certificate_wo"})
)

// The resource types a provider serves (ProviderResource), as Core
// names them.
const (
	servesEncryptionKeys = "EncryptionKeys"
	servesSecrets        = "Secrets"
	servesFilesystems    = "Filesystems"
)

// providerServes is what each kind serves (ProviderKind::serves), in
// Core's order: the `serves` the record reports, planned from `kind`
// (servesOfKind), and what decides which per-resource settings a kind
// takes (`cache_ttl_secs` for secrets, `poll_interval_secs` for
// filesystems).
var providerServes = map[string][]string{
	"OvhKms":   {servesEncryptionKeys},
	"Barbican": {servesEncryptionKeys, servesSecrets},
	"Vault":    {servesEncryptionKeys, servesSecrets},
	"Cicada":   {servesEncryptionKeys, servesSecrets, servesFilesystems},
	"Git":      {servesFilesystems},
}

// kindServes reports whether a provider of kind serves the resource
// type (an unknown kind serves nothing).
func kindServes(kind, resource string) bool {
	return slices.Contains(providerServes[kind], resource)
}

// kindsServing spells the kinds serving the resource type, for the
// messages ("`Vault`, `Barbican`, `Cicada`").
func kindsServing(resource string) string {
	var kinds []string
	for _, kind := range providerKinds {
		if kindServes(kind, resource) {
			kinds = append(kinds, "`"+kind+"`")
		}
	}
	return strings.Join(kinds, ", ")
}

// maxPollIntervalSecs is the longest `poll_interval_secs` Core accepts
// (100 years, its providers_poll_interval_range CHECK): the poller's
// interval arithmetic stays in range below it.
const maxPollIntervalSecs int64 = 100 * 365 * 24 * 60 * 60

// servesOfKind plans the computed `serves` from the planned `kind`:
// what a kind serves is fixed (providerServes), so the list is known
// whenever the kind is, and a kind not known yet leaves it unknown.
type servesOfKind struct{}

func (servesOfKind) Description(context.Context) string {
	return "Derives what the provider serves from its kind."
}

func (servesOfKind) MarkdownDescription(context.Context) string {
	return "Derives `serves` from `kind`."
}

func (servesOfKind) PlanModifyList(ctx context.Context, req planmodifier.ListRequest, res *planmodifier.ListResponse) {
	var kind types.String
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("kind"), &kind)...)
	if res.Diagnostics.HasError() || kind.IsNull() || kind.IsUnknown() {
		return
	}
	serves, ok := providerServes[kind.ValueString()]
	if !ok {
		return
	}
	res.PlanValue = servesValue(serves)
}

// servesValue is a `serves` list value.
func servesValue(serves []string) types.List {
	values := make([]attr.Value, len(serves))
	for i, s := range serves {
		values[i] = types.StringValue(s)
	}
	return types.ListValueMust(types.StringType, values)
}

// providerVaultModifiers are the plan modifiers of a `Vault` provider's
// Vault settings. Its `External` keys' and its mappings' paths are KV
// locations under them. All three are part of the provider's
// connection, which Core lets change only with `encryption_key:custody`
// on the encryption keys living on the provider (ensure_may_reconnect),
// like the endpoint, without asking for the credential again (it goes
// to the same server). A new namespace or KV mount also relocates every
// key and reinterprets every mapping's path: Core rewrites no stored
// `path`, so each is read with the new setting, and the plan warns
// (vaultRelocationWarning).
var providerVaultModifiers = map[string][]planmodifier.String{
	vaultNamespaceAttr: {vaultRelocationWarning{vaultNamespaceAttr}},
	vaultKvMountAttr:   {vaultRelocationWarning{vaultKvMountAttr}},
}

// vaultRelocationWarning warns at plan time about a change of a `Vault`
// provider's `namespace` or `kv_mount` (attr), which relocates every
// encryption key living on the provider and reinterprets every
// mapping's path (vaultRelocation in helpers.go). Core takes the change (with
// `encryption_key:custody` on the keys living on it), and moving a mount whose secrets
// moved is legitimate, so it is a warning, not an error. A value known
// only at apply may change, so it warns too. A create has no keys yet,
// and a replacement (a new `kind`) cannot happen while keys live on
// the provider (a destroy is refused then), so neither warns. The
// provider cannot tell whether keys live on it (the record does not
// say), so the warning says what happens to those that do.
type vaultRelocationWarning struct{ attr string }

func (w vaultRelocationWarning) Description(context.Context) string {
	return "Warns that a change of `" + w.attr + "` relocates every encryption key living on the provider."
}

func (w vaultRelocationWarning) MarkdownDescription(ctx context.Context) string {
	return w.Description(ctx)
}

func (w vaultRelocationWarning) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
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
		change+" Cicada never rewrites a stored `path`: once this applies, every encryption key living on the "+
			"provider (archived ones included) is read at its `path` with the new `"+w.attr+"`, and a key whose "+
			"secret is not there fails to load (keys already loaded stay in memory until Core restarts or they are "+
			"uninitialized); every secret mapping of the provider reads its `path` with the new `"+w.attr+"` too. "+
			"Move the keys' secrets in Vault first, or keep the current value. While keys live on the provider, the "+
			"change needs `encryption_key:custody` on them (403 otherwise).")
}

// relocationValue spells a known namespace or KV mount (attr) for
// vaultRelocationWarning, an unset one by its default.
func relocationValue(attr string, v types.String) string {
	switch {
	case !v.IsNull():
		return "`" + v.ValueString() + "`"
	case attr == vaultNamespaceAttr:
		return "unset (the root namespace)"
	default:
		return "unset (the first segment of a key's or mapping's `path` names the mount)"
	}
}

// bootstrapKeyModifier plans the computed `encryption_key` to match
// what Core will store: null without an inline credential part
// (credential files, a workload identity, a `Git` host without a
// credential: nothing is sealed), the key already in state while an
// inline part stays (a key removed from the configuration leaves the
// credential where it rests: no move, no diff), and unknown when an
// inline part is first stored without a configured key (a create, or
// the switch from files / a workload identity: Core seals it under the
// provider's current bootstrap key, else the default key, as for
// environments and filesystems, and the create / update reads the
// choice back). A configured key stands as planned.
type bootstrapKeyModifier struct{}

func (bootstrapKeyModifier) Description(context.Context) string {
	return "Tracks the bootstrap key the inline credential rests under across credential changes."
}

func (m bootstrapKeyModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (bootstrapKeyModifier) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	if !req.ConfigValue.IsNull() {
		return
	}
	// The plan holds a twin's version, never the twin itself.
	credential := secretInputOf(ctx, req.Plan, "credential", &res.Diagnostics)
	certificate := secretInputOf(ctx, req.Plan, "certificate", &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	switch {
	case !credential.set() && !certificate.set():
		res.PlanValue = types.StringNull()
	case !req.StateValue.IsNull():
		res.PlanValue = req.StateValue
	default:
		res.PlanValue = types.StringUnknown()
	}
}

func newProviderResource() resource.Resource { return &providerResource{} }

type providerResource struct{ baseResource }

type providerResourceModel struct {
	Id             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	Kind           types.String `tfsdk:"kind"`
	Serves         types.List   `tfsdk:"serves"`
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
	CacheTtlSecs       types.Int64  `tfsdk:"cache_ttl_secs"`
	PollIntervalSecs   types.Int64  `tfsdk:"poll_interval_secs"`
	CreatedAt          types.String `tfsdk:"created_at"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
}

// vault is the provider's Vault settings.
func (m *providerResourceModel) vault() vaultSettings {
	return vaultSettings{m.Namespace, m.KvMount, m.AuthMount}
}

// identity is the provider's workload identity.
func (m *providerResourceModel) identity() workloadIdentity {
	return workloadIdentity{m.JwtPath, m.Role, m.FederationIdp, m.FederationProtocol, m.ProjectId}
}

// credentialInput, certificateInput and certificateKeyInput are the
// inline credential parts, each in either form.
func (m *providerResourceModel) credentialInput() secretInput {
	return secretInput{"credential", m.Credential, m.CredentialWo, m.CredentialWoVersion}
}

func (m *providerResourceModel) certificateInput() secretInput {
	return secretInput{"certificate", m.Certificate, m.CertificateWo, m.CertificateWoVersion}
}

func (m *providerResourceModel) certificateKeyInput() secretInput {
	return secretInput{"certificate_key", m.CertificateKey, m.CertificateKeyWo, m.CertificateKeyWoVersion}
}

func (m *providerResourceModel) writeOnly() map[string]*types.String {
	return map[string]*types.String{
		"credential_wo": &m.CredentialWo, "certificate_wo": &m.CertificateWo, "certificate_key_wo": &m.CertificateKeyWo,
	}
}

// inline reports whether an inline credential is configured (in a
// state: was): a token, or an `OvhKms` certificate.
func (m *providerResourceModel) inline() bool {
	return m.credentialInput().set() || m.certificateInput().set()
}

// files reports whether a credential file path is configured.
func (m *providerResourceModel) files() bool {
	return !m.TokenPath.IsNull() || !m.CertificatePath.IsNull() || !m.CertificateKeyPath.IsNull()
}

// fromApi maps the record. The inline credential parts (and their
// twins) are never returned by the API, so they are kept from config /
// state.
func (m *providerResourceModel) fromApi(p *client.Provider) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Kind = types.StringValue(p.Kind)
	m.Serves = servesValue(p.Serves)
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
	m.CacheTtlSecs = types.Int64Value(p.CacheTtlSecs)
	m.PollIntervalSecs = types.Int64Value(p.PollIntervalSecs)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
}

func (r *providerResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_provider"
}

func (r *providerResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A provider connects Cicada to a different system: a KMS, a secret store, a git host, " +
			"or a different Cicada. The `kind` sets the resource types that the provider supplies. Destroy " +
			"archives the provider. Refer to [Providers](https://docs.mogh.tech/cicada/docs/providers) and " +
			"[Providers with Terraform](https://docs.mogh.tech/cicada/docs/integrations/terraform#providers).",
		Attributes: withVaultSettings(withWorkloadIdentity(map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The id of the provider (`prov_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the provider. Two providers cannot have the same name.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace, noControlCharacters{}},
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "The kind of the provider: `OvhKms`, `Barbican`, `Vault` (also OpenBao), " +
					"`Cicada`, or `Git`. A change replaces the provider.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{stringvalidator.OneOf(providerKinds...)},
			},
			"serves": schema.ListAttribute{
				MarkdownDescription: "The resource types that the provider supplies: `EncryptionKeys`, `Secrets`, " +
					"or `Filesystems`. The `kind` sets them.",
				Computed:      true,
				ElementType:   types.StringType,
				PlanModifiers: []planmodifier.List{servesOfKind{}},
			},
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "The address of the system, without a `/` at the end, for example " +
					"`https://vault.example.com:8200`. For `Git`, the URL before the path of each repository, for " +
					"example `https://github.com`. Refer to " +
					"[Endpoints](https://docs.mogh.tech/cicada/docs/providers#endpoints).",
				Required:   true,
				Validators: []validator.String{noSurroundingSpaceOrTrailingSlash},
			},
			"auth_endpoint": schema.StringAttribute{
				MarkdownDescription: "For `Barbican`, the Keystone endpoint, for example " +
					"`https://keystone.example.com:5000`. For `OvhKms`, the OAuth2 token endpoint of a service " +
					"account. The default is `https://www.ovh.com/auth/oauth2/token`, the endpoint of the EU " +
					"region.",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"kms_id": schema.StringAttribute{
				MarkdownDescription: "For `OvhKms` only. The id of the KMS domain (UUID). A change replaces the " +
					"provider.",
				Optional:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{noSurroundingSpace},
			},
			"credential_id": schema.StringAttribute{
				MarkdownDescription: "The id part of the credential. For `Barbican`, the id of the application " +
					"credential. For `Vault`, the AppRole role id. For `OvhKms`, the OAuth2 client id of a service " +
					"account. For `Cicada`, the API key (`K_..._K`), or no value for a signing key. Refer to " +
					"[Credentials](https://docs.mogh.tech/cicada/docs/providers#credentials).",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"credential": schema.StringAttribute{
				MarkdownDescription: "The credential, for example a token, a secret, or the private key of a " +
					"signing key. Its contents agree with `kind` and `credential_id`. Cicada keeps it encrypted " +
					"with `encryption_key`. The state contains the credential, but `credential_wo` keeps it out of " +
					"the state. Refer to [Credentials](https://docs.mogh.tech/cicada/docs/providers#credentials).",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{stringvalidator.ConflictsWith(
					append([]path.Expression{path.MatchRoot("credential_wo")}, providerFilePaths...)...)},
			},
			"credential_wo":         providerCredentialWo,
			"credential_wo_version": providerCredentialWoVersion,
			"certificate": schema.StringAttribute{
				MarkdownDescription: "For `OvhKms` only. The mTLS access certificate (PEM). It can also contain " +
					"the private key. The state contains the certificate, but `certificate_wo` keeps it out of the " +
					"state.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{stringvalidator.ConflictsWith(
					append([]path.Expression{path.MatchRoot("certificate_wo")}, providerFilePaths...)...)},
			},
			"certificate_wo":         providerCertificateWo,
			"certificate_wo_version": providerCertificateWoVersion,
			"certificate_key": schema.StringAttribute{
				MarkdownDescription: "For `OvhKms` only. The private key (PEM) of `certificate`, if `certificate` " +
					"does not contain it.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					requiresOneOf{"certificate", "certificate_wo"},
					stringvalidator.ConflictsWith(path.MatchRoot("certificate_key_wo")),
				},
			},
			"certificate_key_wo":         providerCertificateKeyWo,
			"certificate_key_wo_version": providerCertificateKeyWoVersion,
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The encryption key (`enckey_...`) of the credential. The default is the " +
					"default key of Cicada. A change moves the credential to the new key." + keptWhenRemoved + " " +
					"Refer to [Bootstrap keys and " +
					"chains](https://docs.mogh.tech/cicada/docs/providers#bootstrap-keys-and-chains).",
				Optional:      true,
				Computed:      true,
				Validators:    []validator.String{encryptionKeyId},
				PlanModifiers: []planmodifier.String{bootstrapKeyModifier{}},
			},
			"token_path": schema.StringAttribute{
				MarkdownDescription: "The path of a file on the Cicada host that contains the credential. Cicada " +
					"reads the file at each use. An agent can rotate the credential in the file. Only admins can " +
					"set or change it. Refer to " +
					"[Credentials](https://docs.mogh.tech/cicada/docs/providers#credentials).",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"certificate_path": schema.StringAttribute{
				MarkdownDescription: "For `OvhKms` only. The path of the PEM file of the mTLS access certificate " +
					"on the Cicada host. Only admins can set or change it.",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"certificate_key_path": schema.StringAttribute{
				MarkdownDescription: "For `OvhKms` only. The path of the PEM file of the private key of the " +
					"certificate on the Cicada host. Only admins can set or change it.",
				Optional: true,
				Validators: []validator.String{
					noSurroundingSpace,
					stringvalidator.AlsoRequires(path.MatchRoot("certificate_path")),
				},
			},
			"cache_ttl_secs": schema.Int64Attribute{
				MarkdownDescription: "For the kinds that supply secrets only. The time that Cicada keeps the " +
					"values of mappings in its cache, in seconds. The default is `120`." + keptWhenRemoved,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
				Validators:    []validator.Int64{int64validator.AtLeast(0)},
			},
			"poll_interval_secs": schema.Int64Attribute{
				MarkdownDescription: "For the kinds that supply filesystems only. The time between two syncs of " +
					"the filesystems of the provider, in seconds. `0` syncs only on a manual refresh. The default " +
					"is `300`." + keptWhenRemoved,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
				Validators:    []validator.Int64{int64validator.Between(0, maxPollIntervalSecs)},
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		}, providerIdentityConflicts),
			providerVaultModifiers),
	}
}

// providerIdentityConflicts are the attributes a workload identity
// (`jwt_path`) replaces: the inline credential parts in either form,
// the credential file paths, the bootstrap key, and the `credential_id`
// of the kind's other login.
var providerIdentityConflicts = append([]path.Expression{
	path.MatchRoot("credential"), path.MatchRoot("credential_wo"), path.MatchRoot("certificate"),
	path.MatchRoot("certificate_wo"), path.MatchRoot("certificate_key"), path.MatchRoot("certificate_key_wo"),
}, append(slices.Clone(providerFilePaths), path.MatchRoot("encryption_key"), path.MatchRoot("credential_id"))...)

// ovhOnly are the attributes only an `OvhKms` provider takes, each in
// the form the configuration holds it (validateKindFields).
func (m *providerResourceModel) ovhOnly() []struct {
	name  string
	value types.String
} {
	certificate, certificateName := m.certificateInput().configured()
	certificateKey, certificateKeyName := m.certificateKeyInput().configured()
	// A twin's version stands for it in a plan or a state.
	if certificate.IsNull() && !m.CertificateWoVersion.IsNull() {
		certificate = types.StringUnknown()
	}
	if certificateKey.IsNull() && !m.CertificateKeyWoVersion.IsNull() {
		certificateKey = types.StringUnknown()
	}
	return []struct {
		name  string
		value types.String
	}{
		{"kms_id", m.KmsId},
		{certificateName, certificate},
		{certificateKeyName, certificateKey},
		{"certificate_path", m.CertificatePath},
		{"certificate_key_path", m.CertificateKeyPath},
	}
}

// validate rejects the config combinations the API would refuse (or,
// on update, silently drop) that the schema validators cannot express:
// the bootstrap key going only with an inline credential, the
// credential a kind needs, and the kind-dependent fields. Runs at plan time
// (ValidateConfig) and again before the create / update request is
// sent, once every value is known (validatePlan, which adds the
// per-resource settings: the plan holds their computed defaults).
func (m *providerResourceModel) validate(diags *diag.Diagnostics) {
	inline, files, identity := m.inline(), m.files(), m.identity().set()
	if !inline && !m.EncryptionKey.IsNull() {
		diags.AddAttributeError(path.Root("encryption_key"), "Bootstrap key only applies to inline credentials",
			"`encryption_key` requires `credential` / `certificate` (or their write-only twins): a provider on credential files, a workload identity or no credential stores none.")
	}
	if m.Kind.IsUnknown() {
		return
	}
	kind := m.Kind.ValueString()
	if !inline && !files && !identity && kind != "Git" {
		diags.AddAttributeError(path.Root("credential"), "Missing credential",
			"`"+kind+"` providers require a credential: `credential` / `credential_wo` (stored encrypted on the Cicada "+
				"database under `encryption_key`, the default key when left out) or `token_path` (a file on the Core host; `OvhKms`: or "+
				"`certificate_path`), or a workload identity (`jwt_path`). Only `Git` providers may hold none (public "+
				"repositories).")
	}
	m.identity().validate(kind, diags)
	m.vault().validate(kind, "providers", diags)
	if kind != "OvhKms" {
		for _, f := range m.ovhOnly() {
			if !f.value.IsNull() {
				diags.AddAttributeError(path.Root(f.name), "Config is only valid for OvhKms providers",
					"`"+f.name+"` only applies to `OvhKms` providers.")
			}
		}
	}
	if kind != "Barbican" && kind != "OvhKms" && !m.AuthEndpoint.IsNull() {
		diags.AddAttributeError(path.Root("auth_endpoint"), "Config is only valid for Barbican and OvhKms providers",
			"`auth_endpoint` only applies to `Barbican` providers (the Keystone identity endpoint) and `OvhKms` "+
				"providers (a service account's token endpoint).")
	}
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
	case "Cicada":
		validateCicadaEndpoint(m.Endpoint, diags)
		validateCicadaAuth(m.CredentialId, m.JwtPath, m.credentialInput(), diags)
	case "Git":
		// An unknown `credential_id` is checked once known (by Create).
		if !m.CredentialId.IsNull() && !m.CredentialId.IsUnknown() {
			diags.AddAttributeError(path.Root("credential_id"), "Config is not valid for Git providers",
				"`credential_id` does not apply to `Git` providers: a git host authenticates with the https token "+
					"alone (`credential` / `credential_wo` or `token_path`), or anonymously.")
		}
		validateGitEndpoint(m.Endpoint, diags)
	}
}

// validateGitEndpoint refuses a known `Git` provider endpoint Core
// refuses (400): cleartext `http://`, which would send the token
// unencrypted. A local path or a `file://` url is Core's to allow (an
// admin's), and https goes through.
func validateGitEndpoint(endpoint types.String, diags *diag.Diagnostics) {
	if endpoint.IsNull() || endpoint.IsUnknown() {
		return
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(endpoint.ValueString())), "http://") {
		diags.AddAttributeError(path.Root("endpoint"), "Cleartext http endpoint",
			"`Git` providers refuse an `http://` endpoint: the token would be sent unencrypted. Use `https://` "+
				"(or, from an admin key, a local path / `file://` URL on the Core host).")
	}
}

// validateProviderSettings refuses the per-resource settings on a kind
// serving no such resource, as Core does (400): `cache_ttl_secs` is
// for the secrets served, `poll_interval_secs` for the filesystems.
// Checked on the configured values (null: not configured): in a plan
// both hold the computed defaults Core reports for every kind, see
// validatePlan. An unknown kind is checked once known.
func validateProviderSettings(kind types.String, cacheTtlSecs, pollIntervalSecs types.Int64, diags *diag.Diagnostics) {
	if kind.IsNull() || kind.IsUnknown() {
		return
	}
	k := kind.ValueString()
	if !cacheTtlSecs.IsNull() && !kindServes(k, servesSecrets) {
		diags.AddAttributeError(path.Root("cache_ttl_secs"), "Config is only valid for providers serving secrets",
			"`cache_ttl_secs` only applies to providers serving secrets ("+kindsServing(servesSecrets)+"): `"+k+
				"` providers serve none.")
	}
	if !pollIntervalSecs.IsNull() && !kindServes(k, servesFilesystems) {
		diags.AddAttributeError(path.Root("poll_interval_secs"), "Config is only valid for providers serving filesystems",
			"`poll_interval_secs` only applies to providers serving filesystems ("+kindsServing(servesFilesystems)+
				"): `"+k+"` providers serve none.")
	}
}

func (r *providerResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var config providerResourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if res.Diagnostics.HasError() {
		return
	}
	config.validate(&res.Diagnostics)
	validateProviderSettings(config.Kind, config.CacheTtlSecs, config.PollIntervalSecs, &res.Diagnostics)
	if config.Kind.ValueString() == "Cicada" {
		cicadaHttpWarning(config.Endpoint, "provider", "The remote's secret values, file contents and wrapped keys",
			&res.Diagnostics)
	}
}

// validatePlan is validate for a Create / Update, once every value is
// known: the plan, with the per-resource settings as the configuration
// has them. Both are computed, so the plan holds Core's default for
// every kind unless the configuration sets one: unknown on a create
// (Core picks it), the state value on an update (UseStateForUnknown).
// So a known value on a create, or one differing from the prior state
// (nil on a create) on an update, is the configuration's.
func (m *providerResourceModel) validatePlan(state *providerResourceModel, diags *diag.Diagnostics) {
	m.validate(diags)
	configured := func(planned types.Int64, prior func() types.Int64) types.Int64 {
		switch {
		case state == nil && planned.IsUnknown(), state != nil && planned.Equal(prior()):
			return types.Int64Null()
		}
		return planned
	}
	validateProviderSettings(m.Kind,
		configured(m.CacheTtlSecs, func() types.Int64 { return state.CacheTtlSecs }),
		configured(m.PollIntervalSecs, func() types.Int64 { return state.PollIntervalSecs }), diags)
}

func (r *providerResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan providerResourceModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	configuredWriteOnly(ctx, req.Config, plan.writeOnly(), &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	plan.validatePlan(nil, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	kind := plan.Kind.ValueString()
	body := map[string]any{
		"name":                 plan.Name.ValueString(),
		"kind":                 kind,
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
	// The per-resource settings only for a kind serving the resource
	// (Core refuses them elsewhere); unknown (the default) is left out.
	if kindServes(kind, servesSecrets) {
		body["cache_ttl_secs"] = optInt64(plan.CacheTtlSecs)
	}
	if kindServes(kind, servesFilesystems) {
		body["poll_interval_secs"] = optInt64(plan.PollIntervalSecs)
	}
	forgetWriteOnly(plan.writeOnly())
	var provider client.Provider
	if err := r.client.Write(ctx, "CreateProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to create provider", err.Error())
		return
	}
	plan.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *providerResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state providerResourceModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	provider, ok := readEntity[client.Provider](ctx, r.client, "GetProvider", map[string]any{"id": state.Id.ValueString()}, "provider", res)
	if !ok {
		return
	}
	state.fromApi(provider)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *providerResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	updateProvider[providerResourceModel, client.Provider](ctx, r.client, req, res)
}

// requests is what an update of the plan over state sends: a new
// bootstrap key alone moves the stored credential
// (UpdateProviderEncryptionKey, see providerCredentialMove).
func (m *providerResourceModel) requests(state *providerResourceModel) providerRequests {
	return providerRequests{
		what: "provider", update: "UpdateProvider", move: "UpdateProviderEncryptionKey",
		id: state.Id.ValueString(), moveTo: providerCredentialMove(m, state),
		body: providerUpdateBody(m, state), noop: providerUpdateBody(state, state),
	}
}

// providerCredentialMove is the bootstrap key an update moves the
// stored inline credential onto through UpdateProviderEncryptionKey,
// "" when it sends the credential itself or leaves it alone: a new
// `encryption_key` with every part (in the same form, a twin under the
// same version), the target and the source unchanged (see
// movedCredentialKey). A provider on credential files or a workload
// identity (in state, or planned) stores no credential to move.
func providerCredentialMove(plan, state *providerResourceModel) string {
	unchanged := plan.inline() && !credentialReentered(plan.target(), state.target()) &&
		plan.CredentialId.Equal(state.CredentialId) && plan.credentialInput().equal(state.credentialInput()) &&
		plan.certificateInput().equal(state.certificateInput()) &&
		plan.certificateKeyInput().equal(state.certificateKeyInput()) &&
		!state.files() && state.JwtPath.IsNull()
	return movedCredentialKey(plan.EncryptionKey, state.EncryptionKey, unchanged)
}

// providerUpdateBody is the UpdateProvider body for a plan over the
// prior state. Core takes a change to a connection or credential field
// of a provider encryption keys live on only with
// `encryption_key:custody` on them (and any such change on a provider
// the app key, or a key holding a login provider's client secret,
// loads through only from an admin), and a file path (`jwt_path`
// included) from an admin on any provider; it also resyncs
// every sourced filesystem whenever the endpoint or a credential field
// is sent. So `endpoint`, `auth_endpoint`, `credential_id`, the Vault
// settings, the workload identity, the inline credential and the paths
// only travel when they change (the credential, the paths and
// `jwt_path` also go along with a new endpoint — or a `Cicada`
// provider's new `credential_id` — as the credential re-entry Core
// requires; a new Vault setting needs none), and a rename, or any
// other update leaving them alone, takes `provider:update` alone. A new
// bootstrap key alone sends no credential either:
// UpdateProviderEncryptionKey moves the stored one
// (providerCredentialMove). Core asks `provider:update` for the name,
// the resource settings and the bootstrap key, and `provider:connect`
// for the connection, per part a request carries: so `name` and the
// per-resource settings (for a kind serving the resource) travel only
// when they change too, and the credential goes without its unchanged
// bootstrap key. A connection change then takes `provider:connect`
// alone, as from the UI.
func providerUpdateBody(plan, state *providerResourceModel) map[string]any {
	kind := plan.Kind.ValueString()
	// A new endpoint (or Cicada credential_id) re-sends the configured
	// source, the `OvhKms` inline parts as exactly the configured set,
	// so the request holds the complete credential.
	reentered := credentialReentered(plan.target(), state.target())
	body := map[string]any{"id": state.Id.ValueString()}
	if !plan.Name.Equal(state.Name) {
		body["name"] = plan.Name.ValueString()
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
	case plan.inline():
		// Core never returns the inline parts: state holds the plain
		// ones last sent, or the twins' versions (neither after an
		// import). They travel when they change, on the switch from
		// credential files, and with a new endpoint (or `Cicada`
		// credential_id); a credential changed outside Terraform stays
		// until then. A new bootstrap key alone moves the stored
		// credential instead (providerCredentialMove). The planned
		// bootstrap key (the configured one, the one the credential
		// rests under, or unknown for Core to pick, see
		// bootstrapKeyModifier) may only go along with a part, and only
		// does when it differs from the key the credential rests under:
		// without one, Core stores the credential under that key (else
		// the default), as the plan has it, and asks no
		// `provider:update`.
		if providerCredentialMove(plan, state) == "" && (reentered || providerInlineChanged(plan, state)) {
			if kind == "OvhKms" {
				// The planned token / certificate are the whole inline
				// credential: a part the config leaves out is always
				// cleared, since null would merge the stored part back.
				// State cannot tell whether one is stored (these are
				// never read back, so an imported provider holds
				// neither).
				body["credential"] = plan.credentialInput().sendOrClear()
				body["certificate"] = plan.certificateInput().sendOrClear()
				body["certificate_key"] = plan.certificateKeyInput().send()
			} else {
				body["credential"] = plan.credentialInput().send()
			}
			if key := optString(plan.EncryptionKey); key != nil && !plan.EncryptionKey.Equal(state.EncryptionKey) {
				body["encryption_key"] = key
			}
		}
	case plan.files():
		// A path only travels when it changes: setting or changing a
		// file path takes an admin (Core reads the file); absent,
		// Core keeps it. Sending a path also clears any stored inline
		// credential server side, so the switch back from `credential`
		// to files (state holds the bootstrap key), or from a workload
		// identity, sends them all. So does a new endpoint (or a
		// `Cicada` provider's new `credential_id`): Core refuses either
		// unless the request carries the credential again (the paths
		// count only from an admin, even unchanged).
		all := !state.EncryptionKey.IsNull() || !state.JwtPath.IsNull() || reentered
		putChangedPath(body, "token_path", plan.TokenPath, state.TokenPath, all)
		if kind == "OvhKms" {
			putChangedPath(body, "certificate_path", plan.CertificatePath, state.CertificatePath, all)
			putChangedPath(body, "certificate_key_path", plan.CertificateKeyPath, state.CertificateKeyPath, all)
		}
	case kind == "Git" && !plan.identity().set():
		// Neither: a public repository. Drop whatever was stored — a
		// stored inline token shows as its encryption key even when
		// state never held the token itself (an import). Core accepts
		// the drop alongside a new endpoint too: nothing stored is
		// left to reach it.
		if state.inline() || state.files() || !state.EncryptionKey.IsNull() {
			body["clear_credential"] = true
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
	// The per-resource settings, for a kind serving the resource
	// (Core refuses them elsewhere), when they change.
	if kindServes(kind, servesSecrets) && !plan.CacheTtlSecs.Equal(state.CacheTtlSecs) {
		body["cache_ttl_secs"] = optInt64(plan.CacheTtlSecs)
	}
	if kindServes(kind, servesFilesystems) && !plan.PollIntervalSecs.Equal(state.PollIntervalSecs) {
		body["poll_interval_secs"] = optInt64(plan.PollIntervalSecs)
	}
	return body
}

// providerInlineChanged reports whether the planned inline credential
// differs from what state last sent: a part (its value, its twin's
// version, or its form) or the bootstrap key changed, or state reads
// credential files or a workload identity (a switch from them; Core
// drops the paths when an inline credential is stored).
func providerInlineChanged(plan, state *providerResourceModel) bool {
	return !plan.credentialInput().equal(state.credentialInput()) ||
		!plan.certificateInput().equal(state.certificateInput()) ||
		!plan.certificateKeyInput().equal(state.certificateKeyInput()) ||
		!plan.EncryptionKey.Equal(state.EncryptionKey) ||
		state.files() || !state.JwtPath.IsNull()
}

// target is where the provider's stored credential goes (see
// credentialReentered).
func (m *providerResourceModel) target() providerTarget {
	return providerTarget{m.Kind.ValueString(), m.Endpoint, m.AuthEndpoint, m.CredentialId}
}

// putChangedPath adds a credential file path to an UpdateProvider body
// (or a Vault namespace / mount path, see vaultSettings) when it
// changed from state (or `always`), as clearableString has it: "" when
// the config dropped it, else the planned value.
func putChangedPath(body map[string]any, field string, plan, state types.String, always bool) {
	if always || !plan.Equal(state) {
		body[field] = clearableString(plan, state)
	}
}

// clearableString is the update value of an attribute UpdateProvider
// clears on an empty string: "" when the config dropped a value the
// state holds, else the planned value (null leaves it unchanged).
func clearableString(plan, state types.String) *string {
	if plan.IsNull() && !state.IsNull() && !state.IsUnknown() {
		empty := ""
		return &empty
	}
	return optString(plan)
}

func (r *providerResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteProvider", "provider", &res.Diagnostics)
}
