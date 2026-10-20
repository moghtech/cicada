package provider

import (
	"context"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                   = &filesystemProviderResource{}
	_ resource.ResourceWithConfigure      = &filesystemProviderResource{}
	_ resource.ResourceWithImportState    = &filesystemProviderResource{}
	_ resource.ResourceWithValidateConfig = &filesystemProviderResource{}

	// The API trims these; a value it would normalize must be
	// rejected up front, or the applied state would differ from
	// the plan ("inconsistent result after apply").
	noSurroundingSpace = stringvalidator.RegexMatches(
		regexp.MustCompile(`^\S(.*\S)?$`),
		"must not be empty or have leading / trailing whitespace",
	)
	noSurroundingSlashOrSpace = stringvalidator.RegexMatches(
		regexp.MustCompile(`^$|^[^/\s]$|^[^/\s].*[^/\s]$`),
		"must not have leading / trailing slashes or whitespace",
	)
	// noSurroundingSpace for an attribute whose empty default is
	// legitimate (the API stores "" as is).
	emptyOrNoSurroundingSpace = stringvalidator.RegexMatches(
		regexp.MustCompile(`^$|^\S(.*\S)?$`),
		"must not have leading / trailing whitespace",
	)
	// A git host endpoint: the API also strips trailing slashes, so
	// `https://github.com/` would read back as `https://github.com`.
	noSurroundingSpaceOrTrailingSlash = stringvalidator.RegexMatches(
		regexp.MustCompile(`^[^/\s]$|^\S.*[^/\s]$`),
		"must not be empty, have leading / trailing whitespace, or end with `/`",
	)
)

// maxPollIntervalSecs is the longest `poll_interval_secs` Core accepts
// (100 years, its filesystem_providers_poll_interval_range CHECK): the
// poller's interval arithmetic stays in range below it.
const maxPollIntervalSecs int64 = 100 * 365 * 24 * 60 * 60

func newFilesystemProviderResource() resource.Resource { return &filesystemProviderResource{} }

type filesystemProviderResource struct{ baseResource }

type filesystemProviderModel struct {
	Id               types.String `tfsdk:"id"`
	Name             types.String `tfsdk:"name"`
	Kind             types.String `tfsdk:"kind"`
	Endpoint         types.String `tfsdk:"endpoint"`
	CredentialId     types.String `tfsdk:"credential_id"`
	PollIntervalSecs types.Int64  `tfsdk:"poll_interval_secs"`
	Credential       types.String `tfsdk:"credential"`
	// The write-only twin of `credential` (see secretInput).
	CredentialWo        types.String `tfsdk:"credential_wo"`
	CredentialWoVersion types.Int64  `tfsdk:"credential_wo_version"`
	EncryptionKey       types.String `tfsdk:"encryption_key"`
	TokenPath           types.String `tfsdk:"token_path"`
	JwtPath             types.String `tfsdk:"jwt_path"`
	CreatedAt           types.String `tfsdk:"created_at"`
	UpdatedAt           types.String `tfsdk:"updated_at"`
}

// credentialInput is the inline credential, in either form.
func (m *filesystemProviderModel) credentialInput() secretInput {
	return secretInput{"credential", m.Credential, m.CredentialWo, m.CredentialWoVersion}
}

func (m *filesystemProviderModel) writeOnly() map[string]*types.String {
	return map[string]*types.String{"credential_wo": &m.CredentialWo}
}

// fromApi maps the record. `credential` (or its twin) is never
// returned by the API, so it is kept from config / state.
func (m *filesystemProviderModel) fromApi(p *client.FilesystemProvider) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Kind = types.StringValue(p.Kind)
	m.Endpoint = types.StringValue(p.Endpoint)
	m.CredentialId = types.StringPointerValue(p.CredentialId)
	m.PollIntervalSecs = types.Int64Value(p.PollIntervalSecs)
	m.EncryptionKey = types.StringPointerValue(p.EncryptionKey)
	m.TokenPath = types.StringPointerValue(p.TokenPath)
	m.JwtPath = types.StringPointerValue(p.JwtPath)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
}

func (r *filesystemProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_filesystem_provider"
}

func (r *filesystemProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada filesystem provider: a git host (`Git`) or another Cicada Core " +
			"(`Cicada`), endpoint + credential, filesystems sync their content from. Filesystems name the " +
			"source themselves: `filesystem_provider` + `repo` on `cicada_filesystem` materialize one " +
			"subfolder (or a single file) of a repository / remote filesystem into the filesystem as " +
			"ordinary (encrypted, interpolation-eligible) files; the source is the source of truth, so " +
			"node-tree writes on sourced filesystems are rejected while the source holds.\n\n" +
			"`Git` providers fetch repositories over https from `endpoint` + the filesystem's `repo`. A " +
			"private repository's token is supplied one of two ways: `credential` stores it on the Cicada " +
			"database, envelope encrypted under an encryption key (`credential_wo` does the same as a " +
			"write-only attribute, keeping it out of the Terraform state too); `token_path` reads it from a file on " +
			"the Cicada Core host on use, so it can be rotated externally. Omit both for public " +
			"repositories.\n\n" +
			"`Cicada` providers mirror filesystems of another Cicada Core (over https, or plain http with " +
			"a plan warning) as a user of the remote. With `credential_id` set, that is the remote api " +
			"key (`K_..._K`) and the credential its secret (`S_..._S`), exchanged for short-lived api " +
			"tokens; without, the credential is the " +
			"private key of a signing key of the remote user (an Ed25519 key), and every request is signed " +
			"(both are created on the remote user's profile page); or, with `jwt_path` (and no " +
			"`credential_id`), a workload identity: a JWT the platform issues and rotates in a file on the " +
			"Core host (a projected Kubernetes service account token), exchanged at the remote's " +
			"`/auth/token`, where a trusted issuer rule names the workload user. Requests are signed for the " +
			"host of `endpoint`, which the remote has to know itself by (its `host`, or one of its " +
			"`extra_hosts`). The credential (`credential` or `token_path`, stored the same two ways) or the " +
			"workload identity is required. Give the provider a dedicated non-admin user on the " +
			"remote, granted read on exactly the sourced filesystems (and the environments rendered " +
			"sources list).\n\n" +
			"~> `token_path`, `jwt_path` and a local path / `file://` `endpoint` name files on the Cicada Core " +
			"host, which Core reads (and sends the credential or the token to the endpoint): setting or " +
			"changing any of them needs a **super-admin** key (403 otherwise). The provider only sends them " +
			"when they change (and `token_path` / `jwt_path` with a new endpoint or `credential_id`, below), " +
			"so other updates work with an admin key. Only `Git` endpoints may be local.\n\n" +
			"~> Changing `endpoint` on a provider holding a credential, or a `Cicada` provider's " +
			"`credential_id` (another remote api key, or the auth mode: the stored credential belongs to " +
			"the old one), needs the credential again in the same request, so the stored one is never sent " +
			"to a new endpoint (400 otherwise). The provider sends the configured credential along with " +
			"such a change: an inline `credential` works with an admin key, while `token_path` (or " +
			"`jwt_path`) counts only from a **super-admin** key, even unchanged. With a plain-admin key, repoint a `token_path` " +
			"provider by switching it to an inline `credential` in the same apply. A `Git` provider without " +
			"a credential (public repositories) changes its endpoint freely, and a `Git` config dropping its " +
			"credential in the same apply sends `clear_credential` along, which Core accepts: the stored " +
			"credential is dropped, never sent to the new endpoint.\n\n" +
			"A `Git` provider's remote is not contacted at provider create; repositories are verified when " +
			"a filesystem sets its `filesystem_provider` + `repo`. A `Cicada` provider is verified against " +
			"the remote Core at create, and whenever its endpoint, credential or `credential_id` changes " +
			"(the credential must authenticate as an enabled remote user, and the endpoint must not be " +
			"this Core itself), so the remote must be reachable from Cicada Core at apply time. Only " +
			"`kind` forces a replacement. A destroy archives the " +
			"provider: syncing stops but the sourced filesystems stay locked with their last synced " +
			"content until the provider is permanently deleted from the Archive page (which releases " +
			"the sources and leaves the synced files in place, editable again).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The filesystem provider id (`fsprov_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the filesystem provider. Must be unique, without control " +
					"characters (line breaks, tabs, escapes).",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, noControlCharacters{}},
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "The provider kind: `Git` (a git host) or `Cicada` (another Cicada " +
					"Core). Defaults to `Git`.",
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString("Git"),
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{stringvalidator.OneOf(filesystemProviderKinds...)},
			},
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "Without a trailing slash. `Git` kind: the base URL repository paths " +
					"are appended to: an https URL, eg. `https://github.com`, or a local path / `file://` " +
					"URL of a directory of repositories on the Cicada Core host (setting or changing a local " +
					"endpoint needs a **super-admin** key). `Cicada` kind: the remote Core's address, eg. " +
					"`https://cicada.example.com` (never a local path), with no query or fragment " +
					"(`http://` is accepted, https recommended: over http the file contents, with the " +
					"secret values of rendered sources, travel unencrypted and can be forged on the way, " +
					"and in api key mode the api secret and tokens too). Changing it syncs every sourced " +
					"filesystem again, and sends the configured credential along (Core refuses a new " +
					"endpoint without it while one is stored; a `token_path` counts only from a " +
					"**super-admin** key).",
				Required:   true,
				Validators: []validator.String{noSurroundingSpaceOrTrailingSlash},
			},
			"credential_id": schema.StringAttribute{
				MarkdownDescription: "`Cicada` kind only (optional): the remote api key (`K_..._K`), " +
					"selecting api key auth with the credential holding its secret (`S_..._S`); null " +
					"selects signing key auth, the credential then holding the signing key's private key " +
					"(never with `jwt_path`, a workload identity). " +
					"Changing it (another key, or the auth mode) syncs every sourced filesystem again, and " +
					"sends the configured credential along (Core refuses the change without it: the stored " +
					"one belongs to the old key; a `token_path` counts only from a **super-admin** key).",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"poll_interval_secs": schema.Int64Attribute{
				MarkdownDescription: "Seconds between automatic syncs, at most `3153600000` (100 years); " +
					"`0` syncs only on a manual Refresh from the UI. Defaults to `300`." + keptWhenRemoved,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
				Validators:    []validator.Int64{int64validator.Between(0, maxPollIntervalSecs)},
			},
			"credential": schema.StringAttribute{
				MarkdownDescription: "The credential, stored on the Cicada database encrypted under " +
					"`encryption_key`. `Git` kind: the https token for a private repository; omit both " +
					"`credential` / `token_path` for a public repository. `Cicada` kind (one of the two " +
					"required): the remote api key's secret (`S_..._S`) with `credential_id`, else the " +
					"private key of a signing key of the remote user (base64 PKCS#8 der as the remote's " +
					"profile page shows it, or PEM; checked against the mode at plan time, never echoed). " +
					"Never read back from the API, but kept in the state (sensitive, in plain text in the " +
					"state file): `credential_wo` keeps it out. At most one of `credential` / `credential_wo` / " +
					"`token_path` / `jwt_path`. Changing the credential source (or the credential) syncs every " +
					"sourced filesystem again.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.ConflictsWith(path.MatchRoot("credential_wo"), path.MatchRoot("token_path"),
						path.MatchRoot(jwtPathAttr)),
				},
			},
			"credential_wo":         filesystemProviderCredentialWo,
			"credential_wo_version": filesystemProviderCredentialWoVersion,
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The encryption key (`enckey_...`) `credential` is encrypted under. " +
					"Defaults to the key the credential already rests under, else the default encryption key (the " +
					"one with `default = true`, else the most recently created). Only valid with `credential` (or " +
					"`credential_wo`); null otherwise. Changing it alone moves the stored credential onto the new key " +
					"(`UpdateFilesystemProviderEncryptionKey`) without sending it, so no sourced filesystem syncs.",
				Optional:      true,
				Computed:      true,
				Validators:    []validator.String{requiresOneOf{"credential", "credential_wo"}},
				PlanModifiers: []planmodifier.String{secretEncryptionKeyModifier{attr: "credential", what: "credential"}},
			},
			"token_path": schema.StringAttribute{
				MarkdownDescription: "Path to a file on the Cicada Core host holding the credential (`Git`: " +
					"the https token; `Cicada`: the api secret with `credential_id`, else the signing key's " +
					"private key, eg. one generated on the Core host with `openssl genpkey -algorithm ed25519` " +
					"whose public key is registered on the remote user's profile), read on use so it can be " +
					"rotated externally. At most one of `credential` / `credential_wo` / `token_path` / `jwt_path`. " +
					"Setting or changing it " +
					"needs a **super-admin** key (Core reads the file and sends it to `endpoint`), and so " +
					"does changing `endpoint` (or a `Cicada` provider's `credential_id`) while keeping it " +
					"(the path is sent again as the credential re-entry); removing it does not.",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"jwt_path": schema.StringAttribute{
				MarkdownDescription: "`Cicada` kind only: authenticate with a workload identity instead of a " +
					"credential: the path of a file on the Cicada Core host holding a JWT the platform issues and " +
					"rotates (a projected Kubernetes service account token, a SPIFFE JWT-SVID), read on use and " +
					"exchanged at the remote Core's `/auth/token`, where a trusted issuer rule names the workload " +
					"user. The provider then holds no credential: cannot be combined with `credential` / " +
					"`credential_wo`, `token_path`, `encryption_key` or `credential_id`. Setting or changing it " +
					"needs a **super-admin** key (Core reads the file and sends the token to `endpoint`), like " +
					"`token_path`, and so does changing `endpoint` while keeping it (the path is sent again as the " +
					"credential re-entry); removing it does not, but the same apply must then set a credential " +
					"(Core refuses the clear without one). Changing it syncs every sourced filesystem again.",
				Optional: true,
				Validators: []validator.String{
					noSurroundingSpace,
					stringvalidator.ConflictsWith(path.MatchRoot("credential"), path.MatchRoot("credential_wo"),
						path.MatchRoot("token_path"), path.MatchRoot("encryption_key"), path.MatchRoot("credential_id")),
				},
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

// validate rejects the kind-dependent config combinations the API
// would refuse, at plan time (ValidateConfig) and again before the
// create / update request is sent, once every value is known. The
// kind-independent rules are schema validators. An omitted `kind` is
// the `Git` default.
func (m *filesystemProviderModel) validate(diags *diag.Diagnostics) {
	if m.Kind.IsUnknown() {
		return
	}
	switch m.Kind.ValueString() {
	case "", "Git":
		if !m.CredentialId.IsNull() && !m.CredentialId.IsUnknown() {
			diags.AddAttributeError(path.Root("credential_id"), "Config is only valid for Cicada filesystem providers",
				"`credential_id` only applies to `Cicada` providers.")
		}
		if !m.JwtPath.IsNull() {
			diags.AddAttributeError(path.Root("jwt_path"), "Config is only valid for Cicada filesystem providers",
				"`jwt_path` only applies to `Cicada` providers: a git host takes no workload identity token.")
		}
	case "Cicada":
		if !m.credentialInput().set() && m.TokenPath.IsNull() && m.JwtPath.IsNull() {
			diags.AddAttributeError(path.Root("kind"), "Missing Cicada credential",
				"`Cicada` providers require a credential: `credential` / `credential_wo` (stored encrypted on "+
					"the Cicada database) or `token_path` (credential file on the Cicada Core host), or a workload "+
					"identity (`jwt_path`).")
		}
		validateCicadaEndpoint(m.Endpoint, diags)
		validateCicadaAuth(m.CredentialId, m.JwtPath, m.credentialInput(), diags)
	}
}

func (r *filesystemProviderResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var config filesystemProviderModel
	res.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if res.Diagnostics.HasError() {
		return
	}
	config.validate(&res.Diagnostics)
	if config.Kind.ValueString() == "Cicada" {
		cicadaHttpWarning(config.Endpoint, "filesystem provider",
			"The remote's file contents (with the secret values of rendered sources)", &res.Diagnostics)
	}
}

func (r *filesystemProviderResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan filesystemProviderModel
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
		"name":               plan.Name.ValueString(),
		"kind":               optString(plan.Kind),
		"endpoint":           plan.Endpoint.ValueString(),
		"credential_id":      optString(plan.CredentialId),
		"poll_interval_secs": optInt64(plan.PollIntervalSecs),
		"credential":         plan.credentialInput().send(),
		"encryption_key":     optString(plan.EncryptionKey),
		"token_path":         optString(plan.TokenPath),
		"jwt_path":           optString(plan.JwtPath),
	}
	forgetWriteOnly(plan.writeOnly())
	var provider client.FilesystemProvider
	if err := r.client.Write(ctx, "CreateFilesystemProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to create filesystem provider", err.Error())
		return
	}
	plan.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *filesystemProviderResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state filesystemProviderModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	provider, ok := readEntity[client.FilesystemProvider](ctx, r.client, "GetFilesystemProvider", map[string]any{"id": state.Id.ValueString()}, "filesystem provider", res)
	if !ok {
		return
	}
	state.fromApi(provider)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *filesystemProviderResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	updateProvider[filesystemProviderModel, client.FilesystemProvider](ctx, r.client, req, res)
}

// requests is what an update of the plan over state sends: a new
// `encryption_key` alone moves the stored credential
// (UpdateFilesystemProviderEncryptionKey, see credentialMove), which
// unlike a re-sent credential syncs no sourced filesystem.
func (m *filesystemProviderModel) requests(state *filesystemProviderModel) providerRequests {
	return providerRequests{
		what: "filesystem provider", update: "UpdateFilesystemProvider", move: "UpdateFilesystemProviderEncryptionKey",
		id: state.Id.ValueString(), moveTo: credentialMove(m.credential(), state.credential()),
		body: filesystemProviderUpdateBody(m, state), noop: filesystemProviderUpdateBody(state, state),
	}
}

// filesystemProviderUpdateBody is the UpdateFilesystemProvider body
// for a plan over the prior state. The API syncs every sourced
// filesystem inline whenever `endpoint` or a credential field is
// sent, before it answers, so those only travel when they change: a
// rename or a new poll interval must not refetch every repository
// (nor risk the client timeout on a large provider). Setting or
// changing `token_path` or a local `endpoint` also takes a super
// admin, so re-sending an unchanged one would refuse a plain admin's
// unrelated update.
//
// A new `endpoint`, or a `Cicada` provider's new `credential_id` (the
// remote api key, or the auth mode), carries the configured credential
// along: Core refuses either change on a provider holding a credential
// unless the same request supplies it again, so the stored one never
// reaches the new endpoint, nor serves a key it does not belong to (a
// `token_path` counts only from a super admin, even unchanged). A
// `Git` provider configured without one sends `clear_credential` while
// state shows a stored credential, as on any update, and Core accepts
// that as well: nothing stored is left to reach the new endpoint.
// `Cicada` providers always hold one, or a workload identity (Core
// refuses `clear_credential`), so they never send it. A `Cicada`
// provider's `jwt_path` travels like `token_path`: when it changes (its
// switch off a stored credential or file, which Core then clears), with
// a new endpoint, and as "" when the config dropped it (the credential
// the config has instead travels along: Core refuses the clear without
// one).
func filesystemProviderUpdateBody(plan, state *filesystemProviderModel) map[string]any {
	body := map[string]any{
		"id":                 state.Id.ValueString(),
		"name":               plan.Name.ValueString(),
		"poll_interval_secs": optInt64(plan.PollIntervalSecs),
	}
	repointed := !plan.Endpoint.Equal(state.Endpoint)
	if repointed {
		body["endpoint"] = plan.Endpoint.ValueString()
	}
	cicada := plan.Kind.ValueString() == "Cicada"
	// Only sent when it changes: a removed one goes as "", which
	// clears it (signing key auth). Git never holds one.
	rekeyed := !plan.CredentialId.Equal(state.CredentialId)
	if rekeyed {
		body["credential_id"] = plan.CredentialId.ValueString()
	}
	reentered := credentialReentered(plan.target(), state.target())
	// At most one credential source is set (schema validated), and
	// the API treats each as a switch to that source.
	switch {
	case plan.credentialInput().set():
		// See credentialResent: under the planned key (`encryption_key`
		// may only accompany `credential`), while a new key alone moves
		// the stored credential instead.
		if credentialResent(plan.credential(), state.credential()) {
			body["credential"] = plan.credentialInput().configuredString()
			body["encryption_key"] = optString(plan.EncryptionKey)
		}
	case !plan.TokenPath.IsNull():
		if reentered || !plan.TokenPath.Equal(state.TokenPath) || !state.JwtPath.IsNull() {
			body["token_path"] = plan.TokenPath.ValueString()
		}
	case !plan.JwtPath.IsNull():
		if reentered || !plan.JwtPath.Equal(state.JwtPath) {
			body["jwt_path"] = plan.JwtPath.ValueString()
		}
	case !cicada:
		// Neither: a public repository. Drop whatever was stored — a
		// stored inline token shows as its encryption key even when
		// state never held the token itself (an import).
		if state.credentialInput().set() || !state.TokenPath.IsNull() || !state.EncryptionKey.IsNull() {
			body["clear_credential"] = true
		}
	}
	if plan.JwtPath.IsNull() && !state.JwtPath.IsNull() {
		body["jwt_path"] = ""
	}
	return body
}

// target is where the provider's stored credential goes (see
// credentialReentered): filesystem providers have no `auth_endpoint`.
func (m *filesystemProviderModel) target() providerTarget {
	return providerTarget{m.Kind.ValueString(), m.Endpoint, types.StringNull(), m.CredentialId}
}

// credential is the provider's inline credential, for the update rules
// it shares with secret providers (credentialMove, credentialResent).
func (m *filesystemProviderModel) credential() providerCredential {
	return providerCredential{m.credentialInput(), m.EncryptionKey, m.TokenPath, m.JwtPath, m.target()}
}

// The write-only twin of the provider credential (see writeOnlyTwin).
var filesystemProviderCredentialWo, filesystemProviderCredentialWoVersion = writeOnlyTwin("credential",
	"Cicada stores it as it stores `credential`, and an update sends it (syncing every sourced filesystem) when "+
		"the version changes (or on a switch between `credential` and `credential_wo`), with a new endpoint or "+
		"`credential_id` (the re-entry Core needs), and never otherwise",
	stringvalidator.ConflictsWith(path.MatchRoot("token_path"), path.MatchRoot(jwtPathAttr)))

func (r *filesystemProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteFilesystemProvider", "filesystem provider", &res.Diagnostics)
}
