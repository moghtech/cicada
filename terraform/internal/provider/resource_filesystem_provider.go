package provider

import (
	"context"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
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
	_ resource.Resource                = &filesystemProviderResource{}
	_ resource.ResourceWithConfigure   = &filesystemProviderResource{}
	_ resource.ResourceWithImportState = &filesystemProviderResource{}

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
	PollIntervalSecs types.Int64  `tfsdk:"poll_interval_secs"`
	Credential       types.String `tfsdk:"credential"`
	EncryptionKey    types.String `tfsdk:"encryption_key"`
	TokenPath        types.String `tfsdk:"token_path"`
	CreatedAt        types.String `tfsdk:"created_at"`
	UpdatedAt        types.String `tfsdk:"updated_at"`
}

// fromApi maps the record. `credential` is never returned by the
// API, so it is kept from config / state.
func (m *filesystemProviderModel) fromApi(p *client.FilesystemProvider) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Kind = types.StringValue(p.Kind)
	m.Endpoint = types.StringValue(p.Endpoint)
	m.PollIntervalSecs = types.Int64Value(p.PollIntervalSecs)
	m.EncryptionKey = types.StringPointerValue(p.EncryptionKey)
	m.TokenPath = types.StringPointerValue(p.TokenPath)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
}

func (r *filesystemProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_filesystem_provider"
}

func (r *filesystemProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada filesystem provider: a git host (endpoint + credential) filesystems " +
			"sync their content from. Filesystems name the repository themselves: `filesystem_provider` + " +
			"`repo` on `cicada_filesystem` materialize one repo subfolder (or a single file) into the filesystem as ordinary " +
			"(encrypted, interpolation-eligible) files; the repository is the source of truth, so " +
			"node-tree writes on sourced filesystems are rejected while the source holds.\n\n" +
			"Repositories are fetched over https from `endpoint` + the filesystem's `repo`. A private " +
			"repository's token is supplied one of two ways: `credential` stores it on the Cicada " +
			"database, envelope encrypted under an encryption key; `token_path` reads it from a file on " +
			"the Cicada Core host on use, so it can be rotated externally. Omit both for public " +
			"repositories.\n\n" +
			"~> `token_path` and a local path / `file://` `endpoint` name files on the Cicada Core host, " +
			"which Core reads (and sends the token to the endpoint): setting or changing either needs a " +
			"**super-admin** key (403 otherwise). The provider only sends them when they change (and " +
			"`token_path` with a new endpoint, below), so other updates work with an admin key.\n\n" +
			"~> Changing `endpoint` on a provider holding a credential needs the credential again in the " +
			"same request, so the stored one is never sent to a new endpoint (400 otherwise). The provider " +
			"sends the configured credential along with an `endpoint` change: an inline `credential` works " +
			"with an admin key, while `token_path` counts only from a **super-admin** key, even unchanged. " +
			"With a plain-admin key, repoint a `token_path` provider by switching it to an inline " +
			"`credential` in the same apply. A provider without a credential (public repositories) changes " +
			"its endpoint freely, and a config dropping its credential in the same apply sends " +
			"`clear_credential` along, which Core accepts: the stored credential is dropped, never sent to " +
			"the new endpoint.\n\n" +
			"The remote is not contacted at provider create; repositories are verified when a " +
			"filesystem sets its `filesystem_provider` + `repo`. Only `kind` forces a replacement. A destroy archives the " +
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
				MarkdownDescription: "The name of the filesystem provider. Must be unique.",
				Required:            true,
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "The provider kind. Only `Git` exists today. Defaults to `Git`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("Git"),
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf("Git")},
			},
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "The base URL repository paths are appended to, without a trailing " +
					"slash: an https URL, eg. `https://github.com`, or a local path / `file://` URL of a " +
					"directory of repositories on the Cicada Core host (setting or changing a local " +
					"endpoint needs a **super-admin** key). Changing it syncs every sourced filesystem again, " +
					"and sends the configured credential along (Core refuses a new endpoint without it while " +
					"one is stored; a `token_path` counts only from a **super-admin** key).",
				Required:   true,
				Validators: []validator.String{noSurroundingSpaceOrTrailingSlash},
			},
			"poll_interval_secs": schema.Int64Attribute{
				MarkdownDescription: "Seconds between automatic syncs, at most `3153600000` (100 years); " +
					"`0` syncs only on a manual Refresh from the UI. Defaults to `300`.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
				Validators:    []validator.Int64{int64validator.Between(0, maxPollIntervalSecs)},
			},
			"credential": schema.StringAttribute{
				MarkdownDescription: "The https token for a private repository, stored on the Cicada " +
					"database encrypted under `encryption_key`. Write-only: never read back from the API. " +
					"At most one of `credential` / `token_path`; omit both for a public repository. " +
					"Changing the credential source (or the token) syncs every sourced filesystem again.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.ConflictsWith(path.MatchRoot("token_path")),
				},
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The encryption key (`enckey_...`) `credential` is encrypted under. " +
					"Defaults to the last created key. Only valid with `credential`; null otherwise.",
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.AlsoRequires(path.MatchRoot("credential")),
				},
				PlanModifiers: []planmodifier.String{secretEncryptionKeyModifier{attr: "credential", what: "credential"}},
			},
			"token_path": schema.StringAttribute{
				MarkdownDescription: "Path to a file on the Cicada Core host holding the https token, read " +
					"on use so it can be rotated externally. At most one of `credential` / `token_path`. " +
					"Setting or changing it needs a **super-admin** key (Core reads the file and sends it " +
					"to `endpoint`), and so does changing `endpoint` while keeping it (the path is sent " +
					"again as the credential re-entry); removing it does not.",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

func (r *filesystemProviderResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan filesystemProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"name":               plan.Name.ValueString(),
		"kind":               optString(plan.Kind),
		"endpoint":           plan.Endpoint.ValueString(),
		"poll_interval_secs": optInt64(plan.PollIntervalSecs),
		"credential":         optString(plan.Credential),
		"encryption_key":     optString(plan.EncryptionKey),
		"token_path":         optString(plan.TokenPath),
	}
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
	var plan, state filesystemProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := filesystemProviderUpdateBody(&plan, &state)
	var provider client.FilesystemProvider
	if err := r.client.Write(ctx, "UpdateFilesystemProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to update filesystem provider", err.Error())
		return
	}
	plan.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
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
// A new `endpoint` carries the configured credential along: Core
// refuses an endpoint change on a provider holding a credential unless
// the same request supplies it again, so the stored one never reaches
// the new endpoint (a `token_path` counts only from a super admin,
// even unchanged). A provider configured without one sends
// `clear_credential` while state shows a stored credential, as on any
// update, and Core accepts that as well: nothing stored is left to
// reach the new endpoint.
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
	// At most one credential source is set (schema validated), and
	// the API treats each as a switch to that source.
	switch {
	case !plan.Credential.IsNull():
		// A new token, or the stored one moving to another key
		// (`encryption_key` may only accompany `credential`). The
		// token is never read back, so after an import state holds
		// none and the configured one is sent once.
		if repointed || !plan.Credential.Equal(state.Credential) || !plan.EncryptionKey.Equal(state.EncryptionKey) {
			body["credential"] = plan.Credential.ValueString()
			body["encryption_key"] = optString(plan.EncryptionKey)
		}
	case !plan.TokenPath.IsNull():
		if repointed || !plan.TokenPath.Equal(state.TokenPath) {
			body["token_path"] = plan.TokenPath.ValueString()
		}
	default:
		// Neither: a public repository. Drop whatever was stored — a
		// stored inline token shows as its encryption key even when
		// state never held the token itself (an import).
		if !state.Credential.IsNull() || !state.TokenPath.IsNull() || !state.EncryptionKey.IsNull() {
			body["clear_credential"] = true
		}
	}
	return body
}

func (r *filesystemProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteFilesystemProvider", "filesystem provider", &res.Diagnostics)
}
