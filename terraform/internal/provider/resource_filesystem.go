package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &filesystemResource{}
	_ resource.ResourceWithConfigure   = &filesystemResource{}
	_ resource.ResourceWithImportState = &filesystemResource{}
	_ resource.ResourceWithModifyPlan  = &filesystemResource{}
)

// filesystemRotation finishes a rotation of the filesystem's nodes
// which failed part way (see keyRotation). `link` is unknown in the
// plan of any update (the provider's endpoint may change in the same
// apply), like `updated_at`.
var filesystemRotation = keyRotation{
	count: "unrotated_nodes", rows: "node(s) on filesystem", container: "filesystem",
	derived: []string{"link", "updated_at"},
}

// maxSourceEnvironments is the longest `source_environments` Core
// accepts.
const maxSourceEnvironments = 32

// nonEmptyList runs a list validator on a non-empty list only: an
// empty `source_environments` is the raw default, which Core accepts
// anywhere (it is no source field).
type nonEmptyList struct{ validator.List }

func (v nonEmptyList) ValidateList(ctx context.Context, req validator.ListRequest, res *validator.ListResponse) {
	if !req.ConfigValue.IsNull() && !req.ConfigValue.IsUnknown() && len(req.ConfigValue.Elements()) == 0 {
		return
	}
	v.List.ValidateList(ctx, req, res)
}

func newFilesystemResource() resource.Resource { return &filesystemResource{} }

type filesystemResource struct{ baseResource }

type filesystemModel struct {
	Id             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	Checkpointing  types.String `tfsdk:"checkpointing"`
	Interpolation  types.String `tfsdk:"interpolation"`
	EncryptionKey  types.String `tfsdk:"encryption_key"`
	UnrotatedNodes types.Int64  `tfsdk:"unrotated_nodes"`
	// The filesystem's own retention, null to inherit Core's
	// default (read back as stored).
	CheckpointRetention types.Int64 `tfsdk:"checkpoint_retention"`
	// The source mapping only: the sync status (synced commit /
	// time / error) changes outside Terraform's control, so it is
	// not part of the model.
	ProviderId         types.String `tfsdk:"provider_id"`
	Repo               types.String `tfsdk:"repo"`
	Link               types.String `tfsdk:"link"`
	GitRef             types.String `tfsdk:"git_ref"`
	Subpath            types.String `tfsdk:"subpath"`
	SourceEnvironments types.List   `tfsdk:"source_environments"`
	CreatedAt          types.String `tfsdk:"created_at"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
}

func (m *filesystemModel) fromApi(ctx context.Context, fs *client.Filesystem, diags *diag.Diagnostics) {
	m.Id = types.StringValue(fs.Id)
	m.Name = types.StringValue(fs.Name)
	m.Checkpointing = types.StringValue(fs.Checkpointing)
	m.Interpolation = types.StringValue(fs.Interpolation)
	m.EncryptionKey = stringPtrValue(fs.EncryptionKey)
	m.UnrotatedNodes = types.Int64Value(fs.UnrotatedNodes)
	m.CheckpointRetention = types.Int64PointerValue(fs.CheckpointRetention)
	m.ProviderId = stringPtrValue(fs.Provider)
	m.Repo = stringPtrValue(fs.Repo)
	m.Link = stringPtrValue(fs.Link)
	m.GitRef = stringPtrValue(fs.GitRef)
	m.Subpath = types.StringValue(fs.Subpath)
	m.SourceEnvironments = stringListValue(ctx, fs.SourceEnvironments, diags)
	m.CreatedAt = types.StringValue(fs.CreatedAt)
	m.UpdatedAt = types.StringValue(fs.UpdatedAt)
}

func (r *filesystemResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_filesystem"
}

func (r *filesystemResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada filesystem. Files and folders (`cicada_node`) live inside a filesystem, " +
			"and policies grant groups access to it (the group named like the filesystem reads it without a " +
			"policy). Set `provider_id` + `repo` to populate the filesystem " +
			"from a git repository, or from a filesystem on another Cicada Core, instead of managing nodes " +
			"by hand.\n\n~> Destroying a filesystem archives it " +
			"(restorable in the Cicada UI); purging it from the Archive page (or deleting it again through " +
			"the API), which takes `filesystem:purge`, permanently deletes it and every node on it.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The filesystem id (`fs_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the filesystem. Must be unique. At most 255 bytes. Devices mount " +
					"the filesystem by name, so renaming it moves the mount on every device. A rename takes " +
					"`filesystem:rename`; an update sends only the changed attributes, so a rename alone needs no " +
					"`filesystem:update`. A rename also changes which group reads the filesystem without a " +
					"policy (the group named like it). While implied group access is on, a rename is possible " +
					"only with the capabilities of implied group access (the `reader` role) on the filesystem. " +
					"If not, Cicada refuses the rename (`403`).",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), filesystemNameRules},
			},
			"checkpointing": schema.StringAttribute{
				MarkdownDescription: "Default checkpointing mode for files on the filesystem: `Enabled` or `Disabled`." +
					keptWhenRemoved,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    []validator.String{stringvalidator.OneOf(explicitCheckpointingModes...)},
			},
			"checkpoint_retention": checkpointRetentionAttribute("The number of checkpoints without a name " +
				"that each file on the filesystem keeps, if the file and its folders have no value (see " +
				"`cicada_node`)." + checkpointRetentionRules + " Without a value, the files use the Cicada " +
				"default (`default_checkpoint_retention`, `10` if not set). If you remove the attribute from " +
				"the configuration, the filesystem uses the Cicada default again." +
				retentionCapability("filesystem:update", "on the whole filesystem (on a create: on every filesystem)")),
			"interpolation": schema.StringAttribute{
				MarkdownDescription: "Default secret interpolation mode for files on the filesystem: " +
					"`Brackets` (`[[SECRET]]`), `CurlyBrackets` (`{{SECRET}}`), `EnvVar` (`${SECRET}`) or `Disabled`. " +
					"Omitted on a filesystem created with a `Cicada` source, it defaults to the remote " +
					"filesystem's mode." + keptWhenRemoved,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    []validator.String{stringvalidator.OneOf(explicitInterpolationModes...)},
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The filesystem-wide encryption key id (`enckey_...`): every file on the " +
					"filesystem encrypts under it. Defaults to the global default encryption key, resolved at " +
					"creation. Omitting it only orders the filesystem after the provider itself, so in an apply " +
					"that also creates the intended default key the filesystem can be created first and silently " +
					"land on whatever key exists at that moment; when keys and filesystems live in one " +
					"configuration, reference the key id here (`cicada_encryption_key.<name>.id`) instead of " +
					"relying on the default. Changing it rotates every file (and its checkpoints) on the " +
					"filesystem onto the new key. A rotation failing part way (eg. a previous key awaiting " +
					"initialization) fails the apply with the new key saved, and `unrotated_nodes` counts the " +
					"rest: the plan then updates the filesystem to save the key again, so the next apply after " +
					"fixing the cause finishes it.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    []validator.String{encryptionKeyId},
			},
			"unrotated_nodes": schema.Int64Attribute{
				MarkdownDescription: "The number of nodes (archived included) still encrypted under a key " +
					"other than `encryption_key`. Nonzero marks an unfinished / failed key rotation: every plan " +
					"then updates the filesystem (with a warning), saving its encryption key again, which " +
					"rotates the remainder, until the count is back to `0`.",
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{useStateUnlessChanged{deps: []string{"encryption_key"}}},
			},
			"provider_id": schema.StringAttribute{
				MarkdownDescription: "The `cicada_provider` (`prov_...`) this filesystem sources its content " +
					"from: one serving filesystems, a `Git` host or another Cicada Core (`Cicada` kind); " +
					"requires `repo`. While set, the source is the " +
					"source of truth: the files change through commits (or on the remote Core), not the " +
					"API, and node-tree writes are rejected (filesystem-level settings stay editable; on a " +
					"`Cicada` source the remote also sets the files' interpolation modes). Setting or " +
					"changing the source verifies it against the remote and syncs immediately, so the " +
					"remote must be reachable from Cicada Core at apply time. Removing it releases the " +
					"filesystem back to an ordinary hand-managed one with its current content.",
				Optional:   true,
				Validators: []validator.String{cicadaProviderId, stringvalidator.AlsoRequires(path.MatchRoot("repo"))},
			},
			"repo": schema.StringAttribute{
				MarkdownDescription: "The source on the provider, without leading / trailing slashes. `Git` " +
					"providers: the repository path, appended to the endpoint to form the clone URL, eg. " +
					"`org/configs` on `https://github.com`. `Cicada` providers: the remote filesystem, by " +
					"id (`fs_...`, recommended: a name can be taken over after a rename) or name. Requires " +
					"`provider_id`.",
				Optional: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					noSurroundingSlashOrSpace,
					stringvalidator.AlsoRequires(path.MatchRoot("provider_id")),
				},
			},
			"link": schema.StringAttribute{
				MarkdownDescription: "The full URL of the source repository (the provider's endpoint joined " +
					"with `repo`), eg. `https://github.com/org/configs`, or for a `Cicada` source the remote " +
					"filesystem's page on the remote Core. Read-only; null for local filesystems. Unknown in " +
					"the plan of any update of the filesystem, since the provider's endpoint may change in the " +
					"same apply.",
				Computed: true,
			},
			"git_ref": schema.StringAttribute{
				MarkdownDescription: "`Git` providers only: the branch / tag synced from. Defaults to the " +
					"remote HEAD (null it rather than setting an empty string).",
				Optional: true,
				Validators: []validator.String{
					noSurroundingSpace,
					stringvalidator.AlsoRequires(path.MatchRoot("provider_id")),
				},
			},
			"subpath": schema.StringAttribute{
				MarkdownDescription: "The source subfolder (of the repository, or the remote filesystem) " +
					"this filesystem materializes, or a single file (materialized as the only file at the " +
					"filesystem root), without leading / trailing slashes. Defaults to the source root.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				Validators: []validator.String{
					noSurroundingSlashOrSpace,
					stringvalidator.AlsoRequires(path.MatchRoot("provider_id")),
				},
			},
			"source_environments": schema.ListAttribute{
				MarkdownDescription: "`Cicada` providers only: the remote environments (ids `env_...`, " +
					"recommended, or paths `app/prod`, without leading / trailing slashes; in order, later " +
					"wins; at most 32, no duplicates) the remote Core renders the files with. Empty (the " +
					"default): raw files, synced as stored templates and interpolated locally like any file. " +
					"The remote user needs secret read on each listed environment (verified when set).\n\n" +
					"~> Rendered files hold the resolved remote secrets: every secret of the listed " +
					"environments, their ancestors and their mappings is readable by anyone who can read " +
					"this filesystem, and anyone who can write the remote filesystem chooses which. Their " +
					"interpolation mode is `Disabled`, so they never interpolate again locally.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
				Validators: []validator.List{
					listvalidator.SizeAtMost(maxSourceEnvironments),
					listvalidator.UniqueValues(),
					listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1), noSurroundingSlashOrSpace),
					// An empty list is the raw default, not a source field.
					nonEmptyList{listvalidator.AlsoRequires(path.MatchRoot("provider_id"))},
					nonEmptyList{listvalidator.ConflictsWith(path.MatchRoot("git_ref"))},
				},
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

func (r *filesystemResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan filesystemModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}

	body := map[string]any{
		"name":           plan.Name.ValueString(),
		"checkpointing":  optString(plan.Checkpointing),
		"interpolation":  optString(plan.Interpolation),
		"encryption_key": optString(plan.EncryptionKey),
		// Null inherits.
		"checkpoint_retention": optInt64(plan.CheckpointRetention),
	}
	if !plan.ProviderId.IsNull() {
		body["provider"] = plan.ProviderId.ValueString()
		body["repo"] = plan.Repo.ValueString()
		body["git_ref"] = optString(plan.GitRef)
		body["subpath"] = plan.Subpath.ValueString()
		// Only a rendered Cicada source lists environments.
		if environments := stringListToSlice(ctx, plan.SourceEnvironments, &res.Diagnostics); len(environments) > 0 {
			body["source_environments"] = environments
		}
	}
	if res.Diagnostics.HasError() {
		return
	}
	var fs client.Filesystem
	if err := r.client.Write(ctx, "CreateFilesystem", body, &fs); err != nil {
		res.Diagnostics.AddError("Failed to create filesystem", err.Error())
		return
	}
	plan.fromApi(ctx, &fs, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *filesystemResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state filesystemModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}

	fs, ok := readEntity[client.Filesystem](ctx, r.client, "GetFilesystem", map[string]any{"id": state.Id.ValueString()}, "filesystem", res)
	if !ok {
		return
	}
	state.fromApi(ctx, fs, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

// ModifyPlan plans the update finishing a key rotation which failed
// part way (see keyRotation).
func (r *filesystemResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, res *resource.ModifyPlanResponse) {
	filesystemRotation.planUnfinished(ctx, req, res)
}

func (r *filesystemResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state filesystemModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}

	// A field only goes out when it changes: a rename alone takes
	// `filesystem:rename`, and an unchanged setting sent with it would
	// take `filesystem:update` too.
	body := map[string]any{"id": state.Id.ValueString()}
	if !plan.Name.Equal(state.Name) {
		body["name"] = plan.Name.ValueString()
	}
	if !plan.Checkpointing.Equal(state.Checkpointing) {
		body["checkpointing"] = optString(plan.Checkpointing)
	}
	if !plan.Interpolation.Equal(state.Interpolation) {
		body["interpolation"] = optString(plan.Interpolation)
	}
	putCheckpointRetention(body, plan.CheckpointRetention, state.CheckpointRetention)
	// Only send the encryption key when it changed, or to finish a
	// rotation which failed part way (state counts what it left
	// behind, and ModifyPlan planned this update for it): sending it,
	// even unchanged, rotates every node still under another key onto
	// it, which an unrelated update should not trigger.
	keyChanged := !plan.EncryptionKey.IsUnknown() && !plan.EncryptionKey.IsNull() &&
		!plan.EncryptionKey.Equal(state.EncryptionKey)
	rotate := keyChanged || filesystemRotation.pending(state.UnrotatedNodes, plan.EncryptionKey)
	if rotate {
		body["encryption_key"] = plan.EncryptionKey.ValueString()
	}
	// Only send source fields that changed: the server merges them
	// onto the current source, and (re)setting one verifies the
	// repository against the remote and takes `filesystem:source`,
	// which an unrelated update should not.
	if plan.ProviderId.IsNull() && !state.ProviderId.IsNull() {
		body["clear_source"] = true
	} else if !plan.ProviderId.IsNull() {
		// A new provider also carries a configured git_ref /
		// source_environments along: Core silently drops a kept one
		// the new provider's kind does not take (a git_ref moving to a
		// Cicada provider, environments moving to a git one), which
		// would fail the apply as inconsistent, while a sent one is
		// refused with the reason.
		moved := !plan.ProviderId.Equal(state.ProviderId)
		if moved {
			body["provider"] = plan.ProviderId.ValueString()
		}
		if !plan.Repo.Equal(state.Repo) {
			body["repo"] = plan.Repo.ValueString()
		}
		if !plan.GitRef.Equal(state.GitRef) || (moved && !plan.GitRef.IsNull()) {
			// A removed git_ref resets to the remote HEAD, which the
			// API spells as an empty string.
			body["git_ref"] = plan.GitRef.ValueString()
		}
		if !plan.Subpath.Equal(state.Subpath) {
			body["subpath"] = plan.Subpath.ValueString()
		}
		if !plan.SourceEnvironments.Equal(state.SourceEnvironments) ||
			(moved && len(plan.SourceEnvironments.Elements()) > 0) {
			// A removed list resets to raw contents, which the API
			// spells as an empty list (absent keeps the current one).
			environments := stringListToSlice(ctx, plan.SourceEnvironments, &res.Diagnostics)
			if environments == nil {
				environments = []string{}
			}
			body["source_environments"] = environments
		}
	}
	if res.Diagnostics.HasError() {
		return
	}
	var fs client.Filesystem
	if err := r.client.Write(ctx, "UpdateFilesystem", body, &fs); err != nil {
		res.Diagnostics.AddError("Failed to update filesystem", filesystemRotation.updateError(err, rotate))
		return
	}
	if rotate {
		filesystemRotation.warnLeftBehind(fs.UnrotatedNodes, fs.Id, &res.Diagnostics)
	}
	plan.fromApi(ctx, &fs, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *filesystemResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteFilesystem", "filesystem", &res.Diagnostics)
}
