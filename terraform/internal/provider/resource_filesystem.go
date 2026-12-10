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
		MarkdownDescription: "A filesystem of Cicada. Files and folders (`cicada_node`) are on a filesystem. A " +
			"filesystem can get its files from a git repository or from a different Cicada (`provider_id` and " +
			"`repo`). Destroy archives the filesystem. Refer to " +
			"[Filesystems](https://docs.mogh.tech/cicada/docs/filesystems) and [Files and " +
			"folders](https://docs.mogh.tech/cicada/docs/integrations/terraform#files-and-folders).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The id of the filesystem (`fs_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the filesystem. Two filesystems cannot have the same name. " +
					"Devices mount the filesystem by name. A change of the name changes the mounts on the devices.",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), filesystemNameRules},
			},
			"checkpointing": schema.StringAttribute{
				MarkdownDescription: "The checkpoint mode of the files on the filesystem: `Enabled` or `Disabled`." +
					keptWhenRemoved + " Refer to " +
					"[Checkpoints](https://docs.mogh.tech/cicada/docs/checkpoints#checkpoints).",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    []validator.String{stringvalidator.OneOf(explicitCheckpointingModes...)},
			},
			"checkpoint_retention": checkpointRetentionAttribute("The number of checkpoints without a name that " +
				"each file of the filesystem keeps, if the file and its folders have no value. Without a value, " +
				"the files use the Cicada default." + checkpointRetentionRules),
			"interpolation": schema.StringAttribute{
				MarkdownDescription: "The interpolation mode of the files on the filesystem: `Brackets` " +
					"(`[[SECRET]]`), `CurlyBrackets` (`{{SECRET}}`), `EnvVar` (`${SECRET}`), or `Disabled`." +
					keptWhenRemoved + " Refer to [Interpolation " +
					"modes](https://docs.mogh.tech/cicada/docs/filesystems#interpolation-modes).",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    []validator.String{stringvalidator.OneOf(explicitInterpolationModes...)},
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The id of the encryption key (`enckey_...`) of all files on the filesystem. " +
					"The default is the default key of Cicada. If the same configuration makes the key, set its id " +
					"here. A change rotates all files to the new key. Refer to [Encryption " +
					"key](https://docs.mogh.tech/cicada/docs/filesystems#encryption-key).",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    []validator.String{encryptionKeyId},
			},
			"unrotated_nodes": schema.Int64Attribute{
				MarkdownDescription: "The number of nodes that use a key that is not `encryption_key`. A value " +
					"more than `0` shows that a rotation did not complete. The next apply continues the rotation.",
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{useStateUnlessChanged{deps: []string{"encryption_key"}}},
			},
			"provider_id": schema.StringAttribute{
				MarkdownDescription: "The `cicada_provider` (`prov_...`) that is the source of the files: a `Git` " +
					"or a `Cicada` provider. Set it with `repo`. With a source, Cicada does not accept changes to " +
					"the files from the API. Refer to [External filesystem " +
					"providers](https://docs.mogh.tech/cicada/docs/filesystems#external-filesystem-providers).",
				Optional:   true,
				Validators: []validator.String{cicadaProviderId, stringvalidator.AlsoRequires(path.MatchRoot("repo"))},
			},
			"repo": schema.StringAttribute{
				MarkdownDescription: "The source on the provider. For `Git`, the path of the repository, for " +
					"example `org/configs`. For `Cicada`, the id or name of the filesystem on the other Cicada. " +
					"Set it with `provider_id`.",
				Optional: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					noSurroundingSlashOrSpace,
					stringvalidator.AlsoRequires(path.MatchRoot("provider_id")),
				},
			},
			"link": schema.StringAttribute{
				MarkdownDescription: "The URL of the source, for example `https://github.com/org/configs`. It is " +
					"null for a filesystem without a source.",
				Computed: true,
			},
			"git_ref": schema.StringAttribute{
				MarkdownDescription: "For a `Git` source only. The branch or tag to sync. The default is the HEAD " +
					"of the repository.",
				Optional: true,
				Validators: []validator.String{
					noSurroundingSpace,
					stringvalidator.AlsoRequires(path.MatchRoot("provider_id")),
				},
			},
			"subpath": schema.StringAttribute{
				MarkdownDescription: "The folder or file of the source to sync. The default is the root of the " +
					"source.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				Validators: []validator.String{
					noSurroundingSlashOrSpace,
					stringvalidator.AlsoRequires(path.MatchRoot("provider_id")),
				},
			},
			"source_environments": schema.ListAttribute{
				MarkdownDescription: "For a `Cicada` source only. The environments on the other Cicada (id or " +
					"path) that render the files. Without a value, the files come as templates, and this Cicada " +
					"interpolates them. Refer to [Raw or rendered " +
					"contents](https://docs.mogh.tech/cicada/docs/filesystems#raw-or-rendered-contents).\n\n~> The " +
					"rendered files contain the secrets of these environments. All users that can read this " +
					"filesystem can read these secrets.",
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
