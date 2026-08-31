package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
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
)

func newFilesystemResource() resource.Resource { return &filesystemResource{} }

type filesystemResource struct {
	client *client.Client
}

type filesystemModel struct {
	Id             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	Checkpointing  types.String `tfsdk:"checkpointing"`
	Interpolation  types.String `tfsdk:"interpolation"`
	EncryptionKey  types.String `tfsdk:"encryption_key"`
	UnrotatedNodes types.Int64  `tfsdk:"unrotated_nodes"`
	// The source mapping only: the sync status (synced commit /
	// time / error) changes outside Terraform's control, so it is
	// not part of the model.
	FilesystemProvider types.String `tfsdk:"filesystem_provider"`
	Repo               types.String `tfsdk:"repo"`
	Link               types.String `tfsdk:"link"`
	GitRef             types.String `tfsdk:"git_ref"`
	Subpath            types.String `tfsdk:"subpath"`
	CreatedAt          types.String `tfsdk:"created_at"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
}

func (m *filesystemModel) fromApi(fs *client.Filesystem) {
	m.Id = types.StringValue(fs.Id)
	m.Name = types.StringValue(fs.Name)
	m.Checkpointing = types.StringValue(fs.Checkpointing)
	m.Interpolation = types.StringValue(fs.Interpolation)
	m.EncryptionKey = stringPtrValue(fs.EncryptionKey)
	m.UnrotatedNodes = types.Int64Value(fs.UnrotatedNodes)
	m.FilesystemProvider = stringPtrValue(fs.Provider)
	m.Repo = stringPtrValue(fs.Repo)
	m.Link = stringPtrValue(fs.Link)
	m.GitRef = stringPtrValue(fs.GitRef)
	m.Subpath = types.StringValue(fs.Subpath)
	m.CreatedAt = types.StringValue(fs.CreatedAt)
	m.UpdatedAt = types.StringValue(fs.UpdatedAt)
}

func (r *filesystemResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_filesystem"
}

func (r *filesystemResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada filesystem. Files and folders (`cicada_node`) live inside a filesystem, " +
			"and policies grant groups access to it. Set `filesystem_provider` + `repo` to populate the filesystem " +
			"from a git repository instead of managing nodes by hand.\n\n~> Destroying a filesystem deletes every node on it.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The filesystem id (`fs_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the filesystem. Must be unique.",
				Required:            true,
			},
			"checkpointing": schema.StringAttribute{
				MarkdownDescription: "Default checkpointing mode for files on the filesystem: `Enabled` or `Disabled`.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:          []validator.String{stringvalidator.OneOf("Enabled", "Disabled")},
			},
			"interpolation": schema.StringAttribute{
				MarkdownDescription: "Default secret interpolation mode for files on the filesystem: " +
					"`Brackets` (`[[SECRET]]`), `CurlyBrackets` (`{{SECRET}}`), `EnvVar` (`${SECRET}`) or `Disabled`.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    []validator.String{stringvalidator.OneOf("Brackets", "CurlyBrackets", "EnvVar", "Disabled")},
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The filesystem-wide encryption key id (`enckey_...`): every file on the " +
					"filesystem encrypts under it. Defaults to the global default encryption key, resolved at " +
					"creation. Changing it rotates every file (and its checkpoints) on the filesystem onto the " +
					"new key.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"unrotated_nodes": schema.Int64Attribute{
				MarkdownDescription: "The number of nodes (archived included) still encrypted under a key " +
					"other than `encryption_key`. Nonzero marks an unfinished / failed key rotation, resolved " +
					"by saving the filesystem's encryption key again.",
				Computed: true,
			},
			"filesystem_provider": schema.StringAttribute{
				MarkdownDescription: "The filesystem provider (git host) this filesystem sources its content " +
					"from; requires `repo`. While set, git is the source of truth: the files change " +
					"through commits, not the API, and node-tree writes are rejected (filesystem-level " +
					"settings stay editable). Setting or changing the source verifies the repository and " +
					"ref against the remote and syncs immediately, so the repository must be reachable " +
					"from Cicada Core at apply time. Removing it releases the filesystem back to an " +
					"ordinary hand-managed one with its current content.",
				Optional:   true,
				Validators: []validator.String{stringvalidator.AlsoRequires(path.MatchRoot("repo"))},
			},
			"repo": schema.StringAttribute{
				MarkdownDescription: "The source repository path on the provider, appended to its endpoint " +
					"to form the clone URL, without leading / trailing slashes. Eg. `org/configs` " +
					"on `https://github.com`. Requires `filesystem_provider`.",
				Optional: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					noSurroundingSlashOrSpace,
					stringvalidator.AlsoRequires(path.MatchRoot("filesystem_provider")),
				},
			},
			"link": schema.StringAttribute{
				MarkdownDescription: "The full URL of the source repository (the provider's endpoint joined " +
					"with `repo`), eg. `https://github.com/org/configs`. Read-only; null for local filesystems.",
				Computed: true,
			},
			"git_ref": schema.StringAttribute{
				MarkdownDescription: "The branch / tag synced from. Defaults to the remote HEAD " +
					"(null it rather than setting an empty string).",
				Optional: true,
				Validators: []validator.String{
					noSurroundingSpace,
					stringvalidator.AlsoRequires(path.MatchRoot("filesystem_provider")),
				},
			},
			"subpath": schema.StringAttribute{
				MarkdownDescription: "The repo subfolder or file this filesystem materializes, without leading / " +
					"trailing slashes. Defaults to the repo root.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				Validators: []validator.String{
					noSurroundingSlashOrSpace,
					stringvalidator.AlsoRequires(path.MatchRoot("filesystem_provider")),
				},
			},
			"created_at": schema.StringAttribute{
				MarkdownDescription: "Creation time (ISO 8601).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"updated_at": schema.StringAttribute{
				MarkdownDescription: "Last update time (ISO 8601).",
				Computed:            true,
			},
		},
	}
}

func (r *filesystemResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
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
	}
	if !plan.FilesystemProvider.IsNull() {
		body["provider"] = plan.FilesystemProvider.ValueString()
		body["repo"] = plan.Repo.ValueString()
		body["git_ref"] = optString(plan.GitRef)
		body["subpath"] = plan.Subpath.ValueString()
	}
	var fs client.Filesystem
	if err := r.client.Write(ctx, "CreateFilesystem", body, &fs); err != nil {
		res.Diagnostics.AddError("Failed to create filesystem", err.Error())
		return
	}
	plan.fromApi(&fs)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *filesystemResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state filesystemModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}

	var fs client.Filesystem
	if err := r.client.Read(ctx, "GetFilesystem", map[string]any{"id": state.Id.ValueString()}, &fs); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read filesystem", err.Error())
		return
	}
	state.fromApi(&fs)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *filesystemResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state filesystemModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}

	body := map[string]any{
		"id":            state.Id.ValueString(),
		"name":          plan.Name.ValueString(),
		"checkpointing": optString(plan.Checkpointing),
		"interpolation": optString(plan.Interpolation),
	}
	// Only send the encryption key when it changed: sending it
	// (even unchanged) rotates the filesystem's nodes onto it,
	// which an unrelated update should not trigger.
	keyChanged := !plan.EncryptionKey.IsUnknown() && !plan.EncryptionKey.IsNull() &&
		!plan.EncryptionKey.Equal(state.EncryptionKey)
	if keyChanged {
		body["encryption_key"] = plan.EncryptionKey.ValueString()
	}
	// Only send source fields that changed: the server merges them
	// onto the current source, and (re)setting one verifies the
	// repository against the remote and requires admin, which an
	// unrelated update should not.
	if plan.FilesystemProvider.IsNull() && !state.FilesystemProvider.IsNull() {
		body["clear_source"] = true
	} else if !plan.FilesystemProvider.IsNull() {
		if !plan.FilesystemProvider.Equal(state.FilesystemProvider) {
			body["provider"] = plan.FilesystemProvider.ValueString()
		}
		if !plan.Repo.Equal(state.Repo) {
			body["repo"] = plan.Repo.ValueString()
		}
		if !plan.GitRef.Equal(state.GitRef) {
			// A removed git_ref resets to the remote HEAD, which the
			// API spells as an empty string.
			body["git_ref"] = plan.GitRef.ValueString()
		}
		if !plan.Subpath.Equal(state.Subpath) {
			body["subpath"] = plan.Subpath.ValueString()
		}
	}
	var fs client.Filesystem
	if err := r.client.Write(ctx, "UpdateFilesystem", body, &fs); err != nil {
		res.Diagnostics.AddError("Failed to update filesystem", err.Error())
		return
	}
	if keyChanged && fs.UnrotatedNodes > 0 {
		res.Diagnostics.AddWarning("Partial encryption key rotation",
			fmt.Sprintf("%d node(s) on filesystem %s are still encrypted under a previous key. "+
				"Fix the cause and save the filesystem's encryption key again (eg. re-apply) to rotate the remainder.",
				fs.UnrotatedNodes, fs.Id))
	}
	plan.fromApi(&fs)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *filesystemResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state filesystemModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.client.Write(ctx, "DeleteFilesystem", map[string]any{"id": state.Id.ValueString()}, nil); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to delete filesystem", err.Error())
	}
}

func (r *filesystemResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}
