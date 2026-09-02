package provider

import (
	"context"
	"reflect"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &nodeResource{}
	_ resource.ResourceWithConfigure   = &nodeResource{}
	_ resource.ResourceWithImportState = &nodeResource{}
	_ resource.ResourceWithModifyPlan  = &nodeResource{}
)

func newNodeResource() resource.Resource { return &nodeResource{} }

type nodeResource struct {
	client *client.Client
}

type nodeModel struct {
	Id            types.String `tfsdk:"id"`
	Filesystem    types.String `tfsdk:"filesystem"`
	Parent        types.Int64  `tfsdk:"parent"`
	Name          types.String `tfsdk:"name"`
	Kind          types.String `tfsdk:"kind"`
	Perm          types.String `tfsdk:"perm"`
	Checkpointing types.String `tfsdk:"checkpointing"`
	Interpolation types.String `tfsdk:"interpolation"`
	Data          types.String `tfsdk:"data"`
	EncryptionKey types.String `tfsdk:"encryption_key"`
	SyncedOid     types.String `tfsdk:"synced_oid"`
	Inode         types.Int64  `tfsdk:"inode"`
	CreatedAt     types.String `tfsdk:"created_at"`
	UpdatedAt     types.String `tfsdk:"updated_at"`
}

// fromApi maps the API entity into the model. `data` is only mapped for
// files, and follows the prior (config / state) value: when it is null the
// file contents are not managed by Terraform (eg. written by devices), so
// the API value is not tracked and never produces a diff.
func (m *nodeModel) fromApi(n *client.Node) {
	prior := m.Data
	m.Id = types.StringValue(n.Id)
	m.Filesystem = types.StringValue(n.Filesystem)
	m.Parent = types.Int64Value(int64(n.Parent))
	m.Name = types.StringValue(n.Name)
	m.Kind = types.StringValue(n.Kind)
	m.Perm = permString(n.Perm, m.Perm)
	m.Checkpointing = types.StringValue(n.Checkpointing)
	m.Interpolation = types.StringValue(n.Interpolation)
	m.EncryptionKey = stringPtrValue(n.EncryptionKey)
	m.SyncedOid = stringPtrValue(n.SyncedOid)
	m.Inode = types.Int64Value(int64(n.Inode))
	m.CreatedAt = types.StringValue(n.CreatedAt)
	m.UpdatedAt = types.StringValue(n.UpdatedAt)
	if n.Kind == "File" && n.Data != nil && !prior.IsNull() {
		m.Data = types.StringValue(*n.Data)
	} else {
		m.Data = types.StringNull()
	}
}

func (r *nodeResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_node"
}

func (r *nodeResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A file or folder on a Cicada filesystem.\n\n" +
			"Nodes are addressed by inode number within a filesystem. The filesystem root is inode `1`. " +
			"Reference a parent folder with `parent = cicada_node.folder.inode`.\n\n" +
			"~> Destroying a folder recursively deletes everything inside it.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The node id (`node_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"filesystem": schema.StringAttribute{
				MarkdownDescription: "The filesystem id (`fs_...`) the node belongs to.",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"parent": schema.Int64Attribute{
				MarkdownDescription: "The inode number of the parent folder. Defaults to `1` (the filesystem root).",
				Optional:            true,
				Computed:            true,
				Default:             int64default.StaticInt64(1),
				Validators:          []validator.Int64{int64validator.AtLeast(1)},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The file / folder name. Must be unique within the parent folder.",
				Required:            true,
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "`File` or `Folder`. Defaults to `Folder`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("Folder"),
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf("File", "Folder")},
			},
			"perm": schema.StringAttribute{
				MarkdownDescription: "Unix permission bits in octal notation, eg. `\"0644\"` " +
					"(HCL numbers have no octal form, so a bare `0644` would be decimal). " +
					"Defaults to `0755` for folders and `0644` for files.",
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					permSpellingInsensitive{},
				},
				Validators: []validator.String{stringvalidator.RegexMatches(
					permRegex, "must be 3 or 4 octal digits, eg. \"644\" or \"0644\"",
				)},
			},
			"checkpointing": schema.StringAttribute{
				MarkdownDescription: "Checkpointing mode: `Inherit` (from the filesystem, default), `Enabled` or `Disabled`.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:          []validator.String{stringvalidator.OneOf("Inherit", "Enabled", "Disabled")},
			},
			"interpolation": schema.StringAttribute{
				MarkdownDescription: "Secret interpolation mode (files only): `Inherit` (from the filesystem, default), " +
					"`Brackets` (`[[SECRET]]`), `CurlyBrackets` (`{{SECRET}}`), `EnvVar` (`${SECRET}`) or `Disabled`.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    []validator.String{stringvalidator.OneOf("Inherit", "Brackets", "CurlyBrackets", "EnvVar", "Disabled")},
			},
			"data": schema.StringAttribute{
				MarkdownDescription: "File contents (files only), stored un-interpolated. " +
					"Use `[[SECRET_NAME]]` style placeholders (per the interpolation mode) to reference secrets. " +
					"When omitted, the contents are not managed by Terraform (eg. files written by devices), " +
					"and removing this attribute later leaves the stored contents in place.",
				Optional: true,
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "Encryption key id (`enckey_...`) the node data is encrypted under. " +
					"Read-only: the in-use key is filesystem-wide, managed on the `cicada_filesystem` " +
					"(changing it there rotates every file).",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"synced_oid": schema.StringAttribute{
				MarkdownDescription: "The git blob this node's data was synced from, when the filesystem " +
					"is populated by a filesystem provider. Null on hand-managed nodes.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"inode": schema.Int64Attribute{
				MarkdownDescription: "The inode number of the node within its filesystem.",
				Computed:            true,
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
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

// ModifyPlan turns the plan back into a no-op when the only remaining
// difference is `updated_at` having been marked unknown, eg. when `perm`
// was respelled ("0644" -> "644") and permSpellingInsensitive already
// restored its state value.
func (r *nodeResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, res *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state nodeModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() || !plan.UpdatedAt.IsUnknown() {
		return
	}
	plan.UpdatedAt = state.UpdatedAt
	if reflect.DeepEqual(plan, state) {
		res.Diagnostics.Append(res.Plan.Set(ctx, &plan)...)
	}
}

func (r *nodeResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
}

func (r *nodeResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan nodeModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	if plan.Kind.ValueString() == "Folder" && !plan.Data.IsNull() {
		res.Diagnostics.AddAttributeError(path.Root("data"), "Folders cannot have data",
			"`data` is only valid for nodes with `kind = \"File\"`.")
		return
	}

	body := map[string]any{
		"filesystem":    plan.Filesystem.ValueString(),
		"parent":        plan.Parent.ValueInt64(),
		"name":          plan.Name.ValueString(),
		"kind":          plan.Kind.ValueString(),
		"perm":          permToInt(plan.Perm),
		"checkpointing": optString(plan.Checkpointing),
		"interpolation": optString(plan.Interpolation),
		"data":          optString(plan.Data),
	}
	var node client.Node
	if err := r.client.Write(ctx, "CreateNode", body, &node); err != nil {
		res.Diagnostics.AddError("Failed to create node", err.Error())
		return
	}
	plan.fromApi(&node)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *nodeResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state nodeModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}

	var node client.Node
	if err := r.client.Read(ctx, "GetNode", map[string]any{"id": state.Id.ValueString()}, &node); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read node", err.Error())
		return
	}
	// Archived (soft-deleted, eg. in the UI) reads as gone, like a
	// 404: the next plan recreates the node.
	if node.Archived != nil {
		res.State.RemoveResource(ctx)
		return
	}
	if node.Kind == "File" && node.Data == nil && node.EncryptionKey != nil && !state.Data.IsNull() {
		res.Diagnostics.AddError("Node data is unreadable",
			"The encryption key "+*node.EncryptionKey+" for node "+node.Id+
				" is not initialized, so its contents cannot be read. Initialize the key and try again.")
		return
	}
	state.fromApi(&node)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *nodeResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state nodeModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	if plan.Kind.ValueString() == "Folder" && !plan.Data.IsNull() {
		res.Diagnostics.AddAttributeError(path.Root("data"), "Folders cannot have data",
			"`data` is only valid for nodes with `kind = \"File\"`.")
		return
	}
	id := state.Id.ValueString()

	var node client.Node
	body := map[string]any{
		"id":            id,
		"parent":        plan.Parent.ValueInt64(),
		"name":          plan.Name.ValueString(),
		"perm":          permToInt(plan.Perm),
		"checkpointing": optString(plan.Checkpointing),
		"interpolation": optString(plan.Interpolation),
	}
	if err := r.client.Write(ctx, "UpdateNode", body, &node); err != nil {
		res.Diagnostics.AddError("Failed to update node", err.Error())
		return
	}

	// Data is a separate write. It encrypts under the node's
	// current key (the filesystem-wide key on healthy filesystems).
	dataChanged := plan.Kind.ValueString() == "File" && !plan.Data.IsNull() &&
		!plan.Data.Equal(state.Data)
	if dataChanged {
		body := map[string]any{
			"id":   id,
			"data": plan.Data.ValueString(),
		}
		if err := r.client.Write(ctx, "UpdateNodeData", body, &node); err != nil {
			res.Diagnostics.AddError("Failed to update node data", err.Error())
			return
		}
	}

	plan.fromApi(&node)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *nodeResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state nodeModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.client.Write(ctx, "DeleteNode", map[string]any{"id": state.Id.ValueString()}, nil); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to delete node", err.Error())
	}
}

func (r *nodeResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}
