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
	_ resource.Resource                   = &nodeResource{}
	_ resource.ResourceWithConfigure      = &nodeResource{}
	_ resource.ResourceWithImportState    = &nodeResource{}
	_ resource.ResourceWithModifyPlan     = &nodeResource{}
	_ resource.ResourceWithValidateConfig = &nodeResource{}
)

func newNodeResource() resource.Resource { return &nodeResource{} }

type nodeResource struct{ baseResource }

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
	// The node's own retention, null to inherit (read back as
	// stored).
	CheckpointRetention types.Int64  `tfsdk:"checkpoint_retention"`
	CreatedAt           types.String `tfsdk:"created_at"`
	UpdatedAt           types.String `tfsdk:"updated_at"`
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
	m.CheckpointRetention = types.Int64PointerValue(n.CheckpointRetention)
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
				Validators:          []validator.String{filesystemId},
			},
			"parent": schema.Int64Attribute{
				MarkdownDescription: "The inode number of the parent folder. Defaults to `1` (the filesystem root).",
				Optional:            true,
				Computed:            true,
				Default:             int64default.StaticInt64(1),
				Validators:          []validator.Int64{int64validator.AtLeast(1)},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The file / folder name. Must be unique within the parent folder. At most 255 bytes.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), nodeNameRules},
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "`File` or `Folder`. Defaults to `Folder`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("Folder"),
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf(nodeKinds...)},
			},
			"perm": schema.StringAttribute{
				MarkdownDescription: "Unix permission bits in octal notation, eg. `\"0644\"` " +
					"(HCL numbers have no octal form, so a bare `0644` would be decimal): 3 or 4 digits, " +
					"at most `7777` (the permission bits with setuid / setgid / sticky; Cicada refuses more). " +
					"Without one, tmpfs mounts deliver folders `0700` and files `0600`, private to the " +
					"mount's owner." + keptWhenRemoved,
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					permSpellingInsensitive{},
				},
				Validators: []validator.String{permValidator},
			},
			"checkpointing": schema.StringAttribute{
				MarkdownDescription: "Checkpointing mode: `Inherit` (from the filesystem, default), `Enabled` or `Disabled`." +
					keptWhenRemoved,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    []validator.String{stringvalidator.OneOf(checkpointingModes...)},
			},
			"checkpoint_retention": checkpointRetentionAttribute("The number of checkpoints without a name " +
				"that the file keeps. On a folder, the value of the files below it that have no value. When " +
				"Cicada writes a checkpoint of the file, it keeps only this number of the newest checkpoints " +
				"without a name and deletes the others." + checkpointRetentionRules + " Without a value, the " +
				"node uses the value of the nearest folder above it that has a value. If no folder has a " +
				"value, the node uses the value of the filesystem. If the filesystem has no value, the node " +
				"uses the Cicada default (`default_checkpoint_retention`, `10` if not set). If you remove the " +
				"attribute from the configuration, the node uses the value of the folders or the filesystem again." +
				retentionCapability("file:update", "on the node's path (a folder's: on it and everything below it)")),
			"interpolation": schema.StringAttribute{
				MarkdownDescription: "Secret interpolation mode (files only): `Inherit` (from the filesystem, default), " +
					"`Brackets` (`[[SECRET]]`), `CurlyBrackets` (`{{SECRET}}`), `EnvVar` (`${SECRET}`) or `Disabled`." +
					keptWhenRemoved,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    []validator.String{stringvalidator.OneOf(interpolationModes...)},
			},
			"data": schema.StringAttribute{
				MarkdownDescription: "File contents (files only), stored un-interpolated. " +
					"Use `[[SECRET_NAME]]` style placeholders (per the interpolation mode) to reference secrets. " +
					"When omitted, the contents are not managed by Terraform (eg. files written by devices), " +
					"and removing this attribute later leaves the stored contents in place. A refresh then never " +
					"reads the contents (it takes `file:list`, and passes while the file's encryption key awaits " +
					"initialization). When set, a refresh reads them (`file:read`), and fails while the key awaits " +
					"initialization.",
				Optional: true,
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "Encryption key id (`enckey_...`) the node data is encrypted under. " +
					"Read-only: the in-use key is filesystem-wide, managed on the `cicada_filesystem` " +
					"(changing it there rotates every file). Unknown in the plan of any update of the node, " +
					"since the filesystem's key may rotate in the same apply.",
				Computed: true,
			},
			"synced_oid": schema.StringAttribute{
				MarkdownDescription: "The git blob this node's data was synced from, when the filesystem " +
					"is sourced from a `Git` provider. Null on hand-managed nodes.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"inode": schema.Int64Attribute{
				MarkdownDescription: "The inode number of the node within its filesystem.",
				Computed:            true,
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

// ValidateConfig refuses `data` on a folder at plan time (`kind`
// defaults to `Folder`): Create and Update refuse it too, mid-apply.
func (r *nodeResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var kind, data types.String
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("kind"), &kind)...)
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("data"), &data)...)
	if res.Diagnostics.HasError() || kind.IsUnknown() || data.IsNull() {
		return
	}
	if kind.IsNull() || kind.ValueString() == "Folder" {
		res.Diagnostics.AddAttributeError(path.Root("data"), "Folders cannot have data",
			"`data` is only valid for nodes with `kind = \"File\"` (`kind` defaults to `Folder`).")
	}
}

// ModifyPlan turns the plan back into a no-op when the only remaining
// differences are `updated_at` and `encryption_key` having been marked
// unknown, eg. when `perm` was respelled ("0644" -> "644") and
// permSpellingInsensitive already restored its state value.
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
	if plan.EncryptionKey.IsUnknown() {
		plan.EncryptionKey = state.EncryptionKey
	}
	if reflect.DeepEqual(plan, state) {
		res.Diagnostics.Append(res.Plan.Set(ctx, &plan)...)
	}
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
		"perm":          permBody(plan.Perm, &res.Diagnostics),
		"checkpointing": optString(plan.Checkpointing),
		"interpolation": optString(plan.Interpolation),
		"data":          optString(plan.Data),
		// Null inherits.
		"checkpoint_retention": optInt64(plan.CheckpointRetention),
	}
	if res.Diagnostics.HasError() {
		return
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

	// A folder, or a file whose contents Terraform does not track
	// (`data` null: devices write it, or an import), is refreshed from
	// its info, which reads no contents: GetNode answers 409 while the
	// file's encryption key awaits initialization (a Memory key after
	// every Core restart), which would fail every plan over contents
	// Terraform never compares, and records a read of them in the
	// audit log. GetNodeInfo takes `file:list` where GetNode takes
	// `file:read`. Tracked contents are read, and their 409 is
	// reported as unreadable data (see readEntity).
	read := "GetNode"
	if state.Data.IsNull() {
		read = "GetNodeInfo"
	}
	node, ok := readEntity[client.Node](ctx, r.client, read, map[string]any{"id": state.Id.ValueString()}, "node", res)
	if !ok {
		return
	}
	state.fromApi(node)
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

	// Each write only goes out with the fields that changed: a
	// data-only change is one UpdateNodeData (one audit row, one
	// change event for the devices), and a sent `parent` takes the
	// filesystem's tree lock, so it only travels on a move.
	var node client.Node
	written := false
	body := map[string]any{"id": id}
	if !plan.Parent.Equal(state.Parent) {
		body["parent"] = plan.Parent.ValueInt64()
	}
	if !plan.Name.Equal(state.Name) {
		body["name"] = plan.Name.ValueString()
	}
	if !plan.Perm.Equal(state.Perm) {
		body["perm"] = permBody(plan.Perm, &res.Diagnostics)
	}
	if !plan.Checkpointing.Equal(state.Checkpointing) {
		body["checkpointing"] = optString(plan.Checkpointing)
	}
	if !plan.Interpolation.Equal(state.Interpolation) {
		body["interpolation"] = optString(plan.Interpolation)
	}
	putCheckpointRetention(body, plan.CheckpointRetention, state.CheckpointRetention)
	if res.Diagnostics.HasError() {
		return
	}
	if len(body) > 1 {
		if err := r.client.Write(ctx, "UpdateNode", body, &node); err != nil {
			res.Diagnostics.AddError("Failed to update node", err.Error())
			return
		}
		written = true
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
		written = true
	}
	if !written {
		// Nothing to write (`data` dropped from the config, which leaves
		// the stored contents unmanaged): the state stands, without them.
		state.Data = plan.Data
		res.Diagnostics.Append(res.State.Set(ctx, &state)...)
		return
	}

	data := plan.Data
	plan.fromApi(&node)
	if !dataChanged {
		// Nothing was written: keep the planned contents rather than
		// the UpdateNode response's, which may have drifted since the
		// refresh or be unreadable (uninitialized key) — either would
		// fail the apply as inconsistent; the next refresh reports it.
		plan.Data = data
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *nodeResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteNode", "node", &res.Diagnostics)
}
