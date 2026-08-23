package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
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
	_ resource.Resource                = &filesystemResource{}
	_ resource.ResourceWithConfigure   = &filesystemResource{}
	_ resource.ResourceWithImportState = &filesystemResource{}
)

func newFilesystemResource() resource.Resource { return &filesystemResource{} }

type filesystemResource struct {
	client *client.Client
}

type filesystemModel struct {
	Id            types.String `tfsdk:"id"`
	Name          types.String `tfsdk:"name"`
	Checkpointing types.String `tfsdk:"checkpointing"`
	Interpolation types.String `tfsdk:"interpolation"`
	EncryptionKey types.String `tfsdk:"encryption_key"`
	CreatedAt     types.String `tfsdk:"created_at"`
	UpdatedAt     types.String `tfsdk:"updated_at"`
}

func (m *filesystemModel) fromApi(fs *client.Filesystem) {
	m.Id = types.StringValue(fs.Id)
	m.Name = types.StringValue(fs.Name)
	m.Checkpointing = types.StringValue(fs.Checkpointing)
	m.Interpolation = types.StringValue(fs.Interpolation)
	m.EncryptionKey = stringPtrValue(fs.EncryptionKey)
	m.CreatedAt = types.StringValue(fs.CreatedAt)
	m.UpdatedAt = types.StringValue(fs.UpdatedAt)
}

func (r *filesystemResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_filesystem"
}

func (r *filesystemResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada filesystem. Files and folders (`cicada_node`) live inside a filesystem, " +
			"and policies grant groups access to it.\n\n~> Destroying a filesystem deletes every node on it.",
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
				MarkdownDescription: "Default encryption key id (`enckey_...`) for files on the filesystem. " +
					"Defaults to the global default encryption key.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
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
		"id":             state.Id.ValueString(),
		"name":           plan.Name.ValueString(),
		"checkpointing":  optString(plan.Checkpointing),
		"interpolation":  optString(plan.Interpolation),
		"encryption_key": optString(plan.EncryptionKey),
	}
	var fs client.Filesystem
	if err := r.client.Write(ctx, "UpdateFilesystem", body, &fs); err != nil {
		res.Diagnostics.AddError("Failed to update filesystem", err.Error())
		return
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
