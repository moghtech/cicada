package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &deviceResource{}
	_ resource.ResourceWithConfigure   = &deviceResource{}
	_ resource.ResourceWithImportState = &deviceResource{}
)

func newDeviceResource() resource.Resource { return &deviceResource{} }

type deviceResource struct {
	client *client.Client
}

type deviceModel struct {
	Id        types.String `tfsdk:"id"`
	Name      types.String `tfsdk:"name"`
	PublicKey types.String `tfsdk:"public_key"`
	Enabled   types.Bool   `tfsdk:"enabled"`
	Groups    types.Set    `tfsdk:"groups"`
	CreatedAt types.String `tfsdk:"created_at"`
	UpdatedAt types.String `tfsdk:"updated_at"`
}

func (m *deviceModel) fromApi(ctx context.Context, d *client.Device, diags *diag.Diagnostics) {
	m.Id = types.StringValue(d.Id)
	m.Name = types.StringValue(d.Name)
	m.PublicKey = types.StringValue(d.PublicKey)
	m.Enabled = types.BoolValue(d.Enabled)
	m.Groups = stringSetValue(ctx, d.Groups, diags)
	m.CreatedAt = types.StringValue(d.CreatedAt)
	m.UpdatedAt = types.StringValue(d.UpdatedAt)
}

func (r *deviceResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_device"
}

func (r *deviceResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada device (a Periphery instance). Devices authenticate with their key pair " +
			"and receive access to filesystems through the policies of their groups. " +
			"Devices are usually onboarded automatically with a `cicada_onboarding_key`; use this resource " +
			"to register a device with a known public key directly.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The device id (`dev_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the device.",
				Required:            true,
			},
			"public_key": schema.StringAttribute{
				MarkdownDescription: "The device's public key (SPKI PEM), used to authenticate its requests.",
				Required:            true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the device has access. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"groups": schema.SetAttribute{
				MarkdownDescription: "The groups the device belongs to.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             setdefault.StaticValue(emptyStringSet()),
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

func (r *deviceResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
}

func (r *deviceResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan deviceModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"name":       plan.Name.ValueString(),
		"public_key": plan.PublicKey.ValueString(),
		"enabled":    plan.Enabled.ValueBool(),
		"groups":     stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
	}
	if res.Diagnostics.HasError() {
		return
	}
	var device client.Device
	if err := r.client.Write(ctx, "CreateDevice", body, &device); err != nil {
		res.Diagnostics.AddError("Failed to create device", err.Error())
		return
	}
	plan.fromApi(ctx, &device, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *deviceResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state deviceModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	var device client.Device
	if err := r.client.Read(ctx, "GetDevice", map[string]any{"id": state.Id.ValueString()}, &device); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read device", err.Error())
		return
	}
	state.fromApi(ctx, &device, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *deviceResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state deviceModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"id":         state.Id.ValueString(),
		"name":       plan.Name.ValueString(),
		"public_key": plan.PublicKey.ValueString(),
		"enabled":    plan.Enabled.ValueBool(),
		"groups":     stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
	}
	if res.Diagnostics.HasError() {
		return
	}
	var device client.Device
	if err := r.client.Write(ctx, "UpdateDevice", body, &device); err != nil {
		res.Diagnostics.AddError("Failed to update device", err.Error())
		return
	}
	plan.fromApi(ctx, &device, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *deviceResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state deviceModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.client.Write(ctx, "DeleteDevice", map[string]any{"id": state.Id.ValueString()}, nil); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to delete device", err.Error())
	}
}

func (r *deviceResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}
