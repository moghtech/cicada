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
	_ resource.Resource                = &policyResource{}
	_ resource.ResourceWithConfigure   = &policyResource{}
	_ resource.ResourceWithImportState = &policyResource{}
)

func newPolicyResource() resource.Resource { return &policyResource{} }

type policyResource struct {
	client *client.Client
}

type policyModel struct {
	Id              types.String `tfsdk:"id"`
	Name            types.String `tfsdk:"name"`
	Enabled         types.Bool   `tfsdk:"enabled"`
	Groups          types.Set    `tfsdk:"groups"`
	Filesystems     types.Set    `tfsdk:"filesystems"`
	Environments    types.Set    `tfsdk:"environments"`
	FilesystemWrite types.Bool   `tfsdk:"filesystem_write"`
	SecretWrite     types.Bool   `tfsdk:"secret_write"`
	CreatedAt       types.String `tfsdk:"created_at"`
	UpdatedAt       types.String `tfsdk:"updated_at"`
}

func (m *policyModel) fromApi(ctx context.Context, p *client.Policy, diags *diag.Diagnostics) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Enabled = types.BoolValue(p.Enabled)
	m.Groups = stringSetValue(ctx, p.Groups, diags)
	m.Filesystems = stringSetValue(ctx, p.Filesystems, diags)
	m.Environments = stringSetValue(ctx, p.Environments, diags)
	m.FilesystemWrite = types.BoolValue(p.FilesystemWrite)
	m.SecretWrite = types.BoolValue(p.SecretWrite)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
}

func (r *policyResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_policy"
}

func (r *policyResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada access policy. Policies grant groups (of users and devices) access to " +
			"filesystems and to secret environments.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The policy id (`policy_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the policy. Must be unique.",
				Required:            true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the policy is active. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"groups": schema.SetAttribute{
				MarkdownDescription: "The groups this policy applies to.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             setdefault.StaticValue(emptyStringSet()),
			},
			"filesystems": schema.SetAttribute{
				MarkdownDescription: "Filesystem ids (`fs_...`) the groups can access.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             setdefault.StaticValue(emptyStringSet()),
			},
			"environments": schema.SetAttribute{
				MarkdownDescription: "Secret environment ids (`env_...`) the groups can interpolate into files.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             setdefault.StaticValue(emptyStringSet()),
			},
			"filesystem_write": schema.BoolAttribute{
				MarkdownDescription: "Grant write access to the filesystems. Otherwise access is read only. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"secret_write": schema.BoolAttribute{
				MarkdownDescription: "Grant write access (create / update / delete) to secrets in the environments. " +
					"Otherwise secrets can only be interpolated. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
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

func (r *policyResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
}

func (r *policyResource) body(ctx context.Context, m *policyModel, diags *diag.Diagnostics) map[string]any {
	return map[string]any{
		"name":             m.Name.ValueString(),
		"enabled":          m.Enabled.ValueBool(),
		"groups":           stringSetToSlice(ctx, m.Groups, diags),
		"filesystems":      stringSetToSlice(ctx, m.Filesystems, diags),
		"environments":     stringSetToSlice(ctx, m.Environments, diags),
		"filesystem_write": m.FilesystemWrite.ValueBool(),
		"secret_write":     m.SecretWrite.ValueBool(),
	}
}

func (r *policyResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan policyModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	diags := &res.Diagnostics
	body := r.body(ctx, &plan, diags)
	if res.Diagnostics.HasError() {
		return
	}
	var policy client.Policy
	if err := r.client.Write(ctx, "CreatePolicy", body, &policy); err != nil {
		res.Diagnostics.AddError("Failed to create policy", err.Error())
		return
	}
	plan.fromApi(ctx, &policy, diags)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *policyResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state policyModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	var policy client.Policy
	if err := r.client.Read(ctx, "GetPolicy", map[string]any{"id": state.Id.ValueString()}, &policy); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read policy", err.Error())
		return
	}
	state.fromApi(ctx, &policy, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *policyResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state policyModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	diags := &res.Diagnostics
	body := r.body(ctx, &plan, diags)
	if res.Diagnostics.HasError() {
		return
	}
	body["id"] = state.Id.ValueString()
	var policy client.Policy
	if err := r.client.Write(ctx, "UpdatePolicy", body, &policy); err != nil {
		res.Diagnostics.AddError("Failed to update policy", err.Error())
		return
	}
	plan.fromApi(ctx, &policy, diags)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *policyResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state policyModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.client.Write(ctx, "DeletePolicy", map[string]any{"id": state.Id.ValueString()}, nil); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to delete policy", err.Error())
	}
}

func (r *policyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}
