package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &userResource{}
	_ resource.ResourceWithConfigure   = &userResource{}
	_ resource.ResourceWithImportState = &userResource{}
)

func newUserResource() resource.Resource { return &userResource{} }

type userResource struct {
	client *client.Client
}

type userModel struct {
	Id         types.String `tfsdk:"id"`
	Username   types.String `tfsdk:"username"`
	Password   types.String `tfsdk:"password"`
	Avatar     types.String `tfsdk:"avatar"`
	Enabled    types.Bool   `tfsdk:"enabled"`
	Groups     types.Set    `tfsdk:"groups"`
	Admin      types.Bool   `tfsdk:"admin"`
	SuperAdmin types.Bool   `tfsdk:"super_admin"`
	CreatedAt  types.String `tfsdk:"created_at"`
	UpdatedAt  types.String `tfsdk:"updated_at"`
}

// fromApi maps the entity. `password` is write only and kept from state.
func (m *userModel) fromApi(ctx context.Context, u *client.User, diags *diag.Diagnostics) {
	m.Id = types.StringValue(u.Id)
	m.Username = types.StringValue(u.Username)
	m.Avatar = types.StringValue(u.Avatar)
	m.Enabled = types.BoolValue(u.Enabled)
	m.Groups = stringSetValue(ctx, u.Groups, diags)
	m.Admin = types.BoolValue(u.Admin)
	m.SuperAdmin = types.BoolValue(u.SuperAdmin)
	m.CreatedAt = types.StringValue(u.CreatedAt)
	m.UpdatedAt = types.StringValue(u.UpdatedAt)
}

func (r *userResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_user"
}

func (r *userResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A local Cicada user. Users get access to filesystems and secrets through " +
			"the policies of their groups, or through `admin`.\n\n" +
			"The password can only be set at creation: changing it replaces the user. " +
			"Users change their own password from the profile page.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The user id (`user_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"username": schema.StringAttribute{
				MarkdownDescription: "The username. Must be unique.",
				Required:            true,
			},
			"password": schema.StringAttribute{
				MarkdownDescription: "Initial password. Without one, the user can only log in through an external provider.",
				Optional:            true,
				Sensitive:           true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"avatar": schema.StringAttribute{
				MarkdownDescription: "Avatar image URL. Cannot be changed after creation.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the user can log in / use the API. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"groups": schema.SetAttribute{
				MarkdownDescription: "The groups the user belongs to.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             setdefault.StaticValue(emptyStringSet()),
			},
			"admin": schema.BoolAttribute{
				MarkdownDescription: "Full API access as an administrator.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"super_admin": schema.BoolAttribute{
				MarkdownDescription: "Can elevate or demote the `admin` / `super_admin` of other users.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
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

func (r *userResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
}

func (r *userResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan userModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"username":    plan.Username.ValueString(),
		"password":    optString(plan.Password),
		"avatar":      optString(plan.Avatar),
		"enabled":     plan.Enabled.ValueBool(),
		"groups":      stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
		"admin":       optBool(plan.Admin),
		"super_admin": optBool(plan.SuperAdmin),
	}
	if res.Diagnostics.HasError() {
		return
	}
	var user client.User
	if err := r.client.Write(ctx, "CreateUser", body, &user); err != nil {
		res.Diagnostics.AddError("Failed to create user", err.Error())
		return
	}
	plan.fromApi(ctx, &user, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *userResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state userModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	var user client.User
	if err := r.client.Read(ctx, "GetUser", map[string]any{"id": state.Id.ValueString()}, &user); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read user", err.Error())
		return
	}
	state.fromApi(ctx, &user, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *userResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state userModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"id":          state.Id.ValueString(),
		"username":    plan.Username.ValueString(),
		"enabled":     plan.Enabled.ValueBool(),
		"groups":      stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
		"admin":       optBool(plan.Admin),
		"super_admin": optBool(plan.SuperAdmin),
	}
	if res.Diagnostics.HasError() {
		return
	}
	var user client.User
	if err := r.client.Write(ctx, "UpdateUser", body, &user); err != nil {
		res.Diagnostics.AddError("Failed to update user", err.Error())
		return
	}
	plan.fromApi(ctx, &user, &res.Diagnostics)
	plan.Password = state.Password
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *userResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state userModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.client.Write(ctx, "DeleteUser", map[string]any{"id": state.Id.ValueString()}, nil); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to delete user", err.Error())
	}
}

func (r *userResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}
