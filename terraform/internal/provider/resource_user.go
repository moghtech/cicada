package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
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

type userResource struct{ baseResource }

type userModel struct {
	Id            types.String `tfsdk:"id"`
	Username      types.String `tfsdk:"username"`
	Password      types.String `tfsdk:"password"`
	Avatar        types.String `tfsdk:"avatar"`
	Enabled       types.Bool   `tfsdk:"enabled"`
	Groups        types.Set    `tfsdk:"groups"`
	Admin         types.Bool   `tfsdk:"admin"`
	SuperAdmin    types.Bool   `tfsdk:"super_admin"`
	CidrWhitelist types.Set    `tfsdk:"cidr_whitelist"`
	CreatedAt     types.String `tfsdk:"created_at"`
	UpdatedAt     types.String `tfsdk:"updated_at"`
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
	m.CidrWhitelist = stringSetValue(ctx, u.CidrWhitelist, diags)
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
			"cidr_whitelist": schema.SetAttribute{
				MarkdownDescription: "Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips from which " +
					"the user's logins and API calls are accepted. Empty allows all ips.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  cidrWhitelistValidators(),
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

func (r *userResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan userModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"username":       plan.Username.ValueString(),
		"password":       optString(plan.Password),
		"avatar":         optString(plan.Avatar),
		"enabled":        plan.Enabled.ValueBool(),
		"groups":         stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
		"admin":          optBool(plan.Admin),
		"super_admin":    optBool(plan.SuperAdmin),
		"cidr_whitelist": stringSetToSlice(ctx, plan.CidrWhitelist, &res.Diagnostics),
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
	user, ok := readEntity[client.User](ctx, r.client, "GetUser", map[string]any{"id": state.Id.ValueString()}, "user", res)
	if !ok {
		return
	}
	state.fromApi(ctx, user, &res.Diagnostics)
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
		"id":             state.Id.ValueString(),
		"username":       plan.Username.ValueString(),
		"enabled":        plan.Enabled.ValueBool(),
		"groups":         stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
		"cidr_whitelist": stringSetToSlice(ctx, plan.CidrWhitelist, &res.Diagnostics),
	}
	// `admin` / `super_admin` are super-admin-only: Core 403s any
	// caller that is not a super admin when either is present, even
	// when the value does not change anything. Both plan from state
	// (UseStateForUnknown), so they are known on every update —
	// send them only when the elevation actually changes, and an
	// admin api key can keep managing the rest of the user.
	if sendElevation(plan.Admin, state.Admin) {
		body["admin"] = plan.Admin.ValueBool()
	}
	if sendElevation(plan.SuperAdmin, state.SuperAdmin) {
		body["super_admin"] = plan.SuperAdmin.ValueBool()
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

// sendElevation reports whether an `admin` / `super_admin` value
// belongs in an UpdateUser body: only a known plan value that differs
// from state (an unknown / null one carries no intent).
func sendElevation(planned, prior types.Bool) bool {
	if planned.IsNull() || planned.IsUnknown() {
		return false
	}
	return !planned.Equal(prior)
}

func (r *userResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteUser", "user", &res.Diagnostics)
}
