package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// Roles are the named capability sets policies grant on their scopes.
// Cicada's built-in roles are rows too: a policy grants one by its
// name, and Core keeps it at its built-in definition until it is
// edited (`auto_update`). A custom role is granted by its id. Core
// neither renames nor deletes a built-in role, so cicada_role manages
// the custom roles and cicada_builtin_role overrides a built-in one.

// roleCapabilities checks a role's capabilities against the catalog,
// which Core refuses (400) mid-apply otherwise. No scope is checked:
// a role holds none, the policies granting it do.
func roleCapabilities() []validator.Set {
	return []validator.Set{setvalidator.ValueStringsAre(knownCapability{})}
}

// roleId checks the `cicada_role` data source's `id`. GetRole resolves
// a built-in role's name there too, but answers the role's id, which
// would differ from the configured lookup: a built-in role is looked
// up by `name`.
var roleId = stringvalidator.RegexMatches(
	regexp.MustCompile(`^role_\S+$`),
	"must be a role id (`role_...`): look a built-in role up by `name`",
)

// roleChangeHint is what to add to Core's 403 on a role update or
// reset, which reaches every policy granting the role: the caller must
// hold what it adds to each of them. Empty for any other error.
func roleChangeHint(err error) string {
	var apiErr *client.Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden {
		return ""
	}
	return "\n\nA change of a role reaches every policy granting it (the role's `policies`): besides `role:update`, " +
		"Core refuses (403) a change adding a capability the caller does not hold over the scopes of each such " +
		"policy, a reset to Cicada's definition included, as it refuses a policy granting more than its writer holds."
}

// ---------------------------------------------------------------------------
// cicada_role

var (
	_ resource.Resource                = &roleResource{}
	_ resource.ResourceWithConfigure   = &roleResource{}
	_ resource.ResourceWithImportState = &roleResource{}
)

func newRoleResource() resource.Resource { return &roleResource{} }

type roleResource struct{ baseResource }

type roleModel struct {
	Id           types.String `tfsdk:"id"`
	Name         types.String `tfsdk:"name"`
	Description  types.String `tfsdk:"description"`
	Capabilities types.Set    `tfsdk:"capabilities"`
	Policies     types.Set    `tfsdk:"policies"`
	CreatedAt    types.String `tfsdk:"created_at"`
	UpdatedAt    types.String `tfsdk:"updated_at"`
}

func (m *roleModel) fromApi(ctx context.Context, r *client.Role, diags *diag.Diagnostics) {
	m.Id = types.StringValue(r.Id)
	m.Name = types.StringValue(r.Name)
	m.Description = types.StringValue(r.Description)
	m.Capabilities = stringSetValue(ctx, r.Capabilities, diags)
	m.Policies = stringSetValue(ctx, r.Policies, diags)
	m.CreatedAt = types.StringValue(r.CreatedAt)
	m.UpdatedAt = types.StringValue(r.UpdatedAt)
}

func (r *roleResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_role"
}

func (r *roleResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A custom role: a set of capabilities. A `cicada_policy` gives the role by its `id`. " +
			"Destroy deletes the role. Cicada does not delete a role that a policy gives. Refer to [Custom " +
			"roles](https://docs.mogh.tech/cicada/docs/access-control#custom-roles) and [Roles with " +
			"Terraform](https://docs.mogh.tech/cicada/docs/integrations/terraform#roles).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The id of the role (`role_...`). A `cicada_policy` gives the role by this id.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the role. Two roles cannot have the same name. The name of a " +
					"built-in role is not possible.",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), noControlCharacters{}},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "The description of the role. The default is `\"\"`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"capabilities": schema.SetAttribute{
				MarkdownDescription: "The capabilities of the role, for example `secret:purge`. Each capability " +
					"applies to the scope of its kind on the policy. The default is `[]`. Refer to " +
					"[Capabilities](https://docs.mogh.tech/cicada/docs/access-control/roles-and-capabilities#capabilities).",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  roleCapabilities(),
			},
			"policies": schema.SetAttribute{
				MarkdownDescription: "The ids of the policies that give the role (`policy_...`).",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

func (r *roleResource) body(ctx context.Context, m *roleModel, diags *diag.Diagnostics) map[string]any {
	return map[string]any{
		"name":         m.Name.ValueString(),
		"description":  m.Description.ValueString(),
		"capabilities": stringSetToSlice(ctx, m.Capabilities, diags),
	}
}

func (r *roleResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan roleModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	diags := &res.Diagnostics
	body := r.body(ctx, &plan, diags)
	if res.Diagnostics.HasError() {
		return
	}
	var role client.Role
	if err := r.client.Write(ctx, "CreateRole", body, &role); err != nil {
		res.Diagnostics.AddError("Failed to create role", err.Error())
		return
	}
	plan.fromApi(ctx, &role, diags)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// Read refreshes the role. A built-in one (an import naming it by id
// or name) is refused: Core neither renames nor deletes it, which
// cicada_builtin_role overrides instead.
func (r *roleResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state roleModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	role, ok := readEntity[client.Role](ctx, r.client, "GetRole", map[string]any{"id": state.Id.ValueString()}, "role", res)
	if !ok {
		return
	}
	if role.Builtin {
		res.Diagnostics.AddError("Built-in role", fmt.Sprintf(
			"%q (%s) is built into Cicada: policies grant it by its name, and Core neither renames nor deletes it. "+
				"Override it with `cicada_builtin_role` (which imports it by name: `%s`): `cicada_role` manages "+
				"custom roles, imported by id.", role.Name, role.Id, role.Name))
		return
	}
	state.fromApi(ctx, role, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

// Update sends every attribute: what is unchanged adds nothing to the
// policies granting the role, which is what Core checks.
func (r *roleResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state roleModel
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
	var role client.Role
	if err := r.client.Write(ctx, "UpdateRole", body, &role); err != nil {
		res.Diagnostics.AddError("Failed to update role", err.Error()+roleChangeHint(err))
		return
	}
	plan.fromApi(ctx, &role, diags)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// Delete deletes the role permanently. Core refuses (409, naming them)
// while a policy grants it: Terraform updates or destroys the policies
// referencing this resource first, so those are policies it does not
// manage, or ones spelling the id out. The error keeps the resource in
// state. An already gone (404) role is no error.
func (r *roleResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var id types.String
	res.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("id"), &id)...)
	if res.Diagnostics.HasError() {
		return
	}
	err := r.client.Write(ctx, "DeleteRole", map[string]any{"id": id.ValueString()}, nil)
	if err == nil || client.IsNotFound(err) {
		return
	}
	detail := err.Error()
	var apiErr *client.Error
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict {
		detail += "\n\nCicada deletes a role no policy grants: remove the role from the `roles` of the policies " +
			"named above, or delete them, then destroy it again. Terraform does so by itself for the " +
			"`cicada_policy` resources referencing `cicada_role.<name>.id`, so these are policies it does not " +
			"manage, or ones spelling the id out."
	}
	res.Diagnostics.AddError("Failed to delete role", detail)
}

// ---------------------------------------------------------------------------
// cicada_builtin_role

var (
	_ resource.Resource                = &builtinRoleResource{}
	_ resource.ResourceWithConfigure   = &builtinRoleResource{}
	_ resource.ResourceWithImportState = &builtinRoleResource{}
)

func newBuiltinRoleResource() resource.Resource { return &builtinRoleResource{} }

type builtinRoleResource struct{ baseResource }

type builtinRoleModel struct {
	Id           types.String `tfsdk:"id"`
	Name         types.String `tfsdk:"name"`
	Description  types.String `tfsdk:"description"`
	Capabilities types.Set    `tfsdk:"capabilities"`
	AutoUpdate   types.Bool   `tfsdk:"auto_update"`
	CreatedAt    types.String `tfsdk:"created_at"`
	UpdatedAt    types.String `tfsdk:"updated_at"`
}

func (m *builtinRoleModel) fromApi(ctx context.Context, r *client.Role, diags *diag.Diagnostics) {
	m.Id = types.StringValue(r.Id)
	m.Name = types.StringValue(r.Name)
	m.Description = types.StringValue(r.Description)
	m.Capabilities = stringSetValue(ctx, r.Capabilities, diags)
	m.AutoUpdate = types.BoolValue(r.AutoUpdate)
	m.CreatedAt = types.StringValue(r.CreatedAt)
	m.UpdatedAt = types.StringValue(r.UpdatedAt)
}

func (r *builtinRoleResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_builtin_role"
}

func (r *builtinRoleResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Changes the description and the capabilities of a built-in role. A new Cicada " +
			"version does not change the role while this resource controls it. Destroy sets the role to its " +
			"built-in values again. Import by name or id. Refer to [Built-in " +
			"roles](https://docs.mogh.tech/cicada/docs/access-control#built-in-roles).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The id of the role (`role_...`). A policy gives a built-in role by its " +
					"`name`, not by this id.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the built-in role, for example `reader`. A change replaces the " +
					"resource.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{noSurroundingSpace},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "The description of the role." + keptWhenRemoved,
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"capabilities": schema.SetAttribute{
				MarkdownDescription: "The capabilities of the role. They replace the built-in capabilities." +
					keptWhenRemoved + " Refer to " +
					"[Capabilities](https://docs.mogh.tech/cicada/docs/access-control/roles-and-capabilities#capabilities).",
				ElementType:   types.StringType,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Set{setplanmodifier.UseStateForUnknown()},
				Validators:    roleCapabilities(),
			},
			"auto_update": schema.BoolAttribute{
				MarkdownDescription: "If `true`, Cicada keeps the role at its built-in values. It is `false` while " +
					"this resource controls the role.",
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

// builtin is the built-in role named name, which a create adopts: nil,
// with an error, when Core knows no built-in role of the name. GetRole
// resolves a built-in role's name, or any role's id, which is refused
// too: state would not hold the configured name.
func (r *builtinRoleResource) builtin(ctx context.Context, name string, diags *diag.Diagnostics) *client.Role {
	var role client.Role
	if err := r.client.Read(ctx, "GetRole", map[string]any{"id": name}, &role); err != nil {
		detail := err.Error()
		if client.IsNotFound(err) {
			detail = fmt.Sprintf("Cicada has no built-in role named %q.%s", name, r.builtinNames(ctx))
		}
		diags.AddAttributeError(path.Root("name"), "Unknown built-in role", detail)
		return nil
	}
	switch {
	case !role.Builtin:
		diags.AddAttributeError(path.Root("name"), "Not a built-in role", fmt.Sprintf(
			"%q is the id of the custom role %q, which `cicada_role` manages: `name` takes a built-in role's name.",
			name, role.Name))
		return nil
	case role.Name != name:
		diags.AddAttributeError(path.Root("name"), "Built-in role named by its id", fmt.Sprintf(
			"%q is the id of the built-in role %q: set `name = %q`.", name, role.Name, role.Name))
		return nil
	}
	return &role
}

// builtinNames lists the names of Core's built-in roles for an error
// (" The built-in roles are `base`, ..."), empty when they cannot be
// listed.
func (r *builtinRoleResource) builtinNames(ctx context.Context) string {
	var roles []client.Role
	if err := r.client.Read(ctx, "ListRoles", nil, &roles); err != nil {
		return ""
	}
	var names []string
	for _, role := range roles {
		if role.Builtin {
			names = append(names, "`"+role.Name+"`")
		}
	}
	if len(names) == 0 {
		return ""
	}
	return " The built-in roles are " + strings.Join(names, ", ") + "."
}

// body is the UpdateRole of an override: the role, with each of
// `description` and `capabilities` the plan knows. Left out (a create
// whose configuration leaves it out), Core keeps the stored value. Any
// UpdateRole of a built-in role turns its `auto_update` off, whatever
// it carries.
func (r *builtinRoleResource) body(ctx context.Context, m *builtinRoleModel, id string, diags *diag.Diagnostics) map[string]any {
	body := map[string]any{"id": id}
	if description := optString(m.Description); description != nil {
		body["description"] = *description
	}
	if !m.Capabilities.IsNull() && !m.Capabilities.IsUnknown() {
		body["capabilities"] = stringSetToSlice(ctx, m.Capabilities, diags)
	}
	return body
}

// Create adopts the built-in role (every one exists) and applies the
// configured attributes, which stops Core keeping it at its definition.
func (r *builtinRoleResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan builtinRoleModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	diags := &res.Diagnostics
	role := r.builtin(ctx, plan.Name.ValueString(), diags)
	if role == nil {
		return
	}
	body := r.body(ctx, &plan, role.Id, diags)
	if res.Diagnostics.HasError() {
		return
	}
	var updated client.Role
	if err := r.client.Write(ctx, "UpdateRole", body, &updated); err != nil {
		res.Diagnostics.AddError("Failed to override built-in role", err.Error()+roleChangeHint(err))
		return
	}
	plan.fromApi(ctx, &updated, diags)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// Read refreshes the role. After an import, `id` holds what the import
// named, an id or a built-in role's name, which GetRole resolves alike
// (and the state then holds the id). A custom role is refused:
// cicada_role manages those.
func (r *builtinRoleResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state builtinRoleModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	role, ok := readEntity[client.Role](ctx, r.client, "GetRole", map[string]any{"id": state.Id.ValueString()}, "built-in role", res)
	if !ok {
		return
	}
	if !role.Builtin {
		res.Diagnostics.AddError("Not a built-in role", fmt.Sprintf(
			"%q (%s) is a custom role, which `cicada_role` manages (imported by id): `cicada_builtin_role` "+
				"overrides a built-in role, imported by name or id.", role.Name, role.Id))
		return
	}
	state.fromApi(ctx, role, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

// Update sends the planned `description` and `capabilities` (the
// state's when left out of the configuration): what is unchanged adds
// nothing to the policies granting the role, which is what Core checks.
func (r *builtinRoleResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state builtinRoleModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	diags := &res.Diagnostics
	body := r.body(ctx, &plan, state.Id.ValueString(), diags)
	if res.Diagnostics.HasError() {
		return
	}
	var role client.Role
	if err := r.client.Write(ctx, "UpdateRole", body, &role); err != nil {
		res.Diagnostics.AddError("Failed to update built-in role", err.Error()+roleChangeHint(err))
		return
	}
	plan.fromApi(ctx, &role, diags)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// Delete resets the role to Cicada's definition, `auto_update` on
// again: a built-in role always exists. An already gone (404) role is
// no error.
func (r *builtinRoleResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var id types.String
	res.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("id"), &id)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.client.Write(ctx, "ResetRole", map[string]any{"id": id.ValueString()}, nil); err != nil && !client.IsNotFound(err) {
		res.Diagnostics.AddError("Failed to reset built-in role", err.Error()+roleChangeHint(err))
	}
}
