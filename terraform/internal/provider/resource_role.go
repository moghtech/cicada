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
		MarkdownDescription: "A custom role: a named set of capabilities (`area:verb`), which a `cicada_policy` grants by " +
			"the role's `id` next to the built-in roles it grants by name (`roles = [\"writer\", " +
			"cicada_role.release_manager.id]`). The capabilities apply to the scopes of each policy granting the " +
			"role, like the policy's own `capabilities`: one whose scope a policy lacks reaches nothing there. " +
			"Creating a role grants nothing. Editing it reaches every policy granting it, so Core refuses (403) an " +
			"update adding a capability the caller does not hold over the scopes of each such policy, and any " +
			"update (a narrowing one included) unless the caller's `policy:update` reaches each such policy (its " +
			"`groups` all within the caller's `managed_groups`). Destroying " +
			"deletes the role permanently, which Core refuses (409) while a policy grants it: Terraform updates or " +
			"destroys the `cicada_policy` resources referencing it first. Cicada's built-in roles are overridden " +
			"with `cicada_builtin_role` instead.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The role id (`role_...`): what a `cicada_policy` grants the role by, in its `roles`.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the role. Unique among roles, and none of the built-in roles' " +
					"(`reader`, `writer`, `manager`, ...: Core refuses those with 400). At most 255 bytes, without " +
					"control characters (line breaks, tabs, escapes). A rename keeps the policies granting the role, " +
					"which grant it by id.",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), noControlCharacters{}},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "What the role is for. Defaults to `\"\"`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"capabilities": schema.SetAttribute{
				MarkdownDescription: "The capabilities the role holds, named `area:verb` (eg. `secret:purge`) and " +
					"checked at plan time against Cicada's capability catalog. Each applies to the scope of its kind " +
					"on every policy granting the role (`secret:*` its `environments`, `file:*` its `filesystems`, " +
					"see `cicada_policy`), and reaches nothing on a policy without one. A role holds capabilities " +
					"alone, never other roles. Defaults to `[]`.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  roleCapabilities(),
			},
			"policies": schema.SetAttribute{
				MarkdownDescription: "The ids of the policies granting the role (`policy_...`), Terraform's or not. " +
					"Read-only: a policy granting the role changes it, so the state follows on the next refresh.",
				ElementType: types.StringType,
				Computed:    true,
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
		MarkdownDescription: "Overrides one of Cicada's built-in roles (`base`, `reader`, `editor`, `writer`, " +
			"`environment-manager`, `filesystem-manager`, `checkpoint-manager`, `data-manager`, `key-manager`, " +
			"`provider-manager`, `device-manager`, `user-manager`, `auditor`, `manager`): its `description` " +
			"and `capabilities`, which reach every policy " +
			"granting the role by name. Every built-in role exists already, so creating the resource adopts the role " +
			"and applies the configured attributes, and an attribute left out keeps the role's current value.\n\n" +
			"While the resource manages the role, Core no longer keeps it at its built-in definition (`auto_update` " +
			"is `false`), so a Cicada upgrade changing the definition leaves the role as configured. Destroying the " +
			"resource resets the role to Cicada's definition and turns `auto_update` back on: to stop managing it and " +
			"keep the override, drop it from the state instead (a `removed` block with `destroy = false`). Core " +
			"refuses (403) an override or a reset adding a capability the caller does not hold over the scopes of " +
			"each policy granting the role, and any override or reset unless the caller's `policy:update` " +
			"reaches each policy granting the role. Import by name or id.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The role id (`role_...`). Policies grant a built-in role by its `name`: Core " +
					"refuses (400) one granted by this id.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The built-in role to override, by name (eg. `reader`). Checked when applied, " +
					"against the built-in roles Core knows. Changing it replaces the resource: the previous role is " +
					"reset, the new one overridden.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{noSurroundingSpace},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "What the role is for. Left out, the role keeps its current description (Cicada's, " +
					"unless edited before)." + keptWhenRemoved,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"capabilities": schema.SetAttribute{
				MarkdownDescription: "Every capability the role holds, replacing the ones of its definition (where the " +
					"roles it builds on are flattened in), named `area:verb` and checked at plan time against Cicada's " +
					"capability catalog. Each applies to the scope of its kind on every policy granting the role. Left " +
					"out, the role keeps the capabilities it holds." + keptWhenRemoved,
				ElementType:   types.StringType,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Set{setplanmodifier.UseStateForUnknown()},
				Validators:    roleCapabilities(),
			},
			"auto_update": schema.BoolAttribute{
				MarkdownDescription: "Whether Core keeps the role at its built-in definition, resetting it at startup: " +
					"`false` while the resource manages the role. A reset outside Terraform (the role's page in the " +
					"UI) turns it on, as the import of a role not overridden yet finds it, and the next plan turns it " +
					"off again: the configured attributes applied anew, the rest kept as they are then.",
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
