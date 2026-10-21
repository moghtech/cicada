package provider

import (
	"context"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &userResource{}
	_ resource.ResourceWithConfigure   = &userResource{}
	_ resource.ResourceWithImportState = &userResource{}
	_ resource.ResourceWithModifyPlan  = &userResource{}
)

func newUserResource() resource.Resource { return &userResource{} }

type userResource struct{ baseResource }

type userModel struct {
	Id       types.String `tfsdk:"id"`
	Username types.String `tfsdk:"username"`
	Password types.String `tfsdk:"password"`
	// The write-only twin of `password` (see secretInput).
	PasswordWo        types.String `tfsdk:"password_wo"`
	PasswordWoVersion types.Int64  `tfsdk:"password_wo_version"`
	Avatar            types.String `tfsdk:"avatar"`
	Enabled           types.Bool   `tfsdk:"enabled"`
	Groups            types.Set    `tfsdk:"groups"`
	Admin             types.Bool   `tfsdk:"admin"`
	SuperAdmin        types.Bool   `tfsdk:"super_admin"`
	CidrWhitelist     types.Set    `tfsdk:"cidr_whitelist"`
	CreatedAt         types.String `tfsdk:"created_at"`
	UpdatedAt         types.String `tfsdk:"updated_at"`
}

// passwordInput is the initial password, in either form.
func (m *userModel) passwordInput() secretInput {
	return secretInput{"password", m.Password, m.PasswordWo, m.PasswordWoVersion}
}

func (m *userModel) writeOnly() map[string]*types.String {
	return map[string]*types.String{"password_wo": &m.PasswordWo}
}

// passwordVersionReplaces reports whether a planned `password_wo_version`
// replaces the user: it moves from one version to another (both set),
// a deliberate new password, which only a new user can take (no
// request sets another user's password). Setting one where state holds
// none (the switch from `password`, an imported user, a user created
// without a password) or removing it keeps the user: replacing deletes
// the account with its keys, tokens, 2FA enrollment and external
// logins, for a value the provider cannot compare.
func passwordVersionReplaces(prior, planned types.Int64) bool {
	return !prior.IsNull() && !planned.IsNull() && !planned.Equal(prior)
}

// The write-only twin of the password (see writeOnlyTwin), whose version
// replaces the user when it moves from one version to another.
var userPasswordWo, userPasswordWoVersion = func() (schema.StringAttribute, schema.Int64Attribute) {
	twin, version := writeOnlyTwin("password", "it is only sent when Cicada creates the user (no request sets "+
		"another user's password), and checked at plan time like `password` whenever the plan creates the user")
	version.MarkdownDescription = "The version of `password_wo`, set with it and kept in the state in its place. " +
		"The password is only set at creation, so changing the version from one value to another replaces the " +
		"user (a delete: its keys, tokens, 2FA enrollment and external logins go with it) to set the new " +
		"password, while setting it on an existing user (eg. moving `password` to `password_wo`, or after an " +
		"import; the plan warns) or removing it keeps the user and its stored password. A new value under the " +
		"same version is not applied."
	version.PlanModifiers = []planmodifier.Int64{int64planmodifier.RequiresReplaceIf(
		func(_ context.Context, req planmodifier.Int64Request, res *int64planmodifier.RequiresReplaceIfFuncResponse) {
			res.RequiresReplace = passwordVersionReplaces(req.StateValue, req.ConfigValue)
		},
		passwordVersionReplacesDescription, passwordVersionReplacesDescription,
	)}
	return twin, version
}()

// passwordVersionReplacesDescription describes the plan modifier of
// `password_wo_version` (TestUserReplaceAttributes finds it by it).
const passwordVersionReplacesDescription = "Replaces the user when the configured version moves from one " +
	"version to another."

// fromApi maps the entity. `password` (or its twin) is never returned:
// the model keeps the configured value (state's on a refresh).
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
			"their groups (the access of the groups' policies, and read access to the environment and the " +
			"filesystem named like each group), or through `admin`.\n\n" +
			"The password can only be set at creation: a configured different password replaces the " +
			"user, while removing `password` from the configuration keeps the stored one. `password_wo` " +
			"keeps the password out of the Terraform state, its version replacing the user when it moves " +
			"from one version to another. Users change their own password from the profile page.\n\n" +
			"The user of a workload identity rule (see `cicada_trusted_issuer`) cannot be imported: " +
			"the rule's first token exchange creates it, removing the rule deletes it, and its groups, " +
			"admin flag and enabled state follow the rule and its issuer.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The user id (`user_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"username": schema.StringAttribute{
				MarkdownDescription: "The username: 1 to 100 ASCII letters, digits, `.`, `_`, `@` or `-`. Must be unique.",
				Required:            true,
				Validators:          []validator.String{usernameRule},
			},
			"password": schema.StringAttribute{
				MarkdownDescription: "Initial password: 8 characters up to 72 bytes (bcrypt ignores anything " +
					"past 72 bytes, so Cicada refuses longer passwords; characters outside of ASCII take 2 to 4 " +
					"bytes each). Checked at plan time whenever the plan creates the user. Without one, the " +
					"user cannot log in: no request sets another user's password, and a login through an " +
					"external provider never adopts an existing user (it signs up a user of its own). Only " +
					"sent at creation: a configured different value replaces the user, while removing it from " +
					"the configuration keeps the stored password and the user, only dropping it from state. " +
					"Never read back from the API, but kept in the state (sensitive, in plain text in the state " +
					"file): `password_wo` keeps it out. At most one of `password` / `password_wo`.",
				Optional:  true,
				Sensitive: true,
				// IfConfigured: a removed password plans null, which
				// RequiresReplace would take for a change, replacing (so
				// deleting) the user over a value the API never reads back.
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplaceIfConfigured()},
				Validators:    []validator.String{stringvalidator.ConflictsWith(path.MatchRoot("password_wo"))},
			},
			"password_wo":         userPasswordWo,
			"password_wo_version": userPasswordWoVersion,
			"avatar": schema.StringAttribute{
				MarkdownDescription: "Avatar image URL. Cannot be changed after creation: a configured different " +
					"value replaces the user, while leaving it out keeps the stored one (eg. the avatar an " +
					"external sign up recorded, on an imported user).",
				Optional: true,
				Computed: true,
				// No default: an omitted avatar plans the stored one, so an
				// import never plans a replacement over it. UseStateForUnknown
				// goes first, so the unknown the framework plans an omitted
				// computed attribute as on any change is never compared.
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					stringplanmodifier.RequiresReplaceIfConfigured(),
				},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the user can log in / use the API. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"groups": schema.SetAttribute{
				MarkdownDescription: "The groups the user belongs to. They grant the access of the enabled " +
					"policies naming them, and read access to the environment and the filesystem named like each " +
					"of them (implied group access).",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  groupsValidators(),
			},
			"admin": schema.BoolAttribute{
				MarkdownDescription: "Full API access as an administrator. Defaults to `false`: removing it from " +
					"the configuration demotes the user, an imported admin included.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"super_admin": schema.BoolAttribute{
				MarkdownDescription: "Can elevate or demote the `admin` / `super_admin` of other users. Defaults " +
					"to `false`: removing it from the configuration demotes the user, an imported super admin included.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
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

// The password rule of the auth api (mogh_auth_server's
// validate_password, which CreateUser applies): at least 8
// characters, and at most 72 bytes of UTF-8, the part bcrypt hashes
// (the byte limit is new in mogh_auth_server 5; it is also 72
// characters).
const (
	passwordMinChars = 8
	passwordMaxBytes = 72
)

// passwordProblem is why the API would refuse password, or "". An
// empty password is no password: Core creates the user without one,
// and such a user cannot log in (see the `password` description).
func passwordProblem(password string) string {
	switch {
	case password == "":
		return ""
	case utf8.RuneCountInString(password) < passwordMinChars:
		return fmt.Sprintf("The password must be at least %d characters.", passwordMinChars)
	case len(password) > passwordMaxBytes:
		return fmt.Sprintf("The password is %d bytes, the limit is %d: bcrypt ignores anything past it, so "+
			"Cicada refuses longer passwords. Characters outside of ASCII take 2 to 4 bytes each.",
			len(password), passwordMaxBytes)
	case strings.IndexFunc(password, unicode.IsControl) >= 0:
		// Core refuses control characters (tabs, newlines, ...) like
		// every other validated string; unicode.IsControl is the Cc
		// category, the same as Rust's char::is_control.
		return "The password contains a control character (eg. a tab or newline), which Cicada refuses."
	}
	return ""
}

// userCreatePlanned reports whether applying the plan sends a
// CreateUser, with the password: a create, or a replacement through
// the attributes planned with RequiresReplaceIfConfigured (`password`,
// `avatar`), which replace the user for a configured value differing
// from state, or through `password_wo_version` moving from one version
// to another (passwordVersionReplaces; TestUserReplaceAttributes keeps
// the lists in step). A removed password plans null and keeps the
// user; an omitted avatar plans the stored one. An unknown value may
// change, so it counts.
func userCreatePlanned(plan userModel, state *userModel) bool {
	return state == nil || !plan.Password.IsNull() && !plan.Password.Equal(state.Password) ||
		passwordVersionReplaces(state.PasswordWoVersion, plan.PasswordWoVersion) || !plan.Avatar.Equal(state.Avatar)
}

// ModifyPlan refuses at plan time a password the API would refuse, in
// either form (`password_wo` read from the configuration), whenever the
// apply would send it: a failed replacement would otherwise delete the
// user first. A user the plan keeps is left alone whatever its
// password, so a config holding a password stored before the 72 byte
// limit (which still logs in) keeps planning. A replacement forced with
// -replace or a taint is covered too: Terraform plans its create half
// again with a null prior state, which this sees as a create. A
// `password_wo_version` set on a user the plan keeps is not applied
// (passwordVersionReplaces): the plan warns, rather than let it read as
// a new password.
func (r *userResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, res *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var plan userModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	configuredWriteOnly(ctx, req.Config, plan.writeOnly(), &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	var state *userModel
	if !req.State.Raw.IsNull() {
		state = &userModel{}
		res.Diagnostics.Append(req.State.Get(ctx, state)...)
		if res.Diagnostics.HasError() {
			return
		}
	}
	create := userCreatePlanned(plan, state)
	if state != nil && !create && state.PasswordWoVersion.IsNull() && !plan.PasswordWoVersion.IsNull() {
		res.Diagnostics.AddAttributeWarning(path.Root("password_wo"), "The user keeps its password",
			"`password_wo` is only sent when Cicada creates the user, and no request sets another user's password: "+
				"user "+state.Username.ValueString()+" keeps the password it has (none, if it was created without "+
				"one), and the apply records `password_wo_version` only. To give it the configured password, change `password_wo_version` "+
				"again later, which replaces the user (a delete: its keys, tokens, 2FA enrollment and external logins "+
				"go with it).")
	}
	password, attribute := plan.passwordInput().configured()
	if !create || password.IsNull() || password.IsUnknown() {
		return
	}
	if problem := passwordProblem(password.ValueString()); problem != "" {
		res.Diagnostics.AddAttributeError(path.Root(attribute), "Invalid password", problem)
	}
}

func (r *userResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan userModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	configuredWriteOnly(ctx, req.Config, plan.writeOnly(), &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"username":       plan.Username.ValueString(),
		"password":       plan.passwordInput().send(),
		"avatar":         optString(plan.Avatar),
		"enabled":        plan.Enabled.ValueBool(),
		"groups":         stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
		"admin":          optBool(plan.Admin),
		"super_admin":    optBool(plan.SuperAdmin),
		"cidr_whitelist": stringSetToSlice(ctx, plan.CidrWhitelist, &res.Diagnostics),
	}
	forgetWriteOnly(plan.writeOnly())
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
	// when the value does not change anything. Both default to
	// false, so they are known on every update — send them only
	// when the elevation actually changes, and an admin api key can
	// keep managing the rest of a user without admin. Any update of
	// an admin user takes a super admin key.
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
	// Core drops `enabled`, `admin` and `super_admin` from a user's
	// update of itself, applying the rest: on the provider's own user
	// such a change would otherwise fail as an inconsistent result.
	// State records what Core stored, and the error says why.
	if dropped := droppedSelfFlags(body, &user); len(dropped) > 0 {
		res.Diagnostics.AddAttributeError(path.Root(strings.Trim(dropped[0], "`")), "Cannot change the flags of the provider's own user",
			fmt.Sprintf("Cicada does not let a user change its own %s: it drops them from the update and applies the "+
				"rest, and %q is the user this provider authenticates as. Change them with another super admin's key, or "+
				"configure the stored value.", strings.Join(dropped, " / "), user.Username))
	}
	// An update never sends the password: the plan holds the configured
	// `password`, the one state already has, or null for a password
	// removed from the configuration (the stored one stays, only state
	// drops it), and `password_wo_version` likewise (the plan never
	// holds `password_wo`). A different configured password, or a new
	// version, replaced the user instead.
	plan.fromApi(ctx, &user, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// droppedSelfFlags lists the flags an UpdateUser body sent which the
// updated user does not hold: Core drops `enabled`, `admin` and
// `super_admin` from a user's update of itself.
func droppedSelfFlags(body map[string]any, user *client.User) []string {
	var dropped []string
	for _, flag := range []struct {
		name   string
		stored bool
	}{{"enabled", user.Enabled}, {"admin", user.Admin}, {"super_admin", user.SuperAdmin}} {
		if sent, ok := body[flag.name].(bool); ok && sent != flag.stored {
			dropped = append(dropped, "`"+flag.name+"`")
		}
	}
	return dropped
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

// ImportState refuses the user of a workload identity rule, which
// isn't Terraform's to manage: the rule's first token exchange
// creates it and removing the rule deletes it, and its groups, admin
// flag and enabled state are the rule's (and its issuer's), synced
// whenever the issuer is saved, which Core refuses to edit on the
// user (400) — an update, which always sends `groups` and `enabled`,
// could never apply. Whatever else the lookup finds (or fails with)
// is left to the refresh following the import.
func (r *userResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	var user client.User
	if err := r.client.Read(ctx, "GetUser", map[string]any{"id": req.ID}, &user); err == nil && user.Workload != nil {
		res.Diagnostics.AddError("Cannot import a workload user", fmt.Sprintf(
			"User %q (%s) is the user of the workload identity rule %q of the trusted issuer %q. The rule's "+
				"first token exchange creates it and removing the rule deletes it, and its groups, admin flag "+
				"and enabled state follow the rule and its issuer, which Cicada refuses to edit on the user. "+
				"Manage the rule instead (`cicada_trusted_issuer`): disable it to disable the user.",
			user.Username, user.Id, user.Workload.RuleId, user.Workload.IssuerId))
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}

func (r *userResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteUser", "user", &res.Diagnostics)
}
