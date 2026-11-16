package provider

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                   = &policyResource{}
	_ resource.ResourceWithConfigure      = &policyResource{}
	_ resource.ResourceWithImportState    = &policyResource{}
	_ resource.ResourceWithValidateConfig = &policyResource{}
)

func newPolicyResource() resource.Resource { return &policyResource{} }

type policyResource struct{ baseResource }

type policyModel struct {
	Id                    types.String `tfsdk:"id"`
	Name                  types.String `tfsdk:"name"`
	Enabled               types.Bool   `tfsdk:"enabled"`
	Groups                types.Set    `tfsdk:"groups"`
	Roles                 types.Set    `tfsdk:"roles"`
	RoleNames             types.Set    `tfsdk:"role_names"`
	Capabilities          types.Set    `tfsdk:"capabilities"`
	EffectiveCapabilities types.Set    `tfsdk:"effective_capabilities"`
	Environments          types.Set    `tfsdk:"environments"`
	Filesystems           types.Set    `tfsdk:"filesystems"`
	EncryptionKeys        types.Set    `tfsdk:"encryption_keys"`
	Providers             types.Set    `tfsdk:"providers"`
	ManagedGroups         types.Set    `tfsdk:"managed_groups"`
	CreatedAt             types.String `tfsdk:"created_at"`
	UpdatedAt             types.String `tfsdk:"updated_at"`
}

func (m *policyModel) fromApi(ctx context.Context, p *client.Policy, diags *diag.Diagnostics) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Enabled = types.BoolValue(p.Enabled)
	m.Groups = stringSetValue(ctx, p.Groups, diags)
	m.Roles = stringSetValue(ctx, p.Roles, diags)
	m.RoleNames = stringSetValue(ctx, p.RoleNames, diags)
	m.Capabilities = stringSetValue(ctx, p.Capabilities, diags)
	m.EffectiveCapabilities = stringSetValue(ctx, p.EffectiveCapabilities, diags)
	m.Environments = stringSetValue(ctx, p.Environments, diags)
	m.Filesystems = stringSetValue(ctx, p.Filesystems, diags)
	m.EncryptionKeys = stringSetValue(ctx, p.EncryptionKeys, diags)
	m.Providers = stringSetValue(ctx, p.Providers, diags)
	m.ManagedGroups = stringSetValue(ctx, p.ManagedGroups, diags)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
}

func (r *policyResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_policy"
}

func (r *policyResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada access policy. A policy grants its groups (of users and devices) " +
			"capabilities named `area:verb` (`secret:read`, `file:move`, `provider:attach`), through " +
			"`roles` (Cicada's built-in roles, or custom ones: `cicada_role`) and explicit `capabilities`, " +
			"over typed scopes: the secret and environment " +
			"capabilities apply to its `environments`, the file and filesystem capabilities to its " +
			"`filesystems`, the encryption key capabilities to its `encryption_keys`, the provider " +
			"capabilities to its `providers`, and the device, onboarding key, user and policy capabilities " +
			"within its `managed_groups`; " +
			"the global ones (creating environments, filesystems, keys and providers, " +
			"`role:*`, `log:read`, ...) need no scope. A scope holds ids, or `[\"*\"]` alone for " +
			"everything of its kind, current and future. `environments` also takes subtree entries " +
			"(`\"<id>/*\"`): every environment below that one, current and future. Core refuses (403) a " +
			"policy granting more than " +
			"the caller holds, and a write on a policy whose `groups` do not all fall within the caller's " +
			"`managed_groups`. A group already reads the " +
			"environment whose `path` is its name and the filesystem of its name " +
			"without a policy (implied group access, unless the Core config sets " +
			"`disable_implied_group_access`, or `disable_user_implied_group_access` / " +
			"`disable_device_implied_group_access` for users or devices alone): a policy grants more, and " +
			"access to anything named otherwise.\n\n" +
			"~> `secret:read` (the `reader` role and every role holding it) is a read grant on the secrets' " +
			"**values**, not only their use in interpolation: the groups can read each secret through the " +
			"secret reads, env file exports and the Vault compatible API. Implied group access reads the " +
			"values too.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The policy id (`policy_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the policy. Must be unique. At most 255 bytes, without " +
					"control characters (line breaks, tabs, escapes).",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), noControlCharacters{}},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the policy is active. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"groups": schema.SetAttribute{
				MarkdownDescription: "The groups this policy applies to, or `[\"*\"]` alone for everyone: every user and every device.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             setdefault.StaticValue(emptyStringSet()),
				Validators:          append(groupsValidators(), setvalidator.ValueStringsAre(plainGroupEntry{}), scopeAllAlone{every: "everyone", others: "groups"}),
			},
			"roles": schema.SetAttribute{
				MarkdownDescription: "The roles to grant: a built-in role by its name, a custom role " +
					"(`cicada_role`) by its id (`roles = [\"writer\", cicada_role.release_manager.id]`). The " +
					"built-in roles are `base` (search, the dashboard, and the archive overview), `reader` " +
					"(`secret:read`, `file:read`), `editor` (adds the updates), `writer` (adds create, rename, " +
					"move, archive and restore), `environment-manager`, `filesystem-manager`, `checkpoint-manager`, " +
					"`data-manager` (`writer` and the three managers), `key-manager`, `provider-manager`, " +
					"`device-manager`, `user-manager`, `auditor` and `manager` (every capability), as Cicada " +
					"defines them unless " +
					"overridden (`cicada_builtin_role`). A role's capabilities apply to the scopes of the policy, " +
					"and an edit of the role reaches it. Not checked at plan time: Core refuses an unknown role, " +
					"and a built-in role by its id (400). A custom role's id in capitals is refused at plan time: " +
					"Core reports it back in lowercase.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators: []validator.Set{
					setvalidator.ValueStringsAre(noSurroundingSpace),
					setvalidator.ValueStringsAre(roleReference{}),
				},
			},
			"role_names": schema.SetAttribute{
				MarkdownDescription: "The current names of `roles` (a built-in role's is the role itself, a custom " +
					"role's follows its renames). Read-only.",
				ElementType: types.StringType,
				Computed:    true,
			},
			"capabilities": schema.SetAttribute{
				MarkdownDescription: "Capabilities to grant besides the roles', named `area:verb` (eg. " +
					"`secret:purge`) and checked at plan time against Cicada's capability catalog. Each " +
					"applies to the scope of its kind, which the policy must hold (also checked at plan " +
					"time): `secret:*` / `environment:*` / `mapping:*` the `environments`, `file:*` / " +
					"`filesystem:*` the `filesystems`, `checkpoint:*` either, `encryption_key:*` the " +
					"`encryption_keys`, `provider:*` the `providers`, `device:*` / `onboarding_key:*` / " +
					"`user:*` / `policy:*` the `managed_groups`. The " +
					"global ones (the creates of environments, filesystems, keys and providers, " +
					"`role:*`, `log:read`, ...) need none.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  []validator.Set{setvalidator.ValueStringsAre(knownCapability{})},
			},
			"effective_capabilities": schema.SetAttribute{
				MarkdownDescription: "What the policy grants: the capabilities of its `roles` and its " +
					"`capabilities`, minus those whose scope the policy lacks (they reach nothing). Read-only, " +
					"recomputed by Core on every update.",
				ElementType: types.StringType,
				Computed:    true,
			},
			"environments": schema.SetAttribute{
				MarkdownDescription: "The secret environments the environment scoped capabilities (`secret:*`, " +
					"`environment:*`, `mapping:*`) apply to: ids (`env_...`, not paths), subtree entries " +
					"(`\"<id>/*\"`), or `[\"*\"]` alone for every environment, current and future. An id " +
					"covers that environment, and what it inherits from its ancestors comes along (granting " +
					"`app/prod` reads `app`'s secrets through it). An id grants nothing below it: granting " +
					"`app` does not reach `app/prod`. A subtree entry covers every environment below its " +
					"environment, at any depth, current and future, but not the environment itself. List " +
					"both to cover both (`environments = [cicada_environment.app.id, " +
					"\"${cicada_environment.app.id}/*\"]`). Both follow the environment through renames and " +
					"moves. Granting a subtree takes holding the capabilities over it, over a subtree above " +
					"it, or over every environment (403 otherwise).",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  environmentScopeValidators(),
			},
			"filesystems": schema.SetAttribute{
				MarkdownDescription: "The filesystems the filesystem scoped capabilities (`file:*`, " +
					"`filesystem:*`) apply to: ids (`fs_...`), path entries, or `[\"*\"]` alone for every " +
					"filesystem, current and future. An id covers the whole filesystem. A path entry is a " +
					"filesystem id followed by `/` and a path inside it: `\"<id>/<path>\"` covers the node at " +
					"the path (a file, or a folder itself: its modes and settings, not its contents nor its name, which changes everything below it), and " +
					"`\"<id>/<path>/*\"` everything below the folder at the path, at any depth, current and " +
					"future, archived nodes included, but not the folder itself. List both to cover both. " +
					"`filesystems = [\"${cicada_filesystem.tls.id}/certs/*\"]` next to a " +
					"`cicada_filesystem_folder` syncing `certs/` reads that folder's files alone. The " +
					"filesystem is held by id and the path by its text, which need not exist yet: a folder " +
					"renamed or moved away leaves the entry, and one placed at the path takes it. Every " +
					"`file:*` capability and the file side of the checkpoint capabilities apply through a " +
					"path entry; `filesystem:*` stays per whole filesystem. Granting a path entry takes " +
					"holding the capabilities on the filesystem, on the same entry, or on a folder entry " +
					"above it (403 otherwise). `\"<id>/*\"` is refused (write the id), and so are a trailing " +
					"slash and an empty, `.`, `..` or `*` component, all at plan time.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  filesystemScopeValidators(),
			},
			"encryption_keys": schema.SetAttribute{
				MarkdownDescription: "The encryption keys the key scoped capabilities (`encryption_key:*`) " +
					"apply to: ids (`enckey_...`), or `[\"*\"]` alone for every key, current and future. " +
					"`encryption_key:wrap` is the WrapKey / UnwrapKey api (this Core as a KMS: other Cicada " +
					"Cores wrap their keys under it), which a key serves while it holds the `kms` flag, set by " +
					"an admin on the `cicada_encryption_key`; a grant on an unflagged key waits for the flag.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  scopeValidators(encryptionKeyId, "every encryption key"),
			},
			"providers": schema.SetAttribute{
				MarkdownDescription: "The providers the provider scoped capabilities (`provider:*`) apply to: " +
					"ids (`prov_...`), or `[\"*\"]` alone for every provider, current and future.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  scopeValidators(cicadaProviderId, "every provider"),
			},
			"managed_groups": schema.SetAttribute{
				MarkdownDescription: "The groups the device, onboarding key and user capabilities " +
					"(`device:*`, `onboarding_key:*`, `user:*`) and the policy writes (`policy:create`, " +
					"`policy:update`, `policy:delete`) apply within. Such a capability reaches a device, " +
					"onboarding key or user whose groups all fall within these, never an admin; one of no " +
					"group takes `[\"*\"]`. A policy write reaches the policies whose `groups` all fall within " +
					"these; a policy for everyone (`groups = [\"*\"]`), or of no group, takes `[\"*\"]`. " +
					"The role capabilities stay global. Group names, prefix entries (`\"<prefix>/*\"`: every " +
					"group named `<prefix>/...`, current and future, not `<prefix>` itself), or `[\"*\"]` " +
					"alone for every group.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  append(groupsValidators(), setvalidator.ValueStringsAre(namedPrefixEntry{}), scopeAllAlone{every: "every group", others: "groups"}),
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

// ValidateConfig refuses at plan time an explicit capability without
// a scope of its kind (`secret:purge` with no `environments`), which
// Core refuses (400) mid-apply. The roles' capabilities are not
// checked: one whose scope the policy lacks only reaches nothing
// (`effective_capabilities` leaves it out).
func (r *policyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var config policyModel
	res.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if res.Diagnostics.HasError() || config.Capabilities.IsNull() || config.Capabilities.IsUnknown() {
		return
	}
	scopes := map[string]types.Set{
		"environments":    config.Environments,
		"filesystems":     config.Filesystems,
		"encryption_keys": config.EncryptionKeys,
		"providers":       config.Providers,
		"managed_groups":  config.ManagedGroups,
	}
	held := func(scope string) bool {
		// Unknown (a reference not applied yet) counts as held: Core
		// checks it once known.
		return scopes[scope].IsUnknown() || len(scopes[scope].Elements()) > 0
	}
	for _, element := range config.Capabilities.Elements() {
		name, ok := element.(types.String)
		if !ok || name.IsNull() || name.IsUnknown() {
			continue
		}
		// An unknown name is the attribute validator's to report.
		entry, known := policyCapabilities.byName[name.ValueString()]
		if !known {
			continue
		}
		needs, scoped := capabilityScopes[entry.ScopeKind]
		if !scoped || slices.ContainsFunc(needs, held) {
			continue
		}
		res.Diagnostics.AddAttributeError(path.Root("capabilities"), "Capability without its scope",
			fmt.Sprintf("%q applies to the policy's `%s`, and the policy holds none: add entries there (or "+
				"`[\"*\"]` for every one), or drop the capability, which Core refuses without its scope.",
				name.ValueString(), strings.Join(needs, "` or `")))
	}
}

func (r *policyResource) body(ctx context.Context, m *policyModel, diags *diag.Diagnostics) map[string]any {
	return map[string]any{
		"name":            m.Name.ValueString(),
		"enabled":         m.Enabled.ValueBool(),
		"groups":          stringSetToSlice(ctx, m.Groups, diags),
		"roles":           stringSetToSlice(ctx, m.Roles, diags),
		"capabilities":    stringSetToSlice(ctx, m.Capabilities, diags),
		"environments":    stringSetToSlice(ctx, m.Environments, diags),
		"filesystems":     stringSetToSlice(ctx, m.Filesystems, diags),
		"encryption_keys": stringSetToSlice(ctx, m.EncryptionKeys, diags),
		"providers":       stringSetToSlice(ctx, m.Providers, diags),
		"managed_groups":  stringSetToSlice(ctx, m.ManagedGroups, diags),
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
	policy, ok := readEntity[client.Policy](ctx, r.client, "GetPolicy", map[string]any{"id": state.Id.ValueString()}, "policy", res)
	if !ok {
		return
	}
	state.fromApi(ctx, policy, &res.Diagnostics)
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
	r.deleteByID(ctx, req, "DeletePolicy", "policy", &res.Diagnostics)
}

// ---------------------------------------------------------------------------
// Capabilities and scopes

// capabilityCatalogJson is Cicada's capability catalog: a copy of the
// client package's `client/ts/src/capabilities.json`, which the Rust
// code writes together with this one (`CICADA_WRITE_CATALOG=1 cargo
// test -p cicada_client --test catalog`, never edited by hand).
//
//go:embed capabilities.json
var capabilityCatalogJson []byte

// capabilityEntry is one capability of the catalog.
type capabilityEntry struct {
	// The name, `area:verb`.
	Capability string `json:"capability"`
	// The entity it acts on: the name's part before the `:`.
	Area string `json:"area"`
	// The policy scope it applies to (capabilityScopes).
	ScopeKind   string `json:"scope_kind"`
	Description string `json:"description"`
}

// capabilityCatalog is the catalog in its order, and by name.
type capabilityCatalog struct {
	entries []capabilityEntry
	byName  map[string]capabilityEntry
}

// capabilityName is the `area:verb` shape of a capability name.
var capabilityName = regexp.MustCompile(`^[a-z][a-z_]*:[a-z][a-z_]*$`)

// parseCapabilityCatalog reads a catalog, refusing one without
// entries, with a name not `area:verb` after its area, or with a name
// listed twice.
func parseCapabilityCatalog(data []byte) (capabilityCatalog, error) {
	var entries []capabilityEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return capabilityCatalog{}, err
	}
	if len(entries) == 0 {
		return capabilityCatalog{}, errors.New("no capabilities")
	}
	byName := make(map[string]capabilityEntry, len(entries))
	for _, entry := range entries {
		if !capabilityName.MatchString(entry.Capability) || !strings.HasPrefix(entry.Capability, entry.Area+":") {
			return capabilityCatalog{}, fmt.Errorf("%q is not named `area:verb` after its area %q", entry.Capability, entry.Area)
		}
		if _, listed := byName[entry.Capability]; listed {
			return capabilityCatalog{}, fmt.Errorf("%q is listed twice", entry.Capability)
		}
		byName[entry.Capability] = entry
	}
	return capabilityCatalog{entries: entries, byName: byName}, nil
}

// policyCapabilities is the embedded catalog. TestCapabilityCatalog
// checks it parses.
var policyCapabilities = func() capabilityCatalog {
	catalog, err := parseCapabilityCatalog(capabilityCatalogJson)
	if err != nil {
		panic("capabilities.json: " + err.Error())
	}
	return catalog
}()

// hint lists the capabilities of name's area, or the areas when its
// area is unknown too.
func (c capabilityCatalog) hint(name string) string {
	area, _, _ := strings.Cut(name, ":")
	var same, areas []string
	for _, entry := range c.entries {
		if entry.Area == area {
			same = append(same, "`"+entry.Capability+"`")
		}
		if !slices.Contains(areas, "`"+entry.Area+"`") {
			areas = append(areas, "`"+entry.Area+"`")
		}
	}
	if len(same) > 0 {
		return fmt.Sprintf("The `%s` capabilities are %s.", area, strings.Join(same, ", "))
	}
	return fmt.Sprintf("Capabilities are named `area:verb`, the areas being %s.", strings.Join(areas, ", "))
}

// capabilityScopes maps a catalog `scope_kind` to the policy scopes
// holding it: an explicit capability needs one of them non-empty, or
// Core refuses the policy (400). A `global` capability needs none.
var capabilityScopes = map[string][]string{
	"environment":    {"environments"},
	"filesystem":     {"filesystems"},
	"container":      {"environments", "filesystems"},
	"encryption_key": {"encryption_keys"},
	"provider":       {"providers"},
	"managed_group":  {"managed_groups"},
}

// knownCapability checks a capability name against the catalog, which
// Core refuses (400) mid-apply otherwise.
type knownCapability struct{}

func (knownCapability) Description(context.Context) string {
	return "must be a Cicada capability, named `area:verb` (eg. `secret:read`)"
}

func (v knownCapability) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v knownCapability) ValidateString(_ context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	name := req.ConfigValue.ValueString()
	if _, ok := policyCapabilities.byName[name]; ok {
		return
	}
	res.Diagnostics.AddAttributeError(req.Path, "Unknown capability",
		fmt.Sprintf("%q is not a Cicada capability. %s", name, policyCapabilities.hint(name)))
}

// scopeAll is the scope entry granting everything of the scope's kind,
// current and future. It stands alone.
const scopeAll = "*"

// subtreeSuffix makes an environment id a subtree entry of a policy's
// `environments` (`"<id>/*"`, Core's SUBTREE_SUFFIX): every environment
// below that one, at any depth, current and future, but not the
// environment itself.
const subtreeSuffix = "/*"

// scopeValidators are a policy scope's validators: each entry is
// `"*"` or an id the id validator takes, and a `"*"` stands alone.
// every says what `"*"` grants ("every environment").
func scopeValidators(id validator.String, every string) []validator.Set {
	return []validator.Set{setvalidator.ValueStringsAre(scopeEntry{id: id}), scopeAllAlone{every: every, others: "ids"}}
}

// environmentScopeValidators are scopeValidators for `environments`,
// the one scope taking subtree entries (`"<id>/*"`) besides ids.
func environmentScopeValidators() []validator.Set {
	return []validator.Set{
		setvalidator.ValueStringsAre(scopeEntry{id: environmentId, subtrees: true}),
		scopeAllAlone{every: "every environment", others: "ids or subtree entries"},
	}
}

// filesystemScopeValidators are scopeValidators for `filesystems`,
// the one scope taking path entries (`"<id>/<path>"`,
// `"<id>/<path>/*"`) besides ids.
func filesystemScopeValidators() []validator.Set {
	return []validator.Set{
		setvalidator.ValueStringsAre(scopeEntry{id: filesystemId, paths: true}),
		scopeAllAlone{every: "every filesystem", others: "ids or path entries"},
	}
}

// scopeEntry checks a policy scope entry: `"*"`, or an id the wrapped
// validator takes (Core resolves only ids there). With subtrees, also
// such an id followed by subtreeSuffix. With paths, also such an id
// followed by `/` and a path inside the filesystem (see
// validatePath). Without either, an entry holding a `/` is refused as
// Core refuses it (400), with a hint.
type scopeEntry struct {
	id       validator.String
	subtrees bool
	paths    bool
}

func (v scopeEntry) Description(ctx context.Context) string {
	switch {
	case v.subtrees:
		return "must be `\"*\"`, a subtree entry (an id followed by `/*`), or " + v.id.Description(ctx)
	case v.paths:
		return "must be `\"*\"`, a path entry (an id followed by `/` and a path inside the filesystem, `/*` " +
			"after a folder's path for everything below it), or " + v.id.Description(ctx)
	}
	return "must be `\"*\"`, or " + v.id.Description(ctx)
}

func (v scopeEntry) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v scopeEntry) ValidateString(ctx context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() || req.ConfigValue.ValueString() == scopeAll {
		return
	}
	entry := req.ConfigValue.ValueString()
	if !strings.Contains(entry, "/") {
		v.id.ValidateString(ctx, req, res)
		return
	}
	anchor, subtree := strings.CutSuffix(entry, subtreeSuffix)
	switch {
	case v.paths:
		v.validatePath(ctx, req, res, entry)
	case v.subtrees && !subtree:
		// A path: the id validator says what the scope takes.
		v.id.ValidateString(ctx, req, res)
	case v.subtrees:
		var check validator.StringResponse
		v.id.ValidateString(ctx, validator.StringRequest{
			Path: req.Path, PathExpression: req.PathExpression, Config: req.Config, ConfigValue: types.StringValue(anchor),
		}, &check)
		if check.Diagnostics.HasError() {
			res.Diagnostics.AddAttributeError(req.Path, "Invalid subtree entry",
				fmt.Sprintf("%q: a subtree entry is an environment id followed by `/*`, as in "+
					"`\"${cicada_environment.app.id}/*\"`. A path is refused.", entry))
		}
	case subtree && !strings.Contains(anchor, "/"):
		res.Diagnostics.AddAttributeError(req.Path, "Subtree entry outside environments",
			fmt.Sprintf("%q: only a policy's `environments` take subtree entries (`\"<id>/*\"`). Give the id "+
				"alone.", entry))
	default:
		res.Diagnostics.AddAttributeError(req.Path, "Path entry outside filesystems",
			fmt.Sprintf("%q: only a policy's `filesystems` take path entries (`\"<filesystem id>/<path>\"`, "+
				"`\"<filesystem id>/<path>/*\"`). Give the id alone.", entry))
	}
}

// validatePath checks a path entry of `filesystems` as Core parses it
// (400 otherwise): a filesystem id the wrapped validator takes, a `/`
// and a path whose components are node names as written (not empty,
// not `.`, `..` or `*`, without surrounding whitespace or a NUL, at
// most maxNameBytes), with subtreeSuffix after a folder's path for
// everything below it. `<id>/*` is the whole filesystem, which the id
// alone covers, and a trailing slash names no node. `*` is only the
// trailing "everything below": `a*` is a name, `*` inside the path
// is not.
func (v scopeEntry) validatePath(ctx context.Context, req validator.StringRequest, res *validator.StringResponse, entry string) {
	id, rest, _ := strings.Cut(entry, "/")
	var check validator.StringResponse
	v.id.ValidateString(ctx, validator.StringRequest{
		Path: req.Path, PathExpression: req.PathExpression, Config: req.Config, ConfigValue: types.StringValue(id),
	}, &check)
	if check.Diagnostics.HasError() {
		res.Diagnostics.AddAttributeError(req.Path, "Invalid path entry",
			fmt.Sprintf("%q: a path entry is a filesystem id followed by `/` and a path inside it, as in "+
				"`\"${cicada_filesystem.tls.id}/certs/*\"`. %q is no filesystem id.", entry, id))
		return
	}
	if rest == scopeAll {
		res.Diagnostics.AddAttributeError(req.Path, "Path entry of the whole filesystem",
			fmt.Sprintf("%q covers the whole filesystem, which its id does: give %q alone.", entry, id))
		return
	}
	path, _ := strings.CutSuffix(rest, subtreeSuffix)
	if path == "" {
		res.Diagnostics.AddAttributeError(req.Path, "Invalid path entry",
			fmt.Sprintf("%q names no path: a path entry is `\"<filesystem id>/<path>\"` for the node at the "+
				"path, or `\"<filesystem id>/<path>/*\"` for everything below the folder there.", entry))
		return
	}
	for _, component := range strings.Split(path, "/") {
		if problem := pathComponentProblem(component); problem != "" {
			res.Diagnostics.AddAttributeError(req.Path, "Invalid path entry",
				fmt.Sprintf("%q: %s. Each component of the path is a node name as written: not empty, not "+
					"`.`, `..` or `*`, without surrounding whitespace, at most %d bytes. A trailing slash names "+
					"no node, and `*` is only the trailing \"everything below\" (`\"<filesystem id>/<path>/*\"`).",
					entry, problem, maxNameBytes))
			return
		}
	}
}

// pathComponentProblem says what is wrong with a component of a path
// entry's path, "" for a node name Core takes as written.
func pathComponentProblem(component string) string {
	switch {
	case component == "":
		return "an empty component"
	case component == "." || component == "..":
		return fmt.Sprintf("the component %q", component)
	case component == scopeAll:
		return "a `*` component inside the path"
	case strings.TrimSpace(component) != component:
		return fmt.Sprintf("the component %q has surrounding whitespace", component)
	case strings.ContainsRune(component, 0):
		return fmt.Sprintf("the component %q holds a NUL character", component)
	case len(component) > maxNameBytes:
		return fmt.Sprintf("the component %q is over %d bytes", component, maxNameBytes)
	}
	return ""
}

// scopeAllAlone refuses `"*"` next to other entries of a policy scope
// (or `groups`), which Core refuses (400). An unknown entry counts
// too: only a reference turning out `"*"` itself would make the set
// `["*"]`. every says what `"*"` stands for ("every environment"),
// others what the other entries are ("ids").
type scopeAllAlone struct{ every, others string }

func (v scopeAllAlone) Description(context.Context) string {
	return "`\"*\"` (" + v.every + ") must stand alone"
}

func (v scopeAllAlone) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v scopeAllAlone) ValidateSet(_ context.Context, req validator.SetRequest, res *validator.SetResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	elements := req.ConfigValue.Elements()
	if len(elements) < 2 {
		return
	}
	for _, element := range elements {
		if entry, ok := element.(types.String); ok && !entry.IsNull() && !entry.IsUnknown() && entry.ValueString() == scopeAll {
			res.Diagnostics.AddAttributeError(req.Path, "\"*\" mixed with "+v.others,
				fmt.Sprintf("`[\"*\"]` stands for %s and takes no %s next to it (Core refuses the mix): keep "+
					"the `\"*\"` alone, or the %s.", v.every, v.others, v.others))
			return
		}
	}
}
