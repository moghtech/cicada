package provider

import (
	"context"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// ---------------------------------------------------------------------------
// shared bits

// baseDataSource holds the client for every data source.
type baseDataSource struct {
	client *client.Client
}

func (d *baseDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, res *datasource.ConfigureResponse) {
	d.client = configureDataSource(req, &res.Diagnostics)
}

func computedString(desc string) schema.StringAttribute {
	return schema.StringAttribute{MarkdownDescription: desc, Computed: true}
}

func computedBool(desc string) schema.BoolAttribute {
	return schema.BoolAttribute{MarkdownDescription: desc, Computed: true}
}

func computedInt64(desc string) schema.Int64Attribute {
	return schema.Int64Attribute{MarkdownDescription: desc, Computed: true}
}

func computedStringSet(desc string) schema.SetAttribute {
	return schema.SetAttribute{MarkdownDescription: desc, Computed: true, ElementType: types.StringType}
}

func computedStringList(desc string) schema.ListAttribute {
	return schema.ListAttribute{MarkdownDescription: desc, Computed: true, ElementType: types.StringType}
}

func lookupString(desc string) schema.StringAttribute {
	return schema.StringAttribute{MarkdownDescription: desc, Optional: true, Computed: true}
}

// exactlyOneOf requires exactly one of the named attributes to be set.
func exactlyOneOf(names ...string) []datasource.ConfigValidator {
	paths := make([]path.Expression, len(names))
	for i, n := range names {
		paths[i] = path.MatchRoot(n)
	}
	return []datasource.ConfigValidator{datasourcevalidator.ExactlyOneOf(paths...)}
}

// ---------------------------------------------------------------------------
// cicada_filesystem

type filesystemDataSource struct{ baseDataSource }

func newFilesystemDataSource() datasource.DataSource { return &filesystemDataSource{} }

func (d *filesystemDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_filesystem"
}

func (d *filesystemDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up a filesystem by `id` or `name`.",
		Attributes: map[string]schema.Attribute{
			"id":                   lookupString("The filesystem id (`fs_...`)."),
			"name":                 lookupString("The filesystem name."),
			"checkpointing":        computedString("Default checkpointing mode."),
			"interpolation":        computedString("Default interpolation mode."),
			"encryption_key":       computedString("Default encryption key id."),
			"unrotated_nodes":      computedInt64("The number of nodes (archived included) still encrypted under a key other than `encryption_key`. Nonzero marks an unfinished / failed key rotation."),
			"checkpoint_retention": computedInt64("The number of checkpoints without a name that each file keeps, if the file and its folders have no value. Null if the files use the Cicada default."),
			"capabilities":         computedStringList("The capabilities the caller holds on the filesystem (`file:write`, `checkpoint:read`, ...), in catalog order. A sourced filesystem still refuses file writes."),
			"provider_id":          computedString("The provider (`prov_...`: a git host, or another Cicada Core) this filesystem sources its content from, or null for a hand-managed one."),
			"repo":                 computedString("The source on the provider (a git repository path, appended to its endpoint to form the clone URL, or the remote filesystem of a `Cicada` provider, by id or name), or null."),
			"link":                 computedString("The full URL of the source repository (the provider's endpoint joined with `repo`), or the remote filesystem's page on the remote Core (`Cicada`), or null for a hand-managed filesystem."),
			"git_ref":              computedString("The branch / tag synced from (`Git` providers), or null (the remote HEAD)."),
			"subpath":              computedString("The source subfolder — or single file — the filesystem materializes (empty: the source root)."),
			"source_environments":  computedStringList("`Cicada` sources: the remote environments the remote Core renders the files with, in order (empty: raw files, interpolated locally)."),
			"synced_commit":        computedString("Sourced filesystems: the commit (`Git`) or remote revision (`Cicada`) the files were last synced from, or null."),
			"last_sync":            computedString("Sourced filesystems: when the last sync attempt finished (ISO 8601), or null."),
			"last_error":           computedString("Sourced filesystems: why the last sync failed, or null when it succeeded."),
			"created_at":           computedString("Creation time (ISO 8601)."),
			"updated_at":           computedString("Last update time (ISO 8601)."),
		},
	}
}

// filesystemDataSourceModel extends the resource's fields with the
// sync status of a sourced filesystem (live state, which changes
// outside Terraform's control) and the caller's capabilities on
// it, exposed on the data source only.
type filesystemDataSourceModel struct {
	filesystemModel
	Capabilities types.List   `tfsdk:"capabilities"`
	SyncedCommit types.String `tfsdk:"synced_commit"`
	LastSync     types.String `tfsdk:"last_sync"`
	LastError    types.String `tfsdk:"last_error"`
}

func (d *filesystemDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return exactlyOneOf("id", "name")
}

func (d *filesystemDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m filesystemDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	lookup := m.Id
	if lookup.IsNull() {
		lookup = m.Name
	}
	var fs client.Filesystem
	if err := d.client.Read(ctx, "GetFilesystem", map[string]any{"id": lookup.ValueString()}, &fs); err != nil {
		res.Diagnostics.AddError("Failed to read filesystem", err.Error())
		return
	}
	m.fromApi(ctx, &fs, &res.Diagnostics)
	m.Capabilities = stringListValue(ctx, fs.Capabilities, &res.Diagnostics)
	m.SyncedCommit = types.StringPointerValue(fs.SyncedCommit)
	m.LastSync = types.StringPointerValue(fs.LastSync)
	m.LastError = types.StringPointerValue(fs.LastError)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_node

type nodeDataSource struct{ baseDataSource }

func newNodeDataSource() datasource.DataSource { return &nodeDataSource{} }

type nodeDataSourceModel struct {
	Id            types.String `tfsdk:"id"`
	Filesystem    types.String `tfsdk:"filesystem"`
	Path          types.String `tfsdk:"path"`
	Interpolated  types.Bool   `tfsdk:"interpolated"`
	Environments  types.List   `tfsdk:"environments"`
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
	// The node's own retention, null when it inherits one.
	CheckpointRetention types.Int64  `tfsdk:"checkpoint_retention"`
	CreatedAt           types.String `tfsdk:"created_at"`
	UpdatedAt           types.String `tfsdk:"updated_at"`
}

func (d *nodeDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_node"
}

func (d *nodeDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up a file or folder by `id`, or by `filesystem` + `path`. " +
			"Set `interpolated = true` to read file contents with secrets interpolated.",
		Attributes: map[string]schema.Attribute{
			"id": lookupString("The node id (`node_...`)."),
			"filesystem": schema.StringAttribute{
				MarkdownDescription: "The filesystem id (`fs_...`). Required with `path`.",
				Optional:            true,
				Computed:            true,
			},
			"path": schema.StringAttribute{
				MarkdownDescription: "Path of the node within the filesystem, eg. `/config/app.env`.",
				Optional:            true,
			},
			"interpolated": schema.BoolAttribute{
				MarkdownDescription: "Interpolate secrets into `data`. Defaults to `false`. A secret the " +
					"file uses whose encryption key awaits initialization fails the read with 409, naming the " +
					"key, rather than falling back to an inherited value, a mapping or the `:-` default.",
				Optional: true,
			},
			"environments": schema.ListAttribute{
				MarkdownDescription: "Secret environments to interpolate, by id or path (`app/prod`), applied in " +
					"order (later wins on name collisions). A child environment brings its ancestors' " +
					"secrets along beneath its own. Interpolation requests address environments by path, so " +
					"an id (`env_...`) is resolved to the environment's current path first: unlike a path " +
					"read from state, it stays valid across a rename or reparent in the same apply.",
				ElementType: types.StringType,
				Optional:    true,
			},
			"parent":               computedInt64("Parent inode number."),
			"name":                 computedString("The node name."),
			"kind":                 computedString("`File` or `Folder`."),
			"perm":                 computedString("Unix permission bits in octal notation, eg. `0644`."),
			"checkpointing":        computedString("Checkpointing mode."),
			"interpolation":        computedString("Interpolation mode."),
			"data":                 schema.StringAttribute{MarkdownDescription: "File contents.", Computed: true, Sensitive: true},
			"encryption_key":       computedString("Encryption key id."),
			"synced_oid":           computedString("The git blob this node's data was synced from, when the filesystem is sourced from a `Git` provider. Null on hand-managed nodes."),
			"inode":                computedInt64("The inode number."),
			"checkpoint_retention": computedInt64("The number of checkpoints without a name that the file keeps (on a folder, the files below it that have no value). Null if the node uses the value of a folder, the filesystem or the Cicada default."),
			"created_at":           computedString("Creation time (ISO 8601)."),
			"updated_at":           computedString("Last update time (ISO 8601)."),
		},
	}
}

func (d *nodeDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return append(exactlyOneOf("id", "path"),
		datasourcevalidator.RequiredTogether(path.MatchRoot("filesystem"), path.MatchRoot("path")))
}

func (d *nodeDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m nodeDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	interpolated := !m.Interpolated.IsNull() && m.Interpolated.ValueBool()
	environments := stringListToSlice(ctx, m.Environments, &res.Diagnostics)
	if environments == nil {
		environments = []string{}
	}
	// Interpolation requests address environments by path only (an
	// id there resolves to nothing: the secrets read as missing, or
	// the request as forbidden); resolve ids to their current path.
	// A plain read ignores `environments`, so it resolves nothing.
	if interpolated {
		for i, env := range environments {
			if !strings.HasPrefix(env, "env_") {
				continue
			}
			var e client.Environment
			if err := d.client.Read(ctx, "GetEnvironment", map[string]any{"environment": env}, &e); err != nil {
				res.Diagnostics.AddAttributeError(path.Root("environments"), "Failed to resolve environment "+env, err.Error())
				return
			}
			environments[i] = e.Path
		}
	}
	var node client.Node
	var err error
	if !m.Id.IsNull() {
		err = d.client.Read(ctx, "GetNode", map[string]any{
			"id": m.Id.ValueString(), "interpolated": interpolated, "environments": environments,
		}, &node)
	} else {
		err = d.client.Read(ctx, "FindNodeWithPath", map[string]any{
			"filesystem": m.Filesystem.ValueString(), "path": m.Path.ValueString(),
			"interpolated": interpolated, "environments": environments,
		}, &node)
	}
	if err != nil {
		// A file whose encryption key awaits initialization is Core's
		// 409, never a file served empty: said as such (as the
		// resource's Read says it).
		if !unreadableData(err, "node", &res.Diagnostics) {
			res.Diagnostics.AddError("Failed to read node", err.Error())
		}
		return
	}
	// An id lookup can land on an archived (soft-deleted) record,
	// which must not read as live.
	if node.Archived != nil {
		archivedError("Node", node.Id, &res.Diagnostics)
		return
	}
	m.Id = types.StringValue(node.Id)
	m.Filesystem = types.StringValue(node.Filesystem)
	m.Parent = types.Int64Value(int64(node.Parent))
	m.Name = types.StringValue(node.Name)
	m.Kind = types.StringValue(node.Kind)
	m.Perm = permString(node.Perm, types.StringNull())
	m.Checkpointing = types.StringValue(node.Checkpointing)
	m.Interpolation = types.StringValue(node.Interpolation)
	m.Data = stringPtrValue(node.Data)
	m.EncryptionKey = stringPtrValue(node.EncryptionKey)
	m.SyncedOid = stringPtrValue(node.SyncedOid)
	m.Inode = types.Int64Value(int64(node.Inode))
	m.CheckpointRetention = types.Int64PointerValue(node.CheckpointRetention)
	m.CreatedAt = types.StringValue(node.CreatedAt)
	m.UpdatedAt = types.StringValue(node.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_secret

type secretDataSource struct{ baseDataSource }

func newSecretDataSource() datasource.DataSource { return &secretDataSource{} }

func (d *secretDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_secret"
}

func (d *secretDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up a secret by `id`, or by `name` + `environment`. The lookup is local " +
			"to the environment: a secret `app/prod` only inherits from `app` is not found there (404). " +
			"Look it up in the environment that holds it, or read the effective value through " +
			"`cicada_node` with `interpolated = true` + `environments`.",
		Attributes: map[string]schema.Attribute{
			"id":   lookupString("The secret id (`secret_...`)."),
			"name": lookupString("The secret name. Required with `environment`."),
			"environment": lookupString("The environment holding the secret, by id or path (`app/prod`); " +
				"inherited secrets are not found. Required with `name`."),
			"environment_name":     computedString("The path of the secret's environment (`app/prod`)."),
			"description":          computedString("The description."),
			"data":                 schema.StringAttribute{MarkdownDescription: "The secret value.", Computed: true, Sensitive: true},
			"encryption_key":       computedString("Encryption key id."),
			"checkpoint_retention": computedInt64("The number of checkpoints without a name that the secret keeps. Null if the secret uses the value of its environment or the Cicada default."),
			"created_at":           computedString("Creation time (ISO 8601)."),
			"updated_at":           computedString("Last update time (ISO 8601)."),
		},
	}
}

func (d *secretDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return append(exactlyOneOf("id", "name"),
		datasourcevalidator.RequiredTogether(path.MatchRoot("name"), path.MatchRoot("environment")))
}

func (d *secretDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m secretModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	var secret client.Secret
	var err error
	if !m.Id.IsNull() {
		err = d.client.Read(ctx, "GetSecret", map[string]any{"id": m.Id.ValueString()}, &secret)
	} else {
		err = d.client.Read(ctx, "FindSecret", map[string]any{
			"name": m.Name.ValueString(), "environment": m.Environment.ValueString(),
		}, &secret)
	}
	if err != nil {
		// A secret whose encryption key awaits initialization is
		// Core's 409, never a value served empty: said as such (as the
		// resource's Read says it).
		if !unreadableData(err, "secret", &res.Diagnostics) {
			res.Diagnostics.AddError("Failed to read secret", err.Error())
		}
		return
	}
	// An id lookup can land on an archived (soft-deleted) record,
	// which must not read as live.
	if secret.Archived != nil {
		archivedError("Secret", secret.Id, &res.Diagnostics)
		return
	}
	m.fromApi(&secret)
	// Unlike the resource, the data source always exposes the stored value.
	m.Data = stringPtrValue(secret.Data)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_policy

type policyDataSource struct{ baseDataSource }

func newPolicyDataSource() datasource.DataSource { return &policyDataSource{} }

func (d *policyDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_policy"
}

// policyDataSourceModel extends the resource's fields with the
// resolved names of the granted environments / filesystems / keys /
// providers — derived state, exposed on the data source only (a
// policy grants by id).
type policyDataSourceModel struct {
	Id                    types.String `tfsdk:"id"`
	Name                  types.String `tfsdk:"name"`
	Enabled               types.Bool   `tfsdk:"enabled"`
	Groups                types.Set    `tfsdk:"groups"`
	Roles                 types.Set    `tfsdk:"roles"`
	RoleNames             types.Set    `tfsdk:"role_names"`
	Capabilities          types.Set    `tfsdk:"capabilities"`
	EffectiveCapabilities types.Set    `tfsdk:"effective_capabilities"`
	Environments          types.Set    `tfsdk:"environments"`
	EnvironmentNames      types.Set    `tfsdk:"environment_names"`
	Filesystems           types.Set    `tfsdk:"filesystems"`
	FilesystemNames       types.Set    `tfsdk:"filesystem_names"`
	EncryptionKeys        types.Set    `tfsdk:"encryption_keys"`
	EncryptionKeyNames    types.Set    `tfsdk:"encryption_key_names"`
	Providers             types.Set    `tfsdk:"providers"`
	ProviderNames         types.Set    `tfsdk:"provider_names"`
	ManagedGroups         types.Set    `tfsdk:"managed_groups"`
	CreatedAt             types.String `tfsdk:"created_at"`
	UpdatedAt             types.String `tfsdk:"updated_at"`
}

func (d *policyDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up a policy by `id` or `name`.",
		Attributes: map[string]schema.Attribute{
			"id":                     lookupString("The policy id (`policy_...`)."),
			"name":                   lookupString("The policy name."),
			"enabled":                computedBool("Whether the policy is active."),
			"groups":                 computedStringSet("The groups the policy applies to, or `[\"*\"]` for everyone: every user and every device."),
			"roles":                  computedStringSet("The roles the policy grants: built-in roles by name, custom roles (`cicada_role`) by id."),
			"role_names":             computedStringSet("The current names of `roles` (a built-in role's is the role itself)."),
			"capabilities":           computedStringSet("The capabilities (`area:verb`) the policy grants besides its roles'."),
			"effective_capabilities": computedStringSet("What the policy grants: the capabilities of its roles and its `capabilities`, minus those whose scope the policy lacks."),
			"environments":           computedStringSet("The secret environment ids (`env_...`) the environment scoped capabilities (`secret:*`, `environment:*`, `mapping:*`) apply to, and the subtree entries (`\"<id>/*\"`, every environment below that one, current and future), or `[\"*\"]` for every environment."),
			"environment_names":      computedStringSet("The current paths of `environments` (`app/prod`, and `app/*` for a subtree entry), resolved when read so they follow renames and reparenting (`[\"*\"]` for every environment)."),
			"filesystems":            computedStringSet("The filesystem ids (`fs_...`) the filesystem scoped capabilities (`file:*`, `filesystem:*`) apply to, and the path entries (`\"<id>/<path>\"`, the node at that path; `\"<id>/<path>/*\"`, everything below the folder at the path, current and future, never the folder itself), or `[\"*\"]` for every filesystem."),
			"filesystem_names":       computedStringSet("The current names of `filesystems`, resolved when read so they follow renames (`[\"*\"]` for every filesystem). A path entry reads `\"<name>/<path>\"`, with `/*` for a folder entry."),
			"encryption_keys":        computedStringSet("The encryption key ids (`enckey_...`) the key scoped capabilities (`encryption_key:*`; `encryption_key:wrap` is the WrapKey / UnwrapKey api while the key holds the `kms` flag) apply to, or `[\"*\"]` for every key."),
			"encryption_key_names":   computedStringSet("The current names of `encryption_keys`, resolved when read so they follow renames (`[\"*\"]` for every key)."),
			"providers":              computedStringSet("The provider ids (`prov_...`) the provider scoped capabilities (`provider:*`) apply to, or `[\"*\"]` for every provider."),
			"provider_names":         computedStringSet("The current names of `providers`, resolved when read so they follow renames (`[\"*\"]` for every provider)."),
			"managed_groups":         computedStringSet("The groups the device, onboarding key and user capabilities and the policy writes (`policy:create`, `policy:update`, `policy:delete`) apply within (a principal, or a policy, whose groups all fall within these; never an admin), or `[\"*\"]` for every group."),
			"created_at":             computedString("Creation time (ISO 8601)."),
			"updated_at":             computedString("Last update time (ISO 8601)."),
		},
	}
}

func (d *policyDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return exactlyOneOf("id", "name")
}

func (d *policyDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m policyDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	lookup := m.Id
	if lookup.IsNull() {
		lookup = m.Name
	}
	var policy client.Policy
	if err := d.client.Read(ctx, "GetPolicy", map[string]any{"id": lookup.ValueString()}, &policy); err != nil {
		res.Diagnostics.AddError("Failed to read policy", err.Error())
		return
	}
	m.Id = types.StringValue(policy.Id)
	m.Name = types.StringValue(policy.Name)
	m.Enabled = types.BoolValue(policy.Enabled)
	m.Groups = stringSetValue(ctx, policy.Groups, &res.Diagnostics)
	m.Roles = stringSetValue(ctx, policy.Roles, &res.Diagnostics)
	m.RoleNames = stringSetValue(ctx, policy.RoleNames, &res.Diagnostics)
	m.Capabilities = stringSetValue(ctx, policy.Capabilities, &res.Diagnostics)
	m.EffectiveCapabilities = stringSetValue(ctx, policy.EffectiveCapabilities, &res.Diagnostics)
	m.Environments = stringSetValue(ctx, policy.Environments, &res.Diagnostics)
	m.EnvironmentNames = stringSetValue(ctx, policy.EnvironmentNames, &res.Diagnostics)
	m.Filesystems = stringSetValue(ctx, policy.Filesystems, &res.Diagnostics)
	m.FilesystemNames = stringSetValue(ctx, policy.FilesystemNames, &res.Diagnostics)
	m.EncryptionKeys = stringSetValue(ctx, policy.EncryptionKeys, &res.Diagnostics)
	m.EncryptionKeyNames = stringSetValue(ctx, policy.EncryptionKeyNames, &res.Diagnostics)
	m.Providers = stringSetValue(ctx, policy.Providers, &res.Diagnostics)
	m.ProviderNames = stringSetValue(ctx, policy.ProviderNames, &res.Diagnostics)
	m.ManagedGroups = stringSetValue(ctx, policy.ManagedGroups, &res.Diagnostics)
	m.CreatedAt = types.StringValue(policy.CreatedAt)
	m.UpdatedAt = types.StringValue(policy.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_role

type roleDataSource struct{ baseDataSource }

func newRoleDataSource() datasource.DataSource { return &roleDataSource{} }

func (d *roleDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_role"
}

// roleDataSourceModel is a role, built-in or custom, with what the
// resources leave out: whether it is built in, whether Core keeps it
// at its definition, and the built-in roles that definition builds on.
type roleDataSourceModel struct {
	Id           types.String `tfsdk:"id"`
	Name         types.String `tfsdk:"name"`
	Description  types.String `tfsdk:"description"`
	Builtin      types.Bool   `tfsdk:"builtin"`
	AutoUpdate   types.Bool   `tfsdk:"auto_update"`
	Includes     types.Set    `tfsdk:"includes"`
	Capabilities types.Set    `tfsdk:"capabilities"`
	Policies     types.Set    `tfsdk:"policies"`
	CreatedAt    types.String `tfsdk:"created_at"`
	UpdatedAt    types.String `tfsdk:"updated_at"`
}

func (d *roleDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up a role by `id` or `name`: one of Cicada's built-in roles, which policies grant " +
			"by `name`, or a custom role (`cicada_role`), which they grant by `id`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The role id (`role_...`). Policies grant a custom role by it, a built-in role by " +
					"its `name` (Core refuses a built-in role granted by id). Look a built-in role up by `name`.",
				Optional:   true,
				Computed:   true,
				Validators: []validator.String{roleId},
			},
			"name":        lookupString("The role name, unique among roles. A built-in role's is what policies grant it by."),
			"description": computedString("What the role is for."),
			"builtin": computedBool("Whether the role is built into Cicada: policies grant it by `name`, a custom role " +
				"by `id`."),
			"auto_update": computedBool("For a built-in role: whether Core keeps it at its built-in definition, " +
				"`false` once edited (eg. by a `cicada_builtin_role`). Always `false` on a custom role."),
			"includes": computedStringSet("For a built-in role kept at its definition: the built-in roles whose " +
				"capabilities it holds as well (already in `capabilities`). Empty otherwise."),
			"capabilities": computedStringSet("Every capability the role holds (`area:verb`), those of its `includes` " +
				"included."),
			"policies":   computedStringSet("The ids of the policies granting the role (`policy_...`)."),
			"created_at": computedString("Creation time (ISO 8601)."),
			"updated_at": computedString("Last update time (ISO 8601)."),
		},
	}
}

func (d *roleDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return exactlyOneOf("id", "name")
}

// Read finds the role by id (GetRole), or by its exact name among
// every role, built-in and custom (ListRoles: GetRole resolves a
// built-in role's name alone).
func (d *roleDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m roleDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	var role client.Role
	if !m.Id.IsNull() {
		if err := d.client.Read(ctx, "GetRole", map[string]any{"id": m.Id.ValueString()}, &role); err != nil {
			res.Diagnostics.AddError("Failed to read role", err.Error())
			return
		}
	} else {
		var roles []client.Role
		if err := d.client.Read(ctx, "ListRoles", nil, &roles); err != nil {
			res.Diagnostics.AddError("Failed to list roles", err.Error())
			return
		}
		var matches []client.Role
		for _, r := range roles {
			if r.Name == m.Name.ValueString() {
				matches = append(matches, r)
			}
		}
		found, ok := exactlyOneMatch(matches, "Role", "named "+strconv.Quote(m.Name.ValueString()),
			func(r *client.Role) string { return r.Id }, "look it up by `id`.", &res.Diagnostics)
		if !ok {
			return
		}
		role = *found
	}
	m.Id = types.StringValue(role.Id)
	m.Name = types.StringValue(role.Name)
	m.Description = types.StringValue(role.Description)
	m.Builtin = types.BoolValue(role.Builtin)
	m.AutoUpdate = types.BoolValue(role.AutoUpdate)
	m.Includes = stringSetValue(ctx, role.Includes, &res.Diagnostics)
	m.Capabilities = stringSetValue(ctx, role.Capabilities, &res.Diagnostics)
	m.Policies = stringSetValue(ctx, role.Policies, &res.Diagnostics)
	m.CreatedAt = types.StringValue(role.CreatedAt)
	m.UpdatedAt = types.StringValue(role.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_device

type deviceDataSource struct{ baseDataSource }

func newDeviceDataSource() datasource.DataSource { return &deviceDataSource{} }

// deviceDataSourceModel is the device as Core reports it: its
// `public_keys` are the keys the device holds (the resource's
// `current_public_keys`, where `public_keys` is what the configuration
// sets). It extends the resource's fields with the liveness of the
// device's websocket to Core — live state, exposed on the data source
// only (it changes outside Terraform's control).
type deviceDataSourceModel struct {
	Id                        types.String `tfsdk:"id"`
	Name                      types.String `tfsdk:"name"`
	PublicKeys                types.Set    `tfsdk:"public_keys"`
	Enabled                   types.Bool   `tfsdk:"enabled"`
	Groups                    types.Set    `tfsdk:"groups"`
	CidrWhitelist             types.Set    `tfsdk:"cidr_whitelist"`
	KeyMaxAgeSecs             types.Int64  `tfsdk:"key_max_age_secs"`
	DeleteAfterDisconnectSecs types.Int64  `tfsdk:"delete_after_disconnect_secs"`
	Connected                 types.Bool   `tfsdk:"connected"`
	PeripheryVersion          types.String `tfsdk:"periphery_version"`
	Agent                     types.String `tfsdk:"agent"`
	LastSeenAt                types.String `tfsdk:"last_seen_at"`
	// The public keys with their lifetimes, and the declared mounts
	// (live state).
	PublicKeyDetails []devicePublicKeyModel `tfsdk:"public_key_details"`
	Mounts           []deviceMountModel     `tfsdk:"mounts"`
	CreatedAt        types.String           `tfsdk:"created_at"`
	UpdatedAt        types.String           `tfsdk:"updated_at"`
}

// devicePublicKeyModel is one of a device's public keys with its
// lifetime, and the fingerprint of its ML-DSA-65 key once it is
// enrolled for post-quantum signatures (null until then).
type devicePublicKeyModel struct {
	PublicKey   types.String `tfsdk:"public_key"`
	PostQuantum types.String `tfsdk:"post_quantum"`
	CreatedAt   types.String `tfsdk:"created_at"`
	ExpiresAt   types.String `tfsdk:"expires_at"`
}

// deviceMountModel is one mount a connected device declared.
type deviceMountModel struct {
	Filesystem   types.String `tfsdk:"filesystem"`
	Environments types.List   `tfsdk:"environments"`
	Kind         types.String `tfsdk:"kind"`
	Mountpoint   types.String `tfsdk:"mountpoint"`
	Rw           types.Bool   `tfsdk:"rw"`
}

func (d *deviceDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_device"
}

func (d *deviceDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up a device by `id`.",
		Attributes: map[string]schema.Attribute{
			"id":                           schema.StringAttribute{MarkdownDescription: "The device id (`dev_...`).", Required: true},
			"name":                         computedString("The device name."),
			"public_keys":                  computedStringSet("The public keys the device holds, any of which authenticates it: what `cicada_device` reports as `current_public_keys`."),
			"enabled":                      computedBool("Whether the device has access."),
			"groups":                       computedStringSet("The groups the device belongs to."),
			"cidr_whitelist":               computedStringSet("Source ip whitelist (CIDR ranges / bare ips) for the device's requests; empty allows all ips."),
			"key_max_age_secs":             computedInt64("How long each public key authenticates after it was added to the device, in seconds; `0` means the keys never expire."),
			"delete_after_disconnect_secs": computedInt64("How long the device may be gone before Core deletes it, in seconds; `0` means it is kept."),
			"connected":                    computedBool("Whether the device's websocket is currently connected to Cicada Core. Live state, refreshed on every read."),
			"periphery_version":            computedString("The version the connected device's agent reported (the Periphery version, or the `agent`'s crate version), or null while disconnected."),
			"agent":                        computedString("Which agent holds the device's connection: `cicada_loader` for an application loading its configuration in-process; null for Periphery, and while disconnected (check `connected`)."),
			"last_seen_at":                 computedString("When the device was last seen (ISO 8601): while it holds a websocket, its last inbound frame (flushed periodically, and at connect / disconnect); without one, its latest signed http request (throttled). Null if it was never seen."),
			"public_key_details": schema.ListNestedAttribute{
				MarkdownDescription: "The device public keys with their lifetimes: `public_key`, `post_quantum` (the " +
					"fingerprint of its post-quantum key once it is enrolled), `created_at` (when it was added) and " +
					"`expires_at` (when it stops authenticating, null when the device's keys never expire).",
				Computed: true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"public_key": computedString("The public key (Ed25519, base64 SPKI)."),
					"post_quantum": computedString("The fingerprint of the key's post-quantum (ML-DSA-65) key once the key is " +
						"enrolled (registered as `<public key>.<fingerprint>`, or by its first request signed with both " +
						"keys), or null. Core then takes its requests only signed with both keys."),
					"created_at": computedString("When the key was added (ISO 8601)."),
					"expires_at": computedString("When the key stops authenticating (ISO 8601), or null."),
				}},
			},
			"mounts": schema.ListNestedAttribute{
				MarkdownDescription: "The mounts the connected device declared. Live state, refreshed on every read: " +
					"empty while disconnected.",
				Computed: true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"filesystem":   computedString("The mounted filesystem (id or name), or null for an environment mount."),
					"environments": computedStringList("The environments (id or path, in order) the mount interpolates with, or serves as an env file / secret directory."),
					"kind":         computedString("`Tmpfs`, `Fuse`, `EnvFile`, `SecretDir`, `KubernetesSecret` or `KubernetesConfigMap` (a Kubernetes Secret or ConfigMap, the mountpoint its `<namespace>/<name>`) or `Loader` (an application holding the content in memory)."),
					"mountpoint":   computedString("The mountpoint on the device (for a `Loader`: the cicada path, or `.env`)."),
					"rw":           computedBool("Whether the mount pushes local changes back to Core."),
				}},
			},
			"created_at": computedString("Creation time (ISO 8601)."),
			"updated_at": computedString("Last update time (ISO 8601)."),
		},
	}
}

func (d *deviceDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m deviceDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	var device client.Device
	if err := d.client.Read(ctx, "GetDevice", map[string]any{"id": m.Id.ValueString()}, &device); err != nil {
		res.Diagnostics.AddError("Failed to read device", err.Error())
		return
	}
	m.Id = types.StringValue(device.Id)
	m.Name = types.StringValue(device.Name)
	m.PublicKeys = stringSetValue(ctx, device.PublicKeyStrings(), &res.Diagnostics)
	m.Enabled = types.BoolValue(device.Enabled)
	m.Groups = stringSetValue(ctx, device.Groups, &res.Diagnostics)
	m.CidrWhitelist = stringSetValue(ctx, device.CidrWhitelist, &res.Diagnostics)
	m.KeyMaxAgeSecs = types.Int64Value(device.KeyMaxAgeSecs)
	m.DeleteAfterDisconnectSecs = types.Int64Value(device.DeleteAfterDisconnectSecs)
	m.Connected = types.BoolValue(device.Connected)
	m.PeripheryVersion = types.StringPointerValue(device.PeripheryVersion)
	m.Agent = types.StringPointerValue(device.Agent)
	m.LastSeenAt = types.StringPointerValue(device.LastSeenAt)
	m.PublicKeyDetails = make([]devicePublicKeyModel, 0, len(device.PublicKeys))
	for _, key := range device.PublicKeys {
		m.PublicKeyDetails = append(m.PublicKeyDetails, devicePublicKeyModel{
			PublicKey:   types.StringValue(key.PublicKey),
			PostQuantum: types.StringPointerValue(key.PostQuantum),
			CreatedAt:   types.StringValue(key.CreatedAt),
			ExpiresAt:   types.StringPointerValue(key.ExpiresAt),
		})
	}
	m.Mounts = make([]deviceMountModel, 0, len(device.Mounts))
	for _, mount := range device.Mounts {
		m.Mounts = append(m.Mounts, deviceMountModel{
			Filesystem:   types.StringPointerValue(mount.Filesystem),
			Environments: stringListValue(ctx, mount.Environments, &res.Diagnostics),
			Kind:         types.StringValue(mount.Kind),
			Mountpoint:   types.StringValue(mount.Mountpoint),
			Rw:           types.BoolValue(mount.Rw),
		})
	}
	m.CreatedAt = types.StringValue(device.CreatedAt)
	m.UpdatedAt = types.StringValue(device.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_encryption_key

type encryptionKeyDataSource struct{ baseDataSource }

func newEncryptionKeyDataSource() datasource.DataSource { return &encryptionKeyDataSource{} }

type encryptionKeyDataSourceModel struct {
	Id                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	Kind                types.String `tfsdk:"kind"`
	Cipher              types.String `tfsdk:"cipher"`
	Path                types.String `tfsdk:"path"`
	ProviderId          types.String `tfsdk:"provider_id"`
	KeyId               types.String `tfsdk:"key_id"`
	Parts               types.List   `tfsdk:"parts"`
	PartNames           types.List   `tfsdk:"part_names"`
	Default             types.Bool   `tfsdk:"default"`
	App                 types.Bool   `tfsdk:"app"`
	Kms                 types.Bool   `tfsdk:"kms"`
	UnrotatedAppSecrets types.Int64  `tfsdk:"unrotated_app_secrets"`
	UnconvertedItems    types.Int64  `tfsdk:"unconverted_items"`
	Initialized         types.Bool   `tfsdk:"initialized"`
	SelfLoading         types.Bool   `tfsdk:"self_loading"`
	CreatedAt           types.String `tfsdk:"created_at"`
	UpdatedAt           types.String `tfsdk:"updated_at"`
}

func (d *encryptionKeyDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_encryption_key"
}

func (d *encryptionKeyDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up an encryption key by `id` or `name`.",
		Attributes: map[string]schema.Attribute{
			"id":                    lookupString("The encryption key id (`enckey_...`)."),
			"name":                  lookupString("The encryption key name."),
			"kind":                  computedString("`Memory`, `Disk`, `Database`, `External` (a key living in the KMS of a `cicada_provider`) or `Split` (a key split across `parts`)."),
			"cipher":                computedString("The AEAD cipher the key encrypts with: `XChaCha20Poly1305` or `Aes256Gcm`. A change re-encrypts everything under the key with it."),
			"path":                  computedString("`Disk` kind only: path to the key file on the Cicada Core host. Null for `External` keys (the location in the KMS is never returned)."),
			"provider_id":           computedString("`External` kind only: the provider (`prov_...`) holding the KMS connection and credential; its kind (`OvhKms`, `Barbican`, `Vault` or `Cicada`) decides where the key lives."),
			"key_id":                computedString("`External` kind on an `OvhKms` or `Cicada` provider only: the service key id (UUID), or the remote encryption key (id or name), wrapping the master key."),
			"parts":                 computedStringList("`Split` kind only: the parts (`enckey_...`) in order, the encryption keys each holding one share of the master key. The key loads only when every part does. Empty for every other kind."),
			"part_names":            computedStringList("The names of `parts`, in the same order, resolved when read so they follow renames."),
			"default":               computedBool("Whether the key is the explicit default for newly encrypted data."),
			"app":                   computedBool("Whether the key is the app key, the one every app secret (users' TOTP secrets, login providers' client secrets) rests under."),
			"kms":                   computedBool("Whether the key serves the WrapKey / UnwrapKey api to the users a policy grants `encryption_key:wrap` on it (in `capabilities`, scoped by `encryption_keys`): other Cicada Cores (`Cicada` kind providers) wrap their keys under it. Survives the archive."),
			"unrotated_app_secrets": computedInt64("On the app key: the number of app secrets still resting under another key. Nonzero marks an unfinished / failed move onto it; 0 on every other key."),
			"unconverted_items":     computedInt64("While a change of the key's `cipher` is unfinished: the number of items under the key still encrypted with another cipher. Nonzero marks a re-encryption that failed part way, finished by sending the cipher again; 0 once everything under the key uses its cipher."),
			"initialized":           computedBool("Whether the key is currently loaded in Core memory (`Memory` keys need initialization after restart; `External` keys load themselves from the KMS on first use, and `Split` keys from their parts once every part loads). Always true for `Disk` / `Database` keys."),
			"self_loading":          computedBool("Whether the key loads by itself after a Core restart: false for a `Memory` key, for an `External` key whose provider chain ends at a `Memory` key (or runs through an archived one), and for a `Split` key with such a part, which wait to be initialized (`encryption_key:initialize`). The app key fallback only picks keys which do."),
			"created_at":            computedString("Creation time (ISO 8601)."),
			"updated_at":            computedString("Last update time (ISO 8601)."),
		},
	}
}

func (d *encryptionKeyDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return exactlyOneOf("id", "name")
}

func (d *encryptionKeyDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m encryptionKeyDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	key, ok := lookupByIdOrName(ctx, d.client, nameLookup[client.EncryptionKey]{
		label: "Encryption key", get: "GetEncryptionKey", list: "ListEncryptionKeys",
	}, m.Id, m.Name, &res.Diagnostics)
	if !ok {
		return
	}
	m.Id = types.StringValue(key.Id)
	m.Name = types.StringValue(key.Name)
	m.Kind = types.StringValue(key.Kind)
	m.Cipher = types.StringValue(key.Cipher)
	m.Path = types.StringPointerValue(key.Path)
	m.ProviderId = types.StringPointerValue(key.Provider)
	m.KeyId = types.StringPointerValue(key.KeyId)
	m.Parts = stringListValue(ctx, key.Parts, &res.Diagnostics)
	m.PartNames = stringListValue(ctx, key.PartNames, &res.Diagnostics)
	m.Default = types.BoolValue(key.Default)
	m.App = types.BoolValue(key.App)
	m.Kms = types.BoolValue(key.Kms)
	m.UnrotatedAppSecrets = types.Int64Value(key.UnrotatedAppSecrets)
	m.UnconvertedItems = types.Int64Value(key.UnconvertedItems)
	m.Initialized = initializedValue(key)
	m.SelfLoading = types.BoolValue(key.SelfLoading)
	m.CreatedAt = types.StringValue(key.CreatedAt)
	m.UpdatedAt = types.StringValue(key.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_provider

// The descriptions of the Vault settings and the workload identity the
// provider data source reports (see vaultSettingAttributes).
const (
	vaultNamespaceData     = "`Vault` kind only: the Vault namespace (`X-Vault-Namespace`), null for the root namespace."
	vaultKvMountData       = "`Vault` kind only: the path the KV v2 secrets engine is mounted at, null when the first segment of each KV path names the mount."
	vaultAuthMountData     = "`Vault` kind only: the path the auth method of the AppRole login (with `credential_id`) or the JWT login (with `jwt_path`) is mounted at, null for `auth/approle` / `auth/kubernetes`."
	jwtPathData            = "The workload identity token file on the Cicada Core host (a JWT the platform issues and rotates, read on use), when the provider authenticates with it instead of a credential."
	roleData               = "`Vault` kind, with `jwt_path`: the role of the JWT login."
	federationIdpData      = "`Barbican` kind, with `jwt_path`: the identity provider id of Keystone's federated login."
	federationProtocolData = "`Barbican` kind, with `jwt_path`: the federation protocol id, null for `openid`."
	projectIdData          = "`Barbican` kind, with `jwt_path`: the project id the Keystone token is scoped to."
)

type providerDataSource struct{ baseDataSource }

func newProviderDataSource() datasource.DataSource { return &providerDataSource{} }

type providerDataSourceModel struct {
	Id                 types.String `tfsdk:"id"`
	Name               types.String `tfsdk:"name"`
	Kind               types.String `tfsdk:"kind"`
	Serves             types.List   `tfsdk:"serves"`
	Endpoint           types.String `tfsdk:"endpoint"`
	AuthEndpoint       types.String `tfsdk:"auth_endpoint"`
	KmsId              types.String `tfsdk:"kms_id"`
	CredentialId       types.String `tfsdk:"credential_id"`
	CredentialSet      types.Bool   `tfsdk:"credential_set"`
	EncryptionKey      types.String `tfsdk:"encryption_key"`
	TokenPath          types.String `tfsdk:"token_path"`
	CertificatePath    types.String `tfsdk:"certificate_path"`
	CertificateKeyPath types.String `tfsdk:"certificate_key_path"`
	JwtPath            types.String `tfsdk:"jwt_path"`
	Role               types.String `tfsdk:"role"`
	FederationIdp      types.String `tfsdk:"federation_idp"`
	FederationProtocol types.String `tfsdk:"federation_protocol"`
	ProjectId          types.String `tfsdk:"project_id"`
	Namespace          types.String `tfsdk:"namespace"`
	KvMount            types.String `tfsdk:"kv_mount"`
	AuthMount          types.String `tfsdk:"auth_mount"`
	CacheTtlSecs       types.Int64  `tfsdk:"cache_ttl_secs"`
	PollIntervalSecs   types.Int64  `tfsdk:"poll_interval_secs"`
	LastSync           types.String `tfsdk:"last_sync"`
	CreatedAt          types.String `tfsdk:"created_at"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
}

func (d *providerDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_provider"
}

func (d *providerDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up a provider by `id` or `name`.",
		Attributes: map[string]schema.Attribute{
			"id":                   lookupString("The provider id (`prov_...`)."),
			"name":                 lookupString("The provider name."),
			"kind":                 computedString("`OvhKms`, `Barbican`, `Vault` (also OpenBao), `Cicada` (another Cicada Core) or `Git` (a git host)."),
			"serves":               computedStringList("The resource types the provider's kind serves, the ones that may be linked to it: `EncryptionKeys`, `Secrets` and / or `Filesystems`."),
			"endpoint":             computedString("The endpoint: the KMS or secret store, the remote Core's address (`Cicada`), or the base URL repository paths are appended to (`Git`: an https URL, or a local path / `file://` URL on the Cicada Core host)."),
			"auth_endpoint":        computedString("`Barbican` kind: the Keystone identity endpoint. `OvhKms` kind: the OAuth2 token endpoint of a service account login, null for the default."),
			"kms_id":               computedString("`OvhKms` kind only: the KMS (okms) domain id (UUID)."),
			"credential_id":        computedString("`Barbican` kind: the Keystone application credential id (UUID). `Vault` kind: the AppRole role id (when AppRole auth is used). `OvhKms` kind: the OAuth2 client id of a service account (when one logs in). `Cicada` kind: the remote api key (`K_..._K`; null in signing key mode). Null on a workload identity (`jwt_path`), and always for `Git`."),
			"credential_set":       computedBool("Whether an inline credential is stored (encrypted) on the Cicada database. The credential itself is never returned."),
			"encryption_key":       computedString("The bootstrap key (any kind) the inline credential is encrypted under, when one is stored."),
			"token_path":           computedString("Path to the credential file on the Cicada Core host, when no inline credential is stored."),
			"certificate_path":     computedString("`OvhKms` kind only: path to the mTLS access certificate PEM file on the Cicada Core host."),
			"certificate_key_path": computedString("`OvhKms` kind only: path to the mTLS access certificate's private key PEM file on the Cicada Core host."),
			"jwt_path":             computedString(jwtPathData),
			"role":                 computedString(roleData),
			"federation_idp":       computedString(federationIdpData),
			"federation_protocol":  computedString(federationProtocolData),
			"project_id":           computedString(projectIdData),
			"namespace":            computedString(vaultNamespaceData),
			"kv_mount":             computedString(vaultKvMountData),
			"auth_mount":           computedString(vaultAuthMountData),
			"cache_ttl_secs":       computedInt64("How long the values fetched through the provider's mappings are served from the Cicada Core memory cache, in seconds (unused by kinds serving no secrets)."),
			"poll_interval_secs":   computedInt64("Seconds between automatic syncs of the filesystems sourced from the provider; `0` syncs only on a manual Refresh (unused by kinds serving no filesystems)."),
			"last_sync":            computedString("When the provider's sourced filesystems last synced (ISO 8601), or null."),
			"created_at":           computedString("Creation time (ISO 8601)."),
			"updated_at":           computedString("Last update time (ISO 8601)."),
		},
	}
}

func (d *providerDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return exactlyOneOf("id", "name")
}

func (d *providerDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m providerDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	provider, ok := lookupByIdOrName(ctx, d.client, nameLookup[client.Provider]{
		label: "Provider", get: "GetProvider", list: "ListProviders",
	}, m.Id, m.Name, &res.Diagnostics)
	if !ok {
		return
	}
	m.Id = types.StringValue(provider.Id)
	m.Name = types.StringValue(provider.Name)
	m.Kind = types.StringValue(provider.Kind)
	m.Serves = stringListValue(ctx, provider.Serves, &res.Diagnostics)
	m.Endpoint = types.StringValue(provider.Endpoint)
	m.AuthEndpoint = types.StringPointerValue(provider.AuthEndpoint)
	m.KmsId = types.StringPointerValue(provider.KmsId)
	m.CredentialId = types.StringPointerValue(provider.CredentialId)
	m.CredentialSet = types.BoolValue(provider.CredentialSet)
	m.EncryptionKey = types.StringPointerValue(provider.EncryptionKey)
	m.TokenPath = types.StringPointerValue(provider.TokenPath)
	m.CertificatePath = types.StringPointerValue(provider.CertificatePath)
	m.CertificateKeyPath = types.StringPointerValue(provider.CertificateKeyPath)
	m.JwtPath = types.StringPointerValue(provider.JwtPath)
	m.Role = types.StringPointerValue(provider.Role)
	m.FederationIdp = types.StringPointerValue(provider.FederationIdp)
	m.FederationProtocol = types.StringPointerValue(provider.FederationProtocol)
	m.ProjectId = types.StringPointerValue(provider.ProjectId)
	m.Namespace = types.StringPointerValue(provider.Namespace)
	m.KvMount = types.StringPointerValue(provider.KvMount)
	m.AuthMount = types.StringPointerValue(provider.AuthMount)
	m.CacheTtlSecs = types.Int64Value(provider.CacheTtlSecs)
	m.PollIntervalSecs = types.Int64Value(provider.PollIntervalSecs)
	m.LastSync = types.StringPointerValue(provider.LastSync)
	m.CreatedAt = types.StringValue(provider.CreatedAt)
	m.UpdatedAt = types.StringValue(provider.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_secret_mapping

type secretMappingDataSource struct{ baseDataSource }

func newSecretMappingDataSource() datasource.DataSource { return &secretMappingDataSource{} }

type secretMappingDataSourceModel struct {
	Id              types.String `tfsdk:"id"`
	Name            types.String `tfsdk:"name"`
	Environment     types.String `tfsdk:"environment"`
	EnvironmentName types.String `tfsdk:"environment_name"`
	ProviderId      types.String `tfsdk:"provider_id"`
	Position        types.Int64  `tfsdk:"position"`
	Mode            types.String `tfsdk:"mode"`
	Path            types.String `tfsdk:"path"`
	Field           types.String `tfsdk:"field"`
	CreatedAt       types.String `tfsdk:"created_at"`
	UpdatedAt       types.String `tfsdk:"updated_at"`
}

func (d *secretMappingDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_secret_mapping"
}

func (d *secretMappingDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up a secret mapping by `id`, or by `name` (plus `environment` when " +
			"several environments hold a mapping of that name: names are only unique within an " +
			"environment, and an ambiguous name is an error).",
		Attributes: map[string]schema.Attribute{
			"id":   lookupString("The secret mapping id (`secmap_...`)."),
			"name": lookupString("The secret mapping name, unique within its environment."),
			"environment": lookupString("The environment the mapping serves. As a lookup key (with `name`), " +
				"by id or path (`app/prod`), keeping that spelling; otherwise the environment id (`env_...`)."),
			"environment_name": computedString("The path of the environment the mapping serves (`app/prod`)."),
			"provider_id":      computedString("The provider (`prov_...`) the mapping resolves through."),
			"position": schema.Int64Attribute{
				MarkdownDescription: "The mapping's place in the environment's fallback chain.",
				Computed:            true,
			},
			"mode": computedString("`Map` (one remote secret holds the name -> value map; on a `Cicada` " +
				"provider, one remote environment) or `Path` (a remote secret per name)."),
			"path":       computedString("The remote location names resolve under (on a `Cicada` provider, the remote environment, by id or path)."),
			"field":      computedString("`Vault` providers, `Path` mode only: the key within each fetched KV secret."),
			"created_at": computedString("Creation time (ISO 8601)."),
			"updated_at": computedString("Last update time (ISO 8601)."),
		},
	}
}

func (d *secretMappingDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return append(exactlyOneOf("id", "name"),
		datasourcevalidator.Conflicting(path.MatchRoot("id"), path.MatchRoot("environment")))
}

func (d *secretMappingDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m secretMappingDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	// Mapping names are unique per environment only (a same-named
	// mapping per environment of a tree is the usual pattern), so a
	// name lookup narrows to `environment` when set and refuses an
	// ambiguous name otherwise.
	lookup := nameLookup[client.SecretMapping]{
		label: "Secret mapping", get: "GetSecretMapping", list: "ListSecretMappings",
		describe: func(sm *client.SecretMapping) string { return sm.Id + " in " + sm.EnvironmentName },
		hint:     "set `environment` (id or path) to pick one, or look it up by `id`.",
	}
	if env := m.Environment; !env.IsNull() {
		// Resolve the id or path the way Core does (a path is
		// normalized: `/app/prod/` is `app/prod`), then narrow on the
		// id; an unknown environment is its own error.
		var e client.Environment
		if err := d.client.Read(ctx, "GetEnvironment", map[string]any{"environment": env.ValueString()}, &e); err != nil {
			res.Diagnostics.AddAttributeError(path.Root("environment"), "Failed to resolve environment "+env.ValueString(), err.Error())
			return
		}
		lookup.narrow = func(sm *client.SecretMapping) bool { return sm.Environment == e.Id }
		lookup.scope = " in environment " + e.Path
	}
	mapping, ok := lookupByIdOrName(ctx, d.client, lookup, m.Id, m.Name, &res.Diagnostics)
	if !ok {
		return
	}
	m.Id = types.StringValue(mapping.Id)
	m.Name = types.StringValue(mapping.Name)
	// A configured `environment` keeps its spelling (id or path).
	if m.Environment.IsNull() {
		m.Environment = types.StringValue(mapping.Environment)
	}
	m.EnvironmentName = types.StringValue(mapping.EnvironmentName)
	m.ProviderId = types.StringValue(mapping.Provider)
	m.Position = types.Int64Value(mapping.Position)
	m.Mode = types.StringValue(mapping.Mode)
	m.Path = types.StringValue(mapping.Path)
	m.Field = types.StringPointerValue(mapping.Field)
	m.CreatedAt = types.StringValue(mapping.CreatedAt)
	m.UpdatedAt = types.StringValue(mapping.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_onboarding_key

type onboardingKeyDataSource struct{ baseDataSource }

func newOnboardingKeyDataSource() datasource.DataSource { return &onboardingKeyDataSource{} }

type onboardingKeyDataSourceModel struct {
	Id                              types.String `tfsdk:"id"`
	Name                            types.String `tfsdk:"name"`
	PublicKey                       types.String `tfsdk:"public_key"`
	PostQuantum                     types.String `tfsdk:"post_quantum"`
	IssuerId                        types.String `tfsdk:"issuer_id"`
	RuleId                          types.String `tfsdk:"rule_id"`
	Enabled                         types.Bool   `tfsdk:"enabled"`
	ExpiresAt                       types.String `tfsdk:"expires_at"`
	Groups                          types.Set    `tfsdk:"groups"`
	CidrWhitelist                   types.Set    `tfsdk:"cidr_whitelist"`
	DeviceKeyMaxAgeSecs             types.Int64  `tfsdk:"device_key_max_age_secs"`
	DeviceDeleteAfterDisconnectSecs types.Int64  `tfsdk:"device_delete_after_disconnect_secs"`
	CreatedAt                       types.String `tfsdk:"created_at"`
	UpdatedAt                       types.String `tfsdk:"updated_at"`
}

func (d *onboardingKeyDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_onboarding_key"
}

func (d *onboardingKeyDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up an onboarding key by `id`. The private key is never readable.",
		Attributes: map[string]schema.Attribute{
			"id":                                  schema.StringAttribute{MarkdownDescription: "The onboarding key id (`onbkey_...`).", Required: true},
			"name":                                computedString("The onboarding key name."),
			"public_key":                          computedString("The public key; empty for a key bound to a trusted issuer rule."),
			"post_quantum":                        computedString("The fingerprint of the key's post-quantum (ML-DSA-65) key once it is enrolled (Core enrolls the keys it makes at creation), with `public_key` the key's registration string `<public key>.<fingerprint>`; null for a key which is not, and for a key bound to a trusted issuer rule."),
			"issuer_id":                           computedString("The trusted issuer a key bound to a rule is presented through (platform tokens); empty for a key pair."),
			"rule_id":                             computedString("The rule of `issuer_id` the token has to match; empty for a key pair."),
			"enabled":                             computedBool("Whether the key can onboard devices."),
			"expires_at":                          computedString("Expiry time (ISO 8601), or null."),
			"groups":                              computedStringSet("Groups given to onboarded devices."),
			"cidr_whitelist":                      computedStringSet("Source ip whitelist (CIDR ranges / bare ips) for requests presenting the key; empty allows all ips."),
			"device_key_max_age_secs":             computedInt64("The `key_max_age_secs` given to devices onboarded with the key; `0` means their keys never expire."),
			"device_delete_after_disconnect_secs": computedInt64("The `delete_after_disconnect_secs` given to devices onboarded with the key; `0` means they are kept however long they are gone."),
			"created_at":                          computedString("Creation time (ISO 8601)."),
			"updated_at":                          computedString("Last update time (ISO 8601)."),
		},
	}
}

func (d *onboardingKeyDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m onboardingKeyDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	var key client.OnboardingKey
	if err := d.client.Read(ctx, "GetOnboardingKey", map[string]any{"id": m.Id.ValueString()}, &key); err != nil {
		res.Diagnostics.AddError("Failed to read onboarding key", err.Error())
		return
	}
	m.Id = types.StringValue(key.Id)
	m.Name = types.StringValue(key.Name)
	m.PublicKey = types.StringValue(key.PublicKey)
	m.PostQuantum = stringPtrValue(key.PostQuantum)
	m.IssuerId = types.StringValue(key.IssuerId)
	m.RuleId = types.StringValue(key.RuleId)
	m.Enabled = types.BoolValue(key.Enabled)
	m.ExpiresAt = stringPtrValue(key.ExpiresAt)
	m.Groups = stringSetValue(ctx, key.Groups, &res.Diagnostics)
	m.CidrWhitelist = stringSetValue(ctx, key.CidrWhitelist, &res.Diagnostics)
	m.DeviceKeyMaxAgeSecs = types.Int64Value(key.DeviceKeyMaxAgeSecs)
	m.DeviceDeleteAfterDisconnectSecs = types.Int64Value(key.DeviceDeleteAfterDisconnectSecs)
	m.CreatedAt = types.StringValue(key.CreatedAt)
	m.UpdatedAt = types.StringValue(key.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_user

type userDataSource struct{ baseDataSource }

func newUserDataSource() datasource.DataSource { return &userDataSource{} }

type userDataSourceModel struct {
	Id            types.String `tfsdk:"id"`
	Username      types.String `tfsdk:"username"`
	Avatar        types.String `tfsdk:"avatar"`
	Enabled       types.Bool   `tfsdk:"enabled"`
	Groups        types.Set    `tfsdk:"groups"`
	Admin         types.Bool   `tfsdk:"admin"`
	CidrWhitelist types.Set    `tfsdk:"cidr_whitelist"`
	// The login state: booleans and links, never a credential.
	PasswordSet     types.Bool           `tfsdk:"password_set"`
	Totp            types.Bool           `tfsdk:"totp"`
	Passkey         types.Bool           `tfsdk:"passkey"`
	ExternalSkip2fa types.Bool           `tfsdk:"external_skip_2fa"`
	ExternalLogins  []externalLoginModel `tfsdk:"external_logins"`
	Workload        *userWorkloadModel   `tfsdk:"workload"`
	CreatedAt       types.String         `tfsdk:"created_at"`
	UpdatedAt       types.String         `tfsdk:"updated_at"`
}

// externalLoginModel is a user's link to a login provider.
type externalLoginModel struct {
	ProviderId types.String `tfsdk:"provider_id"`
	Kind       types.String `tfsdk:"kind"`
	ExternalId types.String `tfsdk:"external_id"`
	Groups     types.Set    `tfsdk:"groups"`
	CreatedAt  types.String `tfsdk:"created_at"`
}

// userWorkloadModel marks the user of a workload identity rule.
type userWorkloadModel struct {
	IssuerId    types.String `tfsdk:"issuer_id"`
	RuleId      types.String `tfsdk:"rule_id"`
	LastSubject types.String `tfsdk:"last_subject"`
}

func (d *userDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_user"
}

func (d *userDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up a user by `id` or `username`.",
		Attributes: map[string]schema.Attribute{
			"id":                lookupString("The user id (`user_...`)."),
			"username":          lookupString("The username."),
			"avatar":            computedString("Avatar URL, or empty."),
			"enabled":           computedBool("Whether the user is enabled."),
			"groups":            computedStringSet("The groups the user belongs to."),
			"admin":             computedBool("Whether the user is an admin, holding every capability on everything and the powers no capability grants."),
			"cidr_whitelist":    computedStringSet("Source ip whitelist (CIDR ranges / bare ips) for the user's logins and API calls; empty allows all ips."),
			"password_set":      computedBool("Whether the user has a password set."),
			"totp":              computedBool("Whether the user is enrolled in TOTP 2FA."),
			"passkey":           computedBool("Whether the user is enrolled in passkey 2FA."),
			"external_skip_2fa": computedBool("Whether the user's external logins skip 2FA."),
			"external_logins": schema.ListNestedAttribute{
				MarkdownDescription: "The login providers linked to the user.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"provider_id": computedString("The auth id of the login provider (a stored provider's, or `oidc` / `github` / `google` for one from the Core config)."),
					"kind":        computedString("`Oidc`, `Github` or `Google`."),
					"external_id": computedString("The user's id at the provider (the OIDC subject, the GitHub / Google user id)."),
					"groups":      computedStringSet("The groups the login mapped onto the user (OIDC group mapping)."),
					"created_at":  computedString("When the login was linked (ISO 8601)."),
				}},
			},
			"workload": schema.SingleNestedAttribute{
				MarkdownDescription: "On the user of a workload identity rule (see `cicada_trusted_issuer`): the " +
					"`issuer_id`, the `rule_id` and the `last_subject` (the `sub` of the latest token exchanged " +
					"for the user). Null on every other user.",
				Computed: true,
				Attributes: map[string]schema.Attribute{
					"issuer_id":    computedString("The auth id of the trusted issuer the rule belongs to."),
					"rule_id":      computedString("The id of the rule within the issuer."),
					"last_subject": computedString("The subject (`sub`) of the latest token exchanged for the user."),
				},
			},
			"created_at": computedString("Creation time (ISO 8601)."),
			"updated_at": computedString("Last update time (ISO 8601)."),
		},
	}
}

func (d *userDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return exactlyOneOf("id", "username")
}

func (d *userDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m userDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	lookup := m.Id
	if lookup.IsNull() {
		lookup = m.Username
	}
	var user client.User
	if err := d.client.Read(ctx, "GetUser", map[string]any{"id": lookup.ValueString()}, &user); err != nil {
		res.Diagnostics.AddError("Failed to read user", err.Error())
		return
	}
	m.Id = types.StringValue(user.Id)
	m.Username = types.StringValue(user.Username)
	m.Avatar = types.StringValue(user.Avatar)
	m.Enabled = types.BoolValue(user.Enabled)
	m.Groups = stringSetValue(ctx, user.Groups, &res.Diagnostics)
	m.Admin = types.BoolValue(user.Admin)
	m.CidrWhitelist = stringSetValue(ctx, user.CidrWhitelist, &res.Diagnostics)
	m.PasswordSet = types.BoolValue(user.Password)
	m.Totp = types.BoolValue(user.Totp)
	m.Passkey = types.BoolValue(user.Passkey)
	m.ExternalSkip2fa = types.BoolValue(user.ExternalSkip2fa)
	m.ExternalLogins = make([]externalLoginModel, 0, len(user.ExternalLogins))
	for _, login := range user.ExternalLogins {
		m.ExternalLogins = append(m.ExternalLogins, externalLoginModel{
			ProviderId: types.StringValue(login.ProviderId),
			Kind:       types.StringValue(login.Kind),
			ExternalId: types.StringValue(login.ExternalId),
			Groups:     stringSetValue(ctx, login.Groups, &res.Diagnostics),
			CreatedAt:  types.StringValue(login.CreatedAt),
		})
	}
	m.Workload = nil
	if w := user.Workload; w != nil {
		m.Workload = &userWorkloadModel{
			IssuerId:    types.StringValue(w.IssuerId),
			RuleId:      types.StringValue(w.RuleId),
			LastSubject: types.StringValue(w.LastSubject),
		}
	}
	m.CreatedAt = types.StringValue(user.CreatedAt)
	m.UpdatedAt = types.StringValue(user.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_environment

type environmentDataSource struct{ baseDataSource }

func newEnvironmentDataSource() datasource.DataSource { return &environmentDataSource{} }

type environmentDataSourceModel struct {
	Id               types.String `tfsdk:"id"`
	Name             types.String `tfsdk:"name"`
	Path             types.String `tfsdk:"path"`
	Parent           types.String `tfsdk:"parent"`
	Description      types.String `tfsdk:"description"`
	EncryptionKey    types.String `tfsdk:"encryption_key"`
	UnrotatedSecrets types.Int64  `tfsdk:"unrotated_secrets"`
	Capabilities     types.List   `tfsdk:"capabilities"`
	// The environment's own retention, null when it inherits one.
	CheckpointRetention types.Int64  `tfsdk:"checkpoint_retention"`
	CreatedAt           types.String `tfsdk:"created_at"`
	UpdatedAt           types.String `tfsdk:"updated_at"`
}

func (d *environmentDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_environment"
}

func (d *environmentDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Look up a secret environment by `id`, `path` or `name`. Environments form a " +
			"tree addressed by path (`app/prod`); a child inherits its ancestors' secrets, so interpolation " +
			"(`cicada_node` with `environments`), mounts and the Vault API reading `app/prod` see `app`'s " +
			"secrets beneath its own (the `cicada_secret` data source looks a secret up only in the " +
			"environment that holds it). `name` alone only finds a root environment (a root's path is its " +
			"name): look nested environments up by `path`.",
		Attributes: map[string]schema.Attribute{
			"id":                   lookupString("The environment id (`env_...`)."),
			"path":                 lookupString("The environment path: its ancestors' names and its own joined by `/`, root first (`app/prod`). A root's path is its name."),
			"name":                 lookupString("The environment's leaf name, unique among siblings. As a lookup key it only finds a root environment (a nested `prod` is `app/prod`, use `path`)."),
			"parent":               computedString("The parent environment id (`env_...`), or null for a root."),
			"description":          computedString("The environment description."),
			"encryption_key":       computedString("The environment-wide encryption key id, or null."),
			"unrotated_secrets":    computedInt64("The number of secrets (archived included) still encrypted under a key other than `encryption_key`. Nonzero marks an unfinished / failed key rotation."),
			"capabilities":         computedStringList("The capabilities the caller holds on the environment (`secret:read`, `secret:write`, ...), in catalog order."),
			"checkpoint_retention": computedInt64("The number of checkpoints without a name that each secret in the environment keeps, if the secret has no value. Null if the secrets use the Cicada default."),
			"created_at":           computedString("Creation time (ISO 8601)."),
			"updated_at":           computedString("Last update time (ISO 8601)."),
		},
	}
}

func (d *environmentDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return exactlyOneOf("id", "name", "path")
}

func (d *environmentDataSource) Read(ctx context.Context, req datasource.ReadRequest, res *datasource.ReadResponse) {
	var m environmentDataSourceModel
	res.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if res.Diagnostics.HasError() {
		return
	}
	// GetEnvironment takes an id or a path. A name is a path too,
	// but only a root's: nested environments 404 on it.
	lookup := m.Id
	if lookup.IsNull() {
		lookup = m.Path
	}
	if lookup.IsNull() {
		lookup = m.Name
	}
	var env client.Environment
	if err := d.client.Read(ctx, "GetEnvironment", map[string]any{"environment": lookup.ValueString()}, &env); err != nil {
		detail := err.Error()
		if client.IsNotFound(err) && m.Id.IsNull() && m.Path.IsNull() {
			detail += "\n\n`name` only finds a root environment (a root's path is its name); look a nested environment up by `path`."
		}
		res.Diagnostics.AddError("Failed to read environment", detail)
		return
	}
	// The configured lookup value keeps its spelling; only the
	// attributes not used for the lookup are filled from the API.
	if m.Id.IsNull() {
		m.Id = types.StringValue(env.Id)
	}
	if m.Name.IsNull() {
		m.Name = types.StringValue(env.Name)
	}
	if m.Path.IsNull() {
		m.Path = types.StringValue(env.Path)
	}
	m.Parent = types.StringPointerValue(env.Parent)
	m.Description = types.StringValue(env.Description)
	m.EncryptionKey = types.StringPointerValue(env.EncryptionKey)
	m.UnrotatedSecrets = types.Int64Value(env.UnrotatedSecrets)
	m.CheckpointRetention = types.Int64PointerValue(env.CheckpointRetention)
	m.Capabilities =
		stringListValue(ctx, env.Capabilities, &res.Diagnostics)
	m.CreatedAt = types.StringValue(env.CreatedAt)
	m.UpdatedAt = types.StringValue(env.UpdatedAt)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_environments

type environmentsDataSource struct{ baseDataSource }

func newEnvironmentsDataSource() datasource.DataSource { return &environmentsDataSource{} }

type environmentModel struct {
	Id               types.String `tfsdk:"id"`
	Name             types.String `tfsdk:"name"`
	Parent           types.String `tfsdk:"parent"`
	Path             types.String `tfsdk:"path"`
	Description      types.String `tfsdk:"description"`
	EncryptionKey    types.String `tfsdk:"encryption_key"`
	UnrotatedSecrets types.Int64  `tfsdk:"unrotated_secrets"`
	Capabilities     types.List   `tfsdk:"capabilities"`
}

type environmentsDataSourceModel struct {
	Environments []environmentModel `tfsdk:"environments"`
}

func (d *environmentsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_environments"
}

func (d *environmentsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "List the secret environments, sorted by path so the listing reads as a tree " +
			"(each parent right above its children).",
		Attributes: map[string]schema.Attribute{
			"environments": schema.ListNestedAttribute{
				MarkdownDescription: "The environments.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id":                computedString("The environment id (`env_...`)."),
						"name":              computedString("The environment's leaf name, unique among siblings."),
						"parent":            computedString("The parent environment id (`env_...`), or null for a root."),
						"path":              computedString("The environment path: ancestor names and its own joined by `/`, root first (`app/prod`)."),
						"description":       computedString("The environment description."),
						"encryption_key":    computedString("The environment-wide encryption key id, or null."),
						"unrotated_secrets": computedInt64("The number of secrets (archived included) still encrypted under a key other than `encryption_key`. Nonzero marks an unfinished / failed key rotation."),
						"capabilities":      computedStringList("The capabilities the caller holds on the environment (`secret:read`, `secret:write`, ...), in catalog order."),
					},
				},
			},
		},
	}
}

func (d *environmentsDataSource) Read(ctx context.Context, _ datasource.ReadRequest, res *datasource.ReadResponse) {
	// limit 0 disables pagination: the data source exposes every environment
	// the api key's user may read (all of them for an admin).
	var envs []client.Environment
	if err := d.client.Read(ctx, "ListEnvironments", map[string]any{"limit": 0}, &envs); err != nil {
		res.Diagnostics.AddError("Failed to list environments", err.Error())
		return
	}
	m := environmentsDataSourceModel{Environments: make([]environmentModel, 0, len(envs))}
	for _, e := range envs {
		m.Environments = append(m.Environments, environmentModel{
			Id:               types.StringValue(e.Id),
			Name:             types.StringValue(e.Name),
			Parent:           types.StringPointerValue(e.Parent),
			Path:             types.StringValue(e.Path),
			Description:      types.StringValue(e.Description),
			EncryptionKey:    types.StringPointerValue(e.EncryptionKey),
			UnrotatedSecrets: types.Int64Value(e.UnrotatedSecrets),
			Capabilities: stringListValue(
				ctx, e.Capabilities, &res.Diagnostics,
			),
		})
	}
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}
