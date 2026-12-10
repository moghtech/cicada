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
		MarkdownDescription: "Reads a filesystem by `id` or `name`. Refer to " +
			"[Filesystems](https://docs.mogh.tech/cicada/docs/filesystems).",
		Attributes: map[string]schema.Attribute{
			"id":   lookupString("The id of the filesystem (`fs_...`)."),
			"name": lookupString("The name of the filesystem."),
			"checkpointing": computedString("The checkpoint mode of the files on the filesystem: `Enabled` or " +
				"`Disabled`."),
			"interpolation":   computedString("The interpolation mode of the files on the filesystem."),
			"encryption_key":  computedString("The id of the encryption key of the files on the filesystem."),
			"unrotated_nodes": computedInt64("The number of nodes that use a key that is not `encryption_key`."),
			"checkpoint_retention": computedInt64("The number of checkpoints without a name that each file keeps, " +
				"if the file and its folders have no value. It is null if the files use the Cicada default."),
			"capabilities": computedStringList("The capabilities that the user of the provider has on the " +
				"filesystem, for example `file:write`."),
			"provider_id": computedString("The provider (`prov_...`) that is the source of the files, or null."),
			"repo":        computedString("The source on the provider, or null."),
			"link":        computedString("The URL of the source, or null."),
			"git_ref": computedString("For a `Git` source, the branch or tag to sync, or null for the HEAD of the " +
				"repository."),
			"subpath": computedString("The folder or file of the source to sync. Empty for the root of the source."),
			"source_environments": computedStringList("For a `Cicada` source, the environments on the other Cicada " +
				"that render the files, in sequence."),
			"synced_commit": computedString("For a filesystem with a source, the commit or the revision of the " +
				"last sync, or null."),
			"last_sync": computedString("For a filesystem with a source, the date and time of the last sync (ISO " +
				"8601), or null."),
			"last_error": computedString("For a filesystem with a source, the error of the last sync, or null if " +
				"the last sync had no error."),
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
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
		MarkdownDescription: "Reads a file or a folder by `id`, or by `filesystem` and `path`. Set `interpolated = " +
			"true` to read the contents of a file with its secrets. Refer to [Files and " +
			"folders](https://docs.mogh.tech/cicada/docs/integrations/terraform#files-and-folders).",
		Attributes: map[string]schema.Attribute{
			"id": lookupString("The id of the node (`node_...`)."),
			"filesystem": schema.StringAttribute{
				MarkdownDescription: "The id of the filesystem (`fs_...`). It is necessary with `path`.",
				Optional:            true,
				Computed:            true,
			},
			"path": schema.StringAttribute{
				MarkdownDescription: "The path of the node on the filesystem, for example `/config/app.env`.",
				Optional:            true,
			},
			"interpolated": schema.BoolAttribute{
				MarkdownDescription: "If `true`, Cicada replaces the placeholders in `data` with the values of the " +
					"secrets. The default is `false`. Refer to [Interpolation and environment " +
					"layering](https://docs.mogh.tech/cicada/docs/filesystems#interpolation-and-environment-layering).",
				Optional: true,
			},
			"environments": schema.ListAttribute{
				MarkdownDescription: "The environments (id or path) for the interpolation, in sequence. If two " +
					"environments have the same secret name, Cicada uses the last environment.",
				ElementType: types.StringType,
				Optional:    true,
			},
			"parent":         computedInt64("The inode number of the parent folder."),
			"name":           computedString("The name of the node."),
			"kind":           computedString("The kind of the node: `File` or `Folder`."),
			"perm":           computedString("The Unix permissions in octal, for example `0644`."),
			"checkpointing":  computedString("The checkpoint mode."),
			"interpolation":  computedString("The interpolation mode."),
			"data":           schema.StringAttribute{MarkdownDescription: "The contents of the file.", Computed: true, Sensitive: true},
			"encryption_key": computedString("The id of the encryption key of the data."),
			"synced_oid":     computedString("For a filesystem with a `Git` source, the git blob of the data, or null."),
			"inode":          computedInt64("The inode number of the node."),
			"checkpoint_retention": computedInt64("The number of checkpoints without a name that the file keeps. " +
				"On a folder, the value for the files in the folder. It is null if the node uses a different value."),
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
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
		MarkdownDescription: "Reads a secret by `id`, or by `name` and `environment`. The data source does not " +
			"find inherited secrets. Refer to [Environments and " +
			"secrets](https://docs.mogh.tech/cicada/docs/environments).",
		Attributes: map[string]schema.Attribute{
			"id":   lookupString("The id of the secret (`secret_...`)."),
			"name": lookupString("The name of the secret. It is necessary with `environment`."),
			"environment": lookupString("The environment of the secret, by id or path. It is necessary with " +
				"`name`."),
			"environment_name": computedString("The path of the environment, for example `app/prod`."),
			"description":      computedString("The description of the secret."),
			"data":             schema.StringAttribute{MarkdownDescription: "The value of the secret.", Computed: true, Sensitive: true},
			"encryption_key":   computedString("The id of the encryption key of the secret."),
			"checkpoint_retention": computedInt64("The number of checkpoints without a name that the secret keeps. " +
				"It is null if the secret uses a different value."),
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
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
		MarkdownDescription: "Reads a policy by `id` or `name`. Refer to " +
			"[Policies](https://docs.mogh.tech/cicada/docs/access-control#policies).",
		Attributes: map[string]schema.Attribute{
			"id":      lookupString("The id of the policy (`policy_...`)."),
			"name":    lookupString("The name of the policy."),
			"enabled": computedBool("If `true`, the policy gives its access."),
			"groups": computedStringSet("The groups that get the access of the policy. `[\"*\"]` gives the access " +
				"to all users and devices."),
			"roles": computedStringSet("The roles of the policy: a built-in role by its name, or a `cicada_role` " +
				"by its id."),
			"role_names": computedStringSet("The names of `roles`."),
			"capabilities": computedStringSet("More capabilities of the policy, together with the capabilities of " +
				"`roles`."),
			"effective_capabilities": computedStringSet("The capabilities that the policy gives: the capabilities " +
				"of `roles` and `capabilities` that have a scope on the policy."),
			"environments": computedStringSet("The scope of the environment capabilities: environment ids, subtree " +
				"entries (`\"<id>/*\"`), or `[\"*\"]` for all environments."),
			"environment_names": computedStringSet("The paths of `environments`."),
			"filesystems": computedStringSet("The scope of the file and filesystem capabilities: filesystem ids, " +
				"path entries (`\"<id>/<path>\"` or `\"<id>/<path>/*\"`), or `[\"*\"]` for all filesystems."),
			"filesystem_names": computedStringSet("The names of `filesystems`."),
			"encryption_keys": computedStringSet("The scope of the encryption key capabilities: key ids, or " +
				"`[\"*\"]` for all keys."),
			"encryption_key_names": computedStringSet("The names of `encryption_keys`."),
			"providers": computedStringSet("The scope of the provider capabilities: provider ids, or `[\"*\"]` for " +
				"all providers."),
			"provider_names": computedStringSet("The names of `providers`."),
			"managed_groups": computedStringSet("The scope of the device, onboarding key, user, and policy " +
				"capabilities: group names, prefix entries (`\"<prefix>/*\"`), or `[\"*\"]` for all groups."),
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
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
		MarkdownDescription: "Reads a built-in role or a custom role by `id` or `name`. Refer to " +
			"[Roles](https://docs.mogh.tech/cicada/docs/access-control#roles).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The id of the role (`role_...`). A policy gives a custom role by its id, and " +
					"a built-in role by its `name`.",
				Optional:   true,
				Computed:   true,
				Validators: []validator.String{roleId},
			},
			"name":        lookupString("The name of the role."),
			"description": computedString("The description of the role."),
			"builtin":     computedBool("If `true`, the role is a built-in role of Cicada."),
			"auto_update": computedBool("For a built-in role, if `true`, Cicada keeps the role at its built-in " +
				"values. It is `false` for a custom role."),
			"includes": computedStringSet("For a built-in role at its built-in values, the built-in roles that it " +
				"includes. It is empty for the other roles."),
			"capabilities": computedStringSet("The capabilities of the role."),
			"policies":     computedStringSet("The ids of the policies that give the role (`policy_...`)."),
			"created_at":   computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at":   computedString("The date and time of the last change (ISO 8601)."),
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
		MarkdownDescription: "Reads a device by `id`. Refer to [Managing " +
			"devices](https://docs.mogh.tech/cicada/docs/setup/connect-devices#managing-devices).",
		Attributes: map[string]schema.Attribute{
			"id":          schema.StringAttribute{MarkdownDescription: "The id of the device (`dev_...`).", Required: true},
			"name":        computedString("The name of the device."),
			"public_keys": computedStringSet("The public keys of the device at this time."),
			"enabled":     computedBool("If `true`, the device has access."),
			"groups":      computedStringSet("The groups of the device."),
			"cidr_whitelist": computedStringSet("The CIDR ranges or IP addresses from which Cicada accepts the " +
				"requests of the device. An empty set accepts all addresses."),
			"key_max_age_secs": computedInt64("The time that each public key of the device can authenticate, in " +
				"seconds. `0` sets no limit."),
			"delete_after_disconnect_secs": computedInt64("The time after which Cicada deletes a disconnected " +
				"device, in seconds. `0` keeps the device."),
			"connected": computedBool("If `true`, the device has a websocket connection to Cicada at this time."),
			"periphery_version": computedString("The version of the agent of the device, for example the Periphery " +
				"version. It is null while the device has no connection."),
			"agent": computedString("The agent of the device: `cicada_loader` for an application that loads its " +
				"configuration from Cicada. It is null for Periphery and while the device has no connection."),
			"last_seen_at": computedString("The last time that Cicada got data from the device (ISO 8601), or null."),
			"public_key_details": schema.ListNestedAttribute{
				MarkdownDescription: "The public keys of the device, with their fingerprints and their dates.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"public_key": computedString("The public key (Ed25519, base64 SPKI)."),
					"post_quantum": computedString("The fingerprint of the post-quantum key (ML-DSA-65) after the " +
						"enrollment of the key, or null."),
					"created_at": computedString("The date and time that Cicada added the key (ISO 8601)."),
					"expires_at": computedString("The date and time after which the key cannot authenticate (ISO " +
						"8601), or null."),
				}},
			},
			"mounts": schema.ListNestedAttribute{
				MarkdownDescription: "The mounts of the connected device. It is empty while the device has no " +
					"connection. Refer to [Mounting on " +
					"devices](https://docs.mogh.tech/cicada/docs/delivery/mounts).",
				Computed: true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"filesystem": computedString("The filesystem of the mount (id or name), or null for an " +
						"environment mount."),
					"environments": computedStringList("The environments of the mount (id or path), in sequence."),
					"kind": computedString("The kind of the mount: `Tmpfs`, `Fuse`, `EnvFile`, `SecretDir`, " +
						"`KubernetesSecret`, `KubernetesConfigMap` or `Loader`."),
					"mountpoint": computedString("The mountpoint on the device. For a `Loader`, the Cicada path or " +
						"`.env`."),
					"rw": computedBool("If `true`, the mount sends local changes to Cicada."),
				}},
			},
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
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
		MarkdownDescription: "Reads an encryption key by `id` or `name`. Refer to [Encryption " +
			"keys](https://docs.mogh.tech/cicada/docs/encryption).",
		Attributes: map[string]schema.Attribute{
			"id":          lookupString("The id of the encryption key (`enckey_...`)."),
			"name":        lookupString("The name of the encryption key."),
			"kind":        computedString("The kind of the key: `Memory`, `Disk`, `Database`, `External`, or `Split`."),
			"cipher":      computedString("The cipher of the key: `XChaCha20Poly1305` or `Aes256Gcm`."),
			"path":        computedString("For a `Disk` key, the path of the key file. It is null for an `External` key."),
			"provider_id": computedString("For an `External` key, the provider that holds the key (`prov_...`)."),
			"key_id": computedString("For an `External` key on an `OvhKms` or `Cicada` provider, the key that " +
				"wraps the master key."),
			"parts": computedStringList("For a `Split` key, the parts (`enckey_...`), in sequence. It is empty for " +
				"the other kinds."),
			"part_names": computedStringList("The names of `parts`, in the same sequence."),
			"default":    computedBool("If `true`, Cicada uses this key for new data without a specified key."),
			"app":        computedBool("If `true`, this key is the app key."),
			"kms":        computedBool("If `true`, other Cicada servers can wrap their keys with this key."),
			"unrotated_app_secrets": computedInt64("On the app key, the number of app secrets that use a different " +
				"key."),
			"unconverted_items": computedInt64("The number of items of the key that use a different cipher."),
			"initialized":       computedBool("If `true`, the key is in the memory of Cicada."),
			"self_loading": computedBool("If `true`, the key loads automatically after a start of Cicada. It is " +
				"`false` for a `Memory` key and for the keys that load through a `Memory` key."),
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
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
		MarkdownDescription: "Reads a provider by `id` or `name`. Refer to " +
			"[Providers](https://docs.mogh.tech/cicada/docs/providers).",
		Attributes: map[string]schema.Attribute{
			"id":   lookupString("The id of the provider (`prov_...`)."),
			"name": lookupString("The name of the provider."),
			"kind": computedString("The kind of the provider: `OvhKms`, `Barbican`, `Vault` (also OpenBao), " +
				"`Cicada`, or `Git`."),
			"serves": computedStringList("The resource types that the provider supplies: `EncryptionKeys`, " +
				"`Secrets`, or `Filesystems`."),
			"endpoint": computedString("The address of the system that the provider connects to."),
			"auth_endpoint": computedString("For `Barbican`, the Keystone endpoint. For `OvhKms`, the OAuth2 token " +
				"endpoint of a service account, or null for the default."),
			"kms_id": computedString("For `OvhKms` only. The id of the KMS domain (UUID)."),
			"credential_id": computedString("The id part of the credential, for example the AppRole role id of a " +
				"`Vault` provider."),
			"credential_set": computedBool("If `true`, Cicada keeps a credential for the provider. Cicada does not " +
				"show the credential."),
			"encryption_key": computedString("The encryption key of the credential, if Cicada keeps the credential."),
			"token_path":     computedString("The path of the credential file on the Cicada host, or null."),
			"certificate_path": computedString("For `OvhKms` only. The path of the PEM file of the mTLS access " +
				"certificate on the Cicada host."),
			"certificate_key_path": computedString("For `OvhKms` only. The path of the PEM file of the private key " +
				"of the certificate on the Cicada host."),
			"jwt_path": computedString("The path of the JWT file of the workload identity on the Cicada host, or " +
				"null."),
			"role": computedString("For `Vault` with `jwt_path`, the role of the JWT login."),
			"federation_idp": computedString("For `Barbican` with `jwt_path`, the id of the Keystone identity " +
				"provider."),
			"federation_protocol": computedString("For `Barbican` with `jwt_path`, the id of the federation " +
				"protocol, or null for `openid`."),
			"project_id": computedString("For `Barbican` with `jwt_path`, the id of the project for the Keystone " +
				"token."),
			"namespace":  computedString("For `Vault` only. The Vault namespace, or null for the root namespace."),
			"kv_mount":   computedString("For `Vault` only. The path of the KV v2 mount, or null."),
			"auth_mount": computedString("For `Vault` only. The path of the auth method, or null for the default."),
			"cache_ttl_secs": computedInt64("The time that Cicada keeps the values of mappings in its cache, in " +
				"seconds."),
			"poll_interval_secs": computedInt64("The time between two syncs of the filesystems of the provider, in " +
				"seconds. `0` syncs only on a manual refresh."),
			"last_sync": computedString("The date and time of the last sync of the filesystems of the provider " +
				"(ISO 8601), or null."),
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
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
		MarkdownDescription: "Reads a secret mapping by `id`, or by `name` and `environment`. Refer to [External " +
			"secret providers](https://docs.mogh.tech/cicada/docs/environments#external-secret-providers).",
		Attributes: map[string]schema.Attribute{
			"id":               lookupString("The id of the secret mapping (`secmap_...`)."),
			"name":             lookupString("The name of the mapping."),
			"environment":      lookupString("The environment of the mapping, by id or path."),
			"environment_name": computedString("The path of the environment, for example `app/prod`."),
			"provider_id":      computedString("The provider of the mapping (`prov_...`)."),
			"position": schema.Int64Attribute{
				MarkdownDescription: "The position of the mapping in the sequence of the environment.",
				Computed:            true,
			},
			"mode":       computedString("The mode: `Map` or `Path`."),
			"path":       computedString("The location in the store."),
			"field":      computedString("For `Vault` in `Path` mode, the key of the value in each KV secret."),
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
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
		MarkdownDescription: "Reads an onboarding key by `id`. Cicada does not show the private key. Refer to " +
			"[Onboard with an onboarding " +
			"key](https://docs.mogh.tech/cicada/docs/setup/connect-devices#onboard-with-an-onboarding-key).",
		Attributes: map[string]schema.Attribute{
			"id":         schema.StringAttribute{MarkdownDescription: "The id of the onboarding key (`onbkey_...`).", Required: true},
			"name":       computedString("The name of the onboarding key."),
			"public_key": computedString("The public key, or empty for a key with a rule."),
			"post_quantum": computedString("The fingerprint of the post-quantum key (ML-DSA-65) of the key, or " +
				"null."),
			"issuer_id": computedString("For a key with a rule, the trusted issuer of the rule. It is empty for a " +
				"key pair."),
			"rule_id":    computedString("The trusted issuer rule of the key. It is empty for a key pair."),
			"enabled":    computedBool("If `true`, devices can onboard with the key."),
			"expires_at": computedString("The expiry time (ISO 8601), or null for no expiry."),
			"groups":     computedStringSet("The groups of the devices that onboard with this key."),
			"cidr_whitelist": computedStringSet("The CIDR ranges or IP addresses from which Cicada accepts this " +
				"key. An empty set accepts all addresses."),
			"device_key_max_age_secs": computedInt64("The `key_max_age_secs` of the devices that onboard with this " +
				"key. `0` sets no limit."),
			"device_delete_after_disconnect_secs": computedInt64("The `delete_after_disconnect_secs` of the " +
				"devices that onboard with this key. `0` keeps the devices."),
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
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
		MarkdownDescription: "Reads a user by `id` or `username`. Refer to " +
			"[Users](https://docs.mogh.tech/cicada/docs/access-control#users).",
		Attributes: map[string]schema.Attribute{
			"id":       lookupString("The id of the user (`user_...`)."),
			"username": lookupString("The username."),
			"avatar":   computedString("The URL of the avatar image, or empty."),
			"enabled":  computedBool("If `true`, the user can log in and use the API."),
			"groups":   computedStringSet("The groups of the user."),
			"admin":    computedBool("If `true`, the user is an admin and has all capabilities."),
			"cidr_whitelist": computedStringSet("The CIDR ranges or IP addresses from which Cicada accepts the " +
				"logins and requests of the user. An empty set accepts all addresses."),
			"password_set":      computedBool("If `true`, the user has a password."),
			"totp":              computedBool("If `true`, the user has TOTP 2FA."),
			"passkey":           computedBool("If `true`, the user has passkey 2FA."),
			"external_skip_2fa": computedBool("If `true`, the external logins of the user do not use 2FA."),
			"external_logins": schema.ListNestedAttribute{
				MarkdownDescription: "The login providers of the user.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"provider_id": computedString("The id of the login provider in the auth API."),
					"kind":        computedString("The kind of the login provider: `Oidc`, `Github`, or `Google`."),
					"external_id": computedString("The id of the user at the provider."),
					"groups":      computedStringSet("The groups that the login gave to the user."),
					"created_at": computedString("The date and time of the first login with the provider (ISO " +
						"8601)."),
				}},
			},
			"workload": schema.SingleNestedAttribute{
				MarkdownDescription: "For the user of a trusted issuer rule, the issuer, the rule, and the last " +
					"subject. Refer to [Workload " +
					"users](https://docs.mogh.tech/cicada/docs/setup/authentication#workload-users).",
				Computed: true,
				Attributes: map[string]schema.Attribute{
					"issuer_id":    computedString("The id of the trusted issuer in the auth API."),
					"rule_id":      computedString("The id of the rule."),
					"last_subject": computedString("The subject (`sub`) of the last token of the user."),
				},
			},
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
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
		MarkdownDescription: "Reads an environment by `id`, `path`, or `name`. Refer to " +
			"[Environments](https://docs.mogh.tech/cicada/docs/environments#environments).",
		Attributes: map[string]schema.Attribute{
			"id":   lookupString("The id of the environment (`env_...`)."),
			"path": lookupString("The path of the environment, for example `app/prod`."),
			"name": lookupString("The name of the environment. With `name`, the data source finds only a root " +
				"environment. For a different environment, use `path`."),
			"parent":            computedString("The id of the parent environment (`env_...`), or null for a root environment."),
			"description":       computedString("The description of the environment."),
			"encryption_key":    computedString("The id of the encryption key of the environment, or null."),
			"unrotated_secrets": computedInt64("The number of secrets that use a key that is not `encryption_key`."),
			"capabilities": computedStringList("The capabilities that the user of the provider has on the " +
				"environment, for example `secret:read`."),
			"checkpoint_retention": computedInt64("The number of checkpoints without a name that each secret of " +
				"the environment keeps, if the secret has no value. It is null if the secrets use the Cicada " +
				"default."),
			"created_at": computedString("The date and time that Cicada made it (ISO 8601)."),
			"updated_at": computedString("The date and time of the last change (ISO 8601)."),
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
		MarkdownDescription: "Reads all environments, in the sequence of their paths. Refer to " +
			"[Environments](https://docs.mogh.tech/cicada/docs/environments#environments).",
		Attributes: map[string]schema.Attribute{
			"environments": schema.ListNestedAttribute{
				MarkdownDescription: "The environments.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id":   computedString("The id of the environment (`env_...`)."),
						"name": computedString("The name of the environment."),
						"parent": computedString("The id of the parent environment (`env_...`), or null for a root " +
							"environment."),
						"path":           computedString("The path of the environment, for example `app/prod`."),
						"description":    computedString("The description of the environment."),
						"encryption_key": computedString("The id of the encryption key of the environment, or null."),
						"unrotated_secrets": computedInt64("The number of secrets that use a key that is not " +
							"`encryption_key`."),
						"capabilities": computedStringList("The capabilities that the user of the provider has on " +
							"the environment, for example `secret:read`."),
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
