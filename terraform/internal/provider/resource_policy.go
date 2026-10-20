package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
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
	_ resource.Resource                = &policyResource{}
	_ resource.ResourceWithConfigure   = &policyResource{}
	_ resource.ResourceWithImportState = &policyResource{}
)

func newPolicyResource() resource.Resource { return &policyResource{} }

type policyResource struct{ baseResource }

type policyModel struct {
	Id                types.String `tfsdk:"id"`
	Name              types.String `tfsdk:"name"`
	Enabled           types.Bool   `tfsdk:"enabled"`
	Groups            types.Set    `tfsdk:"groups"`
	Filesystems       types.Set    `tfsdk:"filesystems"`
	AllFilesystems    types.Bool   `tfsdk:"all_filesystems"`
	Environments      types.Set    `tfsdk:"environments"`
	AllEnvironments   types.Bool   `tfsdk:"all_environments"`
	FilesystemWrite   types.Bool   `tfsdk:"filesystem_write"`
	SecretWrite       types.Bool   `tfsdk:"secret_write"`
	EncryptionKeys    types.Set    `tfsdk:"encryption_keys"`
	AllEncryptionKeys types.Bool   `tfsdk:"all_encryption_keys"`
	CreatedAt         types.String `tfsdk:"created_at"`
	UpdatedAt         types.String `tfsdk:"updated_at"`
}

func (m *policyModel) fromApi(ctx context.Context, p *client.Policy, diags *diag.Diagnostics) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Enabled = types.BoolValue(p.Enabled)
	m.Groups = stringSetValue(ctx, p.Groups, diags)
	m.Filesystems = stringSetValue(ctx, p.Filesystems, diags)
	m.AllFilesystems = types.BoolValue(p.AllFilesystems)
	m.Environments = stringSetValue(ctx, p.Environments, diags)
	m.AllEnvironments = types.BoolValue(p.AllEnvironments)
	m.FilesystemWrite = types.BoolValue(p.FilesystemWrite)
	m.SecretWrite = types.BoolValue(p.SecretWrite)
	m.EncryptionKeys = stringSetValue(ctx, p.EncryptionKeys, diags)
	m.AllEncryptionKeys = types.BoolValue(p.AllEncryptionKeys)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
}

func (r *policyResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_policy"
}

func (r *policyResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada access policy. Policies grant groups (of users and devices) access to " +
			"filesystems, to secret environments, and to the WrapKey / UnwrapKey api of encryption keys " +
			"holding the `kms` flag. A group already reads the environment whose `path` is its name and " +
			"the filesystem of its name, and uses the kms key of its name, without a policy (implied group " +
			"access, unless the Core config sets `disable_implied_group_access`, or " +
			"`disable_user_implied_group_access` / `disable_device_implied_group_access` for users or " +
			"devices alone): a policy grants write access, and access to anything named otherwise.\n\n" +
			"~> An environment grant is a read grant on the secrets' **values**, not only their use in " +
			"interpolation: the groups can read each secret through the secret reads, env file exports and " +
			"the Vault compatible API. `secret_write` adds create / update / delete. Implied group access " +
			"reads the values too.",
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
				MarkdownDescription: "The groups this policy applies to.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             setdefault.StaticValue(emptyStringSet()),
				Validators:          groupsValidators(),
			},
			"filesystems": schema.SetAttribute{
				MarkdownDescription: "Filesystem ids (`fs_...`) the groups can access. Ignored while `all_filesystems` is set.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             setdefault.StaticValue(emptyStringSet()),
				Validators:          []validator.Set{setvalidator.ValueStringsAre(filesystemId)},
			},
			"all_filesystems": schema.BoolAttribute{
				MarkdownDescription: "Grant every filesystem, current and future, instead of `filesystems`. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"environments": schema.SetAttribute{
				MarkdownDescription: "Secret environment ids (`env_...`, not paths) the groups may read secrets " +
					"in, values included (secret reads, env file exports, Vault API reads, interpolation), and " +
					"with `secret_write` manage secrets in. Ignored while `all_environments` is set. Grants flow " +
					"up the environment tree: an environment brings what it inherits from its ancestors along, " +
					"but granting a parent grants none of its children (granting `app` does not reach `app/prod`).",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  []validator.Set{setvalidator.ValueStringsAre(environmentId)},
			},
			"all_environments": schema.BoolAttribute{
				MarkdownDescription: "Grant every secret environment, current and future, instead of `environments`. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"filesystem_write": schema.BoolAttribute{
				MarkdownDescription: "Grant write access to the filesystems. Otherwise access is read only. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"secret_write": schema.BoolAttribute{
				MarkdownDescription: "Let the groups create / update / delete secrets in the granted environments. " +
					"Otherwise the groups can read the secrets, values included (secret reads, env file exports, " +
					"Vault API reads, interpolation), but not change them. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"encryption_keys": schema.SetAttribute{
				MarkdownDescription: "Encryption key ids (`enckey_...`) the groups may use through the WrapKey / " +
					"UnwrapKey api (this Core as a KMS: other Cicada Cores wrap their keys under it). A key " +
					"serves the api while it holds the `kms` flag, which a super admin sets on the " +
					"`cicada_encryption_key`; a grant on an unflagged key waits for the flag. Ignored while " +
					"`all_encryption_keys` is set.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  []validator.Set{setvalidator.ValueStringsAre(encryptionKeyId)},
			},
			"all_encryption_keys": schema.BoolAttribute{
				MarkdownDescription: "Grant every encryption key holding the `kms` flag, current and future, " +
					"instead of `encryption_keys`. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

func (r *policyResource) body(ctx context.Context, m *policyModel, diags *diag.Diagnostics) map[string]any {
	return map[string]any{
		"name":                m.Name.ValueString(),
		"enabled":             m.Enabled.ValueBool(),
		"groups":              stringSetToSlice(ctx, m.Groups, diags),
		"filesystems":         stringSetToSlice(ctx, m.Filesystems, diags),
		"all_filesystems":     m.AllFilesystems.ValueBool(),
		"environments":        stringSetToSlice(ctx, m.Environments, diags),
		"all_environments":    m.AllEnvironments.ValueBool(),
		"filesystem_write":    m.FilesystemWrite.ValueBool(),
		"secret_write":        m.SecretWrite.ValueBool(),
		"encryption_keys":     stringSetToSlice(ctx, m.EncryptionKeys, diags),
		"all_encryption_keys": m.AllEncryptionKeys.ValueBool(),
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
