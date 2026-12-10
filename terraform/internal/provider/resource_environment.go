package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &environmentResource{}
	_ resource.ResourceWithConfigure   = &environmentResource{}
	_ resource.ResourceWithImportState = &environmentResource{}
	_ resource.ResourceWithModifyPlan  = &environmentResource{}
)

// environmentRotation finishes a rotation of the environment's secrets
// which failed part way (see keyRotation). `path` is unknown in the
// plan of any update (an ancestor renamed in the same apply changes
// it), like `updated_at`.
var environmentRotation = keyRotation{
	count: "unrotated_secrets", rows: "secret(s) in environment", container: "environment",
	derived: []string{"path", "updated_at"},
}

func newEnvironmentResource() resource.Resource { return &environmentResource{} }

type environmentResource struct{ baseResource }

type environmentResourceModel struct {
	Id               types.String `tfsdk:"id"`
	Name             types.String `tfsdk:"name"`
	Parent           types.String `tfsdk:"parent"`
	Path             types.String `tfsdk:"path"`
	Description      types.String `tfsdk:"description"`
	EncryptionKey    types.String `tfsdk:"encryption_key"`
	UnrotatedSecrets types.Int64  `tfsdk:"unrotated_secrets"`
	// The environment's own retention, null to inherit Core's
	// default (read back as stored).
	CheckpointRetention types.Int64  `tfsdk:"checkpoint_retention"`
	CreatedAt           types.String `tfsdk:"created_at"`
	UpdatedAt           types.String `tfsdk:"updated_at"`
}

func (m *environmentResourceModel) fromApi(e *client.Environment) {
	m.Id = types.StringValue(e.Id)
	m.Name = types.StringValue(e.Name)
	// Null for a root. `parent` is optional and not computed, so a
	// config without one matches the API's null and plans clean.
	m.Parent = types.StringPointerValue(e.Parent)
	m.Path = types.StringValue(e.Path)
	m.Description = types.StringValue(e.Description)
	m.EncryptionKey = stringPtrValue(e.EncryptionKey)
	m.UnrotatedSecrets = types.Int64Value(e.UnrotatedSecrets)
	m.CheckpointRetention = types.Int64PointerValue(e.CheckpointRetention)
	m.CreatedAt = types.StringValue(e.CreatedAt)
	m.UpdatedAt = types.StringValue(e.UpdatedAt)
}

func (r *environmentResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_environment"
}

func (r *environmentResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "An environment of secrets. Environments make a tree, and a child environment " +
			"inherits the secrets of its parent. The environment has the encryption key of its secrets. Destroy " +
			"archives the environment, if it has no child environments. Refer to " +
			"[Environments](https://docs.mogh.tech/cicada/docs/environments#environments) and [Secrets and env " +
			"files](https://docs.mogh.tech/cicada/docs/integrations/terraform#secrets-and-env-files).\n\n~> A " +
			"change of `name` or `parent` changes the `path` of all environments below it. Their state shows the " +
			"new `path` after the next refresh.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The id of the environment (`env_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the environment. Two environments with the same `parent` cannot " +
					"have the same name. Refer to [Environment name " +
					"rules](https://docs.mogh.tech/cicada/docs/environments#environment-name-rules).",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), environmentNameRules},
			},
			"parent": schema.StringAttribute{
				MarkdownDescription: "The id of the parent environment (`env_...`). Without a value, the " +
					"environment is a root environment. A change moves the environment and all environments below " +
					"it.",
				Optional:   true,
				Validators: []validator.String{environmentId},
			},
			"path": schema.StringAttribute{
				MarkdownDescription: "The path of the environment: the names of its parent environments and its " +
					"name, with `/` between them. For example `app/prod`.",
				// No plan modifier: planned from state, the update answering
				// the path an ancestor's rename gave it would contradict the
				// plan. Unchanged, the plan keeps it.
				Computed: true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "The description of the environment.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The id of the encryption key (`enckey_...`) of all secrets in the " +
					"environment. The default is the default key of Cicada. If the same configuration makes the " +
					"key, set its id here. A change rotates all secrets to the new key.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    []validator.String{encryptionKeyId},
			},
			"unrotated_secrets": schema.Int64Attribute{
				MarkdownDescription: "The number of secrets that use a key that is not `encryption_key`. A value " +
					"more than `0` shows that a rotation did not complete. The next apply continues the rotation.",
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{useStateUnlessChanged{deps: []string{"encryption_key"}}},
			},
			"checkpoint_retention": checkpointRetentionAttribute("The number of checkpoints without a name that " +
				"each secret of the environment keeps, if the secret has no value. Without a value, the secrets " +
				"use the Cicada default." + checkpointRetentionRules),
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

func (r *environmentResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan environmentResourceModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"name":           plan.Name.ValueString(),
		"parent":         optString(plan.Parent),
		"description":    plan.Description.ValueString(),
		"encryption_key": optString(plan.EncryptionKey),
		// Null inherits.
		"checkpoint_retention": optInt64(plan.CheckpointRetention),
	}
	var environment client.Environment
	if err := r.client.Write(ctx, "CreateEnvironment", body, &environment); err != nil {
		res.Diagnostics.AddError("Failed to create environment", err.Error())
		return
	}
	plan.fromApi(&environment)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *environmentResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state environmentResourceModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	environment, ok := readEntity[client.Environment](ctx, r.client, "GetEnvironment", map[string]any{"environment": state.Id.ValueString()}, "environment", res)
	if !ok {
		return
	}
	state.fromApi(environment)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

// ModifyPlan plans the update finishing a key rotation which failed
// part way (see keyRotation).
func (r *environmentResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, res *resource.ModifyPlanResponse) {
	environmentRotation.planUnfinished(ctx, req, res)
}

func (r *environmentResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state environmentResourceModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	// Every field on UpdateEnvironment is optional; only send what
	// changed.
	body := map[string]any{"id": state.Id.ValueString()}
	if !plan.Name.Equal(state.Name) {
		body["name"] = plan.Name.ValueString()
	}
	// A parent change reparents the environment, subtree along. A
	// parent dropped from the config (null) goes as "", which the
	// API takes as "move to the root"; ValueString is "" for null.
	if !plan.Parent.Equal(state.Parent) {
		body["parent"] = plan.Parent.ValueString()
	}
	if !plan.Description.Equal(state.Description) {
		body["description"] = plan.Description.ValueString()
	}
	putCheckpointRetention(body, plan.CheckpointRetention, state.CheckpointRetention)
	// A new key rotates every secret onto it. Sent again, the key also
	// finishes a rotation which failed part way (state counts what it
	// left behind, and ModifyPlan planned this update for it): Core
	// rotates whatever is still under another key whenever the key is
	// set. Otherwise it stays out, as an unchanged key re-runs the
	// rotation (a no-op, but not free).
	keyChanged := !plan.EncryptionKey.IsUnknown() && !plan.EncryptionKey.IsNull() &&
		!plan.EncryptionKey.Equal(state.EncryptionKey)
	rotate := keyChanged || environmentRotation.pending(state.UnrotatedSecrets, plan.EncryptionKey)
	if rotate {
		body["encryption_key"] = plan.EncryptionKey.ValueString()
	}
	var environment client.Environment
	if err := r.client.Write(ctx, "UpdateEnvironment", body, &environment); err != nil {
		res.Diagnostics.AddError("Failed to update environment", environmentRotation.updateError(err, rotate))
		return
	}
	if rotate {
		environmentRotation.warnLeftBehind(environment.UnrotatedSecrets, environment.Id, &res.Diagnostics)
	}
	plan.fromApi(&environment)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// Delete archives (then, on a second destroy, permanently deletes)
// the environment. Core refuses (409) while children remain; the
// error surfaces as is and, since Delete reports an error, the
// framework keeps the resource in state.
func (r *environmentResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteEnvironment", "environment", &res.Diagnostics)
}
