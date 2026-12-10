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
	_ resource.Resource                = &secretResource{}
	_ resource.ResourceWithConfigure   = &secretResource{}
	_ resource.ResourceWithImportState = &secretResource{}
)

func newSecretResource() resource.Resource { return &secretResource{} }

type secretResource struct{ baseResource }

type secretModel struct {
	Id              types.String `tfsdk:"id"`
	Name            types.String `tfsdk:"name"`
	Environment     types.String `tfsdk:"environment"`
	EnvironmentName types.String `tfsdk:"environment_name"`
	Description     types.String `tfsdk:"description"`
	Data            types.String `tfsdk:"data"`
	EncryptionKey   types.String `tfsdk:"encryption_key"`
	// The secret's own retention, null to inherit (read back as
	// stored, so a value set outside Terraform shows in the plan).
	CheckpointRetention types.Int64  `tfsdk:"checkpoint_retention"`
	CreatedAt           types.String `tfsdk:"created_at"`
	UpdatedAt           types.String `tfsdk:"updated_at"`
}

// fromApi maps the API entity into the model. `data` follows the prior
// (config / state) value: when it is null the secret's value is not managed
// by Terraform, so the API value (Cicada stores "" for a dataless secret) is
// not tracked and never produces a diff.
//
// `environment` also follows the prior (config / state) spelling. The
// resource always holds the `env_...` id (CreateSecret / UpdateSecret
// reject names), but the data source shares this model and its FindSecret
// lookup accepts an id or a name; overwriting a configured name with the
// id would make Terraform reject the read as inconsistent. The prior
// spelling is kept whenever it still denotes the secret's environment (or
// the API skipped the name lookup); a secret moved to a different
// environment outside Terraform still surfaces as drift.
func (m *secretModel) fromApi(s *client.Secret) {
	prior := m.Data
	priorEnv := m.Environment
	m.Id = types.StringValue(s.Id)
	m.Name = types.StringValue(s.Name)
	if priorEnv.IsNull() || priorEnv.IsUnknown() ||
		(priorEnv.ValueString() != s.Environment &&
			priorEnv.ValueString() != s.EnvironmentName &&
			s.EnvironmentName != "") {
		m.Environment = types.StringValue(s.Environment)
	}
	if s.EnvironmentName != "" {
		m.EnvironmentName = types.StringValue(s.EnvironmentName)
	} else if m.EnvironmentName.IsNull() || m.EnvironmentName.IsUnknown() {
		// The API skipped the name lookup (eg. on create); keep a
		// known prior value, else leave it null until the next read.
		m.EnvironmentName = types.StringNull()
	}
	m.Description = types.StringValue(s.Description)
	if s.Data != nil && !prior.IsNull() {
		m.Data = types.StringValue(*s.Data)
	} else {
		m.Data = types.StringNull()
	}
	m.EncryptionKey = stringPtrValue(s.EncryptionKey)
	m.CheckpointRetention = types.Int64PointerValue(s.CheckpointRetention)
	m.CreatedAt = types.StringValue(s.CreatedAt)
	m.UpdatedAt = types.StringValue(s.UpdatedAt)
}

func (r *secretResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_secret"
}

func (r *secretResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A secret in an environment. A file gets the value of a secret through a placeholder, " +
			"for example `[[SECRET_NAME]]`. Two secrets in an environment cannot have the same name. Destroy " +
			"archives the secret. Refer to [Environments and " +
			"secrets](https://docs.mogh.tech/cicada/docs/environments) and [Secrets and env " +
			"files](https://docs.mogh.tech/cicada/docs/integrations/terraform#secrets-and-env-files).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The id of the secret (`secret_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the secret, for the placeholders. Maximum 1024 bytes.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace, maxBytes(maxSecretNameBytes), secretNameRules},
			},
			"environment": schema.StringAttribute{
				MarkdownDescription: "The id of the environment (`env_...`). A change moves the secret to the new " +
					"environment.",
				Required:   true,
				Validators: []validator.String{environmentId},
			},
			"environment_name": schema.StringAttribute{
				MarkdownDescription: "The path of the environment, for example `app/prod`.",
				Computed:            true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "The description of the secret.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"data": schema.StringAttribute{
				MarkdownDescription: "The value of the secret. Without a value, Terraform does not control the " +
					"value.",
				Optional:  true,
				Sensitive: true,
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The id of the encryption key (`enckey_...`) of the secret. The environment " +
					"sets this key.",
				Computed: true,
			},
			"checkpoint_retention": checkpointRetentionAttribute("The number of checkpoints without a name that " +
				"the secret keeps. Without a value, the secret uses the value of its environment." +
				checkpointRetentionRules),
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

func (r *secretResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan secretModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}

	body := map[string]any{
		"name":        plan.Name.ValueString(),
		"environment": plan.Environment.ValueString(),
		"description": plan.Description.ValueString(),
		"data":        optString(plan.Data),
		// Null inherits.
		"checkpoint_retention": optInt64(plan.CheckpointRetention),
	}
	var secret client.Secret
	if err := r.client.Write(ctx, "CreateSecret", body, &secret); err != nil {
		res.Diagnostics.AddError("Failed to create secret", err.Error())
		return
	}
	plan.fromApi(&secret)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *secretResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state secretModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}

	// A secret whose value Terraform does not track (`data` null: an
	// app or the UI writes it, or an import) is refreshed from its
	// info, which reads no value: GetSecret answers 409 while the
	// value's encryption key awaits initialization (a Memory key after
	// every Core restart), which would fail every plan over a value
	// Terraform never compares, and records a read of the value in the
	// audit log. GetSecretInfo takes `secret:list` where GetSecret
	// takes `secret:read`. A tracked value is read, and its 409 is
	// reported as unreadable data (see readEntity).
	read := "GetSecret"
	if state.Data.IsNull() {
		read = "GetSecretInfo"
	}
	secret, ok := readEntity[client.Secret](ctx, r.client, read, map[string]any{"id": state.Id.ValueString()}, "secret", res)
	if !ok {
		return
	}
	state.fromApi(secret)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *secretResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state secretModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	id := state.Id.ValueString()

	// Each write only goes out with the fields that changed: a
	// data-only change is one UpdateSecretData (one audit row), never
	// a no-op UpdateSecret beside it.
	var secret client.Secret
	written := false
	body := map[string]any{"id": id}
	if !plan.Name.Equal(state.Name) {
		body["name"] = plan.Name.ValueString()
	}
	if !plan.Description.Equal(state.Description) {
		body["description"] = plan.Description.ValueString()
	}
	// Only send the environment on a move: the server treats a sent
	// environment as a destination to resolve and check permissions on.
	if !plan.Environment.Equal(state.Environment) {
		body["environment"] = plan.Environment.ValueString()
	}
	putCheckpointRetention(body, plan.CheckpointRetention, state.CheckpointRetention)
	// UpdateSecret responds with the environment name resolved;
	// UpdateSecretData skips the lookup, so carry it over (the state's
	// without an UpdateSecret, refreshed on the next read).
	envName := state.EnvironmentName.ValueString()
	if len(body) > 1 {
		if err := r.client.Write(ctx, "UpdateSecret", body, &secret); err != nil {
			res.Diagnostics.AddError("Failed to update secret", err.Error())
			return
		}
		written = true
		envName = secret.EnvironmentName
	}

	dataChanged := !plan.Data.IsNull() && !plan.Data.Equal(state.Data)
	if dataChanged {
		body := map[string]any{
			"id":   id,
			"data": plan.Data.ValueString(),
		}
		if err := r.client.Write(ctx, "UpdateSecretData", body, &secret); err != nil {
			res.Diagnostics.AddError("Failed to update secret data", err.Error())
			return
		}
		written = true
	}
	if !written {
		// Nothing to write (`data` dropped from the config, which leaves
		// the stored value unmanaged): the state stands, without it.
		state.Data = plan.Data
		res.Diagnostics.Append(res.State.Set(ctx, &state)...)
		return
	}
	if secret.EnvironmentName == "" {
		secret.EnvironmentName = envName
	}

	data := plan.Data
	plan.fromApi(&secret)
	if !dataChanged {
		// Nothing was written: keep the planned value rather than the
		// UpdateSecret response's, which may have drifted since the
		// refresh or be unreadable (uninitialized key) — either would
		// fail the apply as inconsistent; the next refresh reports it.
		plan.Data = data
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *secretResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteSecret", "secret", &res.Diagnostics)
}
