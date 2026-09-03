package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &secretResource{}
	_ resource.ResourceWithConfigure   = &secretResource{}
	_ resource.ResourceWithImportState = &secretResource{}
)

func newSecretResource() resource.Resource { return &secretResource{} }

type secretResource struct {
	client *client.Client
}

type secretModel struct {
	Id              types.String `tfsdk:"id"`
	Name            types.String `tfsdk:"name"`
	Environment     types.String `tfsdk:"environment"`
	EnvironmentName types.String `tfsdk:"environment_name"`
	Description     types.String `tfsdk:"description"`
	Data            types.String `tfsdk:"data"`
	EncryptionKey   types.String `tfsdk:"encryption_key"`
	CreatedAt       types.String `tfsdk:"created_at"`
	UpdatedAt       types.String `tfsdk:"updated_at"`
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
	m.CreatedAt = types.StringValue(s.CreatedAt)
	m.UpdatedAt = types.StringValue(s.UpdatedAt)
}

func (r *secretResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_secret"
}

func (r *secretResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada secret. Secrets live in an environment and are interpolated into file " +
			"contents by name, eg. `[[SECRET_NAME]]`. A secret name must be unique within its environment.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The secret id (`secret_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the secret, as used in interpolation placeholders.",
				Required:            true,
			},
			"environment": schema.StringAttribute{
				MarkdownDescription: "The environment id (`env_...`) the secret belongs to. Reference a " +
					"`cicada_environment` resource or data source (names are not accepted here). " +
					"Changing it moves the secret into the other environment in place.",
				Required: true,
			},
			"environment_name": schema.StringAttribute{
				MarkdownDescription: "The name of the environment the secret belongs to. Read-only; " +
					"may be null until the next refresh after a create.",
				Computed: true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "An optional description.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"data": schema.StringAttribute{
				MarkdownDescription: "The secret value. When omitted, the value is not managed by Terraform: " +
					"it can be set / changed in Cicada without causing a diff, and removing this attribute " +
					"later leaves the stored value in place.",
				Optional:  true,
				Sensitive: true,
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "Encryption key id (`enckey_...`) the secret data is wrapped under. " +
					"Read-only: the key is environment-wide and set on the environment.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"created_at": schema.StringAttribute{
				MarkdownDescription: "Creation time (ISO 8601).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"updated_at": schema.StringAttribute{
				MarkdownDescription: "Last update time (ISO 8601).",
				Computed:            true,
			},
		},
	}
}

func (r *secretResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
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

	secret, ok := readEntity[client.Secret](ctx, r.client, "GetSecret", map[string]any{"id": state.Id.ValueString()}, "secret", res)
	if !ok {
		return
	}
	if secret.Data == nil && secret.EncryptionKey != nil && !state.Data.IsNull() {
		res.Diagnostics.AddError("Secret data is unreadable",
			"The encryption key "+*secret.EncryptionKey+" for secret "+secret.Id+
				" is not initialized, so its value cannot be read. Initialize the key and try again.")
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

	var secret client.Secret
	body := map[string]any{
		"id":          id,
		"name":        plan.Name.ValueString(),
		"description": plan.Description.ValueString(),
	}
	// Only send the environment on a move: the server treats a sent
	// environment as a destination to resolve and check permissions on.
	if !plan.Environment.Equal(state.Environment) {
		body["environment"] = plan.Environment.ValueString()
	}
	if err := r.client.Write(ctx, "UpdateSecret", body, &secret); err != nil {
		res.Diagnostics.AddError("Failed to update secret", err.Error())
		return
	}

	// UpdateSecret responds with the environment name resolved;
	// UpdateSecretData skips the lookup, so carry it over.
	envName := secret.EnvironmentName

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
	}
	if secret.EnvironmentName == "" {
		secret.EnvironmentName = envName
	}

	plan.fromApi(&secret)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *secretResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state secretModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	deleteEntity(ctx, r.client, "DeleteSecret", state.Id.ValueString(), "secret", &res.Diagnostics)
}

func (r *secretResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}
