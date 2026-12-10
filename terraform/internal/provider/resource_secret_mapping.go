package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &secretMappingResource{}
	_ resource.ResourceWithConfigure   = &secretMappingResource{}
	_ resource.ResourceWithImportState = &secretMappingResource{}
)

func newSecretMappingResource() resource.Resource { return &secretMappingResource{} }

type secretMappingResource struct{ baseResource }

type secretMappingModel struct {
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

func (m *secretMappingModel) fromApi(sm *client.SecretMapping) {
	m.Id = types.StringValue(sm.Id)
	m.Name = types.StringValue(sm.Name)
	m.Environment = types.StringValue(sm.Environment)
	m.EnvironmentName = types.StringValue(sm.EnvironmentName)
	m.ProviderId = types.StringValue(sm.Provider)
	m.Position = types.Int64Value(sm.Position)
	m.Mode = types.StringValue(sm.Mode)
	// m is the plan (Create / Update) or the prior state (Read) here,
	// so m.Path is the configured spelling.
	m.Path = mappingPath(sm.Path, m.Path)
	m.Field = types.StringPointerValue(sm.Field)
	m.CreatedAt = types.StringValue(sm.CreatedAt)
	m.UpdatedAt = types.StringValue(sm.UpdatedAt)
}

// mappingPath is the state value for the `path` Core returned: the
// prior value (the planned one on Create / Update, the state one on
// Read) when Core stored it only normalized — a Cicada provider's
// path is trimmed of surrounding whitespace and `/`, so `/app/prod/`
// is stored as `app/prod` — and Core's value otherwise. The resource
// cannot know the provider kind at plan time, and a Barbican `Path`
// mode prefix like `app/` is meaningful, so the configured spelling is
// kept instead of refused; a genuinely different path still replaces
// it (drift).
func mappingPath(api string, prior types.String) types.String {
	if !prior.IsNull() && !prior.IsUnknown() {
		p := strings.TrimSpace(prior.ValueString())
		if api == p || api == strings.Trim(p, "/") {
			return prior
		}
	}
	return types.StringValue(api)
}

// hasSurroundingSlash reports whether a known path carries a leading
// or trailing `/`, a spelling Core may have stored trimmed.
func hasSurroundingSlash(v types.String) bool {
	if v.IsNull() || v.IsUnknown() {
		return false
	}
	p := v.ValueString()
	return strings.Trim(p, "/") != p
}

func (r *secretMappingResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_secret_mapping"
}

func (r *secretMappingResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A secret mapping connects an environment to a secret store through a provider: " +
			"`Vault`, `Barbican`, or `Cicada`. If an environment has no secret with a name, Cicada finds the name " +
			"through the mappings, in the sequence of `position`. Destroy deletes the mapping. Refer to [External " +
			"secret providers](https://docs.mogh.tech/cicada/docs/environments#external-secret-providers) and " +
			"[Providers with Terraform](https://docs.mogh.tech/cicada/docs/integrations/terraform#providers).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The id of the secret mapping (`secmap_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the mapping. Two mappings in an environment cannot have the same " +
					"name.",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), noControlCharacters{}},
			},
			"environment": schema.StringAttribute{
				MarkdownDescription: "The id of the environment (`env_...`). A change moves the mapping to the new " +
					"environment.",
				Required:   true,
				Validators: []validator.String{environmentId},
			},
			"environment_name": schema.StringAttribute{
				MarkdownDescription: "The path of the environment, for example `app/prod`.",
				Computed:            true,
			},
			"position": schema.Int64Attribute{
				MarkdownDescription: "The position of the mapping in the sequence of the environment. Cicada reads " +
					"the secrets of the environment first, then the mappings from the lowest position. The default " +
					"is `0`.",
				Optional:   true,
				Computed:   true,
				Default:    int64default.StaticInt64(0),
				Validators: []validator.Int64{int64validator.AtLeast(0)},
			},
			"provider_id": schema.StringAttribute{
				MarkdownDescription: "The `cicada_provider` (`prov_...`) of the mapping: a `Vault`, `Barbican`, or " +
					"`Cicada` provider.",
				Required:   true,
				Validators: []validator.String{cicadaProviderId},
			},
			"mode": schema.StringAttribute{
				MarkdownDescription: "The mode: `Map` (the default) or `Path`. In `Map` mode, one secret of the " +
					"store contains all names. In `Path` mode, each name is a secret below `path`. `Cicada` " +
					"providers accept only `Map`. Refer to " +
					"[Modes](https://docs.mogh.tech/cicada/docs/environments#modes).",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("Map"),
				Validators: []validator.String{stringvalidator.OneOf(secretMappingModes...)},
			},
			"path": schema.StringAttribute{
				MarkdownDescription: "The location in the store. For `Vault`, the KV v2 location, for example " +
					"`secret/app`. For `Barbican`, the name of the secret (`Map`) or a prefix (`Path`). For " +
					"`Cicada`, the id or path of the environment on the other Cicada. Refer to [External secret " +
					"providers](https://docs.mogh.tech/cicada/docs/environments#external-secret-providers).",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{emptyOrNoSurroundingSpace},
			},
			"field": schema.StringAttribute{
				MarkdownDescription: "For `Vault` in `Path` mode only. The key of the value in each KV secret. The " +
					"default is `value`.",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

func (r *secretMappingResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan secretMappingModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"name":        plan.Name.ValueString(),
		"environment": plan.Environment.ValueString(),
		"provider":    plan.ProviderId.ValueString(),
		"position":    plan.Position.ValueInt64(),
		"mode":        optString(plan.Mode),
		"path":        optString(plan.Path),
		"field":       optString(plan.Field),
	}
	var mapping client.SecretMapping
	if err := r.client.Write(ctx, "CreateSecretMapping", body, &mapping); err != nil {
		res.Diagnostics.AddError("Failed to create secret mapping", err.Error())
		return
	}
	plan.fromApi(&mapping)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *secretMappingResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state secretMappingModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	mapping, ok := readEntity[client.SecretMapping](ctx, r.client, "GetSecretMapping", map[string]any{"id": state.Id.ValueString()}, "secret mapping", res)
	if !ok {
		return
	}
	state.fromApi(mapping)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *secretMappingResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state secretMappingModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	// Every field on UpdateSecretMapping is optional; only send
	// what changed.
	body := map[string]any{"id": state.Id.ValueString()}
	if !plan.Name.Equal(state.Name) {
		body["name"] = plan.Name.ValueString()
	}
	if !plan.Environment.Equal(state.Environment) {
		body["environment"] = plan.Environment.ValueString()
	}
	if !plan.ProviderId.Equal(state.ProviderId) {
		body["provider"] = plan.ProviderId.ValueString()
	}
	if !plan.Position.Equal(state.Position) {
		body["position"] = plan.Position.ValueInt64()
	}
	if !plan.Mode.Equal(state.Mode) {
		body["mode"] = plan.Mode.ValueString()
	}
	if !plan.Path.Equal(state.Path) {
		body["path"] = plan.Path.ValueString()
	} else if !plan.ProviderId.Equal(state.ProviderId) && hasSurroundingSlash(plan.Path) {
		// State may hold a spelling a Cicada provider stored trimmed
		// (see mappingPath): resend it on a move, so the new provider
		// gets the configured path rather than the trimmed one.
		body["path"] = plan.Path.ValueString()
	}
	if !plan.Field.Equal(state.Field) {
		// An empty string clears the field (back to the `value`
		// default), matching a config that unsets it.
		body["field"] = plan.Field.ValueString()
	}
	var mapping client.SecretMapping
	if err := r.client.Write(ctx, "UpdateSecretMapping", body, &mapping); err != nil {
		res.Diagnostics.AddError("Failed to update secret mapping", err.Error())
		return
	}
	plan.fromApi(&mapping)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *secretMappingResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteSecretMapping", "secret mapping", &res.Diagnostics)
}
