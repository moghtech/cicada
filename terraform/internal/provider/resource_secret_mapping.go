package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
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

type secretMappingResource struct {
	client *client.Client
}

type secretMappingModel struct {
	Id              types.String `tfsdk:"id"`
	Name            types.String `tfsdk:"name"`
	Environment     types.String `tfsdk:"environment"`
	EnvironmentName types.String `tfsdk:"environment_name"`
	SecretProvider  types.String `tfsdk:"secret_provider"`
	Position        types.Int64  `tfsdk:"position"`
	Mode            types.String `tfsdk:"mode"`
	Path            types.String `tfsdk:"path"`
	Field           types.String `tfsdk:"field"`
	CreatedAt       types.String `tfsdk:"created_at"`
	UpdatedAt       types.String `tfsdk:"updated_at"`
}

func (m *secretMappingModel) fromApi(_ context.Context, sm *client.SecretMapping, _ *diag.Diagnostics) {
	m.Id = types.StringValue(sm.Id)
	m.Name = types.StringValue(sm.Name)
	m.Environment = types.StringValue(sm.Environment)
	m.EnvironmentName = types.StringValue(sm.EnvironmentName)
	m.SecretProvider = types.StringValue(sm.Provider)
	m.Position = types.Int64Value(sm.Position)
	m.Mode = types.StringValue(sm.Mode)
	m.Path = types.StringValue(sm.Path)
	m.Field = types.StringPointerValue(sm.Field)
	m.CreatedAt = types.StringValue(sm.CreatedAt)
	m.UpdatedAt = types.StringValue(sm.UpdatedAt)
}

func (r *secretMappingResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_secret_mapping"
}

func (r *secretMappingResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada secret mapping: one resolution rule on a secret provider — which " +
			"remote location (`mode` + `path`) serves the `environment`. The provider carries " +
			"the connection (endpoint + credential); mappings carry the instance-level config, so one " +
			"credential serves any number of paths on the same store.\n\n" +
			"A name interpolated with the environment resolves through its mapping chain in ascending " +
			"`position` order whenever no local secret in the environment matches first.\n\n" +
			"Creating the mapping verifies it against the remote store, so the store must be reachable " +
			"from Cicada Core at apply time. Everything updates in place. A destroy deletes the mapping " +
			"permanently; the environment falls back to the remaining chain.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The secret mapping id (`secmap_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the secret mapping. Must be unique within its environment.",
				Required:            true,
			},
			"environment": schema.StringAttribute{
				MarkdownDescription: "The environment (`env_...`) the mapping serves. Changing it moves " +
					"the mapping into another environment in place.",
				Required: true,
			},
			"environment_name": schema.StringAttribute{
				MarkdownDescription: "The name of the environment the mapping serves. Read-only.",
				Computed:            true,
			},
			"position": schema.Int64Attribute{
				MarkdownDescription: "The mapping's place in the environment's fallback chain: local " +
					"secrets resolve first, then mappings by ascending position (creation order breaks " +
					"ties), first match wins. Defaults to `0`.",
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
			"secret_provider": schema.StringAttribute{
				MarkdownDescription: "The secret provider (`secprov_...`) the mapping resolves through — " +
					"it carries the store endpoint and credential. Changing it moves the mapping onto " +
					"another provider in place.",
				Required: true,
			},
			"mode": schema.StringAttribute{
				MarkdownDescription: "How names map onto the remote store: `Map` (one remote secret holds " +
					"every name as a key -> value map; for Barbican the payload is a JSON object or " +
					"`KEY=VALUE` lines) or `Path` (a remote secret per name under `path`). Defaults to `Map`.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("Map"),
				Validators: []validator.String{stringvalidator.OneOf("Map", "Path")},
			},
			"path": schema.StringAttribute{
				MarkdownDescription: "`Vault` providers (required): the KV v2 location `mount/sub/path`. In " +
					"`Map` mode the secret at `sub/path` holds the map (so at least two segments); in `Path` " +
					"mode each name is read at `sub/path/{name}` (just the mount is allowed). " +
					"`Barbican` providers: the name of the secret holding the map (`Map` mode, required), or " +
					"the prefix prepended to each name (`Path` mode, may be omitted).",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"field": schema.StringAttribute{
				MarkdownDescription: "`Vault` providers, `Path` mode only (optional): the key within each " +
					"fetched KV secret holding the value. Defaults to `value`.",
				Optional: true,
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

func (r *secretMappingResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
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
		"provider":    plan.SecretProvider.ValueString(),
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
	plan.fromApi(ctx, &mapping, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *secretMappingResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state secretMappingModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	var mapping client.SecretMapping
	if err := r.client.Read(ctx, "GetSecretMapping", map[string]any{"id": state.Id.ValueString()}, &mapping); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read secret mapping", err.Error())
		return
	}
	state.fromApi(ctx, &mapping, &res.Diagnostics)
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
	if !plan.SecretProvider.Equal(state.SecretProvider) {
		body["provider"] = plan.SecretProvider.ValueString()
	}
	if !plan.Position.Equal(state.Position) {
		body["position"] = plan.Position.ValueInt64()
	}
	if !plan.Mode.Equal(state.Mode) {
		body["mode"] = plan.Mode.ValueString()
	}
	if !plan.Path.Equal(state.Path) {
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
	plan.fromApi(ctx, &mapping, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *secretMappingResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state secretMappingModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.client.Write(ctx, "DeleteSecretMapping", map[string]any{"id": state.Id.ValueString()}, nil); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to delete secret mapping", err.Error())
	}
}

func (r *secretMappingResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}
