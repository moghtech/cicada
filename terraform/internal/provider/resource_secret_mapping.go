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
		MarkdownDescription: "A Cicada secret mapping: one resolution rule on a provider serving secrets " +
			"(`Vault`, `Barbican` or `Cicada` kind) — which remote location (`mode` + `path`) serves the " +
			"`environment`. The provider carries " +
			"the connection (endpoint + credential); mappings carry the instance-level config, so one " +
			"credential serves any number of paths on the same store.\n\n" +
			"A name interpolated with the environment resolves through its mapping chain in ascending " +
			"`position` order whenever no local secret in the environment matches first.\n\n" +
			"Creating the mapping, and changing its `provider_id`, `mode` or `path`, verifies it against " +
			"the remote store (a failure changes nothing), so the store must be reachable from Cicada Core " +
			"at apply time then; a rename or a new `environment`, `position` or `field` never contacts it. " +
			"Everything updates in place. A destroy deletes the mapping " +
			"permanently; the environment falls back to the remaining chain.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The secret mapping id (`secmap_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the secret mapping. Must be unique within its environment, " +
					"not empty, without leading / trailing whitespace or control characters (line breaks, " +
					"tabs, escapes), and at most 255 bytes.",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), noControlCharacters{}},
			},
			"environment": schema.StringAttribute{
				MarkdownDescription: "The environment id (`env_...`) the mapping serves, typically " +
					"`cicada_environment.<name>.id` (paths are not accepted here). Changing it moves the " +
					"mapping into another environment in place.",
				Required:   true,
				Validators: []validator.String{environmentId},
			},
			"environment_name": schema.StringAttribute{
				MarkdownDescription: "The path of the environment the mapping serves (`app/prod`). Read-only; " +
					"unknown in the plan of any update of the mapping, since the environment may be renamed " +
					"in the same apply.",
				Computed: true,
			},
			"position": schema.Int64Attribute{
				MarkdownDescription: "The mapping's place in the environment's fallback chain: local " +
					"secrets resolve first, then mappings by ascending position (creation order breaks " +
					"ties), first match wins. `0` or more; defaults to `0`.",
				Optional:   true,
				Computed:   true,
				Default:    int64default.StaticInt64(0),
				Validators: []validator.Int64{int64validator.AtLeast(0)},
			},
			"provider_id": schema.StringAttribute{
				MarkdownDescription: "The `cicada_provider` (`prov_...`) the mapping resolves through — " +
					"it carries the store endpoint and credential, and must be of a kind serving secrets " +
					"(`Vault`, `Barbican` or `Cicada`). Changing it moves the mapping onto another provider " +
					"in place.",
				Required:   true,
				Validators: []validator.String{cicadaProviderId},
			},
			"mode": schema.StringAttribute{
				MarkdownDescription: "How names map onto the remote store: `Map` (one remote secret holds " +
					"every name as a key -> value map; for Barbican the payload is a JSON object or " +
					"`KEY=VALUE` lines; for Cicada it is one remote environment) or `Path` (a remote secret " +
					"per name under `path`; not for Cicada). Defaults to `Map`.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("Map"),
				Validators: []validator.String{stringvalidator.OneOf(secretMappingModes...)},
			},
			"path": schema.StringAttribute{
				MarkdownDescription: "`Vault` providers (required): the KV v2 location `mount/sub/path`. In " +
					"`Map` mode the secret at `sub/path` holds the map (so at least two segments); in `Path` " +
					"mode each name is read at `sub/path/{name}` (just the mount is allowed). Under a provider " +
					"`kv_mount` the path is the location under that mount instead: one segment is enough in " +
					"`Map` mode, and a `Path` mode mapping may leave it empty (names directly under the mount). " +
					"`Barbican` providers: the name of the secret holding the map (`Map` mode, required), or " +
					"the prefix prepended to each name (`Path` mode, may be omitted). " +
					"`Cicada` providers (required): the remote environment, by id (`env_...`, recommended: a " +
					"path can be taken over after a rename) or path (`app/prod`). Core stores it without " +
					"leading / trailing slashes; a configured `/app/prod/` is tolerated and kept as written " +
					"in state. The mapping serves everything the remote resolves for it (inherited, own and " +
					"mapped secrets), below the environment's local secrets.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{emptyOrNoSurroundingSpace},
			},
			"field": schema.StringAttribute{
				MarkdownDescription: "`Vault` providers, `Path` mode only (optional): the key within each " +
					"fetched KV secret holding the value. Defaults to `value` (omit it rather than " +
					"setting an empty string).",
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
