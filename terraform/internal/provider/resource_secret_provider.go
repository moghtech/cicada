package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &secretProviderResource{}
	_ resource.ResourceWithConfigure   = &secretProviderResource{}
	_ resource.ResourceWithImportState = &secretProviderResource{}
)

func newSecretProviderResource() resource.Resource { return &secretProviderResource{} }

type secretProviderResource struct {
	client *client.Client
}

type secretProviderModel struct {
	Id            types.String `tfsdk:"id"`
	Name          types.String `tfsdk:"name"`
	Kind          types.String `tfsdk:"kind"`
	Mode          types.String `tfsdk:"mode"`
	Environments  types.Set    `tfsdk:"environments"`
	Endpoint      types.String `tfsdk:"endpoint"`
	AuthEndpoint  types.String `tfsdk:"auth_endpoint"`
	CredentialId  types.String `tfsdk:"credential_id"`
	Credential    types.String `tfsdk:"credential"`
	EncryptionKey types.String `tfsdk:"encryption_key"`
	TokenPath     types.String `tfsdk:"token_path"`
	Path          types.String `tfsdk:"path"`
	Field         types.String `tfsdk:"field"`
	CacheTtlSecs  types.Int64  `tfsdk:"cache_ttl_secs"`
	CreatedAt     types.String `tfsdk:"created_at"`
	UpdatedAt     types.String `tfsdk:"updated_at"`
}

// fromApi maps the entity. `credential` is never returned by the API,
// so it is kept from config / state.
func (m *secretProviderModel) fromApi(ctx context.Context, p *client.SecretProvider, diags *diag.Diagnostics) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Kind = types.StringValue(p.Kind)
	m.Mode = types.StringValue(p.Mode)
	m.Environments = stringSetValue(ctx, p.Environments, diags)
	m.Endpoint = types.StringValue(p.Endpoint)
	m.AuthEndpoint = types.StringPointerValue(p.AuthEndpoint)
	m.CredentialId = types.StringPointerValue(p.CredentialId)
	m.EncryptionKey = types.StringPointerValue(p.EncryptionKey)
	m.TokenPath = types.StringPointerValue(p.TokenPath)
	// The API stores `path` as an empty string when omitted
	// (Barbican Path mode with no prefix); keep a null config null.
	if p.Path == "" && m.Path.IsNull() {
		m.Path = types.StringNull()
	} else {
		m.Path = types.StringValue(p.Path)
	}
	m.Field = types.StringPointerValue(p.Field)
	m.CacheTtlSecs = types.Int64Value(p.CacheTtlSecs)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
}

func (r *secretProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_secret_provider"
}

func (r *secretProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada secret provider: an external secret manager resolved during file " +
			"interpolation. The provider claims secret `environments`; a name interpolated with a claimed " +
			"environment resolves through the provider whenever no local secret in the environment matches " +
			"first. An environment can only be claimed by one provider.\n\n" +
			"- `Vault` providers read a HashiCorp Vault or OpenBao KV v2 secrets engine, authenticated with " +
			"a token, or via AppRole login when `credential_id` is set.\n" +
			"- `Barbican` providers read secret payloads from an OpenStack Key Manager, authenticated " +
			"against Keystone with an application credential.\n\n" +
			"The provider credential is supplied exactly one of two ways: `credential` stores it on the " +
			"Cicada database, envelope encrypted under an encryption key; `token_path` reads it from a " +
			"file on the Cicada Core host on use, so it can be rotated externally.\n\n" +
			"`mode` picks how names map onto the remote store: `Map` reads one remote secret holding every " +
			"name as a key -> value map; `Path` reads a remote secret per name under `path`.\n\n" +
			"Creating the provider verifies the config against the remote store, so the store must be " +
			"reachable from Cicada Core at apply time. Only `kind` forces a replacement; everything else " +
			"updates in place (updates drop the provider's cached values). A destroy archives the provider " +
			"(releasing its environments); permanently delete it from the Archive page.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The secret provider id (`secprov_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the secret provider. Must be unique.",
				Required:            true,
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "`Vault` (also OpenBao) or `Barbican`.",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf("Vault", "Barbican")},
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
			"environments": schema.SetAttribute{
				MarkdownDescription: "The secret environments the provider serves. An environment can only " +
					"be claimed by one provider. Within a claimed environment, a local secret takes " +
					"precedence over the provider.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
			},
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "`Vault` kind: the server address, eg. `https://vault.example.com:8200`. " +
					"`Barbican` kind: the Key Manager endpoint, eg. `https://keymanager.example.com:9311`.",
				Required: true,
			},
			"auth_endpoint": schema.StringAttribute{
				MarkdownDescription: "`Barbican` kind only (required): the Keystone identity endpoint " +
					"used to authenticate, eg. `https://keystone.example.com:5000`.",
				Optional: true,
			},
			"credential_id": schema.StringAttribute{
				MarkdownDescription: "`Vault` kind (optional): the AppRole role id; the provider then logs in " +
					"through `auth/approle/login` and `token_path` holds the secret id. " +
					"`Barbican` kind (required): the Keystone application credential id (UUID).",
				Optional: true,
			},
			"credential": schema.StringAttribute{
				MarkdownDescription: "The provider credential, stored on the Cicada database encrypted " +
					"under `encryption_key`. `Vault` kind: the Vault token, or the AppRole secret id when " +
					"`credential_id` is set. `Barbican` kind: the application credential secret. " +
					"Write-only: never read back from the API. Exactly one of `credential` / `token_path` " +
					"must be set.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.ExactlyOneOf(path.MatchRoot("token_path")),
				},
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The encryption key (`enckey_...`) `credential` is encrypted under. " +
					"Defaults to the last created key. Only valid with `credential`; null when `token_path` " +
					"is used.",
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.AlsoRequires(path.MatchRoot("credential")),
				},
				PlanModifiers: []planmodifier.String{credentialEncryptionKeyModifier{}},
			},
			"token_path": schema.StringAttribute{
				MarkdownDescription: "`Vault` kind: path to a file on the Cicada Core host containing the " +
					"Vault token, or the AppRole secret id when `credential_id` is set. `Barbican` kind: " +
					"path to a file on the Cicada Core host containing the application credential secret. " +
					"The file is read on use, so it can be rotated externally. Exactly one of `credential` " +
					"/ `token_path` must be set.",
				Optional: true,
			},
			"path": schema.StringAttribute{
				MarkdownDescription: "`Vault` kind (required): the KV v2 location `mount/sub/path`. In " +
					"`Map` mode the secret at `sub/path` holds the map (so at least two segments); in `Path` " +
					"mode each name is read at `sub/path/{name}` (just the mount is allowed). " +
					"`Barbican` kind: the name of the secret holding the map (`Map` mode, required), or the " +
					"prefix prepended to each name (`Path` mode, may be omitted).",
				Optional: true,
			},
			"field": schema.StringAttribute{
				MarkdownDescription: "`Vault` kind, `Path` mode only (optional): the key within each fetched " +
					"KV secret holding the value. Defaults to `value`.",
				Optional: true,
			},
			"cache_ttl_secs": schema.Int64Attribute{
				MarkdownDescription: "How long fetched values are served from the Cicada Core memory cache " +
					"before being fetched again, in seconds. Defaults to `120`.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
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

func (r *secretProviderResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
}

// credentialEncryptionKeyModifier plans the computed `encryption_key`
// to match what the API will store: null in `token_path` mode, the
// key already in state while it stays inline, and unknown when a
// credential is first stored without an explicit key (the server
// picks the default).
type credentialEncryptionKeyModifier struct{}

func (credentialEncryptionKeyModifier) Description(ctx context.Context) string {
	return "Tracks the credential's encryption key across credential source changes."
}

func (m credentialEncryptionKeyModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (credentialEncryptionKeyModifier) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	// An explicit config value stands as planned.
	if !req.ConfigValue.IsNull() {
		return
	}
	var credential types.String
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("credential"), &credential)...)
	if res.Diagnostics.HasError() {
		return
	}
	if credential.IsNull() {
		// token_path mode: the API stores no key.
		res.PlanValue = types.StringNull()
		return
	}
	if !req.StateValue.IsNull() {
		res.PlanValue = req.StateValue
	} else {
		res.PlanValue = types.StringUnknown()
	}
}

// validateKind rejects config combinations the API would refuse
// before the create request is sent.
func validateKind(plan *secretProviderModel, res *resource.CreateResponse) bool {
	mode := plan.Mode.ValueString()
	if plan.Mode.IsNull() || plan.Mode.IsUnknown() {
		mode = "Map"
	}
	switch plan.Kind.ValueString() {
	case "Vault":
		if !plan.AuthEndpoint.IsNull() {
			res.Diagnostics.AddAttributeError(path.Root("auth_endpoint"), "Config is only valid for Barbican secret providers",
				"`auth_endpoint` only applies to `Barbican` providers.")
			return false
		}
		if plan.Path.IsNull() {
			res.Diagnostics.AddAttributeError(path.Root("path"), "Path is required for Vault secret providers",
				"`Vault` providers read the KV v2 location at `path` (`mount/sub/path`).")
			return false
		}
	case "Barbican":
		if plan.AuthEndpoint.IsNull() || plan.CredentialId.IsNull() {
			res.Diagnostics.AddAttributeError(path.Root("kind"), "Missing Barbican connection config",
				"`Barbican` providers require `auth_endpoint` and `credential_id`.")
			return false
		}
		if !plan.Field.IsNull() {
			res.Diagnostics.AddAttributeError(path.Root("field"), "Field is only valid for Vault secret providers",
				"Barbican `Path` mode reads each secret's payload directly.")
			return false
		}
		if mode == "Map" && plan.Path.IsNull() {
			res.Diagnostics.AddAttributeError(path.Root("path"), "Path is required for Barbican Map mode",
				"`Map` mode reads the map from the secret named `path`.")
			return false
		}
	}
	return true
}

func (r *secretProviderResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan secretProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	if !validateKind(&plan, res) {
		return
	}
	environments := stringSetToSlice(ctx, plan.Environments, &res.Diagnostics)
	if environments == nil {
		environments = []string{}
	}
	body := map[string]any{
		"name":           plan.Name.ValueString(),
		"kind":           plan.Kind.ValueString(),
		"mode":           optString(plan.Mode),
		"environments":   environments,
		"endpoint":       plan.Endpoint.ValueString(),
		"auth_endpoint":  optString(plan.AuthEndpoint),
		"credential_id":  optString(plan.CredentialId),
		"credential":     optString(plan.Credential),
		"encryption_key": optString(plan.EncryptionKey),
		"token_path":     optString(plan.TokenPath),
		"path":           optString(plan.Path),
		"field":          optString(plan.Field),
		"cache_ttl_secs": optInt64(plan.CacheTtlSecs),
	}
	var provider client.SecretProvider
	if err := r.client.Write(ctx, "CreateSecretProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to create secret provider", err.Error())
		return
	}
	plan.fromApi(ctx, &provider, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *secretProviderResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state secretProviderModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	var provider client.SecretProvider
	if err := r.client.Read(ctx, "GetSecretProvider", map[string]any{"id": state.Id.ValueString()}, &provider); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read secret provider", err.Error())
		return
	}
	state.fromApi(ctx, &provider, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *secretProviderResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state secretProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	environments := stringSetToSlice(ctx, plan.Environments, &res.Diagnostics)
	if environments == nil {
		environments = []string{}
	}
	body := map[string]any{
		"id":             state.Id.ValueString(),
		"name":           plan.Name.ValueString(),
		"mode":           optString(plan.Mode),
		"environments":   environments,
		"endpoint":       plan.Endpoint.ValueString(),
		"path":           optString(plan.Path),
		"cache_ttl_secs": optInt64(plan.CacheTtlSecs),
	}
	// Exactly one credential source is set (schema validated). The
	// API treats each as a switch to that source, so re-sending the
	// planned one keeps the stored credential in sync and applies
	// source / key changes.
	if !plan.Credential.IsNull() {
		body["credential"] = plan.Credential.ValueString()
		// `encryption_key` may only accompany `credential`.
		body["encryption_key"] = optString(plan.EncryptionKey)
	} else {
		body["token_path"] = optString(plan.TokenPath)
	}
	// Kind specific fields can only be sent for their kind
	// (credential_id applies to both kinds).
	if plan.Kind.ValueString() == "Barbican" {
		body["auth_endpoint"] = optString(plan.AuthEndpoint)
	}
	body["credential_id"] = optString(plan.CredentialId)
	if plan.Kind.ValueString() == "Vault" {
		body["field"] = optString(plan.Field)
	}
	var provider client.SecretProvider
	if err := r.client.Write(ctx, "UpdateSecretProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to update secret provider", err.Error())
		return
	}
	plan.fromApi(ctx, &provider, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *secretProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state secretProviderModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.client.Write(ctx, "DeleteSecretProvider", map[string]any{"id": state.Id.ValueString()}, nil); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to delete secret provider", err.Error())
	}
}

func (r *secretProviderResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}
