package provider

import (
	"context"
	"fmt"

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
	_ resource.Resource                = &environmentResource{}
	_ resource.ResourceWithConfigure   = &environmentResource{}
	_ resource.ResourceWithImportState = &environmentResource{}
)

func newEnvironmentResource() resource.Resource { return &environmentResource{} }

type environmentResource struct {
	client *client.Client
}

type environmentResourceModel struct {
	Id               types.String `tfsdk:"id"`
	Name             types.String `tfsdk:"name"`
	Description      types.String `tfsdk:"description"`
	EncryptionKey    types.String `tfsdk:"encryption_key"`
	UnrotatedSecrets types.Int64  `tfsdk:"unrotated_secrets"`
	CreatedAt        types.String `tfsdk:"created_at"`
	UpdatedAt        types.String `tfsdk:"updated_at"`
}

func (m *environmentResourceModel) fromApi(e *client.Environment) {
	m.Id = types.StringValue(e.Id)
	m.Name = types.StringValue(e.Name)
	m.Description = types.StringValue(e.Description)
	m.EncryptionKey = stringPtrValue(e.EncryptionKey)
	m.UnrotatedSecrets = types.Int64Value(e.UnrotatedSecrets)
	m.CreatedAt = types.StringValue(e.CreatedAt)
	m.UpdatedAt = types.StringValue(e.UpdatedAt)
}

func (r *environmentResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_environment"
}

func (r *environmentResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada secret environment: the container secrets live in — to secrets " +
			"what filesystems are to files. The environment holds the environment-wide encryption key " +
			"(every secret in it encrypts under that key) and the secret mappings its unresolved names " +
			"fall back to.\n\n" +
			"Interpolation requests and the Vault compatible API address environments by name, so " +
			"renaming changes those paths.\n\n" +
			"A destroy archives an active environment (restorable in the Cicada UI); destroying it again " +
			"deletes it permanently along with its secrets and mappings.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The environment id (`env_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the environment. Must be unique.",
				Required:            true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "An optional description.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "Encryption key id (`enckey_...`) every secret in the environment " +
					"encrypts under. Defaults to the global default encryption key. Changing it rotates " +
					"every secret in the environment onto the new key.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"unrotated_secrets": schema.Int64Attribute{
				MarkdownDescription: "The number of secrets (archived included) still encrypted under a key " +
					"other than `encryption_key`. Nonzero marks an unfinished / failed key rotation, resolved " +
					"by saving the environment's encryption key again.",
				Computed: true,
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

func (r *environmentResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
}

func (r *environmentResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan environmentResourceModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"name":           plan.Name.ValueString(),
		"description":    plan.Description.ValueString(),
		"encryption_key": optString(plan.EncryptionKey),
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
	var environment client.Environment
	if err := r.client.Read(ctx, "GetEnvironment", map[string]any{"environment": state.Id.ValueString()}, &environment); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read environment", err.Error())
		return
	}
	state.fromApi(&environment)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *environmentResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state environmentResourceModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	// Every field on UpdateEnvironment is optional; only send what
	// changed (an unchanged encryption_key resend would still
	// re-run the rotation, which is a no-op but not free).
	body := map[string]any{"id": state.Id.ValueString()}
	if !plan.Name.Equal(state.Name) {
		body["name"] = plan.Name.ValueString()
	}
	if !plan.Description.Equal(state.Description) {
		body["description"] = plan.Description.ValueString()
	}
	keyChanged := !plan.EncryptionKey.IsUnknown() && !plan.EncryptionKey.IsNull() &&
		!plan.EncryptionKey.Equal(state.EncryptionKey)
	if keyChanged {
		body["encryption_key"] = plan.EncryptionKey.ValueString()
	}
	var environment client.Environment
	if err := r.client.Write(ctx, "UpdateEnvironment", body, &environment); err != nil {
		res.Diagnostics.AddError("Failed to update environment", err.Error())
		return
	}
	if keyChanged && environment.UnrotatedSecrets > 0 {
		res.Diagnostics.AddWarning("Partial encryption key rotation",
			fmt.Sprintf("%d secret(s) in environment %s are still encrypted under a previous key. "+
				"Fix the cause and save the environment's encryption key again (eg. re-apply) to rotate the remainder.",
				environment.UnrotatedSecrets, environment.Id))
	}
	plan.fromApi(&environment)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *environmentResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state environmentResourceModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.client.Write(ctx, "DeleteEnvironment", map[string]any{"id": state.Id.ValueString()}, nil); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to delete environment", err.Error())
	}
}

func (r *environmentResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}
