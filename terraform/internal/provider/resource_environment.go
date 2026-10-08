package provider

import (
	"context"
	"fmt"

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
)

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
	CreatedAt        types.String `tfsdk:"created_at"`
	UpdatedAt        types.String `tfsdk:"updated_at"`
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
			"Environments form a tree. `parent` nests one under another, and a child inherits its " +
			"ancestors' secrets beneath its own: interpolation (`cicada_node` with `environments`), " +
			"mounts and the Vault API reading `app/prod` see `app`'s secrets too, so the shared secrets " +
			"live in the parent and the child holds only what differs (the `cicada_secret` data source " +
			"looks a secret up only in the environment that holds it). `name` is the leaf name, unique " +
			"among siblings; the computed `path` (ancestor names joined by `/`, eg. `app/prod`) is how " +
			"interpolation requests, the Vault compatible API and the data source lookups address the " +
			"environment, while resources (`parent`, `cicada_secret.environment`, " +
			"`cicada_secret_mapping.environment`, `cicada_policy.environments`) take its `id`. Renaming " +
			"or reparenting happens in place (no replacement) and changes the paths of the whole " +
			"subtree. The group named like an environment's `path` reads it without a policy, so a rename " +
			"or reparent also changes which groups read the subtree.\n\n" +
			"~> Renaming or reparenting an environment leaves its descendants' `path` stale in state " +
			"until the next refresh: they are not part of the apply, so a reference to a child's `path` " +
			"carries the old value in that apply and the next plan reports it changed outside Terraform. " +
			"Reference child environments by `id` where the value matters within the apply, and record " +
			"the new paths with `apply -refresh-only` (or the next apply) after such a change.\n\n" +
			"A destroy archives the environment (restorable in the Cicada UI). An archived environment " +
			"reads as gone, so Terraform never deletes it permanently: purge it, with its secrets and " +
			"mappings, from the Archive page or with a second delete through the API. Cicada refuses " +
			"(409) to archive an environment that still has active children; the destroy fails and the " +
			"resource stays in state, so destroy the children first (children referencing this " +
			"resource's `id` are ordered first by Terraform anyway).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The environment id (`env_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The leaf name of the environment: unique among the environments " +
					"sharing its `parent`, not globally. With the parent's path it makes up `path`, so " +
					"renaming changes the paths of the environment and its whole subtree, in place. A single " +
					"path component (not empty, not `.` / `..`, no `/` or NUL), without the separators of the " +
					"environment list / spec grammars (`+`, `,`, `&`, `|`, `;`, `?`, `=`, line breaks). At most 255 bytes.",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), environmentNameRules},
			},
			"parent": schema.StringAttribute{
				MarkdownDescription: "The parent environment id (`env_...`), typically " +
					"`cicada_environment.<parent>.id` or the `cicada_environment` data source's `id`; omit " +
					"it for a root environment. The child inherits the parent's secrets (and what the " +
					"parent inherits) beneath its own and lives at `<parent path>/<name>`. Changing it " +
					"reparents the environment in place, moving its whole subtree; removing it moves the " +
					"environment back to the root. Must be an id: paths are not accepted here.",
				Optional:   true,
				Validators: []validator.String{environmentId},
			},
			"path": schema.StringAttribute{
				MarkdownDescription: "The environment's path: its ancestors' names and its own joined by " +
					"`/`, root first (`app/prod`); a root's path is its name. Read-only, derived from " +
					"`name` and `parent`. Interpolation requests (`cicada_node` with `environments`), the " +
					"`cicada_secret` / `cicada_environment` data sources and the Vault compatible API " +
					"address environments by path. Renaming or moving an ancestor changes it too, which " +
					"state only picks up on the next refresh (reference the `id` where that matters). " +
					"Unknown in the plan of any update of the environment, since an ancestor changed in " +
					"the same apply changes it.",
				// No plan modifier: planned from state, the update answering
				// the path an ancestor's rename gave it would contradict the
				// plan. Unchanged, the plan keeps it.
				Computed: true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "An optional description.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "Encryption key id (`enckey_...`) every secret in the environment " +
					"encrypts under. Defaults to the global default encryption key, resolved at creation. " +
					"Omitting it only orders the environment after the provider itself, so in an apply that " +
					"also creates the intended default key the environment can be created first and silently " +
					"land on whatever key exists at that moment; when keys and environments live in one " +
					"configuration, reference the key id here (`cicada_encryption_key.<name>.id`) instead of " +
					"relying on the default. Changing it rotates every secret in the environment onto the " +
					"new key.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"unrotated_secrets": schema.Int64Attribute{
				MarkdownDescription: "The number of secrets (archived included) still encrypted under a key " +
					"other than `encryption_key`. Nonzero marks an unfinished / failed key rotation, resolved " +
					"by saving the environment's encryption key again.",
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{useStateUnlessChanged{deps: []string{"encryption_key"}}},
			},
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
	// A parent change reparents the environment, subtree along. A
	// parent dropped from the config (null) goes as "", which the
	// API takes as "move to the root"; ValueString is "" for null.
	if !plan.Parent.Equal(state.Parent) {
		body["parent"] = plan.Parent.ValueString()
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

// Delete archives (then, on a second destroy, permanently deletes)
// the environment. Core refuses (409) while children remain; the
// error surfaces as is and, since Delete reports an error, the
// framework keeps the resource in state.
func (r *environmentResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteEnvironment", "environment", &res.Diagnostics)
}
