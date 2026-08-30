package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &environmentEnvFileResource{}
	_ resource.ResourceWithConfigure   = &environmentEnvFileResource{}
	_ resource.ResourceWithImportState = &environmentEnvFileResource{}
)

func newEnvironmentEnvFileResource() resource.Resource { return &environmentEnvFileResource{} }

type environmentEnvFileResource struct {
	client *client.Client
}

type environmentEnvFileModel struct {
	Environment    types.String `tfsdk:"environment"`
	EnvFile        types.String `tfsdk:"env_file"`
	DeleteUnlisted types.Bool   `tfsdk:"delete_unlisted"`
}

// The private state key holding the server's normalized rendering of
// the environment's env file after the last apply / refresh. Read
// compares the live rendering against it to detect out-of-band
// changes without having to parse .env syntax in the provider.
const envFileSnapshotKey = "remote_env_file"

func (r *environmentEnvFileResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_environment_env_file"
}

func (r *environmentEnvFileResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Bulk manage an environment's local secrets from a `.env` file, typically a " +
			"gitignored file next to the configuration: `env_file = file(\"${path.module}/.env\")`.\n\n" +
			"Each `NAME=value` line is one secret; `#` comment lines directly above it are its description. " +
			"Applying only writes (and audit-logs) the secrets whose value or description actually changed. " +
			"Secrets in the environment but missing from the file are left alone unless `delete_unlisted` is " +
			"set. Destroying the resource deletes the secrets named in the file (Cicada archives on the " +
			"first delete).\n\n" +
			"The secret values end up in the Terraform state, like any secret-holding resource: protect the " +
			"state accordingly. Don't manage the same secret name with both this resource and a " +
			"`cicada_secret` resource — they will fight over the value.",
		Attributes: map[string]schema.Attribute{
			"environment": schema.StringAttribute{
				MarkdownDescription: "The environment (`env_...`) the file manages. Reference a " +
					"`cicada_environment` resource or data source. Changing it replaces the resource.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"env_file": schema.StringAttribute{
				MarkdownDescription: "The environment's local secrets in `.env` syntax, usually " +
					"`file(\"${path.module}/.env\")`. Values may be unquoted, single quoted (literal) or " +
					"double quoted (`\\n` style escapes); `export ` prefixes are accepted.",
				Required:  true,
				Sensitive: true,
			},
			"delete_unlisted": schema.BoolAttribute{
				MarkdownDescription: "Also delete secrets in the environment that are missing from the file, " +
					"making the file authoritative for the whole environment. Leave `false` (the default) " +
					"when other secrets in the environment are managed elsewhere, eg. by `cicada_secret` " +
					"resources.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
		},
	}
}

func (r *environmentEnvFileResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
}

// apply pushes the model's env file to the API, then reads back the
// server's normalized rendering as the snapshot for Read's drift
// comparison. A partial server-side failure is safe to retry: the
// next apply diffs again and only re-writes what is still missing.
func (r *environmentEnvFileResource) apply(ctx context.Context, m *environmentEnvFileModel) ([]byte, error) {
	body := map[string]any{
		"environment":     m.Environment.ValueString(),
		"env_file":        m.EnvFile.ValueString(),
		"delete_unlisted": m.DeleteUnlisted.ValueBool(),
	}
	var changes client.EnvFileChanges
	if err := r.client.Write(ctx, "UpdateEnvironmentEnvFile", body, &changes); err != nil {
		return nil, fmt.Errorf("failed to apply env file: %w", err)
	}
	return r.snapshot(ctx, m.Environment.ValueString())
}

// snapshot reads the server's current rendering of the environment's
// env file, JSON encoded for the private state.
func (r *environmentEnvFileResource) snapshot(ctx context.Context, environment string) ([]byte, error) {
	var remote client.EnvFile
	if err := r.client.Read(ctx, "GetEnvironmentEnvFile", map[string]any{"environments": []string{environment}}, &remote); err != nil {
		return nil, fmt.Errorf("failed to read back env file: %w", err)
	}
	snapshot, err := json.Marshal(remote.EnvFile)
	if err != nil {
		return nil, err
	}
	return snapshot, nil
}

func (r *environmentEnvFileResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan environmentEnvFileModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	snapshot, err := r.apply(ctx, &plan)
	if err != nil {
		res.Diagnostics.AddError("Failed to create environment env file", err.Error())
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
	res.Diagnostics.Append(res.Private.SetKey(ctx, envFileSnapshotKey, snapshot)...)
}

func (r *environmentEnvFileResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state environmentEnvFileModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}

	var remote client.EnvFile
	if err := r.client.Read(ctx, "GetEnvironmentEnvFile",
		map[string]any{"environments": []string{state.Environment.ValueString()}}, &remote); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read environment env file", err.Error())
		return
	}

	prior, diags := req.Private.GetKey(ctx, envFileSnapshotKey)
	res.Diagnostics.Append(diags...)
	if res.Diagnostics.HasError() {
		return
	}
	var priorRendering string
	if prior != nil {
		if err := json.Unmarshal(prior, &priorRendering); err != nil {
			prior = nil
		}
	}
	// The environment's secrets changed since the last apply (or the
	// resource was just imported): surface the server's rendering as
	// the current file, so the plan diffs the config against it. The
	// stored env_file otherwise keeps the user's own formatting.
	if prior == nil || priorRendering != remote.EnvFile {
		state.EnvFile = types.StringValue(remote.EnvFile)
		snapshot, err := json.Marshal(remote.EnvFile)
		if err != nil {
			res.Diagnostics.AddError("Failed to encode env file snapshot", err.Error())
			return
		}
		res.Diagnostics.Append(res.Private.SetKey(ctx, envFileSnapshotKey, snapshot)...)
	}
	// Null after an import; the attribute default only applies to plans.
	if state.DeleteUnlisted.IsNull() {
		state.DeleteUnlisted = types.BoolValue(false)
	}
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *environmentEnvFileResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan environmentEnvFileModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	snapshot, err := r.apply(ctx, &plan)
	if err != nil {
		res.Diagnostics.AddError("Failed to update environment env file", err.Error())
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
	res.Diagnostics.Append(res.Private.SetKey(ctx, envFileSnapshotKey, snapshot)...)
}

// Delete removes the secrets named in the state's file — what the
// resource actually manages — never the whole environment, even with
// delete_unlisted set. Cicada archives active secrets on the first
// delete, so a destroy is recoverable from the archive.
func (r *environmentEnvFileResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state environmentEnvFileModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	names := envFileNames(state.EnvFile.ValueString())
	if len(names) == 0 {
		return
	}
	// Resolve names to ids. An archived / deleted environment lists
	// no secrets: nothing left to delete.
	var secrets []client.Secret
	if err := r.client.Read(ctx, "ListSecrets", map[string]any{
		"environments": []string{state.Environment.ValueString()},
		"limit":        0,
	}, &secrets); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to list environment secrets", err.Error())
		return
	}
	managed := make(map[string]bool, len(names))
	for _, name := range names {
		managed[name] = true
	}
	var ids []string
	for _, secret := range secrets {
		if managed[secret.Name] {
			ids = append(ids, secret.Id)
		}
	}
	if len(ids) == 0 {
		return
	}
	if err := r.client.Write(ctx, "BatchDeleteSecrets", map[string]any{"ids": ids}, nil); err != nil {
		res.Diagnostics.AddError("Failed to delete environment secrets", err.Error())
	}
}

func (r *environmentEnvFileResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("environment"), req, res)
}

// envFileNames extracts the secret names from an env file, mirroring
// the server's parser far enough to know which entries a file holds
// (Delete resolves them to the secrets to remove).
func envFileNames(content string) []string {
	var names []string
	for line := range strings.Lines(content) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		name, _, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	return names
}
