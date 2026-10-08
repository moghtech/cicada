package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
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
	_ resource.Resource                   = &environmentEnvFileResource{}
	_ resource.ResourceWithConfigure      = &environmentEnvFileResource{}
	_ resource.ResourceWithImportState    = &environmentEnvFileResource{}
	_ resource.ResourceWithValidateConfig = &environmentEnvFileResource{}
)

func newEnvironmentEnvFileResource() resource.Resource { return &environmentEnvFileResource{} }

type environmentEnvFileResource struct{ baseResource }

type environmentEnvFileModel struct {
	Environment    types.String `tfsdk:"environment"`
	EnvFile        types.String `tfsdk:"env_file"`
	DeleteUnlisted types.Bool   `tfsdk:"delete_unlisted"`
}

// A private state key earlier versions used to hold the server's
// rendering of the env file at the last apply, which Read compared
// against to detect drift. That could only ever see changes made
// after the apply: an environment already diverging when the
// snapshot was taken (a secret deleted concurrently with the apply
// that wrote it) stayed invisible for good. Read now compares the
// entries themselves; the key is cleared where it is still around.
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
			"Only the environment's own secrets are in scope: the resource reads the environment " +
			"`local_only`, so entries inherited from parent environments (or resolved through secret " +
			"mappings) are never part of it, and `delete_unlisted` never touches them.\n\n" +
			"The secret values end up in the Terraform state, like any secret-holding resource: protect the " +
			"state accordingly. Don't manage the same secret name with both this resource and a " +
			"`cicada_secret` resource — they will fight over the value.\n\n" +
			"When replacing existing `cicada_secret` resources with this one, drop them from state rather " +
			"than letting Terraform destroy them — a `removed` block with `destroy = false`, or " +
			"`terraform state rm`. Terraform orders an unrelated destroy against this resource's create " +
			"however it likes, so a destroy landing after the file is written deletes the very secret the " +
			"file just wrote.",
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
					"making the file authoritative for the environment's own secrets (inherited entries are " +
					"out of scope). Leave `false` (the default) " +
					"when other secrets in the environment are managed elsewhere, eg. by `cicada_secret` " +
					"resources.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
		},
	}
}

// apply pushes the model's env file to the API, then reads the
// environment back to confirm it really holds what was written.
// The read back catches a concurrent change — classically a
// `cicada_secret` resource for one of these names being destroyed
// in the same apply, which Terraform is free to order after this
// write — that would otherwise leave the environment quietly
// missing secrets until the next plan. A partial server side
// failure is safe to retry: the next apply diffs again and only
// re-writes what is still missing.
func (r *environmentEnvFileResource) apply(ctx context.Context, m *environmentEnvFileModel, diags *diag.Diagnostics) error {
	body := map[string]any{
		"environment":     m.Environment.ValueString(),
		"env_file":        m.EnvFile.ValueString(),
		"delete_unlisted": m.DeleteUnlisted.ValueBool(),
	}
	var changes client.EnvFileChanges
	if err := r.client.Write(ctx, "UpdateEnvironmentEnvFile", body, &changes); err != nil {
		return fmt.Errorf("failed to apply env file: %w", err)
	}

	written, err := parseEnvFile(m.EnvFile.ValueString())
	if err != nil {
		// The server just accepted the same file, so this cannot
		// normally happen; nothing to verify against.
		return nil
	}
	remote, err := r.read(ctx, m.Environment.ValueString())
	if err != nil {
		return err
	}
	if missed := envFileMissed(written, remote); len(missed) > 0 {
		diags.AddWarning("Environment env file did not stick",
			"After writing the env file, the environment does not hold the written value for: "+
				summarizeNames(missed, 10)+".\n\n"+
				"Something changed these secrets while this apply was writing them — most often "+
				"`cicada_secret` resources for the same names being destroyed in the same apply, which "+
				"Terraform may order after this write. Drop such resources from state instead "+
				"(a `removed` block with `destroy = false`, or `terraform state rm`), then apply again "+
				"to restore the secrets.")
	}
	return nil
}

// read fetches the environment's local secrets as the server renders
// them, parsed into entries.
func (r *environmentEnvFileResource) read(ctx context.Context, environment string) ([]envFileEntry, error) {
	var remote client.EnvFile
	// local_only: the resource manages the environment's own
	// secrets; entries inherited from parent environments or
	// resolved through secret mappings are not part of its state.
	if err := r.client.Read(ctx, "GetEnvironmentEnvFile", map[string]any{"environments": []string{environment}, "local_only": true}, &remote); err != nil {
		return nil, err
	}
	entries, err := parseEnvFile(remote.EnvFile)
	if err != nil {
		return nil, fmt.Errorf("failed to parse the environment's env file: %w", err)
	}
	return entries, nil
}

// ValidateConfig parses a known `env_file` at plan time, with the
// names Core refuses only when it writes the secrets (CreateSecret's
// `:` rule, the 1024 byte cap), so a bad file fails before anything is
// written. The errors never repeat a value.
func (r *environmentEnvFileResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var envFile types.String
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("env_file"), &envFile)...)
	if res.Diagnostics.HasError() || envFile.IsNull() || envFile.IsUnknown() {
		return
	}
	entries, err := parseEnvFile(envFile.ValueString())
	if err != nil {
		res.Diagnostics.AddAttributeError(path.Root("env_file"), "Invalid env file", err.Error())
		return
	}
	for _, entry := range entries {
		problem := secretNameRules.problem(entry.name)
		if problem == "" && len(entry.name) > maxSecretNameBytes {
			problem = fmt.Sprintf("A secret name must be at most %d bytes long.", maxSecretNameBytes)
		}
		if problem != "" {
			res.Diagnostics.AddAttributeError(path.Root("env_file"), "Invalid secret name in env file",
				fmt.Sprintf("%q: %s", entry.name, problem))
		}
	}
}

func (r *environmentEnvFileResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan environmentEnvFileModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.apply(ctx, &plan, &res.Diagnostics); err != nil {
		res.Diagnostics.AddError("Failed to create environment env file", err.Error())
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// Read compares the environment's live secrets against the entries
// the state's file holds. An entry that still matches keeps the
// state's own text: the server's rendering normalizes quoting,
// entry order and comment spacing, so adopting it wholesale would
// diff against the user's file forever. Anything changed, deleted
// or — with delete_unlisted — left over in the environment is
// surfaced as the server's rendering, so the plan diffs the config
// against what is really there.
func (r *environmentEnvFileResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state environmentEnvFileModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}

	remote, err := r.read(ctx, state.Environment.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read environment env file", err.Error())
		return
	}

	// Null after an import; the attribute default only applies to plans.
	if state.DeleteUnlisted.IsNull() {
		state.DeleteUnlisted = types.BoolValue(false)
	}

	managed, err := parseEnvFile(state.EnvFile.ValueString())
	switch {
	case state.EnvFile.IsNull() || state.EnvFile.IsUnknown():
		// Imported: the resource adopts whatever the environment holds.
		state.EnvFile = types.StringValue(renderEnvFile(remote))
	case err != nil:
		// The state holds a file the server accepted, so this should
		// not happen — surface the environment rather than hide drift.
		state.EnvFile = types.StringValue(renderEnvFile(remote))
	default:
		byName := envFileByName(remote)
		drifted := false
		// In the file's own order, so a diff reads like the file.
		live := make([]envFileEntry, 0, len(managed))
		for _, entry := range managed {
			remoteEntry, ok := byName[entry.name]
			if !ok {
				// Deleted outside Terraform: leaving it out of state
				// makes the next plan write it back.
				drifted = true
				continue
			}
			if remoteEntry.value != entry.value || remoteEntry.description != entry.description {
				drifted = true
			}
			live = append(live, remoteEntry)
		}
		// With the file authoritative, a secret it does not list is
		// drift too: the next apply deletes it.
		if state.DeleteUnlisted.ValueBool() && len(remote) > len(live) {
			drifted = true
			live = remote
		}
		if drifted {
			state.EnvFile = types.StringValue(renderEnvFile(live))
		}
	}

	res.Diagnostics.Append(res.Private.SetKey(ctx, envFileSnapshotKey, nil)...)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *environmentEnvFileResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan environmentEnvFileModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.apply(ctx, &plan, &res.Diagnostics); err != nil {
		res.Diagnostics.AddError("Failed to update environment env file", err.Error())
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
	res.Diagnostics.Append(res.Private.SetKey(ctx, envFileSnapshotKey, nil)...)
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
	entries, err := parseEnvFile(state.EnvFile.ValueString())
	if err != nil {
		res.Diagnostics.AddError("Failed to parse the env file to delete", err.Error())
		return
	}
	if len(entries) == 0 {
		return
	}
	// The attribute accepts an environment id or name (like the rest
	// of the provider), but ListSecrets binds ids only; GetEnvironment
	// takes either, so resolve through it first. An archived / deleted
	// environment 404s here: nothing left to delete.
	var env client.Environment
	if err := r.client.Read(ctx, "GetEnvironment", map[string]any{
		"environment": state.Environment.ValueString(),
	}, &env); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to read environment", err.Error())
		return
	}
	// Resolve names to ids.
	var secrets []client.Secret
	if err := r.client.Read(ctx, "ListSecrets", map[string]any{
		"environments": []string{env.Id},
		"limit":        0,
	}, &secrets); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to list environment secrets", err.Error())
		return
	}
	managed := make(map[string]bool, len(entries))
	for _, entry := range entries {
		managed[entry.name] = true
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

// envFileEntry is one `NAME=value` entry of an env file: the secret
// it names, plus the raw text it was parsed from. Re-emitting that
// text keeps a subset of the server's rendering byte exact, without
// a second implementation of its quoting rules.
type envFileEntry struct {
	name        string
	value       string
	description string
	text        string
}

func envFileByName(entries []envFileEntry) map[string]envFileEntry {
	byName := make(map[string]envFileEntry, len(entries))
	for _, entry := range entries {
		byName[entry.name] = entry
	}
	return byName
}

// envFileMissed names the written entries the environment does not
// hold the value of — what a write racing another writer looks like
// from here. Only the written names are checked: secrets the file
// does not list are somebody else's business (delete_unlisted aside,
// which the server applies within the same request).
func envFileMissed(written []envFileEntry, remote []envFileEntry) []string {
	byName := envFileByName(remote)
	var missed []string
	for _, entry := range written {
		if live, ok := byName[entry.name]; !ok || live.value != entry.value {
			missed = append(missed, entry.name)
		}
	}
	return missed
}

// summarizeNames renders names for a diagnostic, listing at most
// limit of them: an env file can hold hundreds.
func summarizeNames(names []string, limit int) string {
	if len(names) <= limit {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:limit], ", "), len(names)-limit)
}

// parseEnvFile parses an env file into its entries, mirroring the
// server's parser (`bin/core/src/env_file.rs`): a leading byte order
// mark is dropped, `#` comment lines directly above an entry are its
// description, a blank line detaches them, an `export ` prefix is
// accepted, names the server refuses are refused, and values are
// unquoted, single quoted (literal) or double quoted with `\n`
// style escapes. Read compares the parsed entries rather than the
// text, so the same secrets written two ways are not drift.
func parseEnvFile(content string) ([]envFileEntry, error) {
	// A byte order mark (editors on Windows save one) is not part of
	// the first name.
	content = strings.TrimPrefix(content, "\uFEFF")
	var entries []envFileEntry
	var comments []string
	var text strings.Builder
	names := make(map[string]bool)
	number := 0
	for raw := range strings.Lines(content) {
		number++
		line := strings.TrimSpace(raw)
		if line == "" {
			comments = nil
			text.Reset()
			continue
		}
		// Normalize the line ending: entries only ever get re-emitted
		// as part of a file the provider renders itself.
		normalized := strings.TrimRight(raw, "\r\n") + "\n"
		if comment, found := strings.CutPrefix(line, "#"); found {
			// A serialized description line is `# <line>`: strip the
			// single separating space, keeping any further indentation.
			comments = append(comments, strings.TrimPrefix(comment, " "))
			text.WriteString(normalized)
			continue
		}
		// Real env files often carry `export NAME=value`.
		if rest, found := strings.CutPrefix(line, "export "); found {
			line = strings.TrimLeft(rest, " \t")
		}
		name, value, found := strings.Cut(line, "=")
		if !found {
			return nil, fmt.Errorf("invalid env file on line %d: expected `NAME=value`, a `#` comment, or a blank line", number)
		}
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("invalid env file on line %d: missing name before `=`", number)
		}
		if !representableName(name) {
			return nil, fmt.Errorf("invalid env file on line %d: %q cannot be a secret name (it starts with '#', 'export ' or a byte order mark, or contains a line break)", number, name)
		}
		if names[name] {
			return nil, fmt.Errorf("invalid env file on line %d: duplicate entry for `%s`", number, name)
		}
		parsed, err := parseEnvValue(strings.TrimSpace(value), number)
		if err != nil {
			return nil, err
		}
		text.WriteString(normalized)
		names[name] = true
		entries = append(entries, envFileEntry{
			name:        name,
			value:       parsed,
			description: strings.Join(comments, "\n"),
			text:        text.String(),
		})
		comments = nil
		text.Reset()
	}
	return entries, nil
}

// representableName mirrors the server's `representable_name`: a
// name the export can write and the parser read back unchanged.
func representableName(name string) bool {
	return name != "" && strings.TrimSpace(name) == name &&
		!strings.HasPrefix(name, "#") &&
		!strings.HasPrefix(name, "export ") &&
		!strings.HasPrefix(name, "\uFEFF") &&
		!strings.ContainsAny(name, "=\r\n")
}

// parseEnvValue parses the value after `=`, already trimmed: double
// quoted with escapes, single quoted (taken literally), or unquoted
// to the end of the line.
func parseEnvValue(value string, number int) (string, error) {
	invalid := func(message string) error {
		return fmt.Errorf("invalid env file on line %d: %s", number, message)
	}
	switch {
	case strings.HasPrefix(value, `"`):
		var out strings.Builder
		rest := []rune(value[1:])
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case '\\':
				i++
				if i == len(rest) {
					return "", invalid("unterminated double quoted value")
				}
				switch escaped := rest[i]; escaped {
				case 'n':
					out.WriteRune('\n')
				case 'r':
					out.WriteRune('\r')
				case 't':
					out.WriteRune('\t')
				case '"', '\\':
					out.WriteRune(escaped)
				default:
					return "", invalid(fmt.Sprintf("unsupported escape `\\%c`", escaped))
				}
			case '"':
				if strings.TrimSpace(string(rest[i+1:])) != "" {
					return "", invalid("unexpected content after closing quote")
				}
				return out.String(), nil
			default:
				out.WriteRune(rest[i])
			}
		}
		return "", invalid("unterminated double quoted value")
	case strings.HasPrefix(value, "'"):
		rest := value[1:]
		end := strings.LastIndex(rest, "'")
		if end < 0 {
			return "", invalid("unterminated single quoted value")
		}
		if strings.TrimSpace(rest[end+1:]) != "" {
			return "", invalid("unexpected content after closing quote")
		}
		return rest[:end], nil
	default:
		return value, nil
	}
}

// renderEnvFile re-emits entries as an env file, reproducing the
// server's serializer: an entry carrying a description is separated
// from the one above by a blank line, so its comment lines attach
// to it unambiguously.
func renderEnvFile(entries []envFileEntry) string {
	var out strings.Builder
	for _, entry := range entries {
		if entry.description != "" && out.Len() > 0 {
			out.WriteString("\n")
		}
		out.WriteString(entry.text)
	}
	return out.String()
}
