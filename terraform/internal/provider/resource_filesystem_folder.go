package provider

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                   = &filesystemFolderResource{}
	_ resource.ResourceWithConfigure      = &filesystemFolderResource{}
	_ resource.ResourceWithImportState    = &filesystemFolderResource{}
	_ resource.ResourceWithValidateConfig = &filesystemFolderResource{}
)

func newFilesystemFolderResource() resource.Resource { return &filesystemFolderResource{} }

type filesystemFolderResource struct{ baseResource }

type filesystemFolderModel struct {
	Filesystem     types.String `tfsdk:"filesystem"`
	Path           types.String `tfsdk:"path"`
	Files          types.Map    `tfsdk:"files"`
	Permissions    types.Map    `tfsdk:"permissions"`
	Interpolation  types.Map    `tfsdk:"interpolation"`
	DeleteUnlisted types.Bool   `tfsdk:"delete_unlisted"`
}

func (r *filesystemFolderResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_filesystem_folder"
}

func (r *filesystemFolderResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "Bulk manage a filesystem folder's files from a local folder, replacing " +
			"one `cicada_node` resource per file:\n\n" +
			"```hcl\n" +
			"resource \"cicada_filesystem_folder\" \"configs\" {\n" +
			"  filesystem = cicada_filesystem.main.id\n" +
			"  files = {\n" +
			"    for f in fileset(\"${path.module}/configs\", \"**\") :\n" +
			"    f => file(\"${path.module}/configs/${f}\")\n" +
			"  }\n" +
			"}\n" +
			"```\n\n" +
			"Each `files` entry is one file, keyed by its slash-joined path inside the target folder " +
			"(`path`, default: the filesystem root); parent folders are created along the way. " +
			"Applying only writes (and audit-logs) the files whose contents, permission or " +
			"interpolation mode actually changed. Nodes in the folder but missing from `files` are " +
			"left alone unless `delete_unlisted` is set — except a node in the way of a declared " +
			"path under the other kind (a file where a folder is needed, or the reverse), which is " +
			"archived and replaced either way. Destroying the resource deletes the declared files " +
			"(Cicada archives on the first delete) and prunes the folders they implied when empty, " +
			"never the target folder itself.\n\n" +
			"File contents are UTF-8 text, stored un-interpolated: reference secrets with " +
			"`[[SECRET_NAME]]` style placeholders (per the interpolation mode) rather than pasting " +
			"values, and the contents end up in the Terraform state like any `cicada_node` data. " +
			"The whole declaration travels in one request, so it must fit Cicada's 2 MiB request " +
			"body limit — this resource is for trees of config-sized text files, not bulk data.\n\n" +
			"Devices can write the same files over their mounts: the next apply reverts such edits " +
			"(checkpointing keeps their history, per the filesystem's mode). Don't manage the same " +
			"path with both this resource and a `cicada_node` resource — they will fight over the " +
			"contents. When replacing existing `cicada_node` resources with this one, drop them " +
			"from state rather than letting Terraform destroy them — a `removed` block with " +
			"`destroy = false`, or `terraform state rm` — since Terraform orders an unrelated " +
			"destroy against this resource's create however it likes.\n\n" +
			"Filesystems sourced from a provider refuse the sync: their files change " +
			"through the source.",
		Attributes: map[string]schema.Attribute{
			"filesystem": schema.StringAttribute{
				MarkdownDescription: "The filesystem id (`fs_...`) the folder lives on. Changing it " +
					"replaces the resource.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"path": schema.StringAttribute{
				MarkdownDescription: "The folder the files sync into, as a slash-joined path relative " +
					"to the filesystem root, eg. `\"configs/app\"`. The folder (and its ancestors) is " +
					"created when missing, and `delete_unlisted` never archives it. Defaults to `\"\"`, " +
					"the filesystem root. Changing it replaces the resource.",
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString(""),
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"files": schema.MapAttribute{
				MarkdownDescription: "The files the folder should hold: path inside the folder → " +
					"contents, usually built with `fileset()` + `file()` as above. Every path " +
					"component is held to the node name rule (no `.` / `..` / empty components, no " +
					"surrounding whitespace, no control characters, no `*` alone, at most 255 bytes), and " +
					"a path cannot double as a file and a folder of another. The path of a file in the " +
					"filesystem, with `path` before it, can have a maximum of 4096 bytes.",
				Required:    true,
				ElementType: types.StringType,
			},
			"permissions": schema.MapAttribute{
				MarkdownDescription: "Unix permission bits per path, in octal notation (3 or 4 digits, at " +
					"most `7777`), eg. `{ \"run.sh\" = \"0755\" }`. Paths must also be in `files`. Files without an " +
					"entry get (and are reset to) no perm, which tmpfs mounts deliver as `0600`.",
				Optional:    true,
				ElementType: types.StringType,
				Validators:  []validator.Map{mapvalidator.ValueStringsAre(permValidator)},
			},
			"interpolation": schema.MapAttribute{
				MarkdownDescription: "Secret interpolation mode per path: `Brackets` (`[[SECRET]]`), " +
					"`CurlyBrackets` (`{{SECRET}}`), `EnvVar` (`${SECRET}`) or `Disabled`. Paths must " +
					"also be in `files`. Files without an entry get (and are reset to) `Inherit`, the " +
					"filesystem's mode.",
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.Map{
					// No explicit `Inherit`: it is the reset-to default, and
					// the server cannot tell an explicit one from none, so an
					// entry saying it could never round trip.
					mapvalidator.ValueStringsAre(stringvalidator.OneOf(explicitInterpolationModes...)),
				},
			},
			"delete_unlisted": schema.BoolAttribute{
				MarkdownDescription: "Also delete nodes in the folder that are missing from `files`, " +
					"making the declaration authoritative for the whole folder (topmost nodes are " +
					"archived, subtrees along). Leave `false` (the default) when other nodes in the " +
					"folder are managed elsewhere, eg. by `cicada_node` resources or by devices. " +
					"Empty folders cannot be declared (`files` only names files), so a leftover " +
					"*empty* folder never shows as drift in a plan — the next apply that changes " +
					"anything archives it.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
		},
	}
}

// validFolderPath checks a slash-joined folder-relative path against
// the server's rule (`validate_sync_path`): plain components the node
// name rule (Core's validate_node_name) accepts byte for byte, so no
// control character and no `*` alone either.
func validFolderPath(p string) error {
	for _, component := range strings.Split(p, "/") {
		switch {
		case component == "":
			return fmt.Errorf("%q has an empty component (no leading, trailing or doubled `/`)", p)
		case component == "." || component == "..":
			return fmt.Errorf("%q has a `.` or `..` component", p)
		case strings.TrimSpace(component) != component:
			return fmt.Errorf("%q: component %q has surrounding whitespace", p, component)
		case strings.ContainsRune(component, 0):
			return fmt.Errorf("%q has a NUL character", p)
		case len(component) > maxNameBytes:
			return fmt.Errorf("%q: component %q is over %d bytes", p, component, maxNameBytes)
		case strings.IndexFunc(component, unicode.IsControl) >= 0:
			return fmt.Errorf("%q has a control character (a line break, a tab, an escape)", p)
		case component == "*":
			return fmt.Errorf("%q has a `*` component: in a policy's path entry a trailing `*` is everything "+
				"below the folder, so no file or folder is named it", p)
		}
	}
	return nil
}

// maxNodePathBytes is the longest path a node may land at in its
// filesystem (Core's MAX_NODE_PATH_BYTES): Core refuses (400) a create,
// a sync's included, beyond it.
const maxNodePathBytes = 4096

// syncedPathLen is the length of the path a declared file lands at in
// the filesystem, for a folder at `folder` (Core's joined_path_len):
// `folder/file`, the file alone at the root (`""`).
func syncedPathLen(folder, file string) int {
	if folder == "" {
		return len(file)
	}
	return len(folder) + 1 + len(file)
}

// shortPath is a path for an error message, its start alone when it is
// long (a path at the limit is 4096 bytes).
func shortPath(p string) string {
	const keep = 64
	if len(p) <= keep {
		return p
	}
	cut := keep
	for cut > 0 && !utf8.RuneStart(p[cut]) {
		cut--
	}
	return p[:cut] + "..."
}

// mapStrings unwraps a map attribute's known string elements.
// Null / unknown maps (and unknown elements) come back empty.
func mapStrings(m types.Map) map[string]string {
	if m.IsNull() || m.IsUnknown() {
		return map[string]string{}
	}
	elements := m.Elements()
	out := make(map[string]string, len(elements))
	for key, value := range elements {
		s, ok := value.(types.String)
		if !ok || s.IsNull() || s.IsUnknown() {
			continue
		}
		out[key] = s.ValueString()
	}
	return out
}

func (r *filesystemFolderResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var config filesystemFolderModel
	res.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if res.Diagnostics.HasError() {
		return
	}
	// The folder's path, when known: the default (the root) is "".
	folder, folderKnown := "", !config.Path.IsUnknown()
	if !config.Path.IsNull() && folderKnown {
		folder = config.Path.ValueString()
		if folder != "" {
			if err := validFolderPath(folder); err != nil {
				res.Diagnostics.AddAttributeError(path.Root("path"), "Invalid folder path", err.Error())
			} else if len(folder) > maxNodePathBytes {
				res.Diagnostics.AddAttributeError(path.Root("path"), "Folder path too long",
					fmt.Sprintf("The folder path is %d bytes long, at most %d allowed: a device addresses no "+
						"longer path.", len(folder), maxNodePathBytes))
			}
		}
	}
	if config.Files.IsNull() || config.Files.IsUnknown() {
		return
	}
	files := config.Files.Elements()
	for p := range files {
		if err := validFolderPath(p); err != nil {
			res.Diagnostics.AddAttributeError(path.Root("files"), "Invalid file path", err.Error())
			continue
		}
		// Where the file lands: Core refuses (400) to create a node
		// beyond the path limit, the sync's included.
		if n := syncedPathLen(folder, p); folderKnown && n > maxNodePathBytes {
			res.Diagnostics.AddAttributeError(path.Root("files"), "File path too long",
				fmt.Sprintf("%q lands at a path of %d bytes in the filesystem, at most %d allowed: a device "+
					"addresses no longer path.", shortPath(p), n, maxNodePathBytes))
		}
	}
	// A path cannot double as a file and a folder of another.
	for p := range files {
		for folder := p; ; {
			split := strings.LastIndex(folder, "/")
			if split < 0 {
				break
			}
			folder = folder[:split]
			if _, ok := files[folder]; ok {
				res.Diagnostics.AddAttributeError(path.Root("files"), "Conflicting file paths",
					fmt.Sprintf("%q is declared as a file but is also a folder of %q.", folder, p))
			}
		}
	}
	for name, m := range map[string]types.Map{"permissions": config.Permissions, "interpolation": config.Interpolation} {
		if m.IsNull() || m.IsUnknown() {
			continue
		}
		for p := range m.Elements() {
			if _, ok := files[p]; !ok {
				res.Diagnostics.AddAttributeError(path.Root(name), "Unknown file path",
					fmt.Sprintf("%q is not a path in `files`.", p))
			}
		}
	}
}

// permBits parses an octal permission map value ("0644") into the
// API's integer form. The map validator normally rules bad values
// out before this runs.
func permBits(p, value string, diags *diag.Diagnostics) *uint16 {
	i, err := strconv.ParseInt(value, 8, 64)
	if err != nil || i < 0 || i > maxPerm {
		diags.AddAttributeError(path.Root("permissions"), "Invalid permission",
			fmt.Sprintf("%q (for %q) is not an octal permission of at most 7777.", value, p))
		return nil
	}
	bits := uint16(i)
	return &bits
}

// declaredFiles builds the request's file list from the model, in
// path order so requests and responses stay deterministic.
func declaredFiles(m *filesystemFolderModel, diags *diag.Diagnostics) []client.SyncFilesystemFile {
	files := mapStrings(m.Files)
	permissions := mapStrings(m.Permissions)
	interpolation := mapStrings(m.Interpolation)
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	declared := make([]client.SyncFilesystemFile, 0, len(paths))
	for _, p := range paths {
		file := client.SyncFilesystemFile{Path: p, Data: files[p]}
		if value, ok := permissions[p]; ok {
			file.Perm = permBits(p, value, diags)
		}
		if value, ok := interpolation[p]; ok {
			mode := value
			file.Interpolation = &mode
		}
		declared = append(declared, file)
	}
	return declared
}

// apply pushes the declaration to the API, then reads the folder
// back to confirm it really holds what was written. The read back
// catches a concurrent change — classically a `cicada_node`
// resource for one of these paths being destroyed in the same
// apply, which Terraform is free to order after this write — that
// would otherwise leave the folder quietly missing files until the
// next plan. A partial server side failure is safe to retry: the
// next apply diffs again and only re-writes what is still missing.
func (r *filesystemFolderResource) apply(ctx context.Context, m *filesystemFolderModel, diags *diag.Diagnostics) error {
	declared := declaredFiles(m, diags)
	if diags.HasError() {
		return nil
	}
	body := map[string]any{
		"filesystem":      m.Filesystem.ValueString(),
		"path":            m.Path.ValueString(),
		"files":           declared,
		"delete_unlisted": m.DeleteUnlisted.ValueBool(),
	}
	var changes client.SyncFilesystemFilesChanges
	if err := r.client.Write(ctx, "SyncFilesystemFiles", body, &changes); err != nil {
		return fmt.Errorf("failed to sync folder: %w", err)
	}

	remote, err := r.read(ctx, m.Filesystem.ValueString(), m.Path.ValueString())
	if err != nil {
		return err
	}
	byPath := make(map[string]client.FilesystemFileEntry, len(remote))
	for _, entry := range remote {
		byPath[entry.Path] = entry
	}
	var missed []string
	for _, file := range declared {
		if live, ok := byPath[file.Path]; !ok || live.Data != file.Data {
			missed = append(missed, file.Path)
		}
	}
	if len(missed) > 0 {
		diags.AddWarning("Filesystem folder sync did not stick",
			"After syncing the folder, it does not hold the written contents for: "+
				summarizeNames(missed, 10)+".\n\n"+
				"Something changed these files while this apply was writing them — most often "+
				"`cicada_node` resources for the same paths being destroyed in the same apply, which "+
				"Terraform may order after this write, or a device writing over its mount. Drop such "+
				"node resources from state instead (a `removed` block with `destroy = false`, or "+
				"`terraform state rm`), then apply again to restore the files.")
	}
	return nil
}

// read fetches the folder's files as the server holds them.
func (r *filesystemFolderResource) read(ctx context.Context, filesystem, folder string) ([]client.FilesystemFileEntry, error) {
	var entries []client.FilesystemFileEntry
	if err := r.client.Read(ctx, "GetFilesystemFiles", map[string]any{
		"filesystem": filesystem,
		"path":       folder,
	}, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func (r *filesystemFolderResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan filesystemFolderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.apply(ctx, &plan, &res.Diagnostics); err != nil {
		res.Diagnostics.AddError("Failed to create filesystem folder", err.Error())
		return
	}
	if res.Diagnostics.HasError() {
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *filesystemFolderResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan filesystemFolderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.apply(ctx, &plan, &res.Diagnostics); err != nil {
		res.Diagnostics.AddError("Failed to update filesystem folder", err.Error())
		return
	}
	if res.Diagnostics.HasError() {
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// permEntry renders a remote perm for the permissions map, keeping
// the prior spelling when it denotes the same bits.
func permEntry(perm *uint16, prior string) (string, bool) {
	if perm == nil {
		return "", false
	}
	if i, err := strconv.ParseInt(prior, 8, 64); err == nil && i == int64(*perm) {
		return prior, true
	}
	return fmt.Sprintf("%04o", *perm), true
}

// Read compares the folder's live files against the declaration the
// state holds. An entry that still matches keeps the state's own
// value; anything changed, deleted or — with delete_unlisted — left
// over in the folder is surfaced as the server holds it, so the
// plan diffs the config against what is really there. The optional
// maps track only what the files map tracks: an entry appears (or
// changes) exactly when the live file diverges from the state.
func (r *filesystemFolderResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state filesystemFolderModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}

	remote, err := r.read(ctx, state.Filesystem.ValueString(), state.Path.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			// The filesystem (or the target folder) is gone: the next
			// plan recreates everything.
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read filesystem folder", err.Error())
		return
	}
	byPath := make(map[string]client.FilesystemFileEntry, len(remote))
	for _, entry := range remote {
		byPath[entry.Path] = entry
	}

	// Null after an import; the attribute default only applies to plans.
	if state.DeleteUnlisted.IsNull() {
		state.DeleteUnlisted = types.BoolValue(false)
	}

	if state.Files.IsNull() || state.Files.IsUnknown() {
		// Imported: the resource adopts whatever the folder holds.
		files := map[string]attr.Value{}
		permissions := map[string]attr.Value{}
		interpolation := map[string]attr.Value{}
		for _, entry := range remote {
			files[entry.Path] = types.StringValue(entry.Data)
			if entry.Perm != nil {
				permissions[entry.Path] = types.StringValue(fmt.Sprintf("%04o", *entry.Perm))
			}
			if entry.Interpolation != "" && entry.Interpolation != "Inherit" {
				interpolation[entry.Path] = types.StringValue(entry.Interpolation)
			}
		}
		state.Files = mustMap(files, &res.Diagnostics)
		if len(permissions) > 0 {
			state.Permissions = mustMap(permissions, &res.Diagnostics)
		}
		if len(interpolation) > 0 {
			state.Interpolation = mustMap(interpolation, &res.Diagnostics)
		}
		res.Diagnostics.Append(res.State.Set(ctx, &state)...)
		return
	}

	stateFiles := mapStrings(state.Files)
	statePerms := mapStrings(state.Permissions)
	stateModes := mapStrings(state.Interpolation)

	files := map[string]attr.Value{}
	permissions := map[string]attr.Value{}
	interpolation := map[string]attr.Value{}
	drifted := false
	track := func(p string, entry client.FilesystemFileEntry) {
		if value, ok := permEntry(entry.Perm, statePerms[p]); ok {
			permissions[p] = types.StringValue(value)
		}
		if entry.Interpolation != "" && entry.Interpolation != "Inherit" {
			interpolation[p] = types.StringValue(entry.Interpolation)
		}
	}
	for p, data := range stateFiles {
		entry, ok := byPath[p]
		if !ok {
			// Deleted outside Terraform: leaving it out of state makes
			// the next plan write it back (with its perm / mode).
			drifted = true
			if value, ok := statePerms[p]; ok {
				permissions[p] = types.StringValue(value)
			}
			if value, ok := stateModes[p]; ok {
				interpolation[p] = types.StringValue(value)
			}
			continue
		}
		if entry.Data != data {
			drifted = true
			files[p] = types.StringValue(entry.Data)
		} else {
			files[p] = types.StringValue(data)
		}
		track(p, entry)
	}
	// With the declaration authoritative, a node it does not list is
	// drift too: the next apply deletes it.
	if state.DeleteUnlisted.ValueBool() {
		for p, entry := range byPath {
			if _, managed := stateFiles[p]; managed {
				continue
			}
			drifted = true
			files[p] = types.StringValue(entry.Data)
			track(p, entry)
		}
	}

	if drifted {
		state.Files = mustMap(files, &res.Diagnostics)
	}
	state.Permissions = driftedMap(state.Permissions, permissions, &res.Diagnostics)
	state.Interpolation = driftedMap(state.Interpolation, interpolation, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

// mustMap builds a string map value for state.
func mustMap(elements map[string]attr.Value, diags *diag.Diagnostics) types.Map {
	value, d := types.MapValue(types.StringType, elements)
	diags.Append(d...)
	return value
}

// driftedMap surfaces a live optional map when it diverges from the
// state's: the state value is kept when the entries match (so a null
// map stays null), and replaced with the live entries otherwise —
// null again when nothing is left.
func driftedMap(state types.Map, live map[string]attr.Value, diags *diag.Diagnostics) types.Map {
	prior := map[string]string{}
	if !state.IsNull() && !state.IsUnknown() {
		prior = mapStrings(state)
	}
	same := len(prior) == len(live)
	if same {
		for key, value := range live {
			s, ok := value.(types.String)
			if !ok || prior[key] != s.ValueString() {
				same = false
				break
			}
		}
	}
	if same {
		return state
	}
	if len(live) == 0 {
		return types.MapNull(types.StringType)
	}
	return mustMap(live, diags)
}

// Delete removes the files the state declares — what the resource
// actually manages — and prunes the folders they implied when they
// end up empty: never the target folder itself, and never a node
// the declaration does not cover, even with delete_unlisted set.
// Cicada archives active nodes on the first delete, so a destroy is
// recoverable from the archive.
func (r *filesystemFolderResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state filesystemFolderModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	files := mapStrings(state.Files)
	if len(files) == 0 {
		return
	}
	filesystem := state.Filesystem.ValueString()

	// The target folder, by its metadata: a client granted the
	// folder's contents alone (a `<path>/*` entry) lists the folder,
	// and may not read it. Gone (or no longer a folder): nothing of
	// ours is left under it.
	base := uint64(1)
	if folder := state.Path.ValueString(); folder != "" {
		var node client.Node
		if err := r.client.Read(ctx, "FindNodeMetadataWithPath", map[string]any{
			"filesystem": filesystem,
			"path":       "/" + folder,
		}, &node); err != nil {
			if client.IsNotFound(err) {
				return
			}
			res.Diagnostics.AddError("Failed to read filesystem folder", err.Error())
			return
		}
		if node.Kind != "Folder" {
			return
		}
		base = node.Inode
	}

	// One child listing per implied folder, resolved top-down from
	// the base, then the declared files' node ids under them.
	listed := map[uint64][]client.Node{}
	children := func(parent uint64) ([]client.Node, error) {
		if nodes, ok := listed[parent]; ok {
			return nodes, nil
		}
		var nodes []client.Node
		err := r.client.Read(ctx, "ListNodes", map[string]any{
			"filesystem": filesystem,
			"parent":     parent,
			"limit":      0,
		}, &nodes)
		if err == nil {
			listed[parent] = nodes
		}
		return nodes, err
	}
	child := func(parent uint64, name string) (*client.Node, error) {
		nodes, err := children(parent)
		if err != nil {
			return nil, err
		}
		for i := range nodes {
			if nodes[i].Name == name {
				return &nodes[i], nil
			}
		}
		return nil, nil
	}
	splitPath := func(p string) (string, string) {
		if split := strings.LastIndex(p, "/"); split >= 0 {
			return p[:split], p[split+1:]
		}
		return "", p
	}

	folderSet := map[string]bool{}
	for p := range files {
		for folder, _ := splitPath(p); folder != ""; folder, _ = splitPath(folder) {
			folderSet[folder] = true
		}
	}
	folders := make([]string, 0, len(folderSet))
	for folder := range folderSet {
		folders = append(folders, folder)
	}
	// Shallow-first for resolution; walked backwards for pruning.
	sort.Slice(folders, func(i, j int) bool {
		di, dj := strings.Count(folders[i], "/"), strings.Count(folders[j], "/")
		if di != dj {
			return di < dj
		}
		return folders[i] < folders[j]
	})
	folderNodes := map[string]*client.Node{}
	inodeOf := func(folder string) (uint64, bool) {
		if folder == "" {
			return base, true
		}
		if node, ok := folderNodes[folder]; ok && node != nil {
			return node.Inode, true
		}
		return 0, false
	}
	for _, folder := range folders {
		parentPath, name := splitPath(folder)
		parent, ok := inodeOf(parentPath)
		if !ok {
			continue
		}
		node, err := child(parent, name)
		if err != nil {
			// The filesystem went away underneath the walk: done.
			if client.IsNotFound(err) {
				return
			}
			res.Diagnostics.AddError("Failed to list filesystem folder", err.Error())
			return
		}
		if node != nil && node.Kind == "Folder" {
			folderNodes[folder] = node
		}
	}

	var ids []string
	for p := range files {
		parentPath, name := splitPath(p)
		parent, ok := inodeOf(parentPath)
		if !ok {
			continue
		}
		node, err := child(parent, name)
		if err != nil {
			if client.IsNotFound(err) {
				return
			}
			res.Diagnostics.AddError("Failed to list filesystem folder", err.Error())
			return
		}
		if node != nil && node.Kind == "File" {
			ids = append(ids, node.Id)
		}
	}
	sort.Strings(ids)
	if len(ids) > 0 {
		if err := r.client.Write(ctx, "BatchDeleteNodes", map[string]any{"ids": ids}, nil); err != nil {
			res.Diagnostics.AddError("Failed to delete filesystem folder files", err.Error())
			return
		}
	}

	// Prune the implied folders, deepest first, when they ended up
	// empty — a fresh listing each, since the deletes above (and the
	// deeper prunes) just changed them. A folder something else
	// still lives in stays.
	for i := len(folders) - 1; i >= 0; i-- {
		node, ok := folderNodes[folders[i]]
		if !ok || node == nil {
			continue
		}
		var nodes []client.Node
		if err := r.client.Read(ctx, "ListNodes", map[string]any{
			"filesystem": filesystem,
			"parent":     node.Inode,
			"limit":      0,
		}, &nodes); err != nil {
			if client.IsNotFound(err) {
				continue
			}
			res.Diagnostics.AddError("Failed to list filesystem folder", err.Error())
			return
		}
		if len(nodes) > 0 {
			continue
		}
		if err := r.client.Write(ctx, "DeleteNode", map[string]any{"id": node.Id}, nil); err != nil && !client.IsNotFound(err) {
			res.Diagnostics.AddError("Failed to delete filesystem folder", err.Error())
			return
		}
	}
}

// ImportState imports by `<filesystem>` (the root) or
// `<filesystem>:<path>` (a folder), adopting whatever the folder
// holds on the first refresh.
func (r *filesystemFolderResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	filesystem, folder, _ := strings.Cut(req.ID, ":")
	if filesystem == "" {
		res.Diagnostics.AddError("Invalid import id",
			"Import a filesystem folder as `<filesystem>` (the root) or `<filesystem>:<path>`, eg. `fs_123:configs/app`.")
		return
	}
	res.Diagnostics.Append(res.State.SetAttribute(ctx, path.Root("filesystem"), filesystem)...)
	res.Diagnostics.Append(res.State.SetAttribute(ctx, path.Root("path"), folder)...)
}
