package provider

import (
	"context"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &filesystemProviderResource{}
	_ resource.ResourceWithConfigure   = &filesystemProviderResource{}
	_ resource.ResourceWithImportState = &filesystemProviderResource{}

	// The API trims these; a value it would normalize must be
	// rejected up front, or the applied state would differ from
	// the plan ("inconsistent result after apply").
	noSurroundingSpace = stringvalidator.RegexMatches(
		regexp.MustCompile(`^\S(.*\S)?$`),
		"must not be empty or have leading / trailing whitespace",
	)
	noSurroundingSlashOrSpace = stringvalidator.RegexMatches(
		regexp.MustCompile(`^$|^[^/\s]$|^[^/\s].*[^/\s]$`),
		"must not have leading / trailing slashes or whitespace",
	)
)

func newFilesystemProviderResource() resource.Resource { return &filesystemProviderResource{} }

type filesystemProviderResource struct {
	client *client.Client
}

type filesystemProviderModel struct {
	Id               types.String `tfsdk:"id"`
	Name             types.String `tfsdk:"name"`
	Kind             types.String `tfsdk:"kind"`
	Endpoint         types.String `tfsdk:"endpoint"`
	PollIntervalSecs types.Int64  `tfsdk:"poll_interval_secs"`
	Credential       types.String `tfsdk:"credential"`
	EncryptionKey    types.String `tfsdk:"encryption_key"`
	TokenPath        types.String `tfsdk:"token_path"`
	CreatedAt        types.String `tfsdk:"created_at"`
	UpdatedAt        types.String `tfsdk:"updated_at"`
}

// fromApi maps the record. `credential` is never returned by the
// API, so it is kept from config / state.
func (m *filesystemProviderModel) fromApi(p *client.FilesystemProvider) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Kind = types.StringValue(p.Kind)
	m.Endpoint = types.StringValue(p.Endpoint)
	m.PollIntervalSecs = types.Int64Value(p.PollIntervalSecs)
	m.EncryptionKey = types.StringPointerValue(p.EncryptionKey)
	m.TokenPath = types.StringPointerValue(p.TokenPath)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
}

func (r *filesystemProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_filesystem_provider"
}

func (r *filesystemProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada filesystem provider: a git host (endpoint + credential) filesystems " +
			"sync their content from. Filesystems name the repository themselves: the `source` block on " +
			"`cicada_filesystem` materializes one repo subfolder (or a single file) into the filesystem as ordinary " +
			"(encrypted, interpolation-eligible) files; the repository is the source of truth, so " +
			"node-tree writes on sourced filesystems are rejected while the source holds.\n\n" +
			"Repositories are fetched over https from `endpoint` + the source's `repo`. A private " +
			"repository's token is supplied one of two ways: `credential` stores it on the Cicada " +
			"database, envelope encrypted under an encryption key; `token_path` reads it from a file on " +
			"the Cicada Core host on use, so it can be rotated externally. Omit both for public " +
			"repositories.\n\n" +
			"The remote is not contacted at provider create; repositories are verified when a " +
			"filesystem sets its `source`. Only `kind` forces a replacement. A destroy archives the " +
			"provider: syncing stops but the sourced filesystems stay locked with their last synced " +
			"content until the provider is permanently deleted from the Archive page (which releases " +
			"the sources and leaves the synced files in place, editable again).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The filesystem provider id (`fsprov_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the filesystem provider. Must be unique.",
				Required:            true,
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "The provider kind. Only `Git` exists today. Defaults to `Git`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("Git"),
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf("Git")},
			},
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "The base https URL repository paths are appended to, eg. `https://github.com`.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace},
			},
			"poll_interval_secs": schema.Int64Attribute{
				MarkdownDescription: "Seconds between automatic syncs; `0` syncs only on a manual Refresh " +
					"from the UI. Defaults to `300`.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"credential": schema.StringAttribute{
				MarkdownDescription: "The https token for a private repository, stored on the Cicada " +
					"database encrypted under `encryption_key`. Write-only: never read back from the API. " +
					"At most one of `credential` / `token_path`; omit both for a public repository.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.ConflictsWith(path.MatchRoot("token_path")),
				},
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The encryption key (`enckey_...`) `credential` is encrypted under. " +
					"Defaults to the last created key. Only valid with `credential`; null otherwise.",
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.AlsoRequires(path.MatchRoot("credential")),
				},
				PlanModifiers: []planmodifier.String{credentialEncryptionKeyModifier{}},
			},
			"token_path": schema.StringAttribute{
				MarkdownDescription: "Path to a file on the Cicada Core host holding the https token, read " +
					"on use so it can be rotated externally. At most one of `credential` / `token_path`.",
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

func (r *filesystemProviderResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
}

func (r *filesystemProviderResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan filesystemProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"name":               plan.Name.ValueString(),
		"kind":               optString(plan.Kind),
		"endpoint":           plan.Endpoint.ValueString(),
		"poll_interval_secs": optInt64(plan.PollIntervalSecs),
		"credential":         optString(plan.Credential),
		"encryption_key":     optString(plan.EncryptionKey),
		"token_path":         optString(plan.TokenPath),
	}
	var provider client.FilesystemProvider
	if err := r.client.Write(ctx, "CreateFilesystemProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to create filesystem provider", err.Error())
		return
	}
	plan.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *filesystemProviderResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state filesystemProviderModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	var provider client.FilesystemProvider
	if err := r.client.Read(ctx, "GetFilesystemProvider", map[string]any{"id": state.Id.ValueString()}, &provider); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read filesystem provider", err.Error())
		return
	}
	// Archived (soft-deleted, eg. in the UI) reads as gone, like a
	// 404: the next plan recreates the provider.
	if provider.Archived != nil {
		res.State.RemoveResource(ctx)
		return
	}
	state.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *filesystemProviderResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state filesystemProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"id":                 state.Id.ValueString(),
		"name":               plan.Name.ValueString(),
		"endpoint":           plan.Endpoint.ValueString(),
		"poll_interval_secs": optInt64(plan.PollIntervalSecs),
	}
	// At most one credential source is set (schema validated). The
	// API treats each as a switch to that source, so re-sending the
	// planned one keeps the stored credential in sync; with neither
	// set, clear_credential drops whatever was stored (public repo).
	if !plan.Credential.IsNull() {
		body["credential"] = plan.Credential.ValueString()
		// `encryption_key` may only accompany `credential`.
		body["encryption_key"] = optString(plan.EncryptionKey)
	} else if !plan.TokenPath.IsNull() {
		body["token_path"] = plan.TokenPath.ValueString()
	} else {
		body["clear_credential"] = true
	}
	var provider client.FilesystemProvider
	if err := r.client.Write(ctx, "UpdateFilesystemProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to update filesystem provider", err.Error())
		return
	}
	plan.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *filesystemProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state filesystemProviderModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.client.Write(ctx, "DeleteFilesystemProvider", map[string]any{"id": state.Id.ValueString()}, nil); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to delete filesystem provider", err.Error())
	}
}

func (r *filesystemProviderResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}
