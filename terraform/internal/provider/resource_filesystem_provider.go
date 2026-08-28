package provider

import (
	"context"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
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
	GitRef           types.String `tfsdk:"git_ref"`
	PollIntervalSecs types.Int64  `tfsdk:"poll_interval_secs"`
	Credential       types.String `tfsdk:"credential"`
	EncryptionKey    types.String `tfsdk:"encryption_key"`
	TokenPath        types.String `tfsdk:"token_path"`
	Filesystems      types.Set    `tfsdk:"filesystems"`
	CreatedAt        types.String `tfsdk:"created_at"`
	UpdatedAt        types.String `tfsdk:"updated_at"`
}

// The claim object as modeled in Terraform: the mapping only. The
// per-claim sync status (synced commit / time / error) changes
// outside Terraform's control, so it is not part of the model.
var claimAttrTypes = map[string]attr.Type{
	"filesystem": types.StringType,
	"subpath":    types.StringType,
	"git_ref":    types.StringType,
}

func claimsSetValue(claims []client.FilesystemClaim, diags *diag.Diagnostics) types.Set {
	objects := make([]attr.Value, 0, len(claims))
	for _, claim := range claims {
		object, d := types.ObjectValue(claimAttrTypes, map[string]attr.Value{
			"filesystem": types.StringValue(claim.Filesystem),
			"subpath":    types.StringValue(claim.Subpath),
			"git_ref":    types.StringPointerValue(claim.GitRef),
		})
		diags.Append(d...)
		objects = append(objects, object)
	}
	set, d := types.SetValue(types.ObjectType{AttrTypes: claimAttrTypes}, objects)
	diags.Append(d...)
	return set
}

func claimsToBody(ctx context.Context, set types.Set, diags *diag.Diagnostics) []map[string]any {
	var claims []struct {
		Filesystem types.String `tfsdk:"filesystem"`
		Subpath    types.String `tfsdk:"subpath"`
		GitRef     types.String `tfsdk:"git_ref"`
	}
	diags.Append(set.ElementsAs(ctx, &claims, false)...)
	body := make([]map[string]any, 0, len(claims))
	for _, claim := range claims {
		body = append(body, map[string]any{
			"filesystem": claim.Filesystem.ValueString(),
			"subpath":    claim.Subpath.ValueString(),
			"git_ref":    optString(claim.GitRef),
		})
	}
	return body
}

// fromApi maps the record. `credential` is never returned by the
// API, so it is kept from config / state.
func (m *filesystemProviderModel) fromApi(p *client.FilesystemProvider, diags *diag.Diagnostics) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Kind = types.StringValue(p.Kind)
	m.Endpoint = types.StringValue(p.Endpoint)
	m.GitRef = types.StringPointerValue(p.GitRef)
	m.PollIntervalSecs = types.Int64Value(p.PollIntervalSecs)
	m.EncryptionKey = types.StringPointerValue(p.EncryptionKey)
	m.TokenPath = types.StringPointerValue(p.TokenPath)
	m.Filesystems = claimsSetValue(p.Filesystems, diags)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
}

func (r *filesystemProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_filesystem_provider"
}

func (r *filesystemProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada filesystem provider: a git repository whose contents are synced into " +
			"Cicada filesystems. Each claim in `filesystems` materializes one repo subfolder into one " +
			"filesystem as ordinary (encrypted, interpolation-eligible) files; the repository is the source " +
			"of truth, so node-tree writes on claimed filesystems are rejected while the claim holds. A " +
			"filesystem can only be claimed by one provider.\n\n" +
			"The repository is fetched over https. A private repository's token is supplied one of two " +
			"ways: `credential` stores it on the Cicada database, envelope encrypted under an encryption " +
			"key; `token_path` reads it from a file on the Cicada Core host on use, so it can be rotated " +
			"externally. Omit both for a public repository.\n\n" +
			"Creating the provider verifies the repository (and every referenced branch / tag) is " +
			"reachable, then runs the first sync, so the repository must be reachable from Cicada Core at " +
			"apply time. Only `kind` forces a replacement. A destroy archives the provider: syncing stops " +
			"but the claims keep their filesystems locked until the provider is permanently deleted from " +
			"the Archive page (which releases the claims and leaves the synced files in place, editable " +
			"again).",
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
				MarkdownDescription: "The https clone URL, eg. `https://github.com/org/configs.git`.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace},
			},
			"git_ref": schema.StringAttribute{
				MarkdownDescription: "The default branch / tag claims sync from. Defaults to the remote HEAD " +
					"(null it rather than setting an empty string).",
				Optional:   true,
				Validators: []validator.String{noSurroundingSpace},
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
			"filesystems": schema.SetNestedAttribute{
				MarkdownDescription: "The filesystems this provider populates, each from its own repo " +
					"subfolder. A filesystem can only be claimed by one provider.",
				Optional: true,
				Computed: true,
				Default: setdefault.StaticValue(types.SetValueMust(
					types.ObjectType{AttrTypes: claimAttrTypes}, []attr.Value{},
				)),
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"filesystem": schema.StringAttribute{
							MarkdownDescription: "The claimed filesystem id (`fs_...`).",
							Required:            true,
						},
						"subpath": schema.StringAttribute{
							MarkdownDescription: "The repo subfolder this filesystem materializes, " +
								"without leading / trailing slashes. Defaults to the repo root.",
							Optional:   true,
							Computed:   true,
							Default:    stringdefault.StaticString(""),
							Validators: []validator.String{noSurroundingSlashOrSpace},
						},
						"git_ref": schema.StringAttribute{
							MarkdownDescription: "Branch / tag override for this claim. Defaults to the " +
								"provider's `git_ref`.",
							Optional:   true,
							Validators: []validator.String{noSurroundingSpace},
						},
					},
				},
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
		"git_ref":            optString(plan.GitRef),
		"poll_interval_secs": optInt64(plan.PollIntervalSecs),
		"credential":         optString(plan.Credential),
		"encryption_key":     optString(plan.EncryptionKey),
		"token_path":         optString(plan.TokenPath),
		"filesystems":        claimsToBody(ctx, plan.Filesystems, &res.Diagnostics),
	}
	if res.Diagnostics.HasError() {
		return
	}
	var provider client.FilesystemProvider
	if err := r.client.Write(ctx, "CreateFilesystemProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to create filesystem provider", err.Error())
		return
	}
	plan.fromApi(&provider, &res.Diagnostics)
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
	state.fromApi(&provider, &res.Diagnostics)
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
		"id":       state.Id.ValueString(),
		"name":     plan.Name.ValueString(),
		"endpoint": plan.Endpoint.ValueString(),
		// An empty string clears the ref back to the remote HEAD,
		// so the planned value (empty when null) always stands.
		"git_ref":            plan.GitRef.ValueString(),
		"poll_interval_secs": optInt64(plan.PollIntervalSecs),
		"filesystems":        claimsToBody(ctx, plan.Filesystems, &res.Diagnostics),
	}
	if res.Diagnostics.HasError() {
		return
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
	plan.fromApi(&provider, &res.Diagnostics)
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
