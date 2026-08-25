package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &encryptionKeyResource{}
	_ resource.ResourceWithConfigure   = &encryptionKeyResource{}
	_ resource.ResourceWithImportState = &encryptionKeyResource{}
)

func newEncryptionKeyResource() resource.Resource { return &encryptionKeyResource{} }

type encryptionKeyResource struct {
	client *client.Client
}

type encryptionKeyModel struct {
	Id          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Kind        types.String `tfsdk:"kind"`
	Key         types.String `tfsdk:"key"`
	Path        types.String `tfsdk:"path"`
	Initialized types.Bool   `tfsdk:"initialized"`
	CreatedAt   types.String `tfsdk:"created_at"`
	UpdatedAt   types.String `tfsdk:"updated_at"`
}

// fromApi maps the entity. `key` is never returned by the API, so it is kept from config / state.
func (m *encryptionKeyModel) fromApi(k *client.EncryptionKey) {
	m.Id = types.StringValue(k.Id)
	m.Name = types.StringValue(k.Name)
	m.Kind = types.StringValue(k.Kind)
	m.Path = types.StringPointerValue(k.Path)
	if k.Initialized != nil {
		m.Initialized = types.BoolValue(*k.Initialized)
	} else {
		// Disk and Database keys are always usable.
		m.Initialized = types.BoolValue(k.Kind != "Memory")
	}
	m.CreatedAt = types.StringValue(k.CreatedAt)
	m.UpdatedAt = types.StringValue(k.UpdatedAt)
}

func (r *encryptionKeyResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_encryption_key"
}

func (r *encryptionKeyResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada encryption key. Node and secret data is envelope encrypted under a master key.\n\n" +
			"- `Memory` keys are held in memory only and must be initialized through the API " +
			"(`InitializeEncryptionKey`) after every Cicada Core restart.\n" +
			"- `Disk` keys are loaded from a base64 encoded key file on the Cicada Core host, at `path`. " +
			"If the file does not exist it is created with the (generated or provided) key.\n" +
			"- `Database` keys are stored in the database row itself. This is an **unsafe development option**.\n\n" +
			"Only `name` and `path` can be changed in place; changing `kind` or `key` replaces the key.\n\n" +
			"~> Always set `lifecycle { create_before_destroy = true }` on this resource. Cicada refuses to " +
			"delete a key that is still referenced, so a rotation must create the new key and re-point every " +
			"filesystem / node / secret before the old key is destroyed — `create_before_destroy` gives " +
			"exactly that ordering (with Terraform's default ordering the delete runs first and fails). " +
			"Because key names are unique and both keys briefly coexist, rotate to a **new** `name` as well.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The encryption key id (`enckey_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the encryption key. Must be unique.",
				Required:            true,
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "`Memory`, `Disk` or `Database`.",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf("Memory", "Disk", "Database")},
			},
			"key": schema.StringAttribute{
				MarkdownDescription: "`Disk` / `Database` kinds only: the base64url encoded 32 byte master key. " +
					"If omitted, one is generated. For `Disk` kind it is only used when the key file " +
					"does not exist yet. The key is never read back from the API.",
				Optional:      true,
				Sensitive:     true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"path": schema.StringAttribute{
				MarkdownDescription: "`Disk` kind only (required): path to the base64 encoded key file " +
					"on the Cicada Core host's local disk. If the file exists the key is loaded from it, " +
					"otherwise the key is written to it.",
				Optional: true,
			},
			"initialized": schema.BoolAttribute{
				MarkdownDescription: "Whether the key is currently usable (`Memory` keys need initialization after restart).",
				Computed:            true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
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

func (r *encryptionKeyResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
}

func (r *encryptionKeyResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan encryptionKeyModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	if plan.Kind.ValueString() == "Memory" && !plan.Key.IsNull() {
		res.Diagnostics.AddAttributeError(path.Root("key"), "Key is only valid for Disk and Database encryption keys",
			"`Memory` keys are initialized at runtime through the API, not at creation.")
		return
	}
	if plan.Kind.ValueString() == "Disk" && plan.Path.IsNull() {
		res.Diagnostics.AddAttributeError(path.Root("path"), "Path is required for Disk encryption keys",
			"`Disk` keys load their key from a file on the Cicada Core host at `path`.")
		return
	}
	if plan.Kind.ValueString() != "Disk" && !plan.Path.IsNull() {
		res.Diagnostics.AddAttributeError(path.Root("path"), "Path is only valid for Disk encryption keys",
			"Only `Disk` keys load their key from a file on the Cicada Core host.")
		return
	}
	body := map[string]any{
		"name": plan.Name.ValueString(),
		"kind": plan.Kind.ValueString(),
		"key":  optString(plan.Key),
		"path": optString(plan.Path),
	}
	// CreateEncryptionKey returns the full record, which includes the key material for
	// Disk and Database keys; only the entity fields are kept.
	var key client.EncryptionKey
	if err := r.client.Write(ctx, "CreateEncryptionKey", body, &key); err != nil {
		res.Diagnostics.AddError("Failed to create encryption key", err.Error())
		return
	}
	// The record does not carry `initialized`; fetch the entity for an accurate value.
	if err := r.client.Read(ctx, "GetEncryptionKey", map[string]any{"id": key.Id}, &key); err != nil {
		res.Diagnostics.AddError("Failed to read created encryption key", err.Error())
		return
	}
	plan.fromApi(&key)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *encryptionKeyResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state encryptionKeyModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	var key client.EncryptionKey
	if err := r.client.Read(ctx, "GetEncryptionKey", map[string]any{"id": state.Id.ValueString()}, &key); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read encryption key", err.Error())
		return
	}
	state.fromApi(&key)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *encryptionKeyResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state encryptionKeyModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"id":   state.Id.ValueString(),
		"name": plan.Name.ValueString(),
	}
	// `path` can only be sent for Disk kind keys.
	if plan.Kind.ValueString() == "Disk" {
		body["path"] = optString(plan.Path)
	}
	var key client.EncryptionKey
	if err := r.client.Write(ctx, "UpdateEncryptionKey", body, &key); err != nil {
		res.Diagnostics.AddError("Failed to update encryption key", err.Error())
		return
	}
	if err := r.client.Read(ctx, "GetEncryptionKey", map[string]any{"id": key.Id}, &key); err != nil {
		res.Diagnostics.AddError("Failed to read updated encryption key", err.Error())
		return
	}
	plan.fromApi(&key)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *encryptionKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state encryptionKeyModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.client.Write(ctx, "DeleteEncryptionKey", map[string]any{"id": state.Id.ValueString()}, nil); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to delete encryption key", err.Error())
	}
}

func (r *encryptionKeyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}
