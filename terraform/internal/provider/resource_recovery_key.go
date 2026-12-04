package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &recoveryKeyResource{}
	_ resource.ResourceWithConfigure   = &recoveryKeyResource{}
	_ resource.ResourceWithImportState = &recoveryKeyResource{}
)

func newRecoveryKeyResource() resource.Resource { return &recoveryKeyResource{} }

type recoveryKeyResource struct{ baseResource }

type recoveryKeyModel struct {
	Id         types.String `tfsdk:"id"`
	Device     types.String `tfsdk:"device"`
	PrivateKey types.String `tfsdk:"private_key"`
	PublicKey  types.String `tfsdk:"public_key"`
	// PostQuantum is the fingerprint of the key's ML-DSA-65 key once it
	// is enrolled for post-quantum signatures, null until then.
	PostQuantum types.String `tfsdk:"post_quantum"`
	Expires     types.Int64  `tfsdk:"expires"`
	ExpiresAt   types.String `tfsdk:"expires_at"`
	// ConsumedAt is when the key gave its device a key pair, null
	// while it is unused: the device's Periphery uses it, not Terraform.
	ConsumedAt types.String `tfsdk:"consumed_at"`
	CreatedAt  types.String `tfsdk:"created_at"`
}

// fromApi maps the record. `private_key` is only known at creation, so
// it is kept from state.
func (m *recoveryKeyModel) fromApi(k *client.RecoveryKey, diags *diag.Diagnostics) {
	m.Id = types.StringValue(k.Id)
	m.Device = types.StringValue(k.Device)
	m.PublicKey = types.StringValue(k.PublicKey)
	m.PostQuantum = stringPtrValue(k.PostQuantum)
	m.ExpiresAt = stringPtrValue(k.ExpiresAt)
	m.Expires = expiresValue(k.ExpiresAt, m.Expires, diags)
	m.ConsumedAt = stringPtrValue(k.ConsumedAt)
	m.CreatedAt = types.StringValue(k.CreatedAt)
}

func (r *recoveryKeyResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_recovery_key"
}

func (r *recoveryKeyResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A single-use recovery key of a device. The device's Periphery (or an application " +
			"loading its configuration directly), started with the key as `CICADA_RECOVERY_KEY`, generates a key " +
			"pair and registers it as the device's only key: the first key of a `cicada_device` created without " +
			"`public_keys`, or a new one for a device whose key expired or was lost. Its machine uses the key, " +
			"not Terraform: `consumed_at` reports it, and the device's `current_public_keys` the key it holds " +
			"from then on.\n\n" +
			"The key works once. A used or expired one stays until the resource is destroyed or replaced " +
			"(`-replace`, or another `expires`). Nothing of a key changes in place. A key deleted outside " +
			"Terraform (the device page) reads as gone, so the next apply creates a new, unused one: remove " +
			"the resource from the configuration once its key has done its work.\n\n" +
			"The private key is only available at creation time (it is stored in state, marked sensitive, in " +
			"plain text in the state file): whoever reads the state before the key is used can take the device " +
			"over, so protect the state and set `expires`.\n\n" +
			"Creating one needs `device:credential` on the device, whose groups must grant nothing the " +
			"provider's key lacks, and destroying it `device:credential` on the device (`403` otherwise, and " +
			"the key stays). Every refresh lists the device's recovery keys, which needs `device:read` on the " +
			"device: without it the refresh, and so the plan, fails with a `403`. If a `cicada_trusted_issuer` names the " +
			"device as `review_device`, it needs an admin key. A workload identity cannot create one (`403`): " +
			"it creates the device, and a user who may create credentials its recovery key.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The recovery key id (`reckey_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"device": schema.StringAttribute{
				MarkdownDescription: "The id of the device the key recovers (`cicada_device.<name>.id`). Another " +
					"device replaces the key.",
				Required:      true,
				Validators:    []validator.String{deviceId},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"private_key": schema.StringAttribute{
				MarkdownDescription: "The recovery private key (`R_..._R`), for the device's `CICADA_RECOVERY_KEY` " +
					"(or `CICADA_RECOVERY_KEY_FILE`). Cicada generates it and returns it once, at creation: null on an " +
					"imported key.",
				Computed:      true,
				Sensitive:     true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"public_key": schema.StringAttribute{
				MarkdownDescription: "The public key (Ed25519, as the base64 of its SPKI der), which the recovery " +
					"request is verified with.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"post_quantum": schema.StringAttribute{
				MarkdownDescription: "The fingerprint of the key's post-quantum (ML-DSA-65) key, derived from its " +
					"private key. Core enrolls the recovery keys it generates at creation, and then takes the " +
					"recovery request only signed with both keys, as a Periphery with post-quantum signatures " +
					"signs it. Null for a key which is not enrolled (one created before Core took post-quantum " +
					"signatures).",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"expires": schema.Int64Attribute{
				MarkdownDescription: "Expiry as a unix timestamp in milliseconds (kept to the second). `0` " +
					"(default) means no expiry: the key then works until it is used or deleted. Cannot be changed " +
					"after creation: a configured different value (`0` included) replaces the key, while leaving it " +
					"out keeps the stored expiry (eg. on an imported key).",
				Optional: true,
				Computed: true,
				// No default (an omitted value creates the key without an
				// expiry): an omitted value plans the stored one, so an
				// import never plans a replacement over it.
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
					int64planmodifier.RequiresReplaceIfConfigured(),
				},
				Validators: []validator.Int64{int64validator.AtLeast(0)},
			},
			"expires_at": schema.StringAttribute{
				MarkdownDescription: "Expiry time (ISO 8601), or null for no expiry.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"consumed_at": schema.StringAttribute{
				MarkdownDescription: "When the key gave its device a key pair (ISO 8601), or null while it is " +
					"unused. A consumed key cannot be used again.",
				Computed: true,
			},
			"created_at": createdAtAttr(),
		},
	}
}

func (r *recoveryKeyResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan recoveryKeyModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"device": plan.Device.ValueString(),
		// Left out (unknown in the plan): no expiry.
		"expires": plan.Expires.ValueInt64(),
	}
	var created client.CreateRecoveryKeyResponse
	if err := r.client.Write(ctx, "CreateRecoveryKey", body, &created); err != nil {
		res.Diagnostics.AddError("Failed to create recovery key", err.Error())
		return
	}
	plan.fromApi(&created.Created, &res.Diagnostics)
	plan.PrivateKey = types.StringValue(created.PrivateKey)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// Read finds the key among its device's recovery keys: Cicada lists
// them by device, and has no lookup of one by its id. A key missing
// from the list, or a missing device (its recovery keys go with it),
// reads as gone, so the next plan creates a new key.
func (r *recoveryKeyResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state recoveryKeyModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	var keys []client.RecoveryKey
	if err := r.client.Read(ctx, "ListRecoveryKeys", map[string]any{"device": state.Device.ValueString()}, &keys); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read recovery key", err.Error())
		return
	}
	for i := range keys {
		// An imported id may be in capitals: Core reports it in lowercase.
		if strings.EqualFold(keys[i].Id, state.Id.ValueString()) {
			state.fromApi(&keys[i], &res.Diagnostics)
			res.Diagnostics.Append(res.State.Set(ctx, &state)...)
			return
		}
	}
	res.State.RemoveResource(ctx)
}

// Update has nothing to send: `device` and `expires` replace the key,
// and the rest is Cicada's to set. The framework asks for the method.
func (r *recoveryKeyResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var state recoveryKeyModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *recoveryKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteRecoveryKey", "recovery key", &res.Diagnostics)
}

// ImportState takes `<device id>/<recovery key id>`: the refresh that
// follows lists the device's recovery keys to find the key (Read). The
// private key of an imported key stays null: Cicada stores only its
// public key.
func (r *recoveryKeyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	device, id, ok := strings.Cut(req.ID, "/")
	if !ok || device == "" || id == "" || strings.Contains(id, "/") {
		res.Diagnostics.AddError("Invalid recovery key import id",
			"Import a recovery key as `<device id>/<recovery key id>`, eg. `dev_01m0.../reckey_01m0...`: Cicada "+
				"lists recovery keys by their device.")
		return
	}
	res.Diagnostics.Append(res.State.SetAttribute(ctx, path.Root("device"), device)...)
	res.Diagnostics.Append(res.State.SetAttribute(ctx, path.Root("id"), id)...)
}
