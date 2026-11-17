package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &deviceResource{}
	_ resource.ResourceWithConfigure   = &deviceResource{}
	_ resource.ResourceWithImportState = &deviceResource{}
)

func newDeviceResource() resource.Resource { return &deviceResource{} }

type deviceResource struct{ baseResource }

type deviceModel struct {
	Id            types.String `tfsdk:"id"`
	Name          types.String `tfsdk:"name"`
	PublicKeys    types.Set    `tfsdk:"public_keys"`
	Enabled       types.Bool   `tfsdk:"enabled"`
	Groups        types.Set    `tfsdk:"groups"`
	CidrWhitelist types.Set    `tfsdk:"cidr_whitelist"`
	KeyMaxAgeSecs types.Int64  `tfsdk:"key_max_age_secs"`
	// DeleteAfterDisconnectSecs is how long the device may be gone
	// before Core deletes it; 0 keeps it.
	DeleteAfterDisconnectSecs types.Int64  `tfsdk:"delete_after_disconnect_secs"`
	CreatedAt                 types.String `tfsdk:"created_at"`
	UpdatedAt                 types.String `tfsdk:"updated_at"`
}

func (m *deviceModel) fromApi(ctx context.Context, d *client.Device, diags *diag.Diagnostics) {
	m.Id = types.StringValue(d.Id)
	m.Name = types.StringValue(d.Name)
	m.PublicKeys = stringSetValue(ctx, d.PublicKeyStrings(), diags)
	m.Enabled = types.BoolValue(d.Enabled)
	m.Groups = stringSetValue(ctx, d.Groups, diags)
	m.CidrWhitelist = stringSetValue(ctx, d.CidrWhitelist, diags)
	m.KeyMaxAgeSecs = types.Int64Value(d.KeyMaxAgeSecs)
	m.DeleteAfterDisconnectSecs = types.Int64Value(d.DeleteAfterDisconnectSecs)
	m.CreatedAt = types.StringValue(d.CreatedAt)
	m.UpdatedAt = types.StringValue(d.UpdatedAt)
}

func (r *deviceResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_device"
}

func (r *deviceResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada device (a Periphery instance). Devices authenticate with their key pair " +
			"and receive access to filesystems and secrets through their groups (the access of the groups' " +
			"policies, and read access to the environment and the filesystem named like each group). " +
			"Devices are usually onboarded automatically with a `cicada_onboarding_key`; use this resource " +
			"to register a device with known public keys directly.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The device id (`dev_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the device. Must be unique. At most 255 bytes, without " +
					"control characters (line breaks, tabs, escapes).",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), noControlCharacters{}},
			},
			"public_keys": schema.SetAttribute{
				MarkdownDescription: "The device's public keys, any of which authenticates its requests; at least " +
					"one. Each is an Ed25519 public key as the base64 of its SPKI der: 60 characters starting " +
					"`MCowBQYDK2VwAyEA`, the line `openssl pkey -in device.key -pubout` prints between BEGIN and " +
					"END (checked at plan time; the PEM itself is refused, as Core stores this form). " +
					"Never reuse an onboarding key's public key: every holder of its private key (which each " +
					"onboarding Periphery is handed) would authenticate as this device. " +
					"A Periphery rotating its own key pair (`key_rotation_interval`) changes this list on the server, " +
					"so add `lifecycle { ignore_changes = [public_keys] }` to a device whose Periphery rotates " +
					"(including every device with a nonzero `key_max_age_secs`). If a `cicada_trusted_issuer` " +
					"names the device as `review_device`, only an admin key can change its `public_keys` or " +
					"`delete_after_disconnect_secs`, or delete it (`403` for other keys).",
				ElementType: types.StringType,
				Required:    true,
				// Core trims keys, drops blanks and stores each in its
				// one form (400 for anything but an Ed25519 key), which
				// would leave the applied set out of step with the
				// planned one. devicePublicKey alone checks an element:
				// its refusals never repeat the value.
				Validators: []validator.Set{
					setvalidator.SizeAtLeast(1),
					setvalidator.ValueStringsAre(devicePublicKey{}),
				},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the device has access. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"groups": schema.SetAttribute{
				MarkdownDescription: "The groups the device belongs to. They grant the access of the enabled " +
					"policies naming them, and read access to the environment and the filesystem named like each " +
					"of them (implied group access).",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  principalGroupsValidators(),
			},
			"cidr_whitelist": schema.SetAttribute{
				MarkdownDescription: "Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips from which " +
					"the device's requests are accepted. Empty allows all ips.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  cidrWhitelistValidators(),
			},
			"key_max_age_secs": schema.Int64Attribute{
				MarkdownDescription: "How long each public key authenticates after it was added to the device, in seconds: " +
					"`0` (default) for keys that never expire, otherwise 3600 (an hour) up to 3153600000 (100 years). " +
					"A key past it is refused, so the device's Periphery rotates its key pair on its own once a third of the lifetime is left; " +
					"a device that could not rotate in time needs a recovery key (device page). " +
					"The lifetime counts from the later of the key's creation and the last change of this value, so a change never expires a key at once.",
				Optional:   true,
				Computed:   true,
				Default:    int64default.StaticInt64(0),
				Validators: []validator.Int64{keyMaxAge{}},
			},
			"delete_after_disconnect_secs": schema.Int64Attribute{
				MarkdownDescription: "Ephemeral devices: how long the device may be gone (no websocket, no signed request) before Core deletes it, " +
					"in seconds: `0` (default) keeps it, otherwise 600 (ten minutes, past a healthy device's longest reconnect gap) up to 3153600000 (100 years). " +
					"Counted from the device's last sign of life or Core's own start, whichever is later; a disabled device is kept whatever its window. " +
					"The device's keys go with it: one that comes back onboards anew. " +
					"Meant for the pods of a cluster, each onboarded with a new key; Terraform then sees the deleted device as gone and recreates it on the next apply. " +
					"If a `cicada_trusted_issuer` names the device as `review_device`, only an admin key can change it (`403` for other keys; " +
					"an unchanged value is sent with every update and passes).",
				Optional:   true,
				Computed:   true,
				Default:    int64default.StaticInt64(0),
				Validators: []validator.Int64{deleteAfterDisconnect{}},
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

func (r *deviceResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan deviceModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"name":                         plan.Name.ValueString(),
		"public_keys":                  stringSetToSlice(ctx, plan.PublicKeys, &res.Diagnostics),
		"enabled":                      plan.Enabled.ValueBool(),
		"groups":                       stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
		"cidr_whitelist":               stringSetToSlice(ctx, plan.CidrWhitelist, &res.Diagnostics),
		"key_max_age_secs":             plan.KeyMaxAgeSecs.ValueInt64(),
		"delete_after_disconnect_secs": plan.DeleteAfterDisconnectSecs.ValueInt64(),
	}
	if res.Diagnostics.HasError() {
		return
	}
	var device client.Device
	if err := r.client.Write(ctx, "CreateDevice", body, &device); err != nil {
		res.Diagnostics.AddError("Failed to create device", err.Error())
		return
	}
	plan.fromApi(ctx, &device, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *deviceResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state deviceModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	device, ok := readEntity[client.Device](ctx, r.client, "GetDevice", map[string]any{"id": state.Id.ValueString()}, "device", res)
	if !ok {
		return
	}
	state.fromApi(ctx, device, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *deviceResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state deviceModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"id":                           state.Id.ValueString(),
		"name":                         plan.Name.ValueString(),
		"enabled":                      plan.Enabled.ValueBool(),
		"groups":                       stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
		"cidr_whitelist":               stringSetToSlice(ctx, plan.CidrWhitelist, &res.Diagnostics),
		"key_max_age_secs":             plan.KeyMaxAgeSecs.ValueInt64(),
		"delete_after_disconnect_secs": plan.DeleteAfterDisconnectSecs.ValueInt64(),
	}
	// UpdateDevice replaces the whole key list, so it is sent only
	// when the configuration changes it. A Periphery may rotate its
	// key between refresh and apply: under `ignore_changes =
	// [public_keys]` the plan carries the refreshed list, and sending
	// that back with an unrelated change would drop the new key
	// (locking the device out) or restore the retired one.
	sendKeys := !plan.PublicKeys.Equal(state.PublicKeys)
	if sendKeys {
		body["public_keys"] = stringSetToSlice(ctx, plan.PublicKeys, &res.Diagnostics)
	}
	if res.Diagnostics.HasError() {
		return
	}
	var device client.Device
	if err := r.client.Write(ctx, "UpdateDevice", body, &device); err != nil {
		res.Diagnostics.AddError("Failed to update device", err.Error())
		return
	}
	planned := plan.PublicKeys
	plan.fromApi(ctx, &device, &res.Diagnostics)
	if !sendKeys {
		// The applied state must match the plan; a rotation that
		// landed meanwhile shows up at the next refresh.
		plan.PublicKeys = planned
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *deviceResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteDevice", "device", &res.Diagnostics)
}
