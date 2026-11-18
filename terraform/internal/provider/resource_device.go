package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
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
	_ resource.ResourceWithModifyPlan  = &deviceResource{}
)

func newDeviceResource() resource.Resource { return &deviceResource{} }

type deviceResource struct{ baseResource }

type deviceModel struct {
	Id   types.String `tfsdk:"id"`
	Name types.String `tfsdk:"name"`
	// PublicKeys are the keys the configuration sets on the device
	// (none: the device is created without a key, or keeps the ones
	// it holds). State keeps the configured value and no refresh
	// replaces it with Core's list, so it only differs from the
	// configuration when the configuration changes. The keys the
	// device holds are CurrentPublicKeys, which a key rotation and a
	// recovery key change on their own.
	PublicKeys        types.Set   `tfsdk:"public_keys"`
	CurrentPublicKeys types.Set   `tfsdk:"current_public_keys"`
	Enabled           types.Bool  `tfsdk:"enabled"`
	Groups            types.Set   `tfsdk:"groups"`
	CidrWhitelist     types.Set   `tfsdk:"cidr_whitelist"`
	KeyMaxAgeSecs     types.Int64 `tfsdk:"key_max_age_secs"`
	// DeleteAfterDisconnectSecs is how long the device may be gone
	// before Core deletes it; 0 keeps it.
	DeleteAfterDisconnectSecs types.Int64  `tfsdk:"delete_after_disconnect_secs"`
	CreatedAt                 types.String `tfsdk:"created_at"`
	UpdatedAt                 types.String `tfsdk:"updated_at"`
}

// fromApi maps the entity. `public_keys` is the configuration's, which
// the model keeps (state's on a refresh): Core's list is
// `current_public_keys`.
func (m *deviceModel) fromApi(ctx context.Context, d *client.Device, diags *diag.Diagnostics) {
	m.Id = types.StringValue(d.Id)
	m.Name = types.StringValue(d.Name)
	m.CurrentPublicKeys = stringSetValue(ctx, d.PublicKeyStrings(), diags)
	m.Enabled = types.BoolValue(d.Enabled)
	m.Groups = stringSetValue(ctx, d.Groups, diags)
	m.CidrWhitelist = stringSetValue(ctx, d.CidrWhitelist, diags)
	m.KeyMaxAgeSecs = types.Int64Value(d.KeyMaxAgeSecs)
	m.DeleteAfterDisconnectSecs = types.Int64Value(d.DeleteAfterDisconnectSecs)
	m.CreatedAt = types.StringValue(d.CreatedAt)
	m.UpdatedAt = types.StringValue(d.UpdatedAt)
}

// sendsDeviceKeys reports whether an update sets the device's keys to
// the planned `public_keys`: the configuration changed them (state
// holds the ones configured before, null for none), to keys other than
// the ones the device holds. UpdateDevice replaces the whole key list,
// and a Periphery rotating its key pair changes that list in Core
// while the configuration stays as it is. Sent with an unrelated
// change, the configured keys would drop the rotated key (locking the
// device out) and restore the retired one, so only a change of the
// configuration sends them. Keys the device already holds need no
// request: `device:credential` stays out of it, and a rotation landing
// between the refresh and the apply is kept.
func sendsDeviceKeys(planned types.Set, state *deviceModel) bool {
	return !planned.IsNull() && !planned.IsUnknown() &&
		!planned.Equal(state.PublicKeys) && !planned.Equal(state.CurrentPublicKeys)
}

// knownDeviceKeys reports whether the planned `public_keys` are settled
// at plan time: null, or a set whose keys are all known. A key known
// only at apply (another resource's attribute) may turn out to be one
// the configuration held before.
func knownDeviceKeys(planned types.Set) bool {
	if planned.IsUnknown() {
		return false
	}
	for _, key := range planned.Elements() {
		if key.IsUnknown() {
			return false
		}
	}
	return true
}

// deviceSettingsChanged reports whether an update changes what an
// UpdateDevice carries besides the keys. Without such a change and
// without keys to send, the update is one of the state alone: the
// configured keys caught up with the ones the device holds, or left
// the configuration. No request goes out for it, since Core closes
// the device's live session on every UpdateDevice, whatever it
// carries.
func deviceSettingsChanged(plan, state *deviceModel) bool {
	return !plan.Name.Equal(state.Name) || !plan.Enabled.Equal(state.Enabled) || !plan.Groups.Equal(state.Groups) ||
		!plan.CidrWhitelist.Equal(state.CidrWhitelist) || !plan.KeyMaxAgeSecs.Equal(state.KeyMaxAgeSecs) ||
		!plan.DeleteAfterDisconnectSecs.Equal(state.DeleteAfterDisconnectSecs)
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
			"to prepare a device ahead of its machine (its name, groups and settings, without `public_keys`: " +
			"a `cicada_recovery_key` then gives it its first key), to register one with known public keys directly, " +
			"or import an onboarded device to manage its settings (no `public_keys` needed).\n\n" +
			"A device owns its keys once it runs: a recovery key sets them, and a Periphery rotating its key " +
			"pair replaces them in Cicada. So `public_keys` is what Terraform sets (when it creates the device, " +
			"and when the configuration changes them), and `current_public_keys` what the device holds.",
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
				MarkdownDescription: "The public keys Terraform sets on the device, any of which authenticates its " +
					"requests. Left out, the device is created without a key: it cannot connect until a recovery key " +
					"(`cicada_recovery_key`, set as `CICADA_RECOVERY_KEY` on its machine) gives it its first, the " +
					"key pair its Periphery generates. When set, at least one, each an Ed25519 public key as the base64 of " +
					"its SPKI der: 60 characters starting `MCowBQYDK2VwAyEA`, the line `openssl pkey -in device.key " +
					"-pubout` prints between BEGIN and END (checked at plan time; the PEM itself is refused, as Core " +
					"stores this form). Never reuse an onboarding key's public key: every holder of its private key " +
					"(which each onboarding Periphery is handed) would authenticate as this device. " +
					"The keys are sent when the device is created, and again only when the configuration changes them: " +
					"they then replace the keys the device holds (the plan warns), unless it holds exactly them already. " +
					"A recovery key, and a Periphery rotating its own key pair (`key_rotation_interval`, and every " +
					"device with a nonzero `key_max_age_secs`), change the keys in Cicada, which is no change of the " +
					"configuration: no apply sets those keys back, and `current_public_keys` reports them. Removing " +
					"`public_keys` from the configuration keeps the device's keys, and an imported device needs none. " +
					"If a `cicada_trusted_issuer` names the device as `review_device`, only an admin key can change its " +
					"`public_keys` or `delete_after_disconnect_secs`, or delete it (`403` for other keys).",
				ElementType: types.StringType,
				Optional:    true,
				// Core trims keys, drops blanks and stores each in its
				// one form (400 for anything but an Ed25519 key), which
				// would leave the keys the device holds out of step with
				// the configured ones. devicePublicKey alone checks an
				// element: its refusals never repeat the value.
				Validators: []validator.Set{
					setvalidator.SizeAtLeast(1),
					setvalidator.ValueStringsAre(devicePublicKey{}),
				},
			},
			"current_public_keys": schema.SetAttribute{
				MarkdownDescription: "The public keys the device holds, any of which authenticates its requests: the " +
					"configured `public_keys` until the device's Periphery rotates its key pair, or the keys are set " +
					"outside Terraform (the device page, a recovery key). Empty for a device created without a key " +
					"which no recovery key was used for yet, and when the provider's key lacks `device:read` on the " +
					"device: the provider then cannot tell that the device holds the configured keys already, and " +
					"sends every change of `public_keys`.",
				ElementType: types.StringType,
				Computed:    true,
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
					"Counted from the latest of the device's last sign of life, its newest key and Core's own start; a disabled device is kept whatever its window, and so is a device without a key (its window starts with its first key). " +
					"The device's keys go with it: one that comes back onboards anew. " +
					"Meant for the pods of a cluster, each onboarded with a new key; Terraform then sees the deleted device as gone and recreates it on the next apply, with the configured `public_keys` (without a key, when there are none). " +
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

// ModifyPlan plans the keys of an update (a create sends the
// configured ones, or none). An apply setting the keys
// (sendsDeviceKeys) warns: the keys the device holds are replaced,
// which locks out a Periphery holding another one. Configured keys not
// known yet (knownDeviceKeys) may be set once they are, which the plan
// warns of as well. Any other update leaves the keys alone, so
// `current_public_keys`, which the framework plans unknown on every
// update, is planned from state, and so is `updated_at` when the
// update sends nothing (deviceSettingsChanged).
func (r *deviceResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, res *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return
	}
	var plan, state deviceModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	const lockedOut = " A Periphery whose key is not among the configured ones can no longer authenticate as the device."
	if !knownDeviceKeys(plan.PublicKeys) {
		res.Diagnostics.AddAttributeWarning(path.Root("public_keys"), "Device public keys may be replaced",
			"The configured public keys of device "+state.Name.ValueString()+" are only known at apply. Unless they are "+
				"the ones configured before or the keys the device holds (`current_public_keys`), the apply sets them "+
				"in place of the keys it holds."+lockedOut)
		return
	}
	if sendsDeviceKeys(plan.PublicKeys, &state) {
		res.Diagnostics.AddAttributeWarning(path.Root("public_keys"), "Device public keys replaced",
			"This apply sets the public keys of device "+state.Name.ValueString()+" to the configured ones, in place "+
				"of the keys it holds (`current_public_keys`)."+lockedOut)
		return
	}
	// A null state value is left unknown: the update's answer fills it.
	if plan.CurrentPublicKeys.IsUnknown() && !state.CurrentPublicKeys.IsNull() {
		res.Diagnostics.Append(res.Plan.SetAttribute(ctx, path.Root("current_public_keys"), state.CurrentPublicKeys)...)
	}
	if plan.UpdatedAt.IsUnknown() && !deviceSettingsChanged(&plan, &state) {
		res.Diagnostics.Append(res.Plan.SetAttribute(ctx, path.Root("updated_at"), state.UpdatedAt)...)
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
		"enabled":                      plan.Enabled.ValueBool(),
		"groups":                       stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
		"cidr_whitelist":               stringSetToSlice(ctx, plan.CidrWhitelist, &res.Diagnostics),
		"key_max_age_secs":             plan.KeyMaxAgeSecs.ValueInt64(),
		"delete_after_disconnect_secs": plan.DeleteAfterDisconnectSecs.ValueInt64(),
	}
	// Without configured keys the device is created without one: a
	// recovery key gives it its first.
	if !plan.PublicKeys.IsNull() {
		body["public_keys"] = stringSetToSlice(ctx, plan.PublicKeys, &res.Diagnostics)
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
	sendKeys := sendsDeviceKeys(plan.PublicKeys, &state)
	if !sendKeys && !deviceSettingsChanged(&plan, &state) {
		// Only the configured keys changed, and nothing is sent for
		// them: Core holds what the state holds.
		state.PublicKeys = plan.PublicKeys
		res.Diagnostics.Append(res.State.Set(ctx, &state)...)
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
	// The whole key list, only when the configuration changes it.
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
	planned := plan.CurrentPublicKeys
	plan.fromApi(ctx, &device, &res.Diagnostics)
	if !planned.IsUnknown() {
		// Planned from state, so the applied state must hold it; a
		// rotation that landed meanwhile shows up at the next refresh.
		plan.CurrentPublicKeys = planned
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *deviceResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteDevice", "device", &res.Diagnostics)
}
