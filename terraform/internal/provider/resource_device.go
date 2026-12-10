package provider

import (
	"context"
	"strings"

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
	PublicKeys        types.Set `tfsdk:"public_keys"`
	CurrentPublicKeys types.Set `tfsdk:"current_public_keys"`
	// CurrentPostQuantum maps each of CurrentPublicKeys enrolled for
	// post-quantum signatures to the fingerprint of its ML-DSA-65 key.
	CurrentPostQuantum types.Map   `tfsdk:"current_post_quantum"`
	Enabled            types.Bool  `tfsdk:"enabled"`
	Groups             types.Set   `tfsdk:"groups"`
	CidrWhitelist      types.Set   `tfsdk:"cidr_whitelist"`
	KeyMaxAgeSecs      types.Int64 `tfsdk:"key_max_age_secs"`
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
	m.CurrentPostQuantum = stringMapValue(ctx, d.PostQuantumFingerprints(), diags)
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
// the ones the device holds (deviceHoldsKeys). UpdateDevice replaces
// the whole key list, and a Periphery rotating its key pair changes
// that list in Core while the configuration stays as it is. Sent with
// an unrelated change, the configured keys would drop the rotated key
// (locking the device out) and restore the retired one, so only a
// change of the configuration sends them. Keys the device already
// holds need no request: `device:credential` stays out of it, and a
// rotation landing between the refresh and the apply is kept.
func sendsDeviceKeys(planned types.Set, state *deviceModel) bool {
	return !planned.IsNull() && !planned.IsUnknown() &&
		!planned.Equal(state.PublicKeys) && !deviceHoldsKeys(planned, state)
}

// deviceHoldsKeys reports whether the device holds the configured keys
// already: their Ed25519 keys are the ones it holds
// (`current_public_keys`), and each configured with the fingerprint of
// its ML-DSA-65 key (`<public key>.<fingerprint>`) is enrolled with
// that one (`current_post_quantum`). A key configured without one
// matches whether it is enrolled or not: Core keeps a stored
// fingerprint through a write naming the key alone.
func deviceHoldsKeys(planned types.Set, state *deviceModel) bool {
	held := heldDeviceKeys(state)
	configured := map[string]bool{}
	for _, key := range planned.Elements() {
		s, ok := key.(types.String)
		if !ok || s.IsUnknown() {
			return false
		}
		publicKey, fingerprint := splitDeviceKey(s.ValueString())
		if !held[publicKey] || (fingerprint != "" && enrolledFingerprint(state, publicKey) != fingerprint) {
			return false
		}
		configured[publicKey] = true
	}
	return len(configured) == len(held)
}

// deviceKeyChanges sorts what setting the planned keys does to the
// keys the device holds: whether it replaces any (a key added or
// removed: the Ed25519 keys differ), which keys it enrolls (a key the
// device holds, not enrolled, configured with a fingerprint), and
// which ones Core refuses (409): a key the device holds, enrolled with
// another fingerprint than the configured one.
func deviceKeyChanges(planned types.Set, state *deviceModel) (replaces, enrolls, conflicts bool) {
	held := heldDeviceKeys(state)
	configured := map[string]bool{}
	for _, key := range planned.Elements() {
		s, _ := key.(types.String)
		publicKey, fingerprint := splitDeviceKey(s.ValueString())
		configured[publicKey] = true
		enrolled := enrolledFingerprint(state, publicKey)
		switch {
		case !held[publicKey]:
			replaces = true
		case fingerprint != "" && enrolled == "":
			enrolls = true
		case fingerprint != "" && enrolled != fingerprint:
			conflicts = true
		}
	}
	return replaces || len(configured) != len(held), enrolls, conflicts
}

// heldDeviceKeys are the keys the device holds (`current_public_keys`).
func heldDeviceKeys(state *deviceModel) map[string]bool {
	held := map[string]bool{}
	for _, key := range state.CurrentPublicKeys.Elements() {
		if s, ok := key.(types.String); ok {
			held[s.ValueString()] = true
		}
	}
	return held
}

// enrolledFingerprint is the fingerprint the device's key is enrolled
// with (`current_post_quantum`), "" while it is not.
func enrolledFingerprint(state *deviceModel, publicKey string) string {
	if fingerprint, ok := state.CurrentPostQuantum.Elements()[publicKey].(types.String); ok {
		return fingerprint.ValueString()
	}
	return ""
}

// splitDeviceKey splits a configured device key into its Ed25519
// public key and the fingerprint of its ML-DSA-65 key, "" when it is
// given without one: `<public key>.<fingerprint>` is split at the last
// `.`, as Core splits it (base64 has no `.`).
func splitDeviceKey(key string) (publicKey, fingerprint string) {
	if i := strings.LastIndex(key, "."); i >= 0 {
		return key[:i], key[i+1:]
	}
	return key, ""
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
		MarkdownDescription: "A device of Cicada, for example a Periphery. A device authenticates with its key " +
			"pair and gets access through its groups. Usually a device onboards with a `cicada_onboarding_key`. " +
			"Use this resource to prepare a device, or to change the settings of an imported device. Destroy " +
			"deletes the device. Refer to [Managing " +
			"devices](https://docs.mogh.tech/cicada/docs/setup/connect-devices#managing-devices) and [Devices and " +
			"onboarding " +
			"keys](https://docs.mogh.tech/cicada/docs/integrations/terraform#devices-and-onboarding-keys).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The id of the device (`dev_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the device. Two devices cannot have the same name.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), noControlCharacters{}},
			},
			"public_keys": schema.SetAttribute{
				MarkdownDescription: "The public keys that Terraform sets on the device. Each value is a base64 " +
					"SPKI Ed25519 public key or `<public key>.<fingerprint>`. Do not use the public key of an " +
					"onboarding key. Without a value, the device has no key until a recovery key gives it one. " +
					"After a key rotation, `current_public_keys` shows the keys of the device. Refer to [Devices " +
					"and onboarding " +
					"keys](https://docs.mogh.tech/cicada/docs/integrations/terraform#devices-and-onboarding-keys).",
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
					distinctDeviceKeys{},
				},
			},
			"current_public_keys": schema.SetAttribute{
				MarkdownDescription: "The public keys of the device at this time.",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"current_post_quantum": schema.MapAttribute{
				MarkdownDescription: "The fingerprint of the post-quantum key (ML-DSA-65) of each enrolled key of " +
					"the device, by public key. Refer to [Post-quantum " +
					"signatures](https://docs.mogh.tech/cicada/docs/setup/advanced#post-quantum-signatures).",
				ElementType: types.StringType,
				Computed:    true,
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "If `true`, the device has access. The default is `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"groups": schema.SetAttribute{
				MarkdownDescription: "The groups of the device. The device gets the access of the policies of " +
					"these groups. Refer to [Implied " +
					"access](https://docs.mogh.tech/cicada/docs/access-control#implied-access).",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  principalGroupsValidators(),
			},
			"cidr_whitelist": schema.SetAttribute{
				MarkdownDescription: "The CIDR ranges or IP addresses from which Cicada accepts the requests of " +
					"the device. An empty set accepts all addresses.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  cidrWhitelistValidators(),
			},
			"key_max_age_secs": schema.Int64Attribute{
				MarkdownDescription: "The time that each public key of the device can authenticate, in seconds. " +
					"`0` (the default) sets no limit. Other values are from `3600` to `3153600000`. Refer to [Key " +
					"expiry](https://docs.mogh.tech/cicada/docs/setup/connect-devices#key-expiry).",
				Optional:   true,
				Computed:   true,
				Default:    int64default.StaticInt64(0),
				Validators: []validator.Int64{keyMaxAge{}},
			},
			"delete_after_disconnect_secs": schema.Int64Attribute{
				MarkdownDescription: "The time after which Cicada deletes a disconnected device, in seconds. `0` " +
					"(the default) keeps the device. Other values are from `600` to `3153600000`. Refer to " +
					"[Ephemeral " +
					"devices](https://docs.mogh.tech/cicada/docs/setup/connect-devices#ephemeral-devices).",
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
// warns of as well. Keys the device holds which the apply only
// enrolls for post-quantum signatures (configured with fingerprints)
// are warned of too: Core then takes the requests of each such key
// only signed with both keys. Any other update leaves the keys alone, so
// `current_public_keys` and `current_post_quantum`, which the
// framework plans unknown on every update, are planned from state, and
// so is `updated_at` when the update sends nothing
// (deviceSettingsChanged).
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
		replaces, enrolls, conflicts := deviceKeyChanges(plan.PublicKeys, &state)
		if replaces {
			res.Diagnostics.AddAttributeWarning(path.Root("public_keys"), "Device public keys replaced",
				"This apply sets the public keys of device "+state.Name.ValueString()+" to the configured ones, in place "+
					"of the keys it holds (`current_public_keys`)."+lockedOut)
		} else if enrolls {
			res.Diagnostics.AddAttributeWarning(path.Root("public_keys"), "Device public keys enrolled",
				"This apply registers the configured fingerprints of the post-quantum keys of device "+
					state.Name.ValueString()+"'s public keys, which it holds already: Core then takes the requests "+
					"of each such key only signed with both keys (`current_post_quantum`).")
		}
		if conflicts {
			res.Diagnostics.AddAttributeWarning(path.Root("public_keys"), "Device public key enrolled with another post-quantum key",
				"A configured key of device "+state.Name.ValueString()+" is enrolled with another fingerprint than "+
					"the configured one (`current_post_quantum`), which Core refuses (409). Check the registration "+
					"string was made for the key's private key; to change the fingerprint, apply another key "+
					"first, then this one again, or replace the device (`-replace`).")
		}
		return
	}
	// A null state value is left unknown: the update's answer fills it.
	if plan.CurrentPublicKeys.IsUnknown() && !state.CurrentPublicKeys.IsNull() {
		res.Diagnostics.Append(res.Plan.SetAttribute(ctx, path.Root("current_public_keys"), state.CurrentPublicKeys)...)
	}
	if plan.CurrentPostQuantum.IsUnknown() && !state.CurrentPostQuantum.IsNull() {
		res.Diagnostics.Append(res.Plan.SetAttribute(ctx, path.Root("current_post_quantum"), state.CurrentPostQuantum)...)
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
	planned, plannedPostQuantum := plan.CurrentPublicKeys, plan.CurrentPostQuantum
	plan.fromApi(ctx, &device, &res.Diagnostics)
	if !planned.IsUnknown() {
		// Planned from state, so the applied state must hold it; a
		// rotation (or an enrollment) that landed meanwhile shows up at
		// the next refresh.
		plan.CurrentPublicKeys = planned
	}
	if !plannedPostQuantum.IsUnknown() {
		plan.CurrentPostQuantum = plannedPostQuantum
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *deviceResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteDevice", "device", &res.Diagnostics)
}
