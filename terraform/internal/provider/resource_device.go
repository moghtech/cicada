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
					"stores this form). Each may be followed by the fingerprint of the post-quantum (ML-DSA-65) key " +
					"derived from its private key, as its registration string `<public key>.<fingerprint>` (105 " +
					"characters, see the provider's README for how to get it): the key is then enrolled from the " +
					"start, and Core takes its requests only signed with both keys, as a Periphery with post-quantum " +
					"signatures signs them (`current_post_quantum`). A key given without its fingerprint is enrolled " +
					"by its first request signed with both keys. Never reuse an onboarding key's public key: every " +
					"holder of its private key (which each onboarding Periphery is handed) would authenticate as this " +
					"device. " +
					"The keys are sent when the device is created, and again only when the configuration changes them: " +
					"they then replace the keys the device holds (the plan warns), unless it holds exactly them already " +
					"(each configured fingerprint the one its key is enrolled with: a key configured without one " +
					"keeps its enrollment). Core refuses (409) a fingerprint other than the one a key is enrolled " +
					"with: to change it, the key leaves the device and is added again. " +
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
					distinctDeviceKeys{},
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
			"current_post_quantum": schema.MapAttribute{
				MarkdownDescription: "The device's keys enrolled for post-quantum signatures: each of " +
					"`current_public_keys` which is, mapped to the fingerprint of its ML-DSA-65 key. A key is enrolled " +
					"when it is registered as `<public key>.<fingerprint>` (in `public_keys`, by a Periphery with " +
					"post-quantum signatures rotating its key pair, or a recovery key), or by its first request " +
					"signed with both keys. Core then takes the key's requests only signed with both keys " +
					"(`post_quantum_signatures`, `enrolled` by default), never with another ML-DSA-65 key. Empty " +
					"when none is, and when the provider's key lacks `device:read` on the device.",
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
// warns of as well. Keys the device holds which the apply only
// enrolls for post-quantum signatures (configured with fingerprints)
// are warned of too: a Periphery signing with the Ed25519 key alone is
// refused from then on. Any other update leaves the keys alone, so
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
		const ed25519Alone = " A Periphery from before post-quantum signatures, which signs with the Ed25519 key " +
			"alone, can then no longer authenticate as the device with it."
		replaces, enrolls, conflicts := deviceKeyChanges(plan.PublicKeys, &state)
		if replaces {
			res.Diagnostics.AddAttributeWarning(path.Root("public_keys"), "Device public keys replaced",
				"This apply sets the public keys of device "+state.Name.ValueString()+" to the configured ones, in place "+
					"of the keys it holds (`current_public_keys`)."+lockedOut)
		} else if enrolls {
			res.Diagnostics.AddAttributeWarning(path.Root("public_keys"), "Device public keys enrolled",
				"This apply registers the configured fingerprints of the post-quantum keys of device "+
					state.Name.ValueString()+"'s public keys, which it holds already: Core then takes the requests "+
					"of each such key only signed with both keys (`current_post_quantum`)."+ed25519Alone)
		}
		if conflicts {
			res.Diagnostics.AddAttributeWarning(path.Root("public_keys"), "Device public key enrolled with another post-quantum key",
				"A configured key of device "+state.Name.ValueString()+" is enrolled with another fingerprint than "+
					"the configured one (`current_post_quantum`), which Core refuses (409). Check the registration "+
					"string was made for the key's private key; to change the fingerprint, the key leaves the "+
					"device and is added again.")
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
