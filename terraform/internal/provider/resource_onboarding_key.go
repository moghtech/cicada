package provider

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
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
	_ resource.Resource                   = &onboardingKeyResource{}
	_ resource.ResourceWithConfigure      = &onboardingKeyResource{}
	_ resource.ResourceWithImportState    = &onboardingKeyResource{}
	_ resource.ResourceWithValidateConfig = &onboardingKeyResource{}
)

func newOnboardingKeyResource() resource.Resource { return &onboardingKeyResource{} }

type onboardingKeyResource struct{ baseResource }

type onboardingKeyModel struct {
	Id         types.String `tfsdk:"id"`
	Name       types.String `tfsdk:"name"`
	PrivateKey types.String `tfsdk:"private_key"`
	PublicKey  types.String `tfsdk:"public_key"`
	// PostQuantum is the fingerprint of the key's ML-DSA-65 key once it
	// is enrolled for post-quantum signatures, null until then.
	PostQuantum         types.String `tfsdk:"post_quantum"`
	Enabled             types.Bool   `tfsdk:"enabled"`
	Expires             types.Int64  `tfsdk:"expires"`
	ExpiresAt           types.String `tfsdk:"expires_at"`
	Groups              types.Set    `tfsdk:"groups"`
	CidrWhitelist       types.Set    `tfsdk:"cidr_whitelist"`
	DeviceKeyMaxAgeSecs types.Int64  `tfsdk:"device_key_max_age_secs"`
	// DeviceDeleteAfterDisconnectSecs is the delete_after_disconnect_secs
	// of the devices the key onboards; 0 keeps them.
	DeviceDeleteAfterDisconnectSecs types.Int64 `tfsdk:"device_delete_after_disconnect_secs"`
	// IssuerId and RuleId bind the key to a trusted issuer rule
	// (presented with a platform token) instead of a key pair; empty
	// for a key pair.
	IssuerId  types.String `tfsdk:"issuer_id"`
	RuleId    types.String `tfsdk:"rule_id"`
	CreatedAt types.String `tfsdk:"created_at"`
	UpdatedAt types.String `tfsdk:"updated_at"`
}

// fromApi maps the record. `private_key` is only known at creation, so it is kept from state.
func (m *onboardingKeyModel) fromApi(ctx context.Context, k *client.OnboardingKey, diags *diag.Diagnostics) {
	m.Id = types.StringValue(k.Id)
	m.Name = types.StringValue(k.Name)
	m.PublicKey = types.StringValue(k.PublicKey)
	m.PostQuantum = stringPtrValue(k.PostQuantum)
	m.Enabled = types.BoolValue(k.Enabled)
	m.ExpiresAt = stringPtrValue(k.ExpiresAt)
	m.Expires = expiresValue(k.ExpiresAt, m.Expires, diags)
	m.Groups = stringSetValue(ctx, k.Groups, diags)
	m.CidrWhitelist = stringSetValue(ctx, k.CidrWhitelist, diags)
	m.DeviceDeleteAfterDisconnectSecs = types.Int64Value(k.DeviceDeleteAfterDisconnectSecs)
	m.IssuerId = types.StringValue(k.IssuerId)
	m.RuleId = types.StringValue(k.RuleId)
	m.DeviceKeyMaxAgeSecs = types.Int64Value(k.DeviceKeyMaxAgeSecs)
	m.CreatedAt = types.StringValue(k.CreatedAt)
	m.UpdatedAt = types.StringValue(k.UpdatedAt)
}

// expiresValue is the `expires` (unix ms) spelling of a key record's
// `expires_at` (an onboarding key's, a recovery key's), which the API
// only keeps to the second. The prior
// (config / state) value is kept while it denotes the same second, so
// a millisecond remainder never produces a diff; without one (import)
// it is derived, `0` for no expiry.
func expiresValue(expiresAt *string, prior types.Int64, diags *diag.Diagnostics) types.Int64 {
	if expiresAt == nil {
		return types.Int64Value(0)
	}
	t, err := time.Parse(time.RFC3339Nano, *expiresAt)
	if err != nil {
		diags.AddError("Invalid key expiry", "Cannot parse expires_at "+*expiresAt+": "+err.Error())
		return prior
	}
	secs := t.Unix()
	if !prior.IsNull() && !prior.IsUnknown() && prior.ValueInt64()/1000 == secs {
		return prior
	}
	return types.Int64Value(secs * 1000)
}

func (r *onboardingKeyResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_onboarding_key"
}

func (r *onboardingKeyResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada onboarding key. Periphery instances sign their onboarding request with " +
			"the private key to register themselves as devices, and receive the configured groups.\n\n" +
			"The private key is only available at creation time (it is stored in state, marked sensitive). " +
			"Pass it to Periphery as `CICADA_ONBOARDING_KEY`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The onboarding key id (`onbkey_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the onboarding key. Must be unique. At most 255 bytes, " +
					"without control characters (line breaks, tabs, escapes).",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace, maxBytes(maxNameBytes), noControlCharacters{}},
			},
			"private_key": schema.StringAttribute{
				MarkdownDescription: "The onboarding private key, an Ed25519 key. If omitted, Cicada generates one " +
					"and returns it in its raw form: an `O_..._O` string of 32 characters, which is used as the " +
					"Ed25519 seed itself (it is not PKCS#8, and is passed on as it is). A key of your own is " +
					"PKCS#8 of an Ed25519 key (PEM, or base64 DER: `openssl genpkey -algorithm ed25519`), or " +
					"exactly 32 raw bytes used as the seed as given, like a generated key. Anything else is " +
					"refused at plan time, as Cicada refuses it (400): a shorter raw value would be zero padded " +
					"into the seed (a phrase anyone can guess), and a value reading as a key file's path " +
					"(`/run/secrets/...`, `file:...`, `*.key`) is no key. Cicada stores only the public key. " +
					"Empty for a key bound to a trusted issuer rule (`issuer_id`), which hands out no key.",
				Optional:  true,
				Computed:  true,
				Sensitive: true,
				// UseStateForUnknown first: the framework plans an omitted
				// (generated) key as unknown on any change, which
				// RequiresReplace would take for a new key.
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown(), stringplanmodifier.RequiresReplace()},
				// Core generates a key for a blank one, which the planned
				// value would then contradict.
				Validators: []validator.String{
					notBlank{omit: "leave it out to have Cicada generate the key"},
					chosenOnboardingKey{},
				},
			},
			"public_key": schema.StringAttribute{
				MarkdownDescription: "The public key (Ed25519, as the base64 of its SPKI der), which onboarding " +
					"requests are verified with. Empty for a key bound to a trusted issuer rule (`issuer_id`).",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"post_quantum": schema.StringAttribute{
				MarkdownDescription: "The fingerprint of the key's post-quantum (ML-DSA-65) key, derived from its " +
					"private key: `public_key` and it make the key's registration string " +
					"(`<public key>.<fingerprint>`). Core enrolls the keys it generates or derives from a given " +
					"private key at creation, and then takes onboarding requests only signed with both keys, as a " +
					"Periphery with post-quantum signatures signs them. Null for a key which is not enrolled (one " +
					"created before Core took post-quantum signatures, until its first request signed with both " +
					"keys) and for a key bound to a trusted issuer rule.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the key can onboard devices. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"expires": schema.Int64Attribute{
				MarkdownDescription: "Expiry as a unix timestamp in milliseconds (kept to the second). " +
					"`0` (default) means no expiry. Cannot be changed after creation: a configured different " +
					"value (`0` included) replaces the key, while leaving it out keeps the stored expiry " +
					"(eg. on an imported key).",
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
			"groups": schema.SetAttribute{
				MarkdownDescription: "Groups given to devices onboarded with this key, and with them the access " +
					"of the groups' policies and read access to the environment and the filesystem named like each " +
					"group.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  principalGroupsValidators(),
			},
			"cidr_whitelist": schema.SetAttribute{
				MarkdownDescription: "Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips from which " +
					"requests presenting this key (device onboarding) are accepted; onboarded devices inherit it unless they declare their own. Empty allows all ips.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(emptyStringSet()),
				Validators:  cidrWhitelistValidators(),
			},
			"device_key_max_age_secs": schema.Int64Attribute{
				MarkdownDescription: "The `key_max_age_secs` given to devices onboarded with this key (see `cicada_device`): " +
					"`0` (default) for device keys that never expire, otherwise 3600 (an hour) up to 3153600000 (100 years). " +
					"Changing it only affects devices onboarded afterwards; devices already onboarded keep theirs.",
				Optional:   true,
				Computed:   true,
				Default:    int64default.StaticInt64(0),
				Validators: []validator.Int64{keyMaxAge{}},
			},
			"device_delete_after_disconnect_secs": schema.Int64Attribute{
				MarkdownDescription: "The `delete_after_disconnect_secs` of the devices the key onboards: `0` (default) keeps them, " +
					"otherwise 600 (ten minutes) up to 3153600000 (100 years) after which Core deletes a device gone that long (no websocket, no signed request; a disabled device is kept). " +
					"For the pods of a cluster, each onboarded with a new key: nothing comes back for one. Devices onboarded earlier keep theirs.",
				Optional:   true,
				Computed:   true,
				Default:    int64default.StaticInt64(0),
				Validators: []validator.Int64{deleteAfterDisconnect{}},
			},
			"issuer_id": schema.StringAttribute{
				MarkdownDescription: "With `rule_id`: the id of the trusted issuer the rule belongs to (`cicada_trusted_issuer.<name>.id`). " +
					"Optional: left out, Core takes it from the rule (rule ids are generated, so one is on a single issuer) and it is " +
					"read back. An `issuer_id` without a `rule_id` is refused at plan time. Empty for a key pair.",
				Optional:      true,
				Computed:      true,
				Validators:    []validator.String{noSurroundingSpace},
				PlanModifiers: []planmodifier.String{inferredIssuer{}},
			},
			"rule_id": schema.StringAttribute{
				MarkdownDescription: "Bind the key to a trusted issuer rule instead of a key pair: the id of the rule " +
					"(`cicada_trusted_issuer.<name>.rules[i].id`). Devices then onboard by presenting a platform token the rule accepts, " +
					"a Kubernetes service account token say (`CICADA_ONBOARDING_TOKEN=file:<projected token>`), and `private_key` and " +
					"`public_key` stay empty. One key per rule (`409`). A key is a key pair or bound to a rule for good, so adding or " +
					"removing the rule replaces the key; a bound key moves to another rule in place.",
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString(""),
				Validators:    []validator.String{noSurroundingSpace},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplaceIf(credentialKindChanges, "the key's kind changes", "the key's kind changes")},
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

// credentialKindChanges is when a key pair would become a key bound to
// a trusted issuer rule or the other way round (a `rule_id` set where
// none was, or cleared), which Core refuses on an update: the key is
// replaced instead.
func credentialKindChanges(_ context.Context, req planmodifier.StringRequest, res *stringplanmodifier.RequiresReplaceIfFuncResponse) {
	if req.StateValue.IsNull() {
		return
	}
	// An unknown planned value (an issuer created in the same apply) is
	// a value all the same: configured, the key is bound.
	planned := !req.ConfigValue.IsNull()
	if !req.PlanValue.IsUnknown() {
		planned = req.PlanValue.ValueString() != ""
	}
	res.RequiresReplace = (req.StateValue.ValueString() != "") != planned
}

// inferredIssuer plans `issuer_id` when it is not configured: empty for
// a key pair (no `rule_id`), and for a bound key the rule's issuer as
// Core answers it, kept from the state while the rule stays the same.
type inferredIssuer struct{}

func (inferredIssuer) Description(context.Context) string {
	return "The rule's issuer, taken from the rule when not configured."
}

func (m inferredIssuer) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (inferredIssuer) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	if !req.ConfigValue.IsNull() {
		return
	}
	var planRule, stateRule types.String
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("rule_id"), &planRule)...)
	if !req.StateValue.IsNull() {
		res.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("rule_id"), &stateRule)...)
	}
	if res.Diagnostics.HasError() {
		return
	}
	if !planRule.IsUnknown() && planRule.ValueString() == "" {
		res.PlanValue = types.StringValue("")
		return
	}
	// The same rule as the state's: the same issuer.
	if !req.StateValue.IsNull() && req.StateValue.ValueString() != "" &&
		!planRule.IsUnknown() && planRule.ValueString() == stateRule.ValueString() {
		res.PlanValue = req.StateValue
		return
	}
	res.PlanValue = types.StringUnknown()
}

// boundRule is the trusted issuer rule a plan (or config) binds the key
// to, or nothing for a key pair: `rule_id`, with `issuer_id` when given
// (else empty, and Core takes the rule's issuer), and no `private_key`
// with them. Values are sent as given (surrounding space is refused at
// plan time, as for `name`), so the state Core answers with is the
// plan's.
func boundRule(issuerId, ruleId, privateKey types.String, diags *diag.Diagnostics) (string, string, bool) {
	issuer, rule := issuerId.ValueString(), ruleId.ValueString()
	// Unknown (an issuer or rule created in the same apply, an issuer
	// Core infers) counts as set.
	issuerSet, ruleSet := issuerId.IsUnknown() || issuer != "", ruleId.IsUnknown() || rule != ""
	if issuerSet && !ruleSet {
		diags.AddError("Invalid onboarding key", "`issuer_id` without `rule_id`: a key is bound to a rule, give `rule_id` (its issuer is taken from it, `issuer_id` is optional).")
		return "", "", false
	}
	// A plan's `private_key` is unknown when it is computed (left out,
	// Core would generate it), no key given; an unknown configured one
	// is refused by Core at apply time instead.
	privateKeyGiven := !privateKey.IsNull() && !privateKey.IsUnknown() && strings.TrimSpace(privateKey.ValueString()) != ""
	if ruleSet && privateKeyGiven {
		diags.AddError("Invalid onboarding key", "A key bound to a trusted issuer rule holds no key pair: leave `private_key` out, or `rule_id`.")
		return "", "", false
	}
	return issuer, rule, ruleSet
}

// ValidateConfig refuses a half bound key, or one with a key pair and a
// rule, at plan time: on an existing key the partial change would plan
// a replacement and destroy the key before Create refused it.
func (r *onboardingKeyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var config onboardingKeyModel
	res.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if res.Diagnostics.HasError() {
		return
	}
	boundRule(config.IssuerId, config.RuleId, config.PrivateKey, &res.Diagnostics)
}

func (r *onboardingKeyResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan onboardingKeyModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"name":                                plan.Name.ValueString(),
		"private_key":                         optString(plan.PrivateKey),
		"enabled":                             plan.Enabled.ValueBool(),
		"expires":                             plan.Expires.ValueInt64(),
		"groups":                              stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
		"cidr_whitelist":                      stringSetToSlice(ctx, plan.CidrWhitelist, &res.Diagnostics),
		"device_key_max_age_secs":             plan.DeviceKeyMaxAgeSecs.ValueInt64(),
		"device_delete_after_disconnect_secs": plan.DeviceDeleteAfterDisconnectSecs.ValueInt64(),
	}
	if issuerId, ruleId, bound := boundRule(plan.IssuerId, plan.RuleId, plan.PrivateKey, &res.Diagnostics); bound {
		body["rule_id"] = ruleId
		// Left out, Core takes the rule's issuer.
		if issuerId != "" {
			body["issuer_id"] = issuerId
		}
		delete(body, "private_key")
	}
	if res.Diagnostics.HasError() {
		return
	}
	var created client.CreateOnboardingKeyResponse
	if err := r.client.Write(ctx, "CreateOnboardingKey", body, &created); err != nil {
		res.Diagnostics.AddError("Failed to create onboarding key", err.Error())
		return
	}
	plan.fromApi(ctx, &created.Created, &res.Diagnostics)
	plan.PrivateKey = types.StringValue(created.PrivateKey)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *onboardingKeyResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state onboardingKeyModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	key, ok := readEntity[client.OnboardingKey](ctx, r.client, "GetOnboardingKey", map[string]any{"id": state.Id.ValueString()}, "onboarding key", res)
	if !ok {
		return
	}
	state.fromApi(ctx, key, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *onboardingKeyResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state onboardingKeyModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"id":                                  state.Id.ValueString(),
		"name":                                plan.Name.ValueString(),
		"enabled":                             plan.Enabled.ValueBool(),
		"groups":                              stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
		"cidr_whitelist":                      stringSetToSlice(ctx, plan.CidrWhitelist, &res.Diagnostics),
		"device_key_max_age_secs":             plan.DeviceKeyMaxAgeSecs.ValueInt64(),
		"device_delete_after_disconnect_secs": plan.DeviceDeleteAfterDisconnectSecs.ValueInt64(),
	}
	// A bound key moved to another rule (or issuer): sent only when it
	// changed (Core refuses them on a key pair, and a kind change
	// replaces the key, see credentialKindChanges).
	if issuerId, ruleId, bound := boundRule(plan.IssuerId, plan.RuleId, plan.PrivateKey, &res.Diagnostics); bound &&
		(ruleId != state.RuleId.ValueString() || (issuerId != "" && issuerId != state.IssuerId.ValueString())) {
		body["rule_id"] = ruleId
		if issuerId != "" {
			body["issuer_id"] = issuerId
		}
	}
	if res.Diagnostics.HasError() {
		return
	}
	var key client.OnboardingKey
	if err := r.client.Write(ctx, "UpdateOnboardingKey", body, &key); err != nil {
		res.Diagnostics.AddError("Failed to update onboarding key", err.Error())
		return
	}
	plannedPostQuantum := plan.PostQuantum
	plan.fromApi(ctx, &key, &res.Diagnostics)
	plan.PrivateKey = state.PrivateKey
	if !plannedPostQuantum.IsUnknown() {
		// Planned from state (null for a key which was not enrolled),
		// so the applied state must hold it: an enrollment by a request
		// that landed meanwhile shows up at the next refresh.
		plan.PostQuantum = plannedPostQuantum
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *onboardingKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteOnboardingKey", "onboarding key", &res.Diagnostics)
}

// chosenOnboardingKeyForms names the forms Core takes a chosen
// onboarding private key in, closing every refusal (Core's own refusal
// says the same).
const chosenOnboardingKeyForms = "Give an Ed25519 private key as PKCS#8 (PEM or base64 DER) or exactly 32 raw " +
	"bytes, or leave `private_key` out to have Cicada generate one."

// chosenOnboardingKey checks a chosen onboarding private key the way
// Core's CreateOnboardingKey does (chosen_public_key), so a key it
// refuses (400) fails the plan instead: PKCS#8 of an Ed25519 key (PEM,
// or base64 DER, surrounding whitespace ignored), or exactly 32 raw
// bytes, the seed itself used as given, like the `O_..._O` keys Cicada
// generates. mogh_pki zero pads a shorter raw value into the seed, so
// `prod` would make a key anyone derives from the word; a value reading
// as a key file's path would be the key its text makes (Core reads no
// key file for it). A blank value is notBlank's. The key is sensitive:
// no refusal repeats any of it.
type chosenOnboardingKey struct{}

func (chosenOnboardingKey) Description(context.Context) string {
	return "must be an Ed25519 private key as PKCS#8 (PEM or base64 DER) or exactly 32 raw bytes, not a file path"
}

func (v chosenOnboardingKey) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v chosenOnboardingKey) ValidateString(ctx context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() || strings.TrimSpace(req.ConfigValue.ValueString()) == "" {
		return
	}
	if problem := chosenOnboardingKeyProblem(req.ConfigValue.ValueString()); problem != "" {
		res.Diagnostics.AddAttributeError(req.Path, "Invalid onboarding private key", problem+" "+chosenOnboardingKeyForms)
	}
}

// chosenOnboardingKeyProblem is why Core refuses key as a chosen
// onboarding private key, "" when it takes it. The order is Core's: a
// path is refused whatever its length; a PEM (or anything longer than
// 32 bytes) is PKCS#8 or nothing; the rest is a raw key, by its length
// in bytes as given.
func chosenOnboardingKeyProblem(key string) string {
	trimmed := strings.TrimSpace(key)
	switch {
	case looksLikeAPath(key):
		return "The value reads as the path of a key file, and Cicada reads no key file for it: give the key " +
			"itself, eg. `trimspace(file(\"onboarding.key\"))`."
	case strings.HasPrefix(trimmed, "-----BEGIN") || len(key) > 32:
		switch err := client.CheckSigningKey(trimmed); {
		case err == nil:
			return ""
		case errors.Is(err, client.ErrPublicKey):
			return "It is a public key: an onboarding key is given by its private key."
		case errors.Is(err, client.ErrX25519Key):
			return "It is an X25519 key: an onboarding key is an Ed25519 key (`openssl genpkey -algorithm ed25519`)."
		default:
			// The client's errors are fixed texts about the form, never
			// the value.
			return "It is not a PKCS#8 Ed25519 private key (" + err.Error() + ")."
		}
	case len(key) < 32:
		return "A raw key must be exactly 32 bytes: a shorter value is zero padded into the key, a phrase " +
			"anyone can guess."
	case strings.Count(key, "\x00") == len(key):
		return "The key is all zero, a publicly known key."
	}
	return ""
}

// looksLikeAPath is mogh_pki's looks_like_a_path, which Core refuses a
// chosen onboarding key for: whether a private key given inline reads
// as the path of a key file. The `file:` prefix in any case; what
// starts like a path (`./`, `../`, `~/`, their backslash forms, a drive
// as in `C:\`, or `/`, excused where the rest reads as random base64,
// as one in 64 raw keys printed by `openssl rand -base64 24` starts);
// and what ends like a key file (`.key`, `.pem`, `.der`, `.pk8`, `.p8`,
// `.priv`). No PKCS#8 key is any of these.
func looksLikeAPath(privateKey string) bool {
	spec := strings.TrimSpace(privateKey)
	prefix := len(spec) >= 5 && asciiEqualFold(spec[:5], "file:")
	relative := false
	for _, start := range []string{"./", "../", "~/", `.\`, `..\`, `~\`} {
		relative = relative || strings.HasPrefix(spec, start)
	}
	drive := len(spec) >= 3 && isASCIILetter(spec[0]) && spec[1] == ':' && (spec[2] == '\\' || spec[2] == '/')
	ending := false
	for _, suffix := range []string{".key", ".pem", ".der", ".pk8", ".p8", ".priv"} {
		ending = ending || len(spec) > len(suffix) && asciiEqualFold(spec[len(spec)-len(suffix):], suffix)
	}
	// As random base64 of a raw key's length reads, bar one in
	// thousands (Go's decoder skips line breaks, mogh's does not).
	random := func() bool {
		if len(spec)%4 != 0 || strings.ContainsAny(spec, "\r\n") {
			return false
		}
		if _, err := base64.StdEncoding.Strict().DecodeString(spec); err != nil {
			return false
		}
		return strings.ContainsAny(spec, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") &&
			strings.ContainsAny(spec, "abcdefghijklmnopqrstuvwxyz") && strings.ContainsAny(spec, "0123456789")
	}
	return prefix || relative || drive || ending || strings.HasPrefix(spec, "/") && !random()
}

// asciiEqualFold compares a and b ignoring ASCII case only, as Rust's
// eq_ignore_ascii_case does (strings.EqualFold also folds other
// letters, such as the Kelvin sign, onto ASCII ones).
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

func isASCIILetter(c byte) bool {
	return 'a' <= lowerASCII(c) && lowerASCII(c) <= 'z'
}
