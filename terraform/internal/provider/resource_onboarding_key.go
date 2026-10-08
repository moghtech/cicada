package provider

import (
	"context"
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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &onboardingKeyResource{}
	_ resource.ResourceWithConfigure   = &onboardingKeyResource{}
	_ resource.ResourceWithImportState = &onboardingKeyResource{}
)

func newOnboardingKeyResource() resource.Resource { return &onboardingKeyResource{} }

type onboardingKeyResource struct{ baseResource }

type onboardingKeyModel struct {
	Id                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	PrivateKey          types.String `tfsdk:"private_key"`
	PublicKey           types.String `tfsdk:"public_key"`
	Enabled             types.Bool   `tfsdk:"enabled"`
	Expires             types.Int64  `tfsdk:"expires"`
	ExpiresAt           types.String `tfsdk:"expires_at"`
	Groups              types.Set    `tfsdk:"groups"`
	CidrWhitelist       types.Set    `tfsdk:"cidr_whitelist"`
	DeviceKeyMaxAgeSecs types.Int64  `tfsdk:"device_key_max_age_secs"`
	CreatedAt           types.String `tfsdk:"created_at"`
	UpdatedAt           types.String `tfsdk:"updated_at"`
}

// fromApi maps the record. `private_key` is only known at creation, so it is kept from state.
func (m *onboardingKeyModel) fromApi(ctx context.Context, k *client.OnboardingKey, diags *diag.Diagnostics) {
	m.Id = types.StringValue(k.Id)
	m.Name = types.StringValue(k.Name)
	m.PublicKey = types.StringValue(k.PublicKey)
	m.Enabled = types.BoolValue(k.Enabled)
	m.ExpiresAt = stringPtrValue(k.ExpiresAt)
	m.Expires = expiresValue(k.ExpiresAt, m.Expires, diags)
	m.Groups = stringSetValue(ctx, k.Groups, diags)
	m.CidrWhitelist = stringSetValue(ctx, k.CidrWhitelist, diags)
	m.DeviceKeyMaxAgeSecs = types.Int64Value(k.DeviceKeyMaxAgeSecs)
	m.CreatedAt = types.StringValue(k.CreatedAt)
	m.UpdatedAt = types.StringValue(k.UpdatedAt)
}

// expiresValue is the `expires` (unix ms) spelling of the record's
// `expires_at`, which the API only keeps to the second. The prior
// (config / state) value is kept while it denotes the same second, so
// a millisecond remainder never produces a diff; without one (import)
// it is derived, `0` for no expiry.
func expiresValue(expiresAt *string, prior types.Int64, diags *diag.Diagnostics) types.Int64 {
	if expiresAt == nil {
		return types.Int64Value(0)
	}
	t, err := time.Parse(time.RFC3339Nano, *expiresAt)
	if err != nil {
		diags.AddError("Invalid onboarding key expiry", "Cannot parse expires_at "+*expiresAt+": "+err.Error())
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
				MarkdownDescription: "The name of the onboarding key. Must be unique. At most 255 bytes.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace, maxBytes(maxNameBytes)},
			},
			"private_key": schema.StringAttribute{
				MarkdownDescription: "The onboarding private key, an Ed25519 key. If omitted, Cicada generates one " +
					"and returns it in its raw form: an `O_..._O` string of 32 characters, which is used as the " +
					"Ed25519 seed itself (it is not PKCS#8, and is passed on as it is). A key of your own is given " +
					"in that raw form too (up to 32 characters, used as the seed), or as PKCS#8 (PEM or base64 " +
					"DER) of an Ed25519 key. Cicada stores only the public key.",
				Optional:  true,
				Computed:  true,
				Sensitive: true,
				// UseStateForUnknown first: the framework plans an omitted
				// (generated) key as unknown on any change, which
				// RequiresReplace would take for a new key.
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown(), stringplanmodifier.RequiresReplace()},
				// Core generates a key for a blank one, which the planned
				// value would then contradict.
				Validators: []validator.String{notBlank{omit: "leave it out to have Cicada generate the key"}},
			},
			"public_key": schema.StringAttribute{
				MarkdownDescription: "The public key (Ed25519, as the base64 of its SPKI der), which onboarding " +
					"requests are verified with.",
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
				Validators:  groupsValidators(),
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
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

func (r *onboardingKeyResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan onboardingKeyModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{
		"name":                    plan.Name.ValueString(),
		"private_key":             optString(plan.PrivateKey),
		"enabled":                 plan.Enabled.ValueBool(),
		"expires":                 plan.Expires.ValueInt64(),
		"groups":                  stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
		"cidr_whitelist":          stringSetToSlice(ctx, plan.CidrWhitelist, &res.Diagnostics),
		"device_key_max_age_secs": plan.DeviceKeyMaxAgeSecs.ValueInt64(),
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
		"id":                      state.Id.ValueString(),
		"name":                    plan.Name.ValueString(),
		"enabled":                 plan.Enabled.ValueBool(),
		"groups":                  stringSetToSlice(ctx, plan.Groups, &res.Diagnostics),
		"cidr_whitelist":          stringSetToSlice(ctx, plan.CidrWhitelist, &res.Diagnostics),
		"device_key_max_age_secs": plan.DeviceKeyMaxAgeSecs.ValueInt64(),
	}
	if res.Diagnostics.HasError() {
		return
	}
	var key client.OnboardingKey
	if err := r.client.Write(ctx, "UpdateOnboardingKey", body, &key); err != nil {
		res.Diagnostics.AddError("Failed to update onboarding key", err.Error())
		return
	}
	plan.fromApi(ctx, &key, &res.Diagnostics)
	plan.PrivateKey = state.PrivateKey
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *onboardingKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteOnboardingKey", "onboarding key", &res.Diagnostics)
}
