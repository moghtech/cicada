package provider

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &encryptionKeyResource{}
	_ resource.ResourceWithConfigure   = &encryptionKeyResource{}
	_ resource.ResourceWithImportState = &encryptionKeyResource{}
	_ resource.ResourceWithModifyPlan  = &encryptionKeyResource{}
)

func newEncryptionKeyResource() resource.Resource { return &encryptionKeyResource{} }

type encryptionKeyResource struct{ baseResource }

type encryptionKeyModel struct {
	Id                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	Kind                types.String `tfsdk:"kind"`
	Cipher              types.String `tfsdk:"cipher"`
	Key                 types.String `tfsdk:"key"`
	Path                types.String `tfsdk:"path"`
	KeepGeneratedKey    types.Bool   `tfsdk:"keep_generated_key"`
	GeneratedKey        types.String `tfsdk:"generated_key"`
	ProviderId          types.String `tfsdk:"provider_id"`
	KeyId               types.String `tfsdk:"key_id"`
	Parts               types.Set    `tfsdk:"parts"`
	Default             types.Bool   `tfsdk:"default"`
	App                 types.Bool   `tfsdk:"app"`
	Kms                 types.Bool   `tfsdk:"kms"`
	UnrotatedAppSecrets types.Int64  `tfsdk:"unrotated_app_secrets"`
	UnconvertedItems    types.Int64  `tfsdk:"unconverted_items"`
	Initialized         types.Bool   `tfsdk:"initialized"`
	CreatedAt           types.String `tfsdk:"created_at"`
	UpdatedAt           types.String `tfsdk:"updated_at"`
}

// fromApi maps the entity. `key` is never returned by the API, so it
// is kept from config / state.
func (m *encryptionKeyModel) fromApi(k *client.EncryptionKey) {
	m.Id = types.StringValue(k.Id)
	m.Name = types.StringValue(k.Name)
	m.Kind = types.StringValue(k.Kind)
	m.Cipher = types.StringValue(k.Cipher)
	// External keys keep their location on the provider's KMS (a
	// Vault KV path) in the API's `key` column, never returned; the
	// configured `path` in state stays authoritative.
	if !isExternalKeyKind(k.Kind) {
		m.Path = types.StringPointerValue(k.Path)
	}
	m.ProviderId = types.StringPointerValue(k.Provider)
	m.KeyId = types.StringPointerValue(k.KeyId)
	m.Parts = partsValue(k.Parts)
	m.Default = types.BoolValue(k.Default)
	m.App = types.BoolValue(k.App)
	m.Kms = types.BoolValue(k.Kms)
	m.UnrotatedAppSecrets = types.Int64Value(k.UnrotatedAppSecrets)
	m.UnconvertedItems = types.Int64Value(k.UnconvertedItems)
	m.Initialized = initializedValue(k)
	m.CreatedAt = types.StringValue(k.CreatedAt)
	m.UpdatedAt = types.StringValue(k.UpdatedAt)
}

// partsValue maps the API's `parts`: the part ids of a `Split` key as
// a set, and null for every other kind, which has none (the API
// answers an empty list) and whose configuration leaves `parts` out.
func partsValue(parts []string) types.Set {
	if len(parts) == 0 {
		return types.SetNull(types.StringType)
	}
	elements := make([]attr.Value, len(parts))
	for i, id := range parts {
		elements[i] = types.StringValue(id)
	}
	return types.SetValueMust(types.StringType, elements)
}

// initializedValue maps the API's `initialized`: reported for the
// kinds tracking initialization, and always true for the local
// self-loading kinds (which do not track it).
func initializedValue(k *client.EncryptionKey) types.Bool {
	if k.Initialized != nil {
		return types.BoolValue(*k.Initialized)
	}
	return types.BoolValue(!tracksInitialization(k.Kind))
}

// tracksInitialization reports a kind whose `initialized` tracks the
// key's presence in Core memory (Core's tracks_initialization):
// `Memory` keys wait for their material, `External` keys load from
// their KMS and `Split` keys from their parts.
func tracksInitialization(kind string) bool {
	return kind == "Memory" || isExternalKeyKind(kind) || isSplitKeyKind(kind)
}

// isExternalKeyKind reports a key living in the KMS of a
// `cicada_provider`, whose kind (only known to the server) decides
// the per-KMS rules for `path` / `key_id` / `key` (see the attribute
// descriptions).
func isExternalKeyKind(kind string) bool {
	return kind == "External"
}

// isSplitKeyKind reports a key whose master key is split across
// `parts`, one share stored under each.
func isSplitKeyKind(kind string) bool {
	return kind == "Split"
}

// inferKind lets `kind` be omitted when `provider_id` or `parts` is
// set: a key on a provider can only be `External`, a key split across
// parts only `Split` (inferredKind). It only infers at creation; an
// existing key keeps the kind in state, its kind being fixed (planned
// here: on any change the framework plans the omitted computed `kind`
// as unknown, which RequiresReplace would take for a new kind), so
// `provider_id` or `parts` appearing on a key of another kind is
// refused here at plan time — without the explicit `kind` (a
// replacement) the update could not apply it. A `Default` cannot do
// this: it does not see the rest of the config.
type inferKind struct{}

func (inferKind) Description(context.Context) string {
	return "Defaults kind to External when provider_id is set, and to Split when parts is set."
}

func (inferKind) MarkdownDescription(context.Context) string {
	return "Defaults `kind` to `External` when `provider_id` is set, and to `Split` when `parts` is set."
}

func (inferKind) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	if !req.ConfigValue.IsNull() {
		// Configured, possibly as a not-yet-known value: nothing to
		// infer.
		return
	}
	var providerId types.String
	var parts types.Set
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("provider_id"), &providerId)...)
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("parts"), &parts)...)
	if res.Diagnostics.HasError() {
		return
	}
	// Unknown counts as set, as for inferredKind.
	if !req.StateValue.IsNull() {
		kind := req.StateValue.ValueString()
		if !providerId.IsNull() && !isExternalKeyKind(kind) {
			res.Diagnostics.AddAttributeError(path.Root("provider_id"), "Provider is only valid for External encryption keys",
				fmt.Sprintf("The key is a `%s` key, and a key's kind is fixed: set `kind = \"External\"` explicitly to replace it with an `External` key on this provider.",
					kind))
			return
		}
		if !parts.IsNull() && !isSplitKeyKind(kind) {
			res.Diagnostics.AddAttributeError(path.Root("parts"), splitPartsOnlySummary,
				fmt.Sprintf("The key is a `%s` key, and a key's kind is fixed: set `kind = \"Split\"` explicitly to replace it with a `Split` key over these parts.",
					kind))
			return
		}
		res.PlanValue = req.StateValue
		return
	}
	if kind := inferredKind(providerId, parts); !kind.IsNull() {
		res.PlanValue = kind
		return
	}
	if !providerId.IsNull() {
		res.Diagnostics.AddAttributeError(path.Root("kind"), "Kind is required with both a provider and parts",
			"A key on a provider is `External` and a key split across parts is `Split`, and no key is both: set "+
				"`kind`, and drop the attribute that kind does not take.")
		return
	}
	res.Diagnostics.AddAttributeError(path.Root("kind"), "Kind is required without a provider or parts",
		"`kind` can only be omitted when `provider_id` is set, making the key `External`, or `parts`, making it `Split`.")
}

// inferredKind is the kind inferKind gives a key created with `kind`
// left out: `External` on a provider, `Split` across parts, and null
// with neither or both. Unknown counts as set: `provider_id` is
// usually a reference to a `cicada_provider` not created yet, `parts`
// to keys not created yet, and the inferred kind only depends on
// their presence.
func inferredKind(providerId types.String, parts types.Set) types.String {
	switch onProvider, split := !providerId.IsNull(), !parts.IsNull(); {
	case onProvider && !split:
		return types.StringValue("External")
	case split && !onProvider:
		return types.StringValue("Split")
	}
	return types.StringNull()
}

// configuredKind is the kind a key's configuration gives it: `kind`,
// or the inferred one when `kind` is left out (inferredKind). Another
// attribute's plan modifier reads it from the configuration: the
// planned kind of a key being created stays unknown until inferKind's
// plan is in.
func configuredKind(ctx context.Context, config tfsdk.Config) (types.String, diag.Diagnostics) {
	var kind, providerId types.String
	var parts types.Set
	var diags diag.Diagnostics
	diags.Append(config.GetAttribute(ctx, path.Root("kind"), &kind)...)
	diags.Append(config.GetAttribute(ctx, path.Root("provider_id"), &providerId)...)
	diags.Append(config.GetAttribute(ctx, path.Root("parts"), &parts)...)
	if diags.HasError() || !kind.IsNull() {
		return kind, diags
	}
	return inferredKind(providerId, parts), diags
}

func (r *encryptionKeyResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_encryption_key"
}

func (r *encryptionKeyResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "An encryption key of Cicada. The `kind` sets where the key material is. Destroy " +
			"archives the key. Refer to [Encryption keys](https://docs.mogh.tech/cicada/docs/encryption) and " +
			"[Encryption keys and " +
			"rotation](https://docs.mogh.tech/cicada/docs/integrations/terraform#encryption-keys-and-rotation).\n\n~> " +
			"Set `lifecycle { create_before_destroy = true }` on each key, and put a version in its `name`. Then a " +
			"replacement rotates the key. Refer to " +
			"[Rotation](https://docs.mogh.tech/cicada/docs/encryption#rotation).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The id of the encryption key (`enckey_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the encryption key. Two keys cannot have the same name.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace, noControlCharacters{}},
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "The kind of the key: `Memory`, `Disk`, `Database`, `External`, or `Split`. " +
					"It is not necessary if you set `provider_id` (`External`) or `parts` (`Split`). A change " +
					"replaces the key. Refer to [Key " +
					"kinds](https://docs.mogh.tech/cicada/docs/encryption#key-kinds).",
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					// The inference first: RequiresReplace compares the
					// inferred value against state.
					inferKind{},
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{stringvalidator.OneOf(encryptionKeyKinds...)},
			},
			"cipher": schema.StringAttribute{
				MarkdownDescription: "The cipher of the key: `XChaCha20Poly1305` (the default) or `Aes256Gcm`. A " +
					"change encrypts all data of the key again with the new cipher." + keptWhenRemoved +
					" Refer to " +
					"[Ciphers](https://docs.mogh.tech/cicada/docs/encryption#ciphers).",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:    []validator.String{stringvalidator.OneOf(encryptionKeyCiphers...)},
			},
			"key": schema.StringAttribute{
				MarkdownDescription: "The 32-byte master key, base64url encoded. For a `Memory` key, set `key` or " +
					"`keep_generated_key`. Cicada does not show the key. A change replaces the key. Refer to " +
					"[Memory keys](https://docs.mogh.tech/cicada/docs/encryption#memory-keys).",
				Optional:      true,
				Sensitive:     true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{masterKey{}},
			},
			"keep_generated_key": schema.BoolAttribute{
				MarkdownDescription: "If `true`, the state keeps the master key that Cicada makes, as " +
					"`generated_key`. It has an effect only when Cicada makes the key. If you set it, keep the " +
					"state safe.",
				Optional: true,
			},
			"generated_key": schema.StringAttribute{
				MarkdownDescription: "The master key that Cicada made (base64url). It is null if " +
					"`keep_generated_key` is `false`.",
				Computed:      true,
				Sensitive:     true,
				PlanModifiers: []planmodifier.String{generatedKey{}},
			},
			"path": schema.StringAttribute{
				MarkdownDescription: "For a `Disk` key, the path of the key file. A relative path is in the key " +
					"directory of Cicada. Without a value, the file is `<name>.ec`. Only admins can set an " +
					"absolute path. For an `External` key on a `Vault` provider, the KV v2 location of the key. A " +
					"change of this location replaces the key. An import cannot read this location. Refer to [Disk " +
					"keys](https://docs.mogh.tech/cicada/docs/encryption#disk-keys) and [Vault / OpenBao " +
					"keys](https://docs.mogh.tech/cicada/docs/encryption#vault--openbao-keys).",
				Optional:   true,
				Computed:   true,
				Validators: []validator.String{noSurroundingSpace},
				PlanModifiers: []planmodifier.String{
					// The computed path first: RequiresReplaceIf compares
					// the planned value against state.
					diskKeyPath{},
					stringplanmodifier.RequiresReplaceIf(
						func(ctx context.Context, req planmodifier.StringRequest, res *stringplanmodifier.RequiresReplaceIfFuncResponse) {
							var kind types.String
							res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("kind"), &kind)...)
							res.RequiresReplace = isExternalKeyKind(kind.ValueString())
						},
						"Replaces the key when the remote location (KV path) of an External key changes.",
						"Replaces the key when the remote location (KV path) of an `External` key changes.",
					),
				},
			},
			"provider_id": schema.StringAttribute{
				MarkdownDescription: "For an `External` key, the `cicada_provider` that holds the key " +
					"(`prov_...`). Set it to make an `External` key. You can change it to a different provider of " +
					"the same kind. Refer to [External " +
					"keys](https://docs.mogh.tech/cicada/docs/encryption#external-keys).",
				Optional:   true,
				Validators: []validator.String{cicadaProviderId},
			},
			"key_id": schema.StringAttribute{
				MarkdownDescription: "For an `External` key on an `OvhKms` or `Cicada` provider, the key that " +
					"wraps the master key. On `OvhKms`, the id of the service key (UUID). On `Cicada`, the id or " +
					"name of the key on the other Cicada server. This key must have the `kms` flag. A change " +
					"replaces the key.",
				Optional:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{noSurroundingSpace},
			},
			"parts": schema.SetAttribute{
				MarkdownDescription: "For a `Split` key, the encryption keys (`enckey_...`) that hold the shares " +
					"of the master key. Set two to eight keys. Without all parts, Cicada cannot decrypt the data " +
					"of the key. Set it to make a `Split` key. Refer to [Split " +
					"keys](https://docs.mogh.tech/cicada/docs/encryption#split-keys).",
				ElementType: types.StringType,
				Optional:    true,
				Validators: []validator.Set{
					setvalidator.SizeBetween(minSplitParts, maxSplitParts),
					setvalidator.ValueStringsAre(encryptionKeyId),
				},
			},
			"default": schema.BoolAttribute{
				MarkdownDescription: "If `true`, Cicada uses this key for new data without a specified key. Only " +
					"one key can have this flag. Refer to [Key " +
					"flags](https://docs.mogh.tech/cicada/docs/encryption#key-flags).",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"app": schema.BoolAttribute{
				MarkdownDescription: "If `true`, this key is the app key. All app secrets use it, for example the " +
					"TOTP secrets of users. Only one key can have this flag. Only admins can change it. Refer to " +
					"[App secrets](https://docs.mogh.tech/cicada/docs/encryption#app-secrets).",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"kms": schema.BoolAttribute{
				MarkdownDescription: "If `true`, other Cicada servers can wrap their keys with this key. Refer to " +
					"[Cicada as a KMS](https://docs.mogh.tech/cicada/docs/encryption#cicada-as-a-kms).",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"unrotated_app_secrets": schema.Int64Attribute{
				MarkdownDescription: "On the app key, the number of app secrets that use a different key. A value " +
					"more than `0` shows that a move to this key did not complete. Refer to [App " +
					"secrets](https://docs.mogh.tech/cicada/docs/encryption#app-secrets).",
				Computed: true,
			},
			"unconverted_items": schema.Int64Attribute{
				MarkdownDescription: "The number of items of the key that use a different cipher. A value more " +
					"than `0` shows that a cipher change did not complete. The next apply continues the change.",
				Computed: true,
			},
			"initialized": schema.BoolAttribute{
				MarkdownDescription: "If `true`, the key is in the memory of Cicada. After each start of Cicada, " +
					"you must initialize a `Memory` key again.",
				// No plan modifier: a value planned from state would be
				// contradicted by an update that loads the key ("inconsistent
				// result after apply"), so like the counts above it is
				// unknown whenever the key updates.
				Computed: true,
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

// masterKey checks a configured `key` the way Core decodes it
// (decode_master_key): a 32 byte key, base64url encoded, padded or
// unpadded, surrounding whitespace ignored. A blank value is no key
// (Core generates one, which ModifyPlan refuses for a `Memory` key).
// The key is sensitive: no refusal repeats any of it.
type masterKey struct{}

func (masterKey) Description(context.Context) string {
	return "must be a 32 byte key, base64url encoded (padded or unpadded)"
}

func (v masterKey) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v masterKey) ValidateString(ctx context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	key := strings.TrimSpace(req.ConfigValue.ValueString())
	if key == "" || validMasterKey(key) {
		return
	}
	res.Diagnostics.AddAttributeError(req.Path, "Invalid encryption key material",
		"`key` "+v.Description(ctx)+": the alphabet has `-` and `_` where standard base64 has `+` and `/`. "+
			"From a `random_bytes` resource of `length = 32`: "+
			"`replace(replace(random_bytes.<name>.base64, \"+\", \"-\"), \"/\", \"_\")`; "+
			"on a shell: `openssl rand -base64 32 | tr '+/' '-_'`.")
}

// validMasterKey reports whether Core decodes the trimmed key: padded
// to a multiple of 4, strict base64url (canonical trailing bits) of
// exactly 32 bytes.
func validMasterKey(key string) bool {
	// Go's decoder skips line breaks, Core's does not.
	if strings.ContainsAny(key, "\r\n") {
		return false
	}
	for len(key)%4 != 0 {
		key += "="
	}
	decoded, err := base64.URLEncoding.Strict().DecodeString(key)
	return err == nil && len(decoded) == 32
}

// memoryKeyMaterial is why a `Memory` key is created with its
// material or with `keep_generated_key`, and how to supply it.
const memoryKeyMaterial = "A `Memory` key's material lives only in Cicada Core's memory: after every Core restart the " +
	"key, and every record encrypted under it, stays unreadable until the material is submitted again (Initialize " +
	"on the key's page, or InitializeEncryptionKey). Without `key`, Core generates the material and returns it " +
	"only in the create response, which Terraform keeps only when asked, so the next restart would lose it and " +
	"the data with it. Either set `key` to a 32 byte key, base64url encoded, eg. from a `random_bytes` resource " +
	"of `length = 32`: `key = replace(replace(random_bytes.<name>.base64, \"+\", \"-\"), \"/\", \"_\")`, or set " +
	"`keep_generated_key = true` to keep the material Core generates in the state as `generated_key`. Either way " +
	"it stays in the state (sensitive): keep a copy you can reach when Core restarts."

// memoryKeyMaterialSummary heads the refusal of a `Memory` key planned
// without its material.
const memoryKeyMaterialSummary = "Key or keep_generated_key is required for Memory encryption keys"

// memoryKeyWithoutMaterial reports a `Memory` key planned without its
// material: `key` null or blank (Core generates one for a blank key)
// and `keep_generated_key` not set, so the generated material would
// be lost. An unknown `kind`, `key` or `keep_generated_key` is checked
// once known (by Create).
func memoryKeyWithoutMaterial(kind, key types.String, keep types.Bool) bool {
	return kind.ValueString() == "Memory" && !key.IsUnknown() && strings.TrimSpace(key.ValueString()) == "" &&
		!keep.IsUnknown() && !keep.ValueBool()
}

// diskKeyPath plans `path` where the configuration leaves it out.
// Only a `Disk` key has a computed path: created without one, Core
// names the file `<name>.ec` in its key directory, read back after the
// create (unknown in the plan). An existing key of any kind keeps its
// stored path (the state value, as UseStateForUnknown would: Core keeps
// it when a request leaves it out). A `Memory`, `Database` or `External`
// key created without a path plans null, never "known after apply":
// Core returns none for the first two, and an `External` key's location
// is never read back. The kind is read from the configuration, since
// the inferred `kind` of an `External` or `Split` key may not be
// planned yet; an unknown kind leaves the path unknown.
// generatedKey plans `generated_key`: unknown on a create that asks
// for the copy of a key Core generates, null on every other create (a
// `Split` key's always: Core hands no `Split` key's material out), and
// the state's value (null included) on every update, since Core never
// returns the key again. UseStateForUnknown would leave a null state
// value unknown on every update, a perpetual "known after apply".
type generatedKey struct{}

func (generatedKey) Description(context.Context) string {
	return "Keeps the generated key a create put into the state; it is only ever known at creation."
}

func (generatedKey) MarkdownDescription(context.Context) string {
	return "Keeps the generated key a create put into the state; it is only ever known at creation."
}

func (generatedKey) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	if !req.State.Raw.IsNull() {
		res.PlanValue = req.StateValue
		return
	}
	var keep types.Bool
	var key types.String
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("keep_generated_key"), &keep)...)
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("key"), &key)...)
	kind, diags := configuredKind(ctx, req.Config)
	res.Diagnostics.Append(diags...)
	if res.Diagnostics.HasError() {
		return
	}
	if isSplitKeyKind(kind.ValueString()) {
		res.PlanValue = types.StringNull()
		return
	}
	if keep.IsUnknown() || (keep.ValueBool() && (key.IsUnknown() || key.IsNull())) {
		res.PlanValue = types.StringUnknown()
		return
	}
	res.PlanValue = types.StringNull()
}

type diskKeyPath struct{}

func (diskKeyPath) Description(context.Context) string {
	return "Names a Disk key's file after the key when path is omitted, and keeps the stored path otherwise."
}

func (diskKeyPath) MarkdownDescription(context.Context) string {
	return "Names a `Disk` key's file after the key (`<name>.ec` in Core's key directory) when `path` is omitted, and keeps the stored path otherwise."
}

func (diskKeyPath) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	if !req.ConfigValue.IsNull() {
		return
	}
	if !req.State.Raw.IsNull() {
		res.PlanValue = req.StateValue
		return
	}
	var kind types.String
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("kind"), &kind)...)
	if res.Diagnostics.HasError() || kind.IsUnknown() {
		return
	}
	if kind.ValueString() != "Disk" {
		res.PlanValue = types.StringNull()
	}
}

// keyPathProblem is why Cicada cannot apply the planned `path` of a key
// of kind (a summary and a detail), or "": only `Disk` (the key file)
// and `External` (the location on the provider's KMS) keys have one. A
// `Disk` key needs none (Core names the file after the key, see
// diskKeyPath). An unknown kind or path is checked once known.
func keyPathProblem(kind, keyPath types.String) (string, string) {
	if kind.IsUnknown() || keyPath.IsUnknown() {
		return "", ""
	}
	if k := kind.ValueString(); k != "Disk" && !isExternalKeyKind(k) && !keyPath.IsNull() {
		return "Path is only valid for Disk and External encryption keys",
			"Only `Disk` (key file) and `External` (location in the provider's KMS) keys use `path`."
	}
	return "", ""
}

// providerIdProblem is why Cicada cannot apply the planned
// `provider_id` / `key_id` of a key of kind (the attribute at fault, a
// summary and a detail), or "": an `External` key lives on a
// provider, and only `External` keys take a provider or a wrapping key
// id (whether an `External` key needs `key_id` depends on its
// provider's kind, which only the server knows). A key's kind is fixed,
// and Core never takes an `External` key off its provider (an update
// only sends `provider` for one), so on an existing key neither change
// could apply: the key would read back contradicting the plan
// ("Provider produced inconsistent result after apply"). An unknown
// kind or value is checked once known. With `kind` left out,
// inferKind refuses a provider on an existing key of another kind
// first.
func providerIdProblem(kind, providerId, keyId types.String) (string, string, string) {
	if kind.IsUnknown() {
		return "", "", ""
	}
	if isExternalKeyKind(kind.ValueString()) {
		if providerId.IsNull() {
			return "provider_id", "Provider is required for External encryption keys",
				"An `External` key lives in the KMS of a `cicada_provider`: it is created on one, and an existing " +
					"key can move to another provider of the same kind, never off its provider."
		}
		return "", "", ""
	}
	if !providerId.IsNull() && !providerId.IsUnknown() {
		return "provider_id", "Provider is only valid for External encryption keys",
			"Only `External` keys live on a provider, and a key's kind is fixed: set `kind = \"External\"` for a " +
				"key on this provider (which replaces an existing key of another kind)."
	}
	if !keyId.IsNull() && !keyId.IsUnknown() {
		return "key_id", "Key ID is only valid for External encryption keys",
			"`key_id` (the wrapping key) only applies to `External` keys on an `OvhKms` or `Cicada` provider."
	}
	return "", "", ""
}

// minSplitParts and maxSplitParts bound the parts of a `Split` key, as
// Core does (400 otherwise).
const (
	minSplitParts = 2
	maxSplitParts = 8
)

// splitPartsOnlySummary heads the refusal of `parts` on a key of
// another kind.
const splitPartsOnlySummary = "Parts are only valid for Split encryption keys"

// partsProblem is why Cicada cannot apply the planned `parts` of a key
// of kind (a summary and a detail), or "": a `Split` key is split
// across two to eight parts, and only a `Split` key takes parts. A
// key's kind is fixed, and Core never takes a `Split` key off its
// parts (an update only sends new ones), so on an existing key neither
// change could apply. An unknown kind or set is checked once known.
// With `kind` left out, inferKind refuses parts on an existing key of
// another kind first.
func partsProblem(kind types.String, parts types.Set) (string, string) {
	if kind.IsUnknown() || parts.IsUnknown() {
		return "", ""
	}
	if !isSplitKeyKind(kind.ValueString()) {
		if parts.IsNull() {
			return "", ""
		}
		return splitPartsOnlySummary,
			"Only a `Split` key is split across parts, and a key's kind is fixed: set `kind = \"Split\"` for a key " +
				"over these parts (which replaces an existing key of another kind)."
	}
	if n := len(parts.Elements()); n < minSplitParts || n > maxSplitParts {
		return fmt.Sprintf("Split encryption keys need %d to %d parts", minSplitParts, maxSplitParts),
			fmt.Sprintf("A `Split` key's master key is split into one share per part, each stored under its part: set "+
				"`parts` to %d to %d distinct encryption key ids (`enckey_...`). An existing key moves to new parts, "+
				"never off them.", minSplitParts, maxSplitParts)
	}
	return "", ""
}

// splitKeyMaterialSummary heads the refusal of `keep_generated_key` on
// a `Split` key, and splitKeyMaterial says why.
const (
	splitKeyMaterialSummary = "Keeping the generated key is not valid for Split encryption keys"
	splitKeyMaterial        = "Cicada Core hands no `Split` key's material out: the master key only exists as its " +
		"shares, each stored under its part, so there is no generated key to keep. Remove `keep_generated_key`, and " +
		"back up every part instead. A `key` you provide is accepted, but then you hold the whole key."
)

// splitKeyKeepsGeneratedKey reports a `Split` key planned with
// `keep_generated_key` set. An unknown kind or value is checked once
// known (by Create).
func splitKeyKeepsGeneratedKey(kind types.String, keep types.Bool) bool {
	return isSplitKeyKind(kind.ValueString()) && !keep.IsUnknown() && keep.ValueBool()
}

// diskKeyFileNameSummary heads the refusal of a `Disk` key created
// without `path` whose name cannot name its key file.
const diskKeyFileNameSummary = "Name cannot name the key file"

// diskKeyFileNameProblem is why Core cannot create a `Disk` key without
// `path` (withoutPath) under name, or "": Core names its key file after
// the key, `<name>.ec` in its key directory (disk_key_path_for), so the
// name must be a single path component, not `.` or `..`, without `/` or
// NUL characters (400 otherwise). An unknown kind or name is checked
// once known (by Create).
func diskKeyFileNameProblem(kind, name types.String, withoutPath bool) string {
	if !withoutPath || kind.IsUnknown() || name.IsUnknown() || name.IsNull() || kind.ValueString() != "Disk" {
		return ""
	}
	n := name.ValueString()
	if n != "." && n != ".." && !strings.ContainsAny(n, "/\x00") {
		return ""
	}
	return fmt.Sprintf("A `Disk` key without `path` names its key file after the key, `<name>.ec` in Cicada "+
		"Core's key directory, so the name must be a single path component: not `.` or `..`, and without `/` or "+
		"NUL characters. Set `path` for a key named %q (a relative path is a file in the key directory).", n)
}

// ModifyPlan refuses at plan time what Cicada cannot apply. A `path`
// the key's kind cannot take (keyPathProblem), a `provider_id` /
// `key_id` it cannot take or a dropped provider (providerIdProblem),
// `parts` it cannot take or a `Split` key without two to eight
// (partsProblem), and `keep_generated_key` on a `Split` key (see
// splitKeyMaterial) are refused for any key the plan creates or keeps.
// A `Memory` key without `key` or `keep_generated_key` (see
// memoryKeyMaterial) is refused only when the plan creates the key: a
// create, or the create half of a replacement, which Terraform plans
// with a null prior state. A key the plan keeps is left alone there,
// so an existing (eg. imported) `Memory` key without `key` keeps
// planning. So is a `Disk` key without `path` whose name cannot name
// its key file (diskKeyFileNameProblem): a rename keeps the stored
// file.
func (r *encryptionKeyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, res *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var kind, key, keyPath, providerId, keyId, name, configuredPath types.String
	var keep types.Bool
	var parts types.Set
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("name"), &name)...)
	// The planned path of a Disk key without one is unknown (Core names
	// the file), as is one configured from a value not known yet.
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("path"), &configuredPath)...)
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("kind"), &kind)...)
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("key"), &key)...)
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("keep_generated_key"), &keep)...)
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("path"), &keyPath)...)
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("provider_id"), &providerId)...)
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("key_id"), &keyId)...)
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("parts"), &parts)...)
	if res.Diagnostics.HasError() {
		return
	}
	if summary, detail := keyPathProblem(kind, keyPath); summary != "" {
		res.Diagnostics.AddAttributeError(path.Root("path"), summary, detail)
	}
	if attribute, summary, detail := providerIdProblem(kind, providerId, keyId); summary != "" {
		res.Diagnostics.AddAttributeError(path.Root(attribute), summary, detail)
	}
	if summary, detail := partsProblem(kind, parts); summary != "" {
		res.Diagnostics.AddAttributeError(path.Root("parts"), summary, detail)
	}
	if splitKeyKeepsGeneratedKey(kind, keep) {
		res.Diagnostics.AddAttributeError(path.Root("keep_generated_key"), splitKeyMaterialSummary, splitKeyMaterial)
	}
	if req.State.Raw.IsNull() && memoryKeyWithoutMaterial(kind, key, keep) {
		res.Diagnostics.AddAttributeError(path.Root("key"), memoryKeyMaterialSummary, memoryKeyMaterial)
	}
	if req.State.Raw.IsNull() {
		if detail := diskKeyFileNameProblem(kind, name, configuredPath.IsNull()); detail != "" {
			res.Diagnostics.AddAttributeError(path.Root("name"), diskKeyFileNameSummary, detail)
		}
	}
	planUnfinishedConversion(ctx, req, res)
}

// partialConversion is part of Cicada Core's error for a change of a
// key's cipher whose re-encryption failed part way (after the cipher
// was saved).
const partialConversion = "; the rest keep their previous cipher"

// conversionPending reports whether an update finishes an unfinished
// re-encryption: state counts items left on another cipher, and the
// planned cipher (what Core re-encrypts them with, sent then even
// unchanged) is known.
func conversionPending(unconverted types.Int64, plannedCipher types.String) bool {
	return !unconverted.IsNull() && !unconverted.IsUnknown() && unconverted.ValueInt64() > 0 &&
		!plannedCipher.IsNull() && !plannedCipher.IsUnknown()
}

// planUnfinishedConversion plans the update finishing the
// re-encryption the prior state left unfinished, with a warning saying
// why the key updates. The refresh reads the saved cipher back, so the
// configuration matches the state and no update would be planned
// otherwise; the update sends the key's cipher, which Cicada takes as
// the re-encryption to finish. It plans unknown what any update of the
// key does. A create has nothing to finish, a destroy nothing to plan.
func planUnfinishedConversion(ctx context.Context, req resource.ModifyPlanRequest, res *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return
	}
	var unconverted types.Int64
	var id, cipher types.String
	res.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("unconverted_items"), &unconverted)...)
	res.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("id"), &id)...)
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("cipher"), &cipher)...)
	if res.Diagnostics.HasError() || !conversionPending(unconverted, cipher) {
		return
	}
	for _, name := range []string{"unconverted_items", "unrotated_app_secrets"} {
		res.Diagnostics.Append(res.Plan.SetAttribute(ctx, path.Root(name), types.Int64Unknown())...)
	}
	// Sending the cipher loads the key, as any cipher change does.
	res.Diagnostics.Append(res.Plan.SetAttribute(ctx, path.Root("initialized"), types.BoolUnknown())...)
	res.Diagnostics.Append(res.Plan.SetAttribute(ctx, path.Root("updated_at"), types.StringUnknown())...)
	res.Diagnostics.AddAttributeWarning(path.Root("unconverted_items"), "Unfinished cipher change",
		fmt.Sprintf("%d item(s) under encryption key %s are still encrypted with another cipher: a re-encryption "+
			"with %s failed part way (eg. an item whose data no longer decrypts, or the key unloaded meanwhile). "+
			"This apply sends the key's cipher again, which re-encrypts the remainder; while the cause persists, "+
			"Cicada refuses it naming what failed.", unconverted.ValueInt64(), id.ValueString(), cipher.ValueString()))
}

// warnUnconverted warns when items under the key are still on
// another cipher after an update answered without an error: items
// moved onto the key while it re-encrypted.
func warnUnconverted(key *client.EncryptionKey, diags *diag.Diagnostics) {
	if key.UnconvertedItems > 0 {
		diags.AddWarning("Cipher change unfinished",
			fmt.Sprintf("%d item(s) under encryption key %s are still encrypted with another cipher (moved onto "+
				"the key during the re-encryption). The next plan sends the key's cipher again to re-encrypt them.",
				key.UnconvertedItems, key.Id))
	}
}

func (r *encryptionKeyResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan encryptionKeyModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	kind := plan.Kind.ValueString()
	// ModifyPlan's check, for a `kind` or `keep_generated_key` unknown
	// at plan time.
	if memoryKeyWithoutMaterial(plan.Kind, plan.Key, plan.KeepGeneratedKey) {
		res.Diagnostics.AddAttributeError(path.Root("key"), memoryKeyMaterialSummary, memoryKeyMaterial)
		return
	}
	// `path` is the key file of a `Disk` key or the remote location of
	// an `External` key, and `provider_id` / `key_id` only go with an
	// `External` key (ModifyPlan's checks, for a value unknown at plan
	// time). Whether an External key needs a path (Vault providers) or
	// refuses it (OvhKms / Barbican / Cicada) depends on the provider's
	// kind, which only the server knows; likewise `key_id` (required on
	// OvhKms / Cicada, refused elsewhere) and a pre-existing `key`
	// (refused on OvhKms).
	if summary, detail := keyPathProblem(plan.Kind, plan.Path); summary != "" {
		res.Diagnostics.AddAttributeError(path.Root("path"), summary, detail)
		return
	}
	if attribute, summary, detail := providerIdProblem(plan.Kind, plan.ProviderId, plan.KeyId); summary != "" {
		res.Diagnostics.AddAttributeError(path.Root(attribute), summary, detail)
		return
	}
	// `parts` only go with a `Split` key, which needs two to eight, and
	// a `Split` key has no generated material to keep (ModifyPlan's
	// checks, for a value unknown at plan time).
	if summary, detail := partsProblem(plan.Kind, plan.Parts); summary != "" {
		res.Diagnostics.AddAttributeError(path.Root("parts"), summary, detail)
		return
	}
	if splitKeyKeepsGeneratedKey(plan.Kind, plan.KeepGeneratedKey) {
		res.Diagnostics.AddAttributeError(path.Root("keep_generated_key"), splitKeyMaterialSummary, splitKeyMaterial)
		return
	}
	// ModifyPlan's check, for a name or kind unknown at plan time. The
	// planned path is unknown here only when none is configured: Core
	// names the file then, while a configured one is known by now.
	if detail := diskKeyFileNameProblem(plan.Kind, plan.Name, plan.Path.IsUnknown()); detail != "" {
		res.Diagnostics.AddAttributeError(path.Root("name"), diskKeyFileNameSummary, detail)
		return
	}
	body := map[string]any{
		"name":     plan.Name.ValueString(),
		"kind":     kind,
		"cipher":   optString(plan.Cipher),
		"key":      optString(plan.Key),
		"path":     optString(plan.Path),
		"provider": optString(plan.ProviderId),
		"key_id":   optString(plan.KeyId),
		"default":  plan.Default.ValueBool(),
		"app":      plan.App.ValueBool(),
		"kms":      plan.Kms.ValueBool(),
	}
	// Only a `Split` key sends `parts`: Core takes the field as a list,
	// left out for the other kinds (never null).
	if isSplitKeyKind(kind) {
		body["parts"] = stringSetToSlice(ctx, plan.Parts, &res.Diagnostics)
		if res.Diagnostics.HasError() {
			return
		}
	}
	// CreateEncryptionKey returns the full record, which includes the
	// key material of every kind but `Split` (the only copy of a
	// generated one, which is why a `Memory` key is created with its
	// `key` or keeps the generated one); only the entity fields are
	// kept. A key created as the app key moves every app secret onto
	// itself; a move failing part way does not fail the create: the
	// key holds the flag either way, and the entity read below counts
	// what is left.
	var key client.EncryptionKey
	if err := r.client.Write(ctx, "CreateEncryptionKey", body, &key); err != nil {
		res.Diagnostics.AddError("Failed to create encryption key", err.Error())
		return
	}
	// The record does not carry `initialized`; fetch the entity for
	// an accurate value. The read decodes into `key`, so keep the
	// created record apart: a failed read must not clobber it.
	created := key
	// The generated key is kept only when asked, and only when Core
	// generated one (a configured `key` is the configuration's own).
	plan.GeneratedKey = types.StringNull()
	if plan.KeepGeneratedKey.ValueBool() && plan.Key.IsNull() && created.Key != nil && *created.Key != "" {
		plan.GeneratedKey = types.StringValue(*created.Key)
	}
	if err := r.client.Read(ctx, "GetEncryptionKey", map[string]any{"id": created.Id}, &key); err != nil {
		res.Diagnostics.AddError("Failed to read created encryption key", err.Error())
		// The key exists: track it (tainted) rather than leave an
		// orphan the next apply collides with (names are unique).
		// `initialized` falls back to the kind's usual value until
		// the replacement.
		plan.fromApi(&created)
		res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
		return
	}
	if plan.App.ValueBool() {
		warnUnmovedAppSecrets(&key, &res.Diagnostics)
	}
	plan.fromApi(&key)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// partialAppMove is part of Cicada Core's error for a move of the app
// secrets that failed part way (the only update error which keeps the
// app flag set).
const partialAppMove = "app secrets; the rest keep"

// finishAppMove says how to move the app secrets a failed move onto
// the app key left behind. Terraform only sends `app` when it
// changes, and the refresh reads the kept flag back, so a re-apply
// does not.
const finishAppMove = "A re-apply does not move them (the flag is already set, so `app` is not sent again): " +
	"fix the cause (Cicada Core logs each secret it failed to move), then set the app key again with the button " +
	"on the key's page in the UI, or UpdateEncryptionKey with app: true, to move the remainder."

// warnUnmovedAppSecrets warns when app secrets still rest under
// another key after the app flag was set on key without an error: a
// create always succeeds, only logging a failed move.
func warnUnmovedAppSecrets(key *client.EncryptionKey, diags *diag.Diagnostics) {
	if key.App && key.UnrotatedAppSecrets > 0 {
		diags.AddWarning("App secrets partly moved onto the app key",
			fmt.Sprintf("%d app secret(s) still rest under a key other than the app key %s. %s",
				key.UnrotatedAppSecrets, key.Id, finishAppMove))
	}
}

func (r *encryptionKeyResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state encryptionKeyModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	key, ok := readEntity[client.EncryptionKey](ctx, r.client, "GetEncryptionKey", map[string]any{"id": state.Id.ValueString()}, "encryption key", res)
	if !ok {
		return
	}
	state.fromApi(key)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *encryptionKeyResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state encryptionKeyModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	// A field only goes out when it changes: a rename alone takes
	// `encryption_key:rename`, and an unchanged setting sent with it
	// would take `encryption_key:update` too. `cipher` also goes out
	// to finish an unfinished re-encryption (see
	// planUnfinishedConversion): Cicada only re-encrypts the key's data
	// when it changes the key's cipher, or to finish one, and takes the
	// key's own cipher as a no-op otherwise.
	body := map[string]any{"id": state.Id.ValueString()}
	if !plan.Name.Equal(state.Name) {
		body["name"] = plan.Name.ValueString()
	}
	if !plan.Default.IsUnknown() && !plan.Default.Equal(state.Default) {
		body["default"] = plan.Default.ValueBool()
	}
	if !plan.Cipher.Equal(state.Cipher) || conversionPending(state.UnconvertedItems, plan.Cipher) {
		body["cipher"] = optString(plan.Cipher)
	}
	// `app` only goes out when it changes: changing it needs an admin
	// (and setting it moves every app secret onto the key), which an
	// unrelated update should not.
	appChanged := !plan.App.Equal(state.App)
	if appChanged {
		body["app"] = plan.App.ValueBool()
	}
	// `kms` follows the same pattern: changing it needs custody of
	// the key (it opens the key to the users granted it through
	// WrapKey / UnwrapKey, or cuts wrapped Cores off).
	if !plan.Kms.Equal(state.Kms) {
		body["kms"] = plan.Kms.ValueBool()
	}
	kind := plan.Kind.ValueString()
	// `path` can only be sent for Disk kind keys, and only goes out
	// when it changes: setting or changing an absolute key file path
	// takes an admin (Core reads the file), which an unrelated
	// update should not, and Core verifies the file again whenever it
	// is sent. Absent (or null), Core keeps it, as the plan does
	// (diskKeyPath), so nothing is sent then either.
	if summary, detail := keyPathProblem(plan.Kind, plan.Path); summary != "" {
		res.Diagnostics.AddAttributeError(path.Root("path"), summary, detail)
		return
	}
	if kind == "Disk" && !plan.Path.IsNull() && !plan.Path.Equal(state.Path) {
		body["path"] = optString(plan.Path)
	}
	// `provider` can only be sent for External kind keys (and only
	// moves the key to a provider of the same kind: server enforced).
	// Dropping it from an External key, or setting it on another kind,
	// is no change the server can apply (providerIdProblem): ModifyPlan
	// refuses that plan, and this refuses it again before anything is
	// sent, once a value unknown at plan time is known.
	if attribute, summary, detail := providerIdProblem(plan.Kind, plan.ProviderId, plan.KeyId); summary != "" {
		res.Diagnostics.AddAttributeError(path.Root(attribute), summary, detail)
		return
	}
	// Only a new provider goes out: a move takes the key's custody.
	if isExternalKeyKind(kind) && !plan.ProviderId.Equal(state.ProviderId) {
		body["provider"] = optString(plan.ProviderId)
	}
	// `parts` can only be sent for Split kind keys, which never drop
	// them (partsProblem: ModifyPlan refuses that plan, and this
	// refuses it again once a value unknown at plan time is known).
	// They only go out when the set changes: Core splits the same
	// master key across the new parts, nothing under the key changing,
	// but a re-split takes the key's custody (the parts decide who can
	// load it), which an unrelated update should not. The same parts in
	// another order are the same set.
	if summary, detail := partsProblem(plan.Kind, plan.Parts); summary != "" {
		res.Diagnostics.AddAttributeError(path.Root("parts"), summary, detail)
		return
	}
	if isSplitKeyKind(kind) && !plan.Parts.Equal(state.Parts) {
		body["parts"] = stringSetToSlice(ctx, plan.Parts, &res.Diagnostics)
		if res.Diagnostics.HasError() {
			return
		}
	}
	setsApp := appChanged && plan.App.ValueBool()
	var key client.EncryptionKey
	if err := r.client.Write(ctx, "UpdateEncryptionKey", body, &key); err != nil {
		detail := err.Error()
		// Only a move failing part way keeps the flag set; every other
		// error (403, 409 awaiting initialization, 400) leaves it unset,
		// and a re-apply retries the whole change.
		if setsApp && strings.Contains(detail, partialAppMove) {
			detail += "\n\nA move of the app secrets failing part way keeps the app flag on the key. " + finishAppMove
		}
		if strings.Contains(detail, partialConversion) {
			detail += "\n\nThe key's new cipher is saved, and the refresh counts what kept another cipher in " +
				"`unconverted_items`: once the cause is fixed, the next apply sends the cipher again (its plan " +
				"shows the update), re-encrypting the remainder."
		}
		res.Diagnostics.AddError("Failed to update encryption key", detail)
		return
	}
	if err := r.client.Read(ctx, "GetEncryptionKey", map[string]any{"id": key.Id}, &key); err != nil {
		res.Diagnostics.AddError("Failed to read updated encryption key", err.Error())
		return
	}
	if setsApp {
		warnUnmovedAppSecrets(&key, &res.Diagnostics)
	}
	warnUnconverted(&key, &res.Diagnostics)
	// The kept copy is the state's: Core never returns it again
	// (generatedKey plans it so; this covers a plan from before it).
	if plan.GeneratedKey.IsUnknown() {
		plan.GeneratedKey = state.GeneratedKey
	}
	plan.fromApi(&key)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *encryptionKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	r.deleteByID(ctx, req, "DeleteEncryptionKey", "encryption key", &res.Diagnostics)
}
