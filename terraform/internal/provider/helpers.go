package provider

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// configureResource extracts the client from ConfigureRequest.ProviderData.
func configureResource(req resource.ConfigureRequest, diags *diag.Diagnostics) *client.Client {
	if req.ProviderData == nil {
		return nil
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		diags.AddError("Unexpected resource configure type",
			fmt.Sprintf("Expected *client.Client, got %T. This is a bug in the provider.", req.ProviderData))
		return nil
	}
	return c
}

// configureDataSource extracts the client from ConfigureRequest.ProviderData.
func configureDataSource(req datasource.ConfigureRequest, diags *diag.Diagnostics) *client.Client {
	if req.ProviderData == nil {
		return nil
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		diags.AddError("Unexpected data source configure type",
			fmt.Sprintf("Expected *client.Client, got %T. This is a bug in the provider.", req.ProviderData))
		return nil
	}
	return c
}

// baseResource holds the client for every resource, with the shared
// Configure, ImportState (id passthrough) and delete-by-id plumbing.
// A resource importing by another attribute overrides ImportState.
type baseResource struct {
	client *client.Client
}

func (r *baseResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
}

func (r *baseResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}

// deleteByID sends the `{"id": <state id>}` delete write for Delete
// (see deleteEntity).
func (r *baseResource) deleteByID(ctx context.Context, req resource.DeleteRequest, reqType, label string, diags *diag.Diagnostics) {
	var id types.String
	diags.Append(req.State.GetAttribute(ctx, path.Root("id"), &id)...)
	if diags.HasError() {
		return
	}
	deleteEntity(ctx, r.client, reqType, id.ValueString(), label, diags)
}

// createdAtAttr is the `created_at` schema attribute shared by every
// resource: fixed once created, so the state value is planned.
func createdAtAttr() schema.StringAttribute {
	return schema.StringAttribute{
		MarkdownDescription: "Creation time (ISO 8601).",
		Computed:            true,
		PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
	}
}

// updatedAtAttr is the `updated_at` schema attribute shared by every
// resource: any update bumps it, so it plans as unknown.
func updatedAtAttr() schema.StringAttribute {
	return schema.StringAttribute{
		MarkdownDescription: "Last update time (ISO 8601).",
		Computed:            true,
	}
}

// useStateUnlessChanged plans a computed attribute from state (like
// UseStateForUnknown) unless one of the named string attributes it
// derives from is changing, in which case the server recomputes it and
// it stays unknown. A null state value is not planned either: the
// server may fill it in on the next write. Only for attributes the
// resource's own attributes decide: one derived from another
// resource's record (an environment's path, a secret's key) has no
// plan modifier, so it is unknown in the plan of every update.
//
// The deps are Optional + Computed attributes planned from state when
// the configuration leaves them out (UseStateForUnknown). This modifier
// cannot see that plan: like every attribute plan modifier, it is
// handed the plan from before any of them ran, where the framework
// holds an omitted computed attribute as unknown on any update. So a
// dependency left out of the configuration counts as unchanged while
// state holds a value for it to keep.
type useStateUnlessChanged struct{ deps []string }

func (m useStateUnlessChanged) Description(context.Context) string {
	return "Keeps the state value unless " + strings.Join(m.deps, " / ") + " changes."
}

func (m useStateUnlessChanged) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

// keepState reports whether the state value should be planned.
func (m useStateUnlessChanged) keepState(ctx context.Context, config tfsdk.Config, plan tfsdk.Plan, state tfsdk.State, planValue, stateValue, configValue attr.Value, diags *diag.Diagnostics) bool {
	if state.Raw.IsNull() || stateValue.IsNull() || !planValue.IsUnknown() || configValue.IsUnknown() {
		return false
	}
	for _, dep := range m.deps {
		var configured, planned, prior types.String
		diags.Append(config.GetAttribute(ctx, path.Root(dep), &configured)...)
		diags.Append(plan.GetAttribute(ctx, path.Root(dep), &planned)...)
		diags.Append(state.GetAttribute(ctx, path.Root(dep), &prior)...)
		if diags.HasError() {
			return false
		}
		if configured.IsNull() && !prior.IsNull() {
			// Planned from state (see the type's comment).
			continue
		}
		if !planned.Equal(prior) {
			return false
		}
	}
	return true
}

func (m useStateUnlessChanged) PlanModifyInt64(ctx context.Context, req planmodifier.Int64Request, res *planmodifier.Int64Response) {
	if m.keepState(ctx, req.Config, req.Plan, req.State, req.PlanValue, req.StateValue, req.ConfigValue, &res.Diagnostics) {
		res.PlanValue = req.StateValue
	}
}

// keyRotation is how a resource holding a container-wide encryption
// key (an environment's secrets, a filesystem's nodes) finishes a key
// rotation which failed part way. Setting the container's key, even to
// its current value, makes Core rotate every row still under another
// key. A rotation failing on a row (eg. its previous key awaiting
// initialization, or that key's KMS unreachable) has moved the key
// column already, answers an error, and the record counts the rows it
// left behind (`count`). The refresh then reads the new key, which
// matches the configuration: without this, every later plan would be
// "No changes" and the key would never be sent again.
//
// So a nonzero count in state plans an update (planUnfinished), whose
// apply sends the key again (pending). The count is planned unknown,
// and so are the `derived` attributes: the framework only plans those
// unknown when it sees a change itself (it marks an omitted computed
// attribute unknown before the plan modifiers run), so the update's
// answer must not contradict their prior values.
type keyRotation struct {
	// count is the attribute counting the rows left under another key,
	// rows names them in diagnostics ("secret(s) in environment"), and
	// container the resource ("environment").
	count, rows, container string
	// derived are the other computed string attributes an update
	// answers anew (`updated_at`, ...), which TestUnfinishedRotationPlansAnUpdate
	// keeps in step with what an ordinary update plans unknown.
	derived []string
}

// pending reports whether an update sends the planned key again to
// finish an unfinished rotation: state counts rows left behind, and
// the planned key (what Core rotates them onto) is known and set.
func (k keyRotation) pending(unrotated types.Int64, plannedKey types.String) bool {
	return !unrotated.IsNull() && !unrotated.IsUnknown() && unrotated.ValueInt64() > 0 &&
		!plannedKey.IsNull() && !plannedKey.IsUnknown()
}

// planUnfinished plans the update finishing the rotation the prior
// state left unfinished, with a warning saying why the resource
// updates. A create has nothing to finish, a destroy nothing to plan.
func (k keyRotation) planUnfinished(ctx context.Context, req resource.ModifyPlanRequest, res *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return
	}
	var unrotated types.Int64
	var id, key types.String
	res.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root(k.count), &unrotated)...)
	res.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("id"), &id)...)
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("encryption_key"), &key)...)
	if res.Diagnostics.HasError() || !k.pending(unrotated, key) {
		return
	}
	res.Diagnostics.Append(res.Plan.SetAttribute(ctx, path.Root(k.count), types.Int64Unknown())...)
	for _, name := range k.derived {
		res.Diagnostics.Append(res.Plan.SetAttribute(ctx, path.Root(name), types.StringUnknown())...)
	}
	res.Diagnostics.AddAttributeWarning(path.Root(k.count), "Unfinished encryption key rotation",
		fmt.Sprintf("%d %s %s are still encrypted under a previous key: a rotation onto %s failed part way "+
			"(eg. a previous key awaiting initialization, or its KMS unreachable). This apply saves the %s's "+
			"encryption key again, which rotates the remainder; while the cause persists, Cicada refuses it "+
			"naming what failed.", unrotated.ValueInt64(), k.rows, id.ValueString(), key.ValueString(), k.container))
}

// partialRotation is part of Cicada Core's error for a container key
// rotation failing part way (after the key column moved).
const partialRotation = "; the rest keep their previous key"

// updateError is the detail of a failed update: Core's error, and when
// the update sent the key (`rotate`) and the rotation failed part way,
// how the next apply finishes it.
func (k keyRotation) updateError(err error, rotate bool) string {
	detail := err.Error()
	if rotate && strings.Contains(detail, partialRotation) {
		detail += "\n\nThe " + k.container + "'s new encryption key is saved, and the refresh counts what kept a " +
			"previous key in `" + k.count + "`: once the cause is fixed, the next apply saves it again (its plan " +
			"shows the update), rotating the remainder."
	}
	return detail
}

// warnLeftBehind warns when an update which sent the key answered
// without an error, yet rows remain under a previous key (written
// during the rotation, under the key their writer read).
func (k keyRotation) warnLeftBehind(unrotated int64, id string, diags *diag.Diagnostics) {
	if unrotated > 0 {
		diags.AddWarning("Partial encryption key rotation",
			fmt.Sprintf("%d %s %s are still encrypted under a previous key. The next plan saves the %s's "+
				"encryption key again to rotate the remainder.", unrotated, k.rows, id, k.container))
	}
}

// secretInput is a value Core never returns (a provider credential or
// one of its parts, a login provider's client secret, a user's
// password) as the provider compares and sends it. It is configured
// one of two ways. The plain attribute (`name`) is what a Terraform /
// OpenTofu without write-only attributes can use: state keeps the value
// last sent (Sensitive only redacts output: it sits in plain text in
// every state file), and that copy is the change detector. Its
// write-only twin (`<name>_wo`, Terraform 1.11+) reaches the provider
// in the configuration only, never in a plan or a state, so the
// twin's version (`<name>_wo_version`, kept in state) is the change
// detector in its place: a new value goes out when the version
// changes, and only then.
type secretInput struct {
	// name is the plain attribute's name.
	name string
	// value is the plain attribute's value.
	value types.String
	// writeOnly is the twin's value: the configuration's, null in a
	// plan or a state.
	writeOnly types.String
	// version is the twin's version.
	version types.Int64
}

// set reports whether either form is configured (in a state: was).
// The version goes with the twin (both or neither), so it tells the
// twin in a plan or a state, which never hold the twin itself.
func (s secretInput) set() bool {
	return !s.value.IsNull() || !s.writeOnly.IsNull() || !s.version.IsNull()
}

// equal reports whether two inputs denote the same value, as far as
// the provider can tell: the same plain value, or the same twin
// version. A switch between the forms is a change.
func (s secretInput) equal(o secretInput) bool {
	return s.value.Equal(o.value) && s.version.Equal(o.version)
}

// configured is the configured value and the attribute holding it: the
// plain one when it is set, else the twin (null when neither is).
func (s secretInput) configured() (types.String, string) {
	if !s.value.IsNull() {
		return s.value, s.name
	}
	return s.writeOnly, s.name + "_wo"
}

// configuredString is the configured value, "" when neither form is
// set: for a body which carries the input only when it is set.
func (s secretInput) configuredString() string {
	value, _ := s.configured()
	return value.ValueString()
}

// send is the configured value for a request body, nil when neither
// form is set.
func (s secretInput) send() *string {
	value, _ := s.configured()
	return optString(value)
}

// sendOrClear is send for a body field Core clears on "": "" when
// neither form is set.
func (s secretInput) sendOrClear() *string {
	if !s.set() {
		empty := ""
		return &empty
	}
	return s.send()
}

// attributeGetter is what tfsdk.Config, tfsdk.Plan and tfsdk.State
// share.
type attributeGetter interface {
	GetAttribute(ctx context.Context, p path.Path, target interface{}) diag.Diagnostics
}

// secretInputOf reads the secret input `name` (with its twin and the
// twin's version) from a configuration, a plan or a state; the latter
// two never hold the twin's value, the version stands in for it.
func secretInputOf(ctx context.Context, data attributeGetter, name string, diags *diag.Diagnostics) secretInput {
	s := secretInput{name: name}
	diags.Append(data.GetAttribute(ctx, path.Root(name), &s.value)...)
	diags.Append(data.GetAttribute(ctx, path.Root(name+"_wo"), &s.writeOnly)...)
	diags.Append(data.GetAttribute(ctx, path.Root(name+"_wo_version"), &s.version)...)
	return s
}

// writeOnlyTwin is the schema of the write-only twin of the attribute
// `name` (see secretInput) and of its version. `sends` says when the
// value goes out; the validators are the twin's share of the plain
// attribute's rules (a credential file it conflicts with, ...), while
// the plain attribute names the twin in its own conflict rule.
func writeOnlyTwin(name, sends string, validators ...validator.String) (schema.StringAttribute, schema.Int64Attribute) {
	wo, version := name+"_wo", name+"_wo_version"
	return schema.StringAttribute{
		MarkdownDescription: "`" + name + "` as a write-only attribute, for Terraform 1.11 or later: the same value, " +
			"which Terraform hands to the provider without keeping it in the plan or the state (where `" + name +
			"` sits in plain text, sensitive or not). Set `" + version + "` with it: " + sends + ". " +
			"At most one of `" + name + "` / `" + wo + "`.",
		Optional:   true,
		Sensitive:  true,
		WriteOnly:  true,
		Validators: append([]validator.String{stringvalidator.AlsoRequires(path.MatchRoot(version))}, validators...),
	}, schema.Int64Attribute{
		MarkdownDescription: "The version of `" + wo + "`, set with it and kept in the state in its place: the " +
			"value itself is never compared, so change the version (eg. increment it) to have a new value " +
			"applied; a new value under the same version is not.",
		Optional:   true,
		Validators: []validator.Int64{int64validator.AlsoRequires(path.MatchRoot(wo))},
	}
}

// configuredWriteOnly reads the write-only attributes named in fields
// from the configuration into the model fields they point to: a plan
// always holds them null, so Create / Update (and a ModifyPlan checking
// one) take them from the configuration. A null configuration holds
// none.
func configuredWriteOnly(ctx context.Context, config tfsdk.Config, fields map[string]*types.String, diags *diag.Diagnostics) {
	if config.Raw.IsNull() {
		return
	}
	for name, field := range fields {
		diags.Append(config.GetAttribute(ctx, path.Root(name), field)...)
	}
}

// forgetWriteOnly nulls the write-only values a model was given by
// configuredWriteOnly once they are sent: no state the provider sets
// holds one (the framework would null them as well).
func forgetWriteOnly(fields map[string]*types.String) {
	for _, field := range fields {
		*field = types.StringNull()
	}
}

// requiresOneOf refuses a configured value unless one of the named
// root string attributes is configured too (an unknown one counts):
// eg. a credential's `encryption_key`, which goes with `credential`
// or with its write-only twin. AlsoRequires would want all of them.
type requiresOneOf []string

func (v requiresOneOf) Description(context.Context) string {
	return "requires one of `" + strings.Join(v, "` / `") + "` to be set"
}

func (v requiresOneOf) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v requiresOneOf) ValidateString(ctx context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() {
		return
	}
	for _, name := range v {
		var other types.String
		res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(name), &other)...)
		if res.Diagnostics.HasError() || !other.IsNull() {
			return
		}
	}
	res.Diagnostics.AddAttributeError(req.Path, "Invalid Attribute Combination",
		"`"+req.Path.String()+"` "+v.Description(ctx)+".")
}

// The API trims these; a value it would normalize must be rejected up
// front, or the applied state would differ from the plan
// ("inconsistent result after apply").
var (
	noSurroundingSpace = stringvalidator.RegexMatches(
		regexp.MustCompile(`^\S(.*\S)?$`),
		"must not be empty or have leading / trailing whitespace",
	)
	noSurroundingSlashOrSpace = stringvalidator.RegexMatches(
		regexp.MustCompile(`^$|^[^/\s]$|^[^/\s].*[^/\s]$`),
		"must not have leading / trailing slashes or whitespace",
	)
	// noSurroundingSpace for an attribute whose empty default is
	// legitimate (the API stores "" as is).
	emptyOrNoSurroundingSpace = stringvalidator.RegexMatches(
		regexp.MustCompile(`^$|^\S(.*\S)?$`),
		"must not have leading / trailing whitespace",
	)
	// A provider endpoint: the API also strips trailing slashes, so
	// `https://github.com/` would read back as `https://github.com`.
	noSurroundingSpaceOrTrailingSlash = stringvalidator.RegexMatches(
		regexp.MustCompile(`^[^/\s]$|^\S.*[^/\s]$`),
		"must not be empty, have leading / trailing whitespace, or end with `/`",
	)
)

// environmentId checks an attribute taking an environment id. The
// API resolves a path (`app/prod`) there too, but reports the id
// back, so a path would never match the applied state ("inconsistent
// result after apply", then a replacement on every apply). An id is
// its prefix and lowercase letters and digits (idSuffix), so no path
// passes, nor a policy's subtree entry (`"<id>/*"`), which only
// `cicada_policy.environments` takes (scopeEntry).
var environmentId = typedId{prefix: "env", what: "an environment id", not: "a path", resource: "cicada_environment"}

// The enum values the API accepts, spelled once for the validators.
// Each copies a Rust enum (named in its comment), and
// TestEnumsMatchTheApiTypes checks it against that enum's typeshare
// export in client/ts/src/types.ts.
var (
	providerKinds        = []string{"OvhKms", "Barbican", "Vault", "Cicada", "Git"}    // ProviderKind
	encryptionKeyKinds   = []string{"Memory", "Disk", "Database", "External", "Split"} // EncryptionKeyKind
	encryptionKeyCiphers = []string{"XChaCha20Poly1305", "Aes256Gcm"}                  // EncryptionKeyCipher
	nodeKinds            = []string{"File", "Folder"}                                  // NodeKind
	secretMappingModes   = []string{"Map", "Path"}                                     // SecretMappingMode

	// CheckpointingMode and InterpolationMode.
	checkpointingModes = []string{"Inherit", "Enabled", "Disabled"}
	interpolationModes = []string{"Inherit", "Brackets", "CurlyBrackets", "EnvVar", "Disabled"}
	// Every mode but `Inherit`: a filesystem's own modes have nothing to
	// inherit from, and a folder's per-file entries leave it out (it is
	// the reset-to default, which the server can't tell from none).
	explicitCheckpointingModes = []string{"Enabled", "Disabled"}
	explicitInterpolationModes = []string{"Brackets", "CurlyBrackets", "EnvVar", "Disabled"}
)

// A remote Cicada api key (`K_..._K`) and its secret (`S_..._S`), as Core
// checks them on a `Cicada` provider: underscore and alphanumerics
// between the markers, at most 256 characters.
var (
	cicadaApiKeyIdPattern  = regexp.MustCompile(`^K_[A-Za-z0-9_]{1,252}_K$`)
	cicadaApiSecretPattern = regexp.MustCompile(`^S_[A-Za-z0-9_]{1,252}_S$`)
)

// These start the base64 SPKI der of a public key: an Ed25519 one,
// what the public half of a signing key or a device key looks like,
// and an X25519 one, as `openssl genpkey -algorithm X25519` gives it.
const (
	ed25519SpkiPrefix = "MCowBQYDK2VwAyEA"
	x25519SpkiPrefix  = "MCowBQYDK2VuAyEA"
)

// validateCicadaAuth checks a `Cicada` provider's credential pair
// against the auth mode `credential_id` selects, as Core does before
// anything reaches the remote: set, the remote api key (`K_..._K`) with
// its secret (`S_..._S`) as the credential; null, the private key of a
// signing key of the remote user, which is what the provider's own
// `signing_key` takes (an Ed25519 key, base64 PKCS#8 or PEM), or PEM
// whose line breaks were lost. The credential is checked in the form it
// is configured in (`credential` or `credential_wo`, whose value the
// configuration holds), and is sensitive, so no error repeats any of
// it; an unknown value (the mode included) is checked once known, and
// a `token_path` file only by Core. A provider on a workload identity
// (`jwtPath` set) is in neither mode: the token file is exchanged at
// the remote, so no credential is required, and the schema refuses
// `credential_id` and the credential alongside it (a null
// `credential_id` must not read as signing key auth then).
func validateCicadaAuth(credentialId, jwtPath types.String, input secretInput, diags *diag.Diagnostics) {
	if credentialId.IsUnknown() || !jwtPath.IsNull() {
		return
	}
	apiKey := !credentialId.IsNull()
	if apiKey && !cicadaApiKeyIdPattern.MatchString(credentialId.ValueString()) {
		diags.AddAttributeError(path.Root("credential_id"), "Invalid Cicada api key",
			"`credential_id` must be the remote api key (`K_..._K`), or null to authenticate with a signing key.")
	}
	credential, attribute := input.configured()
	if credential.IsNull() || credential.IsUnknown() {
		return
	}
	// Core trims the credential before parsing it.
	value := strings.TrimSpace(credential.ValueString())
	refuse := func(detail string) {
		diags.AddAttributeError(path.Root(attribute), "Invalid Cicada credential", detail)
	}
	if apiKey {
		switch {
		case strings.Contains(value, ":") || strings.Contains(value, "_KS_") || strings.HasPrefix(value, "K_"):
			refuse("`credential` holds only the api secret (`S_..._S`): the api key (`K_..._K`) goes in `credential_id`.")
		case !cicadaApiSecretPattern.MatchString(value):
			refuse("With `credential_id` set, `credential` is the remote api key's secret (`S_..._S`).")
		}
		return
	}
	const format = "Without `credential_id`, `credential` is the private key of a signing key of the remote " +
		"user (base64 PKCS#8 der as the remote's Create Signing Key returns it, or PEM)."
	if strings.HasPrefix(value, "K_") || strings.HasPrefix(value, "S_") || strings.Contains(value, ":S_") {
		refuse("`credential` looks like an api key: set `credential_id` to the key (`K_..._K`) and " +
			"`credential` to its secret (`S_..._S`).")
		return
	}
	body := value
	if rest, ok := strings.CutPrefix(value, "-----BEGIN "); ok {
		label, rest, ok := strings.Cut(rest, "-----")
		switch {
		case !ok:
			refuse(format)
			return
		case strings.TrimSpace(label) == "PUBLIC KEY":
			refuse("`credential` is a public key: set the signing key's private key.")
			return
		case strings.TrimSpace(label) != "PRIVATE KEY":
			refuse("`credential` is not a PKCS#8 Ed25519 private key. " + format)
			return
		}
		body, _, _ = strings.Cut(rest, "-----END")
	}
	// As Core reads it: without ASCII whitespace. Any other space
	// (a no-break space pasted along) is part of what Core refuses.
	body = strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\f', '\r':
			return -1
		}
		return r
	}, body)
	// The client's errors are fixed texts about the kind of key: none
	// repeats the value, nor what a parser makes of its bytes.
	switch err := client.CheckSigningKey(body); {
	case len(body) <= 32:
		refuse("A raw key is not accepted. " + format)
	case strings.HasPrefix(body, ed25519SpkiPrefix) || strings.HasPrefix(body, x25519SpkiPrefix) ||
		errors.Is(err, client.ErrPublicKey):
		refuse("`credential` is a public key: set the signing key's private key.")
	case errors.Is(err, client.ErrX25519Key):
		refuse("`credential` is an X25519 key: a signing key is an Ed25519 key. Set the private key of a " +
			"signing key of the remote user.")
	case err != nil:
		refuse("`credential` is not a PKCS#8 Ed25519 private key (" + err.Error() + "). " + format)
	}
}

// devicePublicKey checks an element of a device's `public_keys`: an
// Ed25519 public key in the form Core stores it in and reports it
// back, the base64 of its SPKI der (60 characters starting
// `MCowBQYDK2VwAyEA`), optionally followed by the fingerprint of its
// ML-DSA-65 key (`<public key>.<fingerprint>`, the fingerprint the
// strict base64 of 32 bytes: 44 characters). Core takes PEM as well,
// trims the key and stores this form, which would leave the applied
// set out of step with the planned one, and answers anything else with
// 400. An element gets one refusal, which never repeats the value: it
// may be a private key, given by mistake.
type devicePublicKey struct{}

// devicePublicKeyForm is the form a device public key is given in.
const devicePublicKeyForm = "must be an Ed25519 public key as the base64 of its SPKI der (60 characters " +
	"starting `" + ed25519SpkiPrefix + "`), optionally followed by the fingerprint of its post-quantum key " +
	"(`<public key>.<fingerprint>`, 105 characters)"

func (devicePublicKey) Description(context.Context) string {
	return devicePublicKeyForm + ". Whether its bytes are a key (a point of the curve) is checked by Core, " +
		"at apply"
}

func (v devicePublicKey) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v devicePublicKey) ValidateString(ctx context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	key := req.ConfigValue.ValueString()
	// What it is goes before how it is spaced: a file read with
	// `file()` ends in a line break.
	trimmed := strings.TrimSpace(key)
	refuse := func(detail string) {
		res.Diagnostics.AddAttributeError(req.Path, "Invalid device public key", detail)
	}
	publicKey, fingerprint := splitDeviceKey(key)
	hybrid := publicKey != key
	fingerprintErr := client.CheckFingerprint(fingerprint)
	der, err := base64.StdEncoding.Strict().DecodeString(publicKey)
	private := func(key string) bool {
		err := client.CheckSigningKey(strings.TrimSpace(key))
		return err == nil || errors.Is(err, client.ErrX25519Key)
	}
	switch {
	case private(trimmed) || (hybrid && private(publicKey)):
		refuse("It is a private key: `public_keys` takes the public key, as `openssl pkey -in device.key " +
			"-pubout` prints it, or its registration string `<public key>.<fingerprint>`.")
	case strings.HasPrefix(trimmed, "-----BEGIN"):
		refuse("The key is given as PEM: set the base64 line between its BEGIN and END lines alone. Core " +
			"stores the key in that form, so the PEM would read as changed after the apply.")
	case strings.HasPrefix(trimmed, x25519SpkiPrefix):
		refuse("It is an X25519 key: a device key is an Ed25519 key (`openssl genpkey -algorithm ed25519`).")
	case key != trimmed:
		refuse("The key has leading or trailing whitespace (a line break, when it is read with `file()`), " +
			"which Core trims: the stored key would read as changed after the apply. Wrap it in `trimspace()`.")
	case hybrid && fingerprintErr != nil:
		refuse("The part after the last `.` is not the fingerprint of a post-quantum key: " +
			fingerprintErr.Error() + ". Give the registration string `<public key>.<fingerprint>`, or the " +
			"public key alone.")
	case err != nil || len(publicKey) != 60 || len(der) != 44 || !strings.HasPrefix(publicKey, ed25519SpkiPrefix):
		refuse("A device public key " + devicePublicKeyForm + ", eg. the line `openssl pkey -in device.key " +
			"-pubout` prints between BEGIN and END.")
	}
}

// distinctDeviceKeys refuses a device's `public_keys` naming the same
// Ed25519 key twice: with and without the fingerprint of its
// post-quantum key, or with two. Core stores the key once (refusing
// two fingerprints with 400), which a set naming it twice would read
// as changed after every apply.
type distinctDeviceKeys struct{}

func (distinctDeviceKeys) Description(context.Context) string {
	return "each public key given once, with or without its fingerprint"
}

func (v distinctDeviceKeys) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (distinctDeviceKeys) ValidateSet(_ context.Context, req validator.SetRequest, res *validator.SetResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	seen := map[string]bool{}
	for _, element := range req.ConfigValue.Elements() {
		s, ok := element.(types.String)
		if !ok || s.IsNull() || s.IsUnknown() {
			continue
		}
		publicKey, _ := splitDeviceKey(s.ValueString())
		if seen[publicKey] {
			res.Diagnostics.AddAttributeError(req.Path, "Device public key given twice",
				"Two of the configured keys are the same public key, with and without the fingerprint of its "+
					"post-quantum key or with two: give each key once, as `<public key>.<fingerprint>` or "+
					"`<public key>`.")
			return
		}
		seen[publicKey] = true
	}
}

// validateCicadaEndpoint checks a known `Cicada` provider endpoint (a
// provider of the `Cicada` kind) the way Core does: an absolute
// `https://` or `http://` url naming a host, without userinfo, a query
// or a fragment, and never a local path. Plain http is only warned
// about, by each resource's ValidateConfig (cicadaHttpWarning).
func validateCicadaEndpoint(endpoint types.String, diags *diag.Diagnostics) {
	if endpoint.IsNull() || endpoint.IsUnknown() {
		return
	}
	refuse := func(detail string) {
		diags.AddAttributeError(path.Root("endpoint"), "Invalid Cicada endpoint", detail)
	}
	raw := strings.TrimSpace(endpoint.ValueString())
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Scheme == "":
		refuse("A Cicada provider endpoint must be the remote Core's address, eg. `https://cicada.example.com`.")
	case u.Scheme != "https" && u.Scheme != "http":
		refuse("A Cicada provider endpoint must be an `https://` (or `http://`) url, never a local path.")
	case u.User != nil:
		refuse("The endpoint must not carry userinfo (`user:password@`): set the credential in " +
			"`credential` / `token_path`.")
	case u.Hostname() == "":
		refuse("A Cicada provider endpoint must name a host.")
	case strings.ContainsAny(raw, "?#"):
		refuse("A Cicada provider endpoint must not carry a query or a fragment.")
	}
}

// cicadaHttpWarning warns at plan time about a known `Cicada` provider
// endpoint over plain http, which validateCicadaEndpoint accepts:
// `what` names the provider kind in the summary, `carries` what the
// remote answers with, which then travels unencrypted.
func cicadaHttpWarning(endpoint types.String, what, carries string, diags *diag.Diagnostics) {
	if endpoint.IsNull() || endpoint.IsUnknown() ||
		!strings.HasPrefix(strings.ToLower(strings.TrimSpace(endpoint.ValueString())), "http://") {
		return
	}
	diags.AddAttributeWarning(path.Root("endpoint"), "Cicada "+what+" over plain http",
		carries+" travel unencrypted and responses can be forged on the way (and with "+
			"`credential_id`, the api secret and tokens travel in the clear too). Use https.")
}

// The Vault settings of a `Vault` kind provider: a namespace for
// Vault Enterprise / HCP Vault, and the paths
// the KV v2 secrets engine and the auth method (the AppRole login with
// `credential_id`, or the JWT login with `jwt_path`) are mounted at,
// for a Vault laid out otherwise than the defaults.
const (
	vaultNamespaceAttr = "namespace"
	vaultKvMountAttr   = "kv_mount"
	vaultAuthMountAttr = "auth_mount"
)

// vaultSettingRule checks a Vault setting (`attr`: the namespace or a
// mount path) as Core's validate_vault_setting (provider_rules.rs)
// does, rule by rule in its order, so a value Core refuses (400) fails
// the plan instead of the apply:
//
//   - written without surrounding slashes or whitespace (`admin/team-a`,
//     `teams/a`, `auth/approle`): Core refuses rather than trims them,
//     so a value reads back as configured;
//   - every `/`-separated segment plain (plainVaultPath): the mounts are
//     Vault urls (`/v1/{kv_mount}/data/...`, `/v1/{auth_mount}/login`),
//     where a dot segment or a `?` would aim the provider's token, its
//     AppRole secret id or its workload identity token at another Vault
//     api path, and a namespace is a path of namespaces;
//   - the namespace in ASCII (printable, with control characters
//     refused before): it is sent as a header;
//   - the auth mount under `auth/`, where Vault mounts auth methods
//     (a bare `approle` or `kubernetes` is refused).
//
// The empty string is the provider's own rule, checked first: Core
// reads it as no value (unset on a create, a clear on an update, which
// the provider sends for an attribute removed from the configuration),
// so a configured "" would plan a value no apply stores. Leaving the
// attribute out has the default.
type vaultSettingRule struct {
	// attr is the attribute, example a value it takes (for the
	// messages).
	attr, example string
}

// vaultSettingRules are the Vault settings' validators, by attribute.
var vaultSettingRules = map[string]vaultSettingRule{
	vaultNamespaceAttr: {vaultNamespaceAttr, "admin/team-a"},
	vaultKvMountAttr:   {vaultKvMountAttr, "teams/a"},
	vaultAuthMountAttr: {vaultAuthMountAttr, "auth/team-approle"},
}

// vaultPathRule is what a Vault setting must not contain
// (plainVaultPath), as Core's PATH_RULE (clients/vault.rs) words it.
const vaultPathRule = "empty, `.` or `..` path components, `%`, `?`, `#`, `\\` or control characters"

func (r vaultSettingRule) Description(context.Context) string {
	description := "must be written without surrounding slashes or whitespace, eg. `" + r.example + "`, and must " +
		"not be empty or contain " + vaultPathRule
	switch r.attr {
	case vaultNamespaceAttr:
		description += "; printable ASCII only"
	case vaultAuthMountAttr:
		description += "; starting with `auth/`"
	}
	return description
}

func (r vaultSettingRule) MarkdownDescription(ctx context.Context) string {
	return r.Description(ctx)
}

// problem is why Core refuses value for the setting (the first of its
// rules value breaks, see vaultSettingRule), or "".
func (r vaultSettingRule) problem(value string) string {
	switch {
	case value == "":
		return "`" + r.attr + "` must not be empty: leave it out for the default."
	case strings.TrimSpace(value) != value || strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/"):
		return "Write `" + r.attr + "` without surrounding slashes or whitespace, eg. `" + r.example + "`: Core " +
			"refuses them rather than trim them."
	case !plainVaultPath(value):
		return "`" + r.attr + "` must not contain " + vaultPathRule + ": it becomes part of the Vault paths " +
			"Cicada requests."
	case r.attr == vaultNamespaceAttr && strings.IndexFunc(value, func(c rune) bool { return c > unicode.MaxASCII }) >= 0:
		return "`namespace` must be printable ASCII: it is sent as a header (`X-Vault-Namespace`)."
	case r.attr == vaultAuthMountAttr && !strings.HasPrefix(value, "auth/"):
		return "`auth_mount` must start with `auth/`: an auth method is mounted under `auth/`, eg. " +
			"`auth/approle` or `auth/kubernetes`."
	}
	return ""
}

func (r vaultSettingRule) ValidateString(ctx context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if problem := r.problem(req.ConfigValue.ValueString()); problem != "" {
		res.Diagnostics.AddAttributeError(req.Path, "Invalid Vault "+r.attr, problem)
	}
}

// plainVaultPath is Core's valid_path_mode_name (clients/vault.rs), the
// rule a secret mapping's path and a Vault setting share: not empty,
// none of `%`, `?`, `#`, `\` or a control character (Unicode's Cc
// category, which Go's unicode.IsControl and Rust's char::is_control
// both test), and every `/`-separated segment neither empty (no `//`)
// nor `.` / `..`. A url parser resolves dot segments (and reads `\` as
// `/`, drops a tab or a line break, decodes `%2e`) before the request
// leaves, and `?` / `#` would end the path.
func plainVaultPath(value string) bool {
	if value == "" || strings.ContainsAny(value, `%?#\`) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// vaultSettingSpelling is how every Vault setting is written (Core's
// rule, vaultSettingRule), for the attribute descriptions.
const vaultSettingSpelling = "Written without surrounding slashes or whitespace, every `/`-separated segment plain " +
	"(not empty, `.` or `..`, and without `%`, `?`, `#`, `\\` or control characters), as Core requires (checked at " +
	"plan time); never empty: leave it out for the default."

// vaultSettingUse is how the provider resource uses its Vault settings,
// for their schema attributes (vaultSettingAttributes).
type vaultSettingUse struct {
	// located names what is a KV location under the mount (a secret
	// mapping's `path`, an `External` key's `path`).
	located string
	// changed says, by attribute, what changing the setting does to
	// what lives on the provider: Core rewrites no stored path, so
	// the same paths are read with the new setting.
	changed map[string]string
	// modifiers are the plan modifiers, by attribute.
	modifiers map[string][]planmodifier.String
}

// vaultSettingAttributes are the schema attributes of the Vault
// settings (see vaultSettingUse).
func vaultSettingAttributes(use vaultSettingUse) map[string]schema.StringAttribute {
	described := func(attr, description string) string {
		if changed := use.changed[attr]; changed != "" {
			return description + " " + changed
		}
		return description
	}
	return map[string]schema.StringAttribute{
		vaultNamespaceAttr: {
			MarkdownDescription: described(vaultNamespaceAttr, "`Vault` kind only (optional): the Vault namespace "+
				"the provider works in, sent as `X-Vault-Namespace` with every request, the AppRole or JWT login included: "+
				"eg. `admin` on HCP Vault Dedicated, or a nested one such as `admin/team-a` (Vault Enterprise). "+
				"Unset, the root namespace. "+vaultSettingSpelling+" Printable ASCII only, since it is a header."),
			Optional:      true,
			Validators:    []validator.String{vaultSettingRules[vaultNamespaceAttr]},
			PlanModifiers: use.modifiers[vaultNamespaceAttr],
		},
		vaultKvMountAttr: {
			MarkdownDescription: described(vaultKvMountAttr, "`Vault` kind only (optional): the path the KV v2 "+
				"secrets engine is mounted at, for a mount at a nested path, eg. `teams/a`: "+use.located+" is "+
				"then the location under it. Unset, the first segment of "+use.located+" names the mount "+
				"(`secret/app`: the location `app` of the mount `secret`). "+vaultSettingSpelling),
			Optional:      true,
			Validators:    []validator.String{vaultSettingRules[vaultKvMountAttr]},
			PlanModifiers: use.modifiers[vaultKvMountAttr],
		},
		vaultAuthMountAttr: {
			MarkdownDescription: described(vaultAuthMountAttr, "`Vault` kind only (optional): the path the auth "+
				"method is mounted at, `auth/` included, of the AppRole login (with `credential_id`) or the JWT login "+
				"(with `jwt_path`): Cicada logs in at `{auth_mount}/login`, eg. `auth/team-approle`. Unset, "+
				"`auth/approle` for AppRole, `auth/kubernetes` for a JWT. "+vaultSettingSpelling+
				" It starts with `auth/`, where Vault mounts auth methods (a bare `approle` or `kubernetes` is refused)."),
			Optional:      true,
			Validators:    []validator.String{vaultSettingRules[vaultAuthMountAttr]},
			PlanModifiers: use.modifiers[vaultAuthMountAttr],
		},
	}
}

// withVaultSettings adds the Vault settings' attributes to a provider
// schema's attributes (see vaultSettingAttributes).
func withVaultSettings(attributes map[string]schema.Attribute, use vaultSettingUse) map[string]schema.Attribute {
	for name, attribute := range vaultSettingAttributes(use) {
		attributes[name] = attribute
	}
	return attributes
}

// The workload identity of a provider: `jwt_path`, the token file on
// the Core host, and the companions the kind's login takes.
const (
	jwtPathAttr            = "jwt_path"
	roleAttr               = "role"
	federationIdpAttr      = "federation_idp"
	federationProtocolAttr = "federation_protocol"
	projectIdAttr          = "project_id"
)

// workloadIdentity is a provider's workload identity, the third
// credential source next to an inline credential and the credential
// files: the token file `jwt_path` (a JWT the platform issues and
// rotates, read on use and sent to the endpoint like a credential, so
// an admin's to set, like the credential file paths), and the
// companions the kind's login takes (`Vault`'s JWT login `role`,
// `Barbican`'s federated login settings). A provider on it holds no
// credential and no bootstrap key.
type workloadIdentity struct {
	jwtPath, role, federationIdp, federationProtocol, projectId types.String
}

// set reports whether the provider is on a workload identity (an
// unknown `jwt_path` counts: it is set, to a value known at apply).
func (w workloadIdentity) set() bool {
	return !w.jwtPath.IsNull()
}

// identityCompanion is one companion of the token file: its attribute,
// the kind whose login takes it, and its value.
type identityCompanion struct {
	name, kind string
	value      types.String
}

// companions lists the companions, in attribute order.
func (w workloadIdentity) companions() []identityCompanion {
	return []identityCompanion{
		{roleAttr, "Vault", w.role},
		{federationIdpAttr, "Barbican", w.federationIdp},
		{federationProtocolAttr, "Barbican", w.federationProtocol},
		{projectIdAttr, "Barbican", w.projectId},
	}
}

// validate refuses the combinations Core refuses (400) on a provider of
// `kind`, as its validate_identity (provider_rules.rs) does: `jwt_path`
// only on a kind with a login taking a workload identity token (`Vault`:
// the JWT login, `Barbican`: Keystone's federated login, `Cicada`: the
// remote's token exchange; never `OvhKms`), each companion only on its
// kind (and only with `jwt_path`, which the schema holds it to), and the
// companions the login needs with `jwt_path`: `Vault`'s `role`,
// `Barbican`'s `federation_idp` and `project_id`. The schema refuses a
// credential, a bootstrap key and `credential_id` alongside `jwt_path`.
// `kind` is a known kind.
func (w workloadIdentity) validate(kind string, diags *diag.Diagnostics) {
	for _, c := range w.companions() {
		if !c.value.IsNull() && kind != c.kind {
			diags.AddAttributeError(path.Root(c.name), "Config is only valid for "+c.kind+" providers",
				"`"+c.name+"` only applies to `"+c.kind+"` providers: it is a setting of their workload identity login.")
		}
	}
	if !w.set() {
		return
	}
	switch kind {
	case "Vault":
		if w.role.IsNull() {
			diags.AddAttributeError(path.Root(jwtPathAttr), "Missing JWT login role",
				"`jwt_path` on a `Vault` provider needs `role`: the role of the JWT login at `auth_mount`.")
		}
	case "Barbican":
		if w.federationIdp.IsNull() || w.projectId.IsNull() {
			diags.AddAttributeError(path.Root(jwtPathAttr), "Missing federated login config",
				"`jwt_path` on a `Barbican` provider needs `federation_idp` and `project_id`: the identity provider of "+
					"Keystone's federated login, and the project to scope the token to.")
		}
	case "Cicada":
	default:
		diags.AddAttributeError(path.Root(jwtPathAttr), "Config is not valid for "+kind+" providers",
			"`jwt_path` does not apply to `"+kind+"` providers: no login of theirs takes a workload identity token.")
	}
}

// put adds the identity to a create body.
func (w workloadIdentity) put(body map[string]any) {
	body[jwtPathAttr] = optString(w.jwtPath)
	for _, c := range w.companions() {
		body[c.name] = optString(c.value)
	}
}

// putChanged adds to an update body of a `kind` provider what changed
// from state: `jwt_path` when it changes (its switch off a stored
// credential or the credential files, which Core then clears), when
// `reentered` (the re-entry a new endpoint needs, which counts only
// from an admin, like a credential file path), and as "" when the
// configuration dropped it (Core clears it, and refuses the clear
// unless the same request carries a credential, which the provider's
// own rules send); the companions of the kind's login when they change,
// "" for one removed (Core clears it; a companion `jwt_path` needs is
// held to it at plan time). Setting or changing any of them takes
// `encryption_key:custody` on the keys living on the provider (and
// `jwt_path` an admin on any provider), so an unchanged one stays
// out.
func (w workloadIdentity) putChanged(body map[string]any, state workloadIdentity, kind string, reentered bool) {
	putChangedPath(body, jwtPathAttr, w.jwtPath, state.jwtPath, reentered && w.set())
	prior := state.companions()
	for i, c := range w.companions() {
		if c.kind == kind {
			putChangedPath(body, c.name, c.value, prior[i].value, false)
		}
	}
}

// workloadIdentityAttributes are the schema attributes of a provider's
// workload identity (workloadIdentity): `jwt_path`, which conflicts
// with the provider's credential attributes (`conflicts`: the inline
// credential and its twins, the credential file paths, the bootstrap
// key, `credential_id`), and its companions, each requiring `jwt_path`.
// `credentials` names the credential attributes in `jwt_path`'s
// description, `custody` closes every description (the custody rule
// while keys live on the provider).
func workloadIdentityAttributes(conflicts []path.Expression, credentials, custody string) map[string]schema.Attribute {
	companion := func(description string) schema.StringAttribute {
		return schema.StringAttribute{
			MarkdownDescription: description + custody,
			Optional:            true,
			Validators: []validator.String{
				noSurroundingSpace, noControlCharacters{}, stringvalidator.AlsoRequires(path.MatchRoot(jwtPathAttr)),
			},
		}
	}
	return map[string]schema.Attribute{
		jwtPathAttr: schema.StringAttribute{
			MarkdownDescription: "Authenticate with a workload identity instead of a credential: the path of a file on " +
				"the Cicada Core host holding a JWT the platform issues and rotates (a projected Kubernetes service " +
				"account token, a SPIFFE JWT-SVID), read on use. `Vault` kind: the provider logs in at `auth_mount` " +
				"(`auth/kubernetes` when unset) as `role` (required). `Cicada` kind: the token is exchanged at the " +
				"remote Core's `/auth/token`, where a trusted issuer rule names the workload user (no `credential_id`). " +
				"`Barbican` kind: the token is presented to Keystone's federated login (`federation_idp` and " +
				"`project_id` required, no `credential_id`). Refused for `OvhKms` and `Git`. The provider then holds no " +
				"credential: cannot be combined with " + credentials + " or `credential_id`. Setting or changing it " +
				"needs an **admin** key (Core reads the file and sends the token to `endpoint`), like `token_path`, " +
				"and so does changing `endpoint` (or `auth_endpoint`) while keeping it (the path is sent again as the " +
				"credential re-entry); removing it does not, but the same apply must then set a credential (Core " +
				"refuses the clear without one)." + custody,
			Optional:   true,
			Validators: []validator.String{noSurroundingSpace, stringvalidator.ConflictsWith(conflicts...)},
		},
		roleAttr: companion("`Vault` kind only, with `jwt_path` (required then): the role of the JWT login at " +
			"`auth_mount`."),
		federationIdpAttr: companion("`Barbican` kind only, with `jwt_path` (required then): the identity provider " +
			"id of Keystone's federated login the token is presented under " +
			"(`/v3/OS-FEDERATION/identity_providers/{idp}`)."),
		federationProtocolAttr: companion("`Barbican` kind only, with `jwt_path`: the federation protocol id. " +
			"Unset, `openid`."),
		projectIdAttr: companion("`Barbican` kind only, with `jwt_path` (required then): the project id (UUID) " +
			"the Keystone token is scoped to."),
	}
}

// withWorkloadIdentity adds the workload identity's attributes to a
// provider schema's attributes (see workloadIdentityAttributes).
func withWorkloadIdentity(attributes map[string]schema.Attribute, conflicts []path.Expression, credentials, custody string) map[string]schema.Attribute {
	for name, attribute := range workloadIdentityAttributes(conflicts, credentials, custody) {
		attributes[name] = attribute
	}
	return attributes
}

// vaultSettings are a provider's Vault settings.
type vaultSettings struct{ namespace, kvMount, authMount types.String }

// vaultSetting is one of them, by attribute name.
type vaultSetting struct {
	name  string
	value types.String
}

func (v vaultSettings) named() []vaultSetting {
	return []vaultSetting{{vaultNamespaceAttr, v.namespace}, {vaultKvMountAttr, v.kvMount}, {vaultAuthMountAttr, v.authMount}}
}

// validate refuses a Vault setting on a provider of another kind
// (`what`: "providers"), whose requests carry none.
func (v vaultSettings) validate(kind, what string, diags *diag.Diagnostics) {
	if kind == "Vault" {
		return
	}
	for _, s := range v.named() {
		if !s.value.IsNull() {
			diags.AddAttributeError(path.Root(s.name), "Config is only valid for Vault "+what,
				"`"+s.name+"` only applies to `Vault` providers.")
		}
	}
}

// putChanged adds the settings that changed from state to an update
// body: the planned value, or "" for one removed from the
// configuration (absent, Core keeps the stored one).
func (v vaultSettings) putChanged(body map[string]any, state vaultSettings) {
	prior := state.named()
	for i, s := range v.named() {
		putChangedPath(body, s.name, s.value, prior[i].value, false)
	}
}

// providerTarget is where a provider's stored credential goes: its
// `endpoint`, a `Barbican` provider's Keystone `auth_endpoint` or an
// `OvhKms` provider's token endpoint (null for the kinds without one)
// and a `Cicada` provider's remote api key, `credential_id` (null:
// signing key auth, or a workload identity).
type providerTarget struct {
	kind                                 string
	endpoint, authEndpoint, credentialId types.String
}

// credentialReentered is the credential re-entry rule of a provider
// update. An update moving where the stored credential goes — a new
// `endpoint`, a `Barbican` provider's new `auth_endpoint` (an `OvhKms`
// provider's too: the service account's client secret is sent to its
// token endpoint), or a `Cicada` provider's
// new `credential_id` (another remote api key, or the auth mode, which
// the stored credential does not belong to) — carries the configured
// credential again: Core refuses the change otherwise (400), so the
// stored one never reaches the new endpoint, and a credential file path
// counts only from an admin key, even unchanged. A provider on a
// workload identity re-sends its `jwt_path` the same way (the token
// file's contents go to the endpoint like a credential), which counts
// only from an admin key too. Any other update sends the
// credential only when it changes, so an unrelated one (a rename)
// does not revert a credential changed outside Terraform. An update
// stores the connection and does not verify it (TestProvider does),
// whatever it carries.
func credentialReentered(plan, state providerTarget) bool {
	return !plan.endpoint.Equal(state.endpoint) ||
		((plan.kind == "Barbican" || plan.kind == "OvhKms") && !plan.authEndpoint.Equal(state.authEndpoint)) ||
		(plan.kind == "Cicada" && !plan.credentialId.Equal(state.credentialId))
}

// movedCredentialKey is the encryption key a provider update moves the
// stored inline credential onto, or "": the planned key when it differs
// from the one the credential rests under (both known), and `unchanged`
// — the credential, its parts, where it is sent (credentialReentered
// and `credential_id`) and its source (no credential file in state) all
// stay as they are. Such a move goes through UpdateProviderEncryptionKey
// (providerRequests), which re-encrypts the stored credential under
// the new key without it being sent: `provider:update` with
// `encryption_key:attach` on the new key does (an admin on a provider
// the app secrets load through), while Core counts a re-sent
// credential as a credential change (on a provider encryption keys
// live on, one taking `encryption_key:custody` on them) and resyncs
// the provider's sourced filesystems. Neither verifies the
// credential: an update stores the connection and does not verify it.
func movedCredentialKey(planned, prior types.String, unchanged bool) string {
	if !unchanged || planned.IsNull() || planned.IsUnknown() || prior.IsNull() || prior.IsUnknown() ||
		planned.Equal(prior) {
		return ""
	}
	return planned.ValueString()
}

// credentialProviderModel is the model of a resource holding a
// credential Core never returns (the provider), as updateProvider
// drives it. M is the model, R the API record.
type credentialProviderModel[M, R any] interface {
	*M
	// fromApi maps the provider's record. The credential Core never
	// returns stays as the model holds it.
	fromApi(*R)
	// writeOnly are the model's write-only twins, by attribute name
	// (see configuredWriteOnly).
	writeOnly() map[string]*types.String
	// validatePlan refuses the kind-dependent combinations the API
	// would refuse or, the kind specific fields only being sent for
	// their kind, silently drop (failing the apply as inconsistent):
	// at plan time, and again before a request is sent, once every
	// value is known. The prior state (nil on a create) tells a
	// computed default from a configured value.
	validatePlan(*M, *diag.Diagnostics)
	// requests is what an update of the plan over state sends.
	requests(state *M) providerRequests
}

// updateProvider is the Update of the provider resource: the
// write-only twins read from the configuration,
// the plan validated again, then providerRequests' move of the stored
// credential and / or update, with state recording the moved provider
// between the two (an update failing after the move leaves state
// matching Core), and the updated provider last.
func updateProvider[M, R any, P credentialProviderModel[M, R]](ctx context.Context, c *client.Client, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state M
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	configuredWriteOnly(ctx, req.Config, P(&plan).writeOnly(), &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	P(&plan).validatePlan(&state, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	requests := P(&plan).requests(&state)
	forgetWriteOnly(P(&plan).writeOnly())
	var record R
	if !requests.send(ctx, c, &record, func() {
		moved := state
		P(&moved).fromApi(&record)
		res.Diagnostics.Append(res.State.Set(ctx, &moved)...)
	}, &res.Diagnostics) {
		return
	}
	P(&plan).fromApi(&record)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// providerRequests is what the provider resource's Update sends: `move`
// (UpdateProviderEncryptionKey) moving the stored inline
// credential onto `moveTo` when set (see movedCredentialKey), then
// `update` with `body`, unless the move is all the plan changes (`body`
// is `noop`, what an unchanged plan sends).
type providerRequests struct {
	what, update, move string
	id, moveTo         string
	body, noop         map[string]any
}

// send runs the requests, each answer decoded into out (the provider
// record), so out ends as the last one. The move goes first, so a
// refused move changes nothing; `moved` runs between the two with out
// holding the moved provider, to record it in state: an update failing
// after the move leaves state matching Core.
func (p providerRequests) send(ctx context.Context, c *client.Client, out any, moved func(), diags *diag.Diagnostics) bool {
	if p.moveTo != "" {
		if err := c.Write(ctx, p.move, map[string]any{"id": p.id, "encryption_key": p.moveTo}, out); err != nil {
			diags.AddError("Failed to move the "+p.what+"'s credential onto encryption key "+p.moveTo, err.Error())
			return false
		}
		if reflect.DeepEqual(p.body, p.noop) {
			return true
		}
		moved()
	}
	if err := c.Write(ctx, p.update, p.body, out); err != nil {
		diags.AddError("Failed to update "+p.what, err.Error())
		return false
	}
	return true
}

// keptWhenRemoved closes the description of an optional attribute whose
// default Core picks at creation (planned from state since): removing
// it from the configuration plans no change.
const keptWhenRemoved = " Removing it from the configuration keeps the current value (no change is planned): " +
	"set it explicitly to change it back."

// maxCheckpointRetention is the largest `checkpoint_retention` Core
// accepts (`MAX_CHECKPOINT_RETENTION`, the range its schema checks):
// more is refused at plan time, not with a 400 in the middle of an
// apply.
const maxCheckpointRetention = 100000

// checkpointRetentionRules closes the description of every
// `checkpoint_retention`: what Cicada removes, and the range.
const checkpointRetentionRules = " Named checkpoints do not count, and Cicada does not delete them. Cicada always " +
	"keeps the newest checkpoint. Set `0` to keep all checkpoints. The maximum value is `100000`. A decrease " +
	"deletes checkpoints only when Cicada writes the next checkpoint."

// retentionCapability closes a `checkpoint_retention` description:
// which capabilities a change takes. `update` is the resource's update
// capability, `where` the place Core checks `checkpoint:delete`, where
// the native delete of the target's checkpoints is checked (decision
// C-B-4): a value other than 0, or removing the attribute (a lower
// value may be inherited), lets the next write delete checkpoints.
func retentionCapability(update, where string) string {
	return " Changing it to `0` takes `" + update + "`, as the other settings do. Any other value (on a " +
		"create too), or removing the attribute, also takes `checkpoint:delete` " + where + " (`403` " +
		"without it). An unchanged value is not sent."
}

// checkpointRetentionAttribute is the `checkpoint_retention` of a
// secret, an environment, a node and a filesystem: the resource's own
// value, null to inherit one (the description says from where).
// Unlike the modes (keptWhenRemoved), it is optional and NOT
// computed: Core picks no value for it, null is a setting of its own
// (inherit), so removing it from the configuration plans null, which
// the update sends as `clear_checkpoint_retention`, and a value set
// in Cicada outside Terraform shows in the next plan as a change back.
func checkpointRetentionAttribute(description string) schema.Int64Attribute {
	return schema.Int64Attribute{
		MarkdownDescription: description,
		Optional:            true,
		Validators:          []validator.Int64{int64validator.Between(0, maxCheckpointRetention)},
	}
}

// putCheckpointRetention adds a `checkpoint_retention` change to an
// update body: the planned value when it differs from the state's,
// or `clear_checkpoint_retention` when the plan removes it (back to
// inheriting). Never the two together, which Core refuses (400), and
// nothing for an unchanged value, so an unrelated update does not
// take the capability the setting needs.
func putCheckpointRetention(body map[string]any, planned, state types.Int64) {
	switch {
	case planned.IsUnknown() || planned.Equal(state):
	case planned.IsNull():
		body["clear_checkpoint_retention"] = true
	default:
		body["checkpoint_retention"] = planned.ValueInt64()
	}
}

// optString returns a *string for a request body: nil when the value is null / unknown.
func optString(v types.String) *string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	s := v.ValueString()
	return &s
}

// optBool returns a *bool for a request body: nil when the value is null / unknown.
func optBool(v types.Bool) *bool {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	b := v.ValueBool()
	return &b
}

// optInt64 returns a *int64 for a request body: nil when the value is null / unknown.
func optInt64(v types.Int64) *int64 {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	i := v.ValueInt64()
	return &i
}

// stringPtrValue converts an optional API string to a framework value.
func stringPtrValue(s *string) types.String {
	if s == nil {
		return types.StringNull()
	}
	return types.StringValue(*s)
}

// stringSetValue converts a list of strings to a framework set (never null).
func stringSetValue(ctx context.Context, items []string, diags *diag.Diagnostics) types.Set {
	if items == nil {
		items = []string{}
	}
	v, d := types.SetValueFrom(ctx, types.StringType, items)
	diags.Append(d...)
	return v
}

// stringMapValue converts a map of strings to a framework map (never
// null).
func stringMapValue(ctx context.Context, items map[string]string, diags *diag.Diagnostics) types.Map {
	if items == nil {
		items = map[string]string{}
	}
	v, d := types.MapValueFrom(ctx, types.StringType, items)
	diags.Append(d...)
	return v
}

// stringSetToSlice converts a framework set to a []string. Returns nil for null / unknown.
func stringSetToSlice(ctx context.Context, v types.Set, diags *diag.Diagnostics) []string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	out := make([]string, 0, len(v.Elements()))
	diags.Append(v.ElementsAs(ctx, &out, false)...)
	return out
}

// stringListValue converts a list of strings to a framework list (never null).
func stringListValue(ctx context.Context, items []string, diags *diag.Diagnostics) types.List {
	if items == nil {
		items = []string{}
	}
	v, d := types.ListValueFrom(ctx, types.StringType, items)
	diags.Append(d...)
	return v
}

// stringListToSlice converts a framework list to a []string. Returns nil for null / unknown.
func stringListToSlice(ctx context.Context, v types.List, diags *diag.Diagnostics) []string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	out := make([]string, 0, len(v.Elements()))
	diags.Append(v.ElementsAs(ctx, &out, false)...)
	return out
}

// emptyStringSet is a set default of [].
func emptyStringSet() types.Set {
	return types.SetValueMust(types.StringType, []attr.Value{})
}

// slugPattern is what the API accepts as a login provider slug.
var slugPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// cidrWhitelistValidators are the element validators every
// `cidr_whitelist` set shares. The API trims each entry and 400s a
// whitelist it cannot parse, so an entry it would normalize (padded
// with whitespace) or reject has to fail at plan time instead of
// leaving a half-applied user / device behind.
func cidrWhitelistValidators() []validator.Set {
	return []validator.Set{setvalidator.ValueStringsAre(noSurroundingSpace, cidrOrIp{})}
}

// groupsValidators are the element validators every `groups` set
// shares: the API trims each group and drops empty ones, so a group
// it would normalize has to fail at plan time too.
func groupsValidators() []validator.Set {
	return []validator.Set{setvalidator.ValueStringsAre(noSurroundingSpace)}
}

// principalGroupsValidators checks the groups of a user, a device,
// an onboarding key or a trusted issuer rule, refusing the policy
// scope spellings Core 400s mid-apply: `*` stands for every user on
// a policy, and a name ending in `/*` is a managed_groups prefix
// entry, so neither names a group.
func principalGroupsValidators() []validator.Set {
	return append(groupsValidators(), setvalidator.ValueStringsAre(principalGroupName{}))
}

type principalGroupName struct{}

func (principalGroupName) Description(context.Context) string {
	return "must be a group name: not `*` (a policy's everyone) or a `<prefix>/*` entry (a policy's managed_groups)"
}

func (v principalGroupName) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (principalGroupName) ValidateString(_ context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	switch entry := strings.TrimSpace(req.ConfigValue.ValueString()); {
	case entry == scopeAll:
		res.Diagnostics.AddAttributeError(req.Path, "\"*\" is no group name",
			"On a policy `\"*\"` stands for every user; no principal is named it (Core refuses the entry).")
	case strings.HasSuffix(entry, subtreeSuffix):
		res.Diagnostics.AddAttributeError(req.Path, fmt.Sprintf("%q is no group name", entry),
			"A `<prefix>/*` entry stands for every group below the prefix, in a policy's `managed_groups` "+
				"only (Core refuses it here).")
	}
}

// plainGroupEntry refuses `<prefix>/*` entries in a policy's
// `groups`, where only plain names (or `\"*\"` alone) are legal:
// prefix entries belong in `managed_groups`.
type plainGroupEntry struct{}

func (plainGroupEntry) Description(context.Context) string {
	return "must be a group name or `*`: a `<prefix>/*` entry goes in `managed_groups`"
}

func (v plainGroupEntry) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (plainGroupEntry) ValidateString(_ context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	entry := strings.TrimSpace(req.ConfigValue.ValueString())
	if entry != scopeAll && strings.HasSuffix(entry, subtreeSuffix) {
		res.Diagnostics.AddAttributeError(req.Path, fmt.Sprintf("%q is no group name", entry),
			"A `<prefix>/*` entry stands for every group below the prefix, in `managed_groups` only "+
				"(Core refuses it in `groups`).")
	}
}

// namedPrefixEntry refuses the bare `/*` in `managed_groups`: a
// prefix entry needs a prefix (`\"*\"` covers every group).
type namedPrefixEntry struct{}

func (namedPrefixEntry) Description(context.Context) string {
	return "a prefix entry is `<prefix>/*`: the bare `/*` names no prefix (`*` covers every group)"
}

func (v namedPrefixEntry) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (namedPrefixEntry) ValidateString(_ context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if strings.TrimSpace(req.ConfigValue.ValueString()) == subtreeSuffix {
		res.Diagnostics.AddAttributeError(req.Path, "\"/*\" names no prefix",
			"A prefix entry is `<prefix>/*`, every group below the prefix; use `\"*\"` for every group "+
				"(Core refuses the bare `/*`).")
	}
}

// cidrOrIp checks a source ip whitelist entry: CIDR notation
// (`10.0.0.0/8`, `fd00::/8`) or a bare ip address (`10.0.0.1`, `::1`),
// which matches only that address — the two forms Cicada parses.
type cidrOrIp struct{}

func (cidrOrIp) Description(context.Context) string {
	return "must be a CIDR range (`10.0.0.0/8`) or a bare ip address (`10.0.0.1`)"
}

func (v cidrOrIp) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v cidrOrIp) ValidateString(ctx context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	entry := req.ConfigValue.ValueString()
	if strings.Contains(entry, "/") {
		if _, err := netip.ParsePrefix(entry); err != nil {
			res.Diagnostics.AddAttributeError(req.Path, "Invalid CIDR range",
				fmt.Sprintf("%q is not a CIDR range (eg. 10.0.0.0/8): %s", entry, err))
		}
		return
	}
	// A zone (`fe80::1%eth0`) is meaningless in a whitelist and the
	// API's parser rejects it, so netip's acceptance is narrowed here.
	if addr, err := netip.ParseAddr(entry); err != nil {
		res.Diagnostics.AddAttributeError(req.Path, "Invalid ip address",
			fmt.Sprintf("%q is not an ip address (eg. 10.0.0.1) or a CIDR range (eg. 10.0.0.0/8): %s", entry, err))
	} else if addr.Zone() != "" {
		res.Diagnostics.AddAttributeError(req.Path, "Invalid ip address",
			fmt.Sprintf("%q must not carry an interface zone.", entry))
	}
}

// The longest names Core accepts, in bytes (bin/core/src/names.rs):
// a filesystem, node or environment name is one path component (most
// filesystems' NAME_MAX), and device, onboarding key and policy names
// share its cap; a secret name may be a Vault style path.
const (
	maxNameBytes       = 255
	maxSecretNameBytes = 1024
)

// maxBytes checks a name's length in bytes (characters outside ASCII
// take 2 to 4), which Core otherwise refuses (400) mid-apply.
type maxBytes int

func (m maxBytes) Description(context.Context) string {
	return fmt.Sprintf("must be at most %d bytes long (characters outside ASCII take 2 to 4 bytes)", int(m))
}

func (m maxBytes) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (m maxBytes) ValidateString(ctx context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if n := len(req.ConfigValue.ValueString()); n > int(m) {
		res.Diagnostics.AddAttributeError(req.Path, "Name too long",
			fmt.Sprintf("The name is %d bytes long: it %s.", n, m.Description(ctx)))
	}
}

// noControlCharacters refuses a name holding a control character (a
// line break, a tab, a terminal escape: Unicode's Cc category, which
// Go's unicode.IsControl and Rust's char::is_control both test), as
// Core does (400) for the names no grammar reserves characters in:
// secret mappings, encryption keys, providers, devices, onboarding
// keys and policies (names.rs
// refuse_control_characters). Such a character labels nothing, and the
// log lines naming the record would carry it raw. Node and secret
// names take the same rule through nameRules.controls.
type noControlCharacters struct{}

func (noControlCharacters) Description(context.Context) string {
	return "must not contain control characters (line breaks, tabs, escapes)"
}

func (v noControlCharacters) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v noControlCharacters) ValidateString(ctx context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if strings.IndexFunc(req.ConfigValue.ValueString(), unicode.IsControl) >= 0 {
		// Like Core's refusal, without repeating the name.
		res.Diagnostics.AddAttributeError(req.Path, "Invalid name", "The name "+v.Description(ctx)+".")
	}
}

// nameRules checks a name against the rules Core's names.rs applies
// beyond trimming (noSurroundingSpace) and its length (maxBytes), so a
// name Core refuses (400) fails the plan instead of the apply.
type nameRules struct {
	// kind names the record in the errors ("filesystem").
	kind string
	// component: a single path component — not `.` or `..`, without
	// `/` or NUL characters.
	component bool
	// reserved are characters the kind's names must not contain, and
	// why.
	reserved, why string
	// secret: representable in env file syntax (no `=` or line
	// breaks, not starting with `#`, `export ` or a byte order mark),
	// and without `:`.
	secret bool
	// controls: without control characters (Unicode's Cc category:
	// line breaks, tabs, escapes) anywhere, as Core's
	// refuse_control_characters checks node, secret, environment and
	// filesystem names. A line break of a secret name keeps the env
	// file syntax's message, and one of an environment or filesystem
	// name the reserved separators' message, which Core gives first
	// too.
	controls bool
	// star: not `*` alone, which a policy's path entry reads as
	// everything below a folder (Core's validate_node_name).
	star bool
}

var (
	nodeNameRules       = nameRules{kind: "node", component: true, controls: true, star: true}
	filesystemNameRules = nameRules{kind: "filesystem", component: true, reserved: ",|;?\r\n", controls: true,
		why: "they separate mount specs, their parameters and hook selectors, and start the query of a cicada:// path"}
	environmentNameRules = nameRules{kind: "environment", component: true, reserved: "+,&|;?=\r\n", controls: true,
		why: "they separate specs, their parameters and the environment lists of mount specs, CICADA_ENVIRONMENTS " +
			"and cicada:// paths"}
	secretNameRules = nameRules{kind: "secret", secret: true, controls: true}
)

func (r nameRules) Description(context.Context) string {
	switch {
	case r.secret:
		return "must survive env file syntax (no `=` or line breaks, not starting with `#`, `export ` or a byte " +
			"order mark) and must not contain `:` or control characters (tabs, escapes)"
	case r.reserved != "":
		return "must be a single path component (not `.` or `..`, without `/` or NUL characters) without any of " +
			r.listed() + " or control characters (line breaks, tabs, escapes)"
	case r.star:
		return "must be a single path component (not `.` or `..`, without `/` or NUL characters), not `*`, and " +
			"without control characters (line breaks, tabs, escapes)"
	default:
		return "must be a single path component: not `.` or `..`, and without `/` or NUL characters"
	}
}

func (r nameRules) MarkdownDescription(ctx context.Context) string {
	return r.Description(ctx)
}

// listed spells the reserved characters but the line breaks.
func (r nameRules) listed() string {
	var chars []string
	for _, c := range r.reserved {
		if c != '\r' && c != '\n' {
			chars = append(chars, string(c))
		}
	}
	return "`" + strings.Join(chars, " ") + "`"
}

// problem is why Core refuses name (trimmed first, as Core does), or
// "".
func (r nameRules) problem(name string) string {
	name = strings.TrimSpace(name)
	if r.component && (name == "." || name == ".." || strings.ContainsAny(name, "/\x00")) {
		return "A " + r.kind + " name must be a single path component: not `.` or `..`, and without `/` or NUL characters."
	}
	if r.reserved != "" && strings.ContainsAny(name, r.reserved) {
		return "A " + r.kind + " name must not contain any of " + r.listed() + " or line breaks: " + r.why + "."
	}
	if r.secret {
		if name != "" && !representableName(name) {
			return "A secret name must survive env file syntax: no `=` or line breaks, and not starting with `#`, " +
				"`export ` or a byte order mark."
		}
		if strings.Contains(name, ":") {
			return "A secret name must not contain `:`, which separates the name from the missing value behaviour " +
				"in interpolation references (`[[NAME:-default]]`): such a secret could never be interpolated."
		}
	}
	if r.controls && strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "A " + r.kind + " name must not contain control characters (line breaks, tabs, escapes)."
	}
	if r.star && name == "*" {
		return "A " + r.kind + " name must not be `*`: in a policy's path entry a trailing `*` is everything below " +
			"the folder."
	}
	return ""
}

func (r nameRules) ValidateString(ctx context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if problem := r.problem(req.ConfigValue.ValueString()); problem != "" {
		res.Diagnostics.AddAttributeError(req.Path, "Invalid "+r.kind+" name",
			fmt.Sprintf("%q: %s", req.ConfigValue.ValueString(), problem))
	}
}

// usernameRule is the auth api's username rule (mogh validate_username):
// 1 to 100 of ASCII letters and digits, `.`, `_`, `-` and `@`.
var usernameRule = stringvalidator.RegexMatches(
	regexp.MustCompile(`^[a-zA-Z0-9._@-]{1,100}$`),
	"must be 1 to 100 characters of ASCII letters, digits, `.`, `_`, `-` and `@`",
)

// idSuffix is what follows the prefix of a Cicada id: lowercase
// letters and digits (Core writes 26 of lowercase Crockford base32;
// the tests' fake ids are shorter).
var idSuffix = regexp.MustCompile(`^[0-9a-z]+$`)

// typedId checks an attribute taking the id of one resource type. It
// is the one rule for every attribute holding an id that Core reads
// back: Core decodes an id in any letter case but stores it, and
// reports it back, in its canonical lowercase spelling. An id in
// capitals would then never match the applied state ("inconsistent
// result after apply"; on an attribute that replaces the resource, a
// replacement on every plan). So such an id is refused at plan time,
// with its lowercase spelling in the error. A plan modifier cannot
// lowercase it instead: Terraform requires the plan of an attribute
// that is not computed to equal the configuration. Core resolves only
// ids where typedId applies, so a name (or a path: `not`) is refused
// too, as it would fail the apply.
type typedId struct {
	// prefix is the id's type prefix (`fs`), what names the id ("a
	// filesystem id"), not what a value is mistaken for ("a name"),
	// and resource the resource (and data source) the id is read from
	// (`cicada_filesystem`).
	prefix, what, not, resource string
}

// canonical reports whether value is an id of the type, spelled as
// Core spells it.
func (v typedId) canonical(value string) bool {
	suffix, ok := strings.CutPrefix(value, v.prefix+"_")
	return ok && idSuffix.MatchString(suffix)
}

// recased is value's lowercase spelling when that, and not value, is
// an id of the type ("" otherwise).
func (v typedId) recased(value string) string {
	if lower := strings.ToLower(value); lower != value && v.canonical(lower) {
		return lower
	}
	return ""
}

func (v typedId) Description(context.Context) string {
	return fmt.Sprintf("must be %s (`%s_...`) in lowercase, not %s: reference `%s.<name>.id` or the `%s` "+
		"data source's `id`", v.what, v.prefix, v.not, v.resource, v.resource)
}

func (v typedId) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v typedId) ValidateString(ctx context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() || v.canonical(req.ConfigValue.ValueString()) {
		return
	}
	value := req.ConfigValue.ValueString()
	if lower := v.recased(value); lower != "" {
		res.Diagnostics.AddAttributeError(req.Path, "Id not in lowercase", recasedDetail(value, lower))
		return
	}
	res.Diagnostics.AddAttributeError(req.Path, "Invalid "+strings.TrimPrefix(strings.TrimPrefix(v.what, "an "), "a "),
		fmt.Sprintf("%q: the value %s.", value, v.Description(ctx)))
}

// recasedDetail is the error detail refusing value, an id in another
// letter case than lower, Core's spelling.
func recasedDetail(value, lower string) string {
	return fmt.Sprintf("%q: Core reads an id in any letter case but reports it back in lowercase, which "+
		"would not match the planned value and fail the apply. Write it %q.", value, lower)
}

var (
	// filesystemId: `fs_...`.
	filesystemId = typedId{prefix: "fs", what: "a filesystem id", not: "a name", resource: "cicada_filesystem"}
	// encryptionKeyId: `enckey_...`.
	encryptionKeyId = typedId{prefix: "enckey", what: "an encryption key id", not: "a name",
		resource: "cicada_encryption_key"}
	// cicadaProviderId: `prov_...` (named apart from the `providerId`
	// locals).
	cicadaProviderId = typedId{prefix: "prov", what: "a provider id", not: "a name", resource: "cicada_provider"}
	// deviceId: `dev_...`.
	deviceId = typedId{prefix: "dev", what: "a device id", not: "a name", resource: "cicada_device"}
	// customRoleId: a custom role's `role_...`.
	customRoleId = typedId{prefix: "role", what: "a custom role id", not: "a name", resource: "cicada_role"}
)

// roleReference checks an entry of a policy's `roles`: a built-in role
// by its name, or a custom role by its id, which Core reads back in
// lowercase, so a `role_` id in capitals is refused (typedId). Any
// other spelling is left to Core, which refuses an unknown role.
type roleReference struct{}

func (roleReference) Description(context.Context) string {
	return "a custom role id (`role_...`) must be in lowercase"
}

func (v roleReference) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (roleReference) ValidateString(_ context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	value := req.ConfigValue.ValueString()
	if lower := customRoleId.recased(value); lower != "" {
		res.Diagnostics.AddAttributeError(req.Path, "Id not in lowercase", recasedDetail(value, lower))
	}
}

// notBlank refuses a value Core would take for no value at all (empty
// or whitespace only), where omitting it means something else; `omit`
// says what.
type notBlank struct{ omit string }

func (v notBlank) Description(context.Context) string {
	return "must not be empty or whitespace only: " + v.omit
}

func (v notBlank) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v notBlank) ValidateString(ctx context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() || strings.TrimSpace(req.ConfigValue.ValueString()) != "" {
		return
	}
	res.Diagnostics.AddAttributeError(req.Path, "Blank value", "The value "+v.Description(ctx)+".")
}

// The `key_max_age_secs` / `device_key_max_age_secs` range Core
// accepts besides 0 (never expires): an hour up to 100 years.
const (
	minKeyMaxAgeSecs int64 = 60 * 60
	maxKeyMaxAgeSecs int64 = 100 * 365 * 24 * 60 * 60
)

// keyMaxAge checks a device key max age: 0 (never expires) or
// minKeyMaxAgeSecs ..= maxKeyMaxAgeSecs, which Core otherwise refuses
// (400) mid-apply.
type keyMaxAge struct{}

func (keyMaxAge) Description(context.Context) string {
	return fmt.Sprintf("must be 0 (keys never expire) or between %d (an hour) and %d (100 years)",
		minKeyMaxAgeSecs, maxKeyMaxAgeSecs)
}

func (v keyMaxAge) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v keyMaxAge) ValidateInt64(ctx context.Context, req validator.Int64Request, res *validator.Int64Response) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	secs := req.ConfigValue.ValueInt64()
	if secs != 0 && (secs < minKeyMaxAgeSecs || secs > maxKeyMaxAgeSecs) {
		res.Diagnostics.AddAttributeError(req.Path, "Invalid key max age",
			fmt.Sprintf("%d: %s.", secs, v.Description(ctx)))
	}
}

// The bounds of a `delete_after_disconnect_secs` /
// `device_delete_after_disconnect_secs`, as Core validates it: 0 (the
// device is kept) or ten minutes (past a healthy device's longest
// reconnect gap) up to 100 years.
const minDeleteAfterDisconnectSecs = 10 * 60

type deleteAfterDisconnect struct{}

func (deleteAfterDisconnect) Description(context.Context) string {
	return fmt.Sprintf("must be 0 (the device is kept) or between %d (ten minutes) and %d (100 years)",
		minDeleteAfterDisconnectSecs, maxKeyMaxAgeSecs)
}

func (v deleteAfterDisconnect) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v deleteAfterDisconnect) ValidateInt64(ctx context.Context, req validator.Int64Request, res *validator.Int64Response) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	secs := req.ConfigValue.ValueInt64()
	if secs != 0 && (secs < minDeleteAfterDisconnectSecs || secs > maxKeyMaxAgeSecs) {
		res.Diagnostics.AddAttributeError(req.Path, "Invalid delete after disconnect",
			fmt.Sprintf("%d: %s.", secs, v.Description(ctx)))
	}
}

// maxPerm is the largest permission Core takes for a node (a `perm`, a
// folder's `permissions` entry): the permission bits with the setuid,
// setgid and sticky bits. Nothing above is a file mode, so Core
// refuses it (400).
const maxPerm = 0o7777

// permRegex validates file permissions: 3 or 4 octal digits, which
// spell exactly 0 up to maxPerm.
var permRegex = regexp.MustCompile(`^[0-7]{3,4}$`)

// permValidator checks a permission at plan time (permRegex). "644"
// and "0644" are the same bits (permSpellingInsensitive).
var permValidator = stringvalidator.RegexMatches(permRegex,
	"must be 3 or 4 octal digits, `000` up to `7777` (the permission bits with setuid / setgid / sticky), "+
		"eg. \"644\" or \"0644\"")

// permToInt parses an octal permission string: nil when the value is
// null / unknown, an error when it is not octal or above maxPerm
// (permValidator normally rules both out before it gets here).
func permToInt(v types.String) (*int64, error) {
	if v.IsNull() || v.IsUnknown() {
		return nil, nil
	}
	i, err := strconv.ParseInt(v.ValueString(), 8, 64)
	if err != nil {
		return nil, fmt.Errorf("%q is not an octal permission: %w", v.ValueString(), err)
	}
	if i < 0 || i > maxPerm {
		return nil, fmt.Errorf("%q is above 7777, the largest permission (with setuid / setgid / sticky)", v.ValueString())
	}
	return &i, nil
}

// permBody is permToInt for a request body, reporting a parse error
// on `perm`.
func permBody(v types.String, diags *diag.Diagnostics) *int64 {
	i, err := permToInt(v)
	if err != nil {
		diags.AddAttributeError(path.Root("perm"), "Invalid permission", err.Error())
	}
	return i
}

// permString converts an API permission value to an octal string. The prior
// (config / state) spelling is kept when it denotes the same bits, so
// "644" does not flip to "0644" in state.
func permString(perm *uint16, prior types.String) types.String {
	if perm == nil {
		return types.StringNull()
	}
	if p, err := permToInt(prior); err == nil && p != nil && *p == int64(*perm) {
		return prior
	}
	return types.StringValue(fmt.Sprintf("%04o", *perm))
}

// permSpellingInsensitive keeps the state value for `perm` when the config
// denotes the same permission bits with a different spelling ("644" vs
// "0644"), so respelling never produces a diff.
type permSpellingInsensitive struct{}

func (permSpellingInsensitive) Description(context.Context) string {
	return "Treats octal permission spellings with equal value as equal."
}

func (m permSpellingInsensitive) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (permSpellingInsensitive) PlanModifyString(_ context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	// A non-octal config value is left for the regex validator.
	state, _ := permToInt(req.StateValue)
	config, _ := permToInt(req.ConfigValue)
	if state != nil && config != nil && *state == *config {
		res.PlanValue = req.StateValue
	}
}

// archivable is implemented by the client entity types Cicada archives
// before deleting (archive-before-delete). A Get* read of an archived
// record either 404s (filesystems, environments, and to a non-admin
// key every archived record) or returns the record with `archived` set
// (nodes, secrets, keys, providers, to an admin key).
type archivable interface{ IsArchived() bool }

// readEntity fetches a resource's entity for Read. A 404 — or an
// archived (soft-deleted, eg. in the UI) record, which must read as
// gone so the next plan recreates the resource — removes the resource
// from state; a value Core cannot read while its encryption key awaits
// initialization is reported by unreadableData; any other error is
// reported as "Failed to read <label>". The entity is only returned
// when the resource is still live.
func readEntity[T any](ctx context.Context, c *client.Client, reqType string, params any, label string, res *resource.ReadResponse) (*T, bool) {
	var out T
	if err := c.Read(ctx, reqType, params, &out); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return nil, false
		}
		if unreadableData(err, label, &res.Diagnostics) {
			return nil, false
		}
		res.Diagnostics.AddError("Failed to read "+label, err.Error())
		return nil, false
	}
	if a, ok := any(&out).(archivable); ok && a.IsArchived() {
		res.State.RemoveResource(ctx)
		return nil, false
	}
	return &out, true
}

// unreadableData reports Core's 409 for a secret's value or a file's
// contents whose encryption key awaits initialization (see
// client.IsAwaitingKey) as what it is, with Core's message naming the
// key, and returns whether err was one. The reads serving the value
// (GetSecret, FindSecret, GetNode, FindNodeWithPath) answer so rather
// than serve it as empty; the reads of a record whose value Terraform
// does not track (GetSecretInfo, GetNodeInfo) never do. `label` is
// "secret" or "node".
func unreadableData(err error, label string, diags *diag.Diagnostics) bool {
	if !client.IsAwaitingKey(err) {
		return false
	}
	what := "value"
	if label == "node" {
		what = "contents"
	}
	diags.AddError(
		strings.ToUpper(label[:1])+label[1:]+" data is unreadable",
		"Its encryption key awaits initialization, so its "+what+" cannot be read until the key is "+
			"initialized. Initialize the key and try again.\n\n"+err.Error(),
	)
	return true
}

// deleteEntity sends a resource's `{"id": id}` delete write for
// Delete. An already gone (404) entity is not an error.
func deleteEntity(ctx context.Context, c *client.Client, reqType, id, label string, diags *diag.Diagnostics) {
	if err := c.Write(ctx, reqType, map[string]any{"id": id}, nil); err != nil && !client.IsNotFound(err) {
		diags.AddError("Failed to delete "+label, err.Error())
	}
}

// deleteManaged is deleteEntity for the auth api's management
// requests (login providers, trusted issuers).
func deleteManaged(ctx context.Context, c *client.Client, reqType, id, label string, diags *diag.Diagnostics) {
	if err := c.Manage(ctx, reqType, map[string]any{"id": id}, nil); err != nil && !client.IsNotFound(err) {
		diags.AddError("Failed to delete "+label, err.Error())
	}
}

// findStored lists the records the auth api stores (listReq: the
// login providers, the trusted issuers) and keeps the ones match
// accepts, in the listing's order.
func findStored[T any](ctx context.Context, c *client.Client, listReq string, match func(*T) bool) ([]T, error) {
	var records []T
	if err := c.Read(ctx, listReq, map[string]any{}, &records); err != nil {
		return nil, err
	}
	var found []T
	for i := range records {
		if match(&records[i]) {
			found = append(found, records[i])
		}
	}
	return found, nil
}

// findStoredOne is the first record findStored keeps, nil when none
// matches.
func findStoredOne[T any](ctx context.Context, c *client.Client, listReq string, match func(*T) bool) (*T, error) {
	found, err := findStored(ctx, c, listReq, match)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

// storedAfterWrite is the record (label: "login provider") with the
// auth id a management write just stored, which the resource's state
// is settled from; nil, with an error, when it cannot be listed or is
// missing.
func storedAfterWrite[T any](ctx context.Context, c *client.Client, listReq, label, id string, match func(*T) bool, diags *diag.Diagnostics) *T {
	record, err := findStoredOne(ctx, c, listReq, match)
	if err != nil {
		diags.AddError("Failed to read "+label, err.Error())
		return nil
	}
	if record == nil {
		diags.AddError(strings.ToUpper(label[:1])+label[1:]+" missing after write",
			"The "+label+" "+id+" was written but is not stored.")
	}
	return record
}

// named is implemented by the client entity types the data sources
// look up by name (see lookupByIdOrName).
type named interface {
	GetId() string
	GetName() string
}

// nameLookup describes a data source's id-or-name lookup, see
// lookupByIdOrName.
type nameLookup[T named] struct {
	// label names the entity in errors, capitalized ("Encryption key").
	label string
	// get reads one entity by `{"id": ...}`; list lists them.
	get, list string
	// narrow, when set, keeps only the name matches it accepts, and
	// scope names that narrowing in the errors (" in environment
	// app/prod").
	narrow func(*T) bool
	scope  string
	// describe spells a match in the ambiguity error (default: its
	// id); hint closes the error: how to pick one of the matches
	// (default: by id).
	describe func(*T) string
	hint     string
}

// lookupByIdOrName is the data source counterpart of readEntity: the
// entity by `id` (through the Get request), or by exact `name`
// (through the List request, as the Get takes an id only). A name
// matching no entity or several is an error, never the first row that
// happens to sort first; so is an archived record, which the listing
// leaves out but an id lookup can land on.
func lookupByIdOrName[T named](ctx context.Context, c *client.Client, l nameLookup[T], id, name types.String, diags *diag.Diagnostics) (*T, bool) {
	lower := strings.ToLower(l.label)
	var out T
	if !id.IsNull() {
		if err := c.Read(ctx, l.get, map[string]any{"id": id.ValueString()}, &out); err != nil {
			diags.AddError("Failed to read "+lower, err.Error())
			return nil, false
		}
	} else {
		// limit 0 disables pagination; the name as a search term
		// narrows the listing server side (a case insensitive
		// substring match, the exact one is checked here).
		var all []T
		if err := c.Read(ctx, l.list, map[string]any{
			"limit": 0,
			"terms": []string{name.ValueString()},
		}, &all); err != nil {
			diags.AddError("Failed to list "+lower+"s", err.Error())
			return nil, false
		}
		var matches []T
		for i := range all {
			if all[i].GetName() == name.ValueString() && (l.narrow == nil || l.narrow(&all[i])) {
				matches = append(matches, all[i])
			}
		}
		describe, hint := l.describe, l.hint
		if describe == nil {
			describe = func(x *T) string { return (*x).GetId() }
		}
		if hint == "" {
			hint = "look it up by `id`."
		}
		found, ok := exactlyOneMatch(matches, l.label, "named "+strconv.Quote(name.ValueString())+l.scope, describe, hint, diags)
		if !ok {
			return nil, false
		}
		out = *found
	}
	if a, ok := any(&out).(archivable); ok && a.IsArchived() {
		archivedError(l.label, out.GetId(), diags)
		return nil, false
	}
	return &out, true
}

// exactlyOneMatch is a lookup's single match: none is "<label> not
// found", several an ambiguity error listing them (describe) and how
// to pick one (hint). `what` spells the lookup (`named "x"`).
func exactlyOneMatch[T any](matches []T, label, what string, describe func(*T) string, hint string, diags *diag.Diagnostics) (*T, bool) {
	lower := strings.ToLower(label)
	switch len(matches) {
	case 0:
		diags.AddError(label+" not found", "No "+lower+" "+what+".")
		return nil, false
	case 1:
		return &matches[0], true
	}
	described := make([]string, len(matches))
	for i := range matches {
		described[i] = describe(&matches[i])
	}
	diags.AddError("Ambiguous "+lower,
		fmt.Sprintf("%d %ss are %s (%s): %s", len(matches), lower, what, strings.Join(described, ", "), hint))
	return nil, false
}

// archivedError reports a data source lookup that landed on an
// archived (soft-deleted) record, which must not read as live.
func archivedError(label, id string, diags *diag.Diagnostics) {
	diags.AddError(label+" not found (archived)",
		"The "+strings.ToLower(label)+" "+id+" is archived (soft-deleted). Restore or permanently delete it from the Archive page.")
}
