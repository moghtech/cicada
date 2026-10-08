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
type useStateUnlessChanged struct{ deps []string }

func (m useStateUnlessChanged) Description(context.Context) string {
	return "Keeps the state value unless " + strings.Join(m.deps, " / ") + " changes."
}

func (m useStateUnlessChanged) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

// keepState reports whether the state value should be planned.
func (m useStateUnlessChanged) keepState(ctx context.Context, plan tfsdk.Plan, state tfsdk.State, planValue, stateValue, configValue attr.Value, diags *diag.Diagnostics) bool {
	if state.Raw.IsNull() || stateValue.IsNull() || !planValue.IsUnknown() || configValue.IsUnknown() {
		return false
	}
	for _, dep := range m.deps {
		var planned, prior types.String
		diags.Append(plan.GetAttribute(ctx, path.Root(dep), &planned)...)
		diags.Append(state.GetAttribute(ctx, path.Root(dep), &prior)...)
		if diags.HasError() || !planned.Equal(prior) {
			return false
		}
	}
	return true
}

func (m useStateUnlessChanged) PlanModifyInt64(ctx context.Context, req planmodifier.Int64Request, res *planmodifier.Int64Response) {
	if m.keepState(ctx, req.Plan, req.State, req.PlanValue, req.StateValue, req.ConfigValue, &res.Diagnostics) {
		res.PlanValue = req.StateValue
	}
}

// secretEncryptionKeyModifier plans the computed `encryption_key` of
// a resource holding a write-only secret (`attr`: a provider's
// `credential`) to match what the API will store: null without the
// secret (eg. `token_path` mode), the key already in state while the
// secret stays, and unknown when a secret is first stored without an
// explicit key (the server picks the default). An explicit config
// value stands as planned.
type secretEncryptionKeyModifier struct {
	// attr is the secret's attribute, what names it in descriptions.
	attr, what string
}

func (m secretEncryptionKeyModifier) Description(context.Context) string {
	return "Tracks the " + m.what + "'s encryption key across " + m.what + " changes."
}

func (m secretEncryptionKeyModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (m secretEncryptionKeyModifier) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	if !req.ConfigValue.IsNull() {
		return
	}
	var secret types.String
	res.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root(m.attr), &secret)...)
	if res.Diagnostics.HasError() {
		return
	}
	if secret.IsNull() {
		res.PlanValue = types.StringNull()
		return
	}
	if !req.StateValue.IsNull() {
		res.PlanValue = req.StateValue
	} else {
		res.PlanValue = types.StringUnknown()
	}
}

// environmentId checks an attribute taking an environment id. The
// API resolves a path (`app/prod`) there too, but reports the id
// back, so a path would never match the applied state ("inconsistent
// result after apply", then a replacement on every apply).
var environmentId = stringvalidator.RegexMatches(
	regexp.MustCompile(`^env_\S+$`),
	"must be an environment id (`env_...`), not a path: reference `cicada_environment.<name>.id` "+
		"or the `cicada_environment` data source's `id`",
)

// The enum values the API accepts, spelled once for the validators.
// Each copies a Rust enum (named in its comment), and
// TestEnumsMatchTheApiTypes checks it against that enum's typeshare
// export in client/ts/src/types.ts.
var (
	secretProviderKinds     = []string{"Vault", "Barbican", "Cicada"}            // SecretProviderKind
	filesystemProviderKinds = []string{"Git", "Cicada"}                          // FilesystemProviderKind
	keyProviderKinds        = []string{"OvhKms", "Barbican", "Vault", "Cicada"}  // KeyProviderKind
	encryptionKeyKinds      = []string{"Memory", "Disk", "Database", "External"} // EncryptionKeyKind
	encryptionKeyCiphers    = []string{"XChaCha20Poly1305", "Aes256Gcm"}         // EncryptionKeyCipher
	nodeKinds               = []string{"File", "Folder"}                         // NodeKind
	secretMappingModes      = []string{"Map", "Path"}                            // SecretMappingMode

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
// whose line breaks were lost. The credential is sensitive, so no error
// repeats any of it; an unknown value (the mode included) is checked
// once known, and a `token_path` file only by Core.
func validateCicadaAuth(credentialId, credential types.String, diags *diag.Diagnostics) {
	if credentialId.IsUnknown() {
		return
	}
	apiKey := !credentialId.IsNull()
	if apiKey && !cicadaApiKeyIdPattern.MatchString(credentialId.ValueString()) {
		diags.AddAttributeError(path.Root("credential_id"), "Invalid Cicada api key",
			"`credential_id` must be the remote api key (`K_..._K`), or null to authenticate with a signing key.")
	}
	if credential.IsNull() || credential.IsUnknown() {
		return
	}
	// Core trims the credential before parsing it.
	value := strings.TrimSpace(credential.ValueString())
	refuse := func(detail string) {
		diags.AddAttributeError(path.Root("credential"), "Invalid Cicada credential", detail)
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
// `MCowBQYDK2VwAyEA`). Core takes PEM as well, trims the key and
// stores this form, which would leave the applied set out of step with
// the planned one, and answers anything else with 400. An element gets
// one refusal, which never repeats the value: it may be a private key,
// given by mistake.
type devicePublicKey struct{}

// devicePublicKeyForm is the form a device public key is given in.
const devicePublicKeyForm = "must be an Ed25519 public key as the base64 of its SPKI der (60 characters " +
	"starting `" + ed25519SpkiPrefix + "`)"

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
	der, err := base64.StdEncoding.Strict().DecodeString(key)
	switch private := client.CheckSigningKey(trimmed); {
	case private == nil || errors.Is(private, client.ErrX25519Key):
		refuse("It is a private key: `public_keys` takes the public key, as `openssl pkey -in device.key " +
			"-pubout` prints it.")
	case strings.HasPrefix(trimmed, "-----BEGIN"):
		refuse("The key is given as PEM: set the base64 line between its BEGIN and END lines alone. Core " +
			"stores the key in that form, so the PEM would read as changed after the apply.")
	case strings.HasPrefix(trimmed, x25519SpkiPrefix):
		refuse("It is an X25519 key: a device key is an Ed25519 key (`openssl genpkey -algorithm ed25519`).")
	case key != trimmed:
		refuse("The key has leading or trailing whitespace (a line break, when it is read with `file()`), " +
			"which Core trims: the stored key would read as changed after the apply. Wrap it in `trimspace()`.")
	case err != nil || len(key) != 60 || len(der) != 44 || !strings.HasPrefix(key, ed25519SpkiPrefix):
		refuse("A device public key " + devicePublicKeyForm + ", eg. the line `openssl pkey -in device.key " +
			"-pubout` prints between BEGIN and END.")
	}
}

// validateCicadaEndpoint checks a known `Cicada` provider endpoint (a
// secret or a filesystem provider) the way Core does: an absolute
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

// providerTarget is where a provider's stored credential goes: its
// `endpoint`, a `Barbican` provider's Keystone `auth_endpoint` (null for
// the kinds without one) and a `Cicada` provider's remote api key,
// `credential_id` (null: signing key auth).
type providerTarget struct {
	kind                                 string
	endpoint, authEndpoint, credentialId types.String
}

// credentialReentered is the credential re-entry rule the secret, key
// and filesystem providers share. An update moving where the stored
// credential goes — a new `endpoint`, a `Barbican` provider's new
// `auth_endpoint`, or a `Cicada` provider's new `credential_id`
// (another remote api key, or the auth mode, which the stored
// credential does not belong to) — carries the configured credential
// again: Core refuses the change otherwise (400), so the stored one
// never reaches the new endpoint, and a credential file path counts
// only from a super-admin key, even unchanged. Any other update sends
// the credential only when it changes, so an unrelated one (a rename)
// neither re-verifies a `Cicada` provider against the remote nor
// reverts a credential changed outside Terraform.
func credentialReentered(plan, state providerTarget) bool {
	return !plan.endpoint.Equal(state.endpoint) ||
		(plan.kind == "Barbican" && !plan.authEndpoint.Equal(state.authEndpoint)) ||
		(plan.kind == "Cicada" && !plan.credentialId.Equal(state.credentialId))
}

// movedCredentialKey is the encryption key a provider update moves the
// stored inline credential onto, or "": the planned key when it differs
// from the one the credential rests under (both known), and `unchanged`
// — the credential, its parts, where it is sent (credentialReentered
// and `credential_id`) and its source (no credential file in state) all
// stay as they are. Such a move goes through the provider's own
// Update*ProviderEncryptionKey (providerRequests), which re-encrypts
// the stored credential under the new key without it being sent: any
// admin may do that (but on a key provider the app secrets load
// through), while Core counts a re-sent credential as a credential
// change (on a key provider encryption keys live on, a super admin's),
// verifies it again against a `Cicada` remote, and resyncs a filesystem
// provider's sourced filesystems.
func movedCredentialKey(planned, prior types.String, unchanged bool) string {
	if !unchanged || planned.IsNull() || planned.IsUnknown() || prior.IsNull() || prior.IsUnknown() ||
		planned.Equal(prior) {
		return ""
	}
	return planned.ValueString()
}

// providerRequests is what a provider resource's Update sends: `move`
// (its Update*ProviderEncryptionKey) moving the stored inline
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
}

var (
	nodeNameRules       = nameRules{kind: "node", component: true}
	filesystemNameRules = nameRules{kind: "filesystem", component: true, reserved: ",|;?\r\n",
		why: "they separate mount specs, their parameters and hook selectors, and start the query of a cicada:// path"}
	environmentNameRules = nameRules{kind: "environment", component: true, reserved: "+,&|;?=\r\n",
		why: "they separate specs, their parameters and the environment lists of mount specs, CICADA_ENVIRONMENTS " +
			"and cicada:// paths"}
	secretNameRules = nameRules{kind: "secret", secret: true}
)

func (r nameRules) Description(context.Context) string {
	switch {
	case r.secret:
		return "must survive env file syntax (no `=` or line breaks, not starting with `#`, `export ` or a byte " +
			"order mark) and must not contain `:`"
	case r.reserved != "":
		return "must be a single path component (not `.` or `..`, without `/` or NUL characters) without any of " +
			r.listed() + " or line breaks"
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

// filesystemId checks an attribute taking a filesystem id: Core
// resolves only ids (`fs_...`) there, so a name fails the apply.
var filesystemId = stringvalidator.RegexMatches(
	regexp.MustCompile(`^fs_\S+$`),
	"must be a filesystem id (`fs_...`), not a name: reference `cicada_filesystem.<name>.id` "+
		"or the `cicada_filesystem` data source's `id`",
)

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

// permRegex validates file permissions: 3 or 4 octal digits.
var permRegex = regexp.MustCompile(`^[0-7]{3,4}$`)

// permToInt parses an octal permission string: nil when the value is
// null / unknown, an error when it is not octal (permRegex normally
// rules that out before it gets here).
func permToInt(v types.String) (*int64, error) {
	if v.IsNull() || v.IsUnknown() {
		return nil, nil
	}
	i, err := strconv.ParseInt(v.ValueString(), 8, 64)
	if err != nil {
		return nil, fmt.Errorf("%q is not an octal permission: %w", v.ValueString(), err)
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
// from state; any other error is reported as "Failed to read <label>".
// The entity is only returned when the resource is still live.
func readEntity[T any](ctx context.Context, c *client.Client, reqType string, params any, label string, res *resource.ReadResponse) (*T, bool) {
	var out T
	if err := c.Read(ctx, reqType, params, &out); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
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
