package provider

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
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
// server may fill it in on the next write.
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

func (m useStateUnlessChanged) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	if m.keepState(ctx, req.Plan, req.State, req.PlanValue, req.StateValue, req.ConfigValue, &res.Diagnostics) {
		res.PlanValue = req.StateValue
	}
}

func (m useStateUnlessChanged) PlanModifyInt64(ctx context.Context, req planmodifier.Int64Request, res *planmodifier.Int64Response) {
	if m.keepState(ctx, req.Plan, req.State, req.PlanValue, req.StateValue, req.ConfigValue, &res.Diagnostics) {
		res.PlanValue = req.StateValue
	}
}

// The provider / key kinds the API accepts, spelled once for the
// `kind` validators (the per-kind predicates below name the kinds
// they apply to explicitly).
var (
	secretProviderKinds = []string{"Vault", "Barbican", "Bitwarden"}
	keyProviderKinds    = []string{"OvhKms", "Barbican", "Vault", "Bitwarden"}
	encryptionKeyKinds  = []string{"Memory", "Disk", "Database", "External"}
)

// kindUsesAuthEndpoint reports whether a secret / key provider kind
// takes `auth_endpoint`: the Keystone identity endpoint for Barbican
// (required), the identity server override for Bitwarden (optional).
// Shared by both provider resources so their validation and update
// bodies agree on which kinds the field is sent for.
func kindUsesAuthEndpoint(kind string) bool {
	return kind == "Barbican" || kind == "Bitwarden"
}

// validateBitwardenCredential checks the two-part Bitwarden
// credential of a secret / key provider: `credential_id` is
// required, an inline `credential` needs `password`, and `password`
// belongs to Bitwarden alone (refused for every other kind).
// `resource` names the resource in diagnostics ("secret" / "key").
// Shared by both provider resources so their rules cannot drift.
func validateBitwardenCredential(kind string, credentialId, credential, password types.String, resource string, diags *diag.Diagnostics) {
	if kind != "Bitwarden" {
		if !password.IsNull() {
			diags.AddAttributeError(path.Root("password"), "Config is only valid for Bitwarden "+resource+" providers",
				"`password` (the account master password) only applies to `Bitwarden` providers.")
		}
		return
	}
	if credentialId.IsNull() {
		diags.AddAttributeError(path.Root("kind"), "Missing Bitwarden connection config",
			"`Bitwarden` providers require `credential_id` (the personal API key client id).")
	}
	// `password` without `credential` is a schema validator
	// (AlsoRequires); the reverse pairing is kind dependent.
	if !credential.IsNull() && password.IsNull() {
		diags.AddAttributeError(path.Root("password"), "Missing Bitwarden master password",
			"`Bitwarden` providers storing the credential inline require `password` alongside `credential` (a `token_path` file carries both parts).")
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

// cidrWhitelistValidators are the element validators every
// `cidr_whitelist` set shares. The API trims each entry and 400s a
// whitelist it cannot parse, so an entry it would normalize (padded
// with whitespace) or reject has to fail at plan time instead of
// leaving a half-applied user / device behind.
func cidrWhitelistValidators() []validator.Set {
	return []validator.Set{setvalidator.ValueStringsAre(noSurroundingSpace, cidrOrIp{})}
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
// record either 404s (filesystems, environments) or returns the
// record with `archived` set (nodes, secrets, keys, providers).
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

// archivedError reports a data source lookup that landed on an
// archived (soft-deleted) record, which must not read as live.
func archivedError(label, id string, diags *diag.Diagnostics) {
	diags.AddError(label+" not found (archived)",
		"The "+strings.ToLower(label)+" "+id+" is archived (soft-deleted). Restore or permanently delete it from the Archive page.")
}
