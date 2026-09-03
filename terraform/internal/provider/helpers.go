package provider

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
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

// permRegex validates file permissions: 3 or 4 octal digits.
var permRegex = regexp.MustCompile(`^[0-7]{3,4}$`)

// permToInt parses an octal permission string for a request body:
// nil when the value is null / unknown.
func permToInt(v types.String) *int64 {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	// Validated by permRegex, so this cannot fail.
	i, err := strconv.ParseInt(v.ValueString(), 8, 64)
	if err != nil {
		return nil
	}
	return &i
}

// permString converts an API permission value to an octal string. The prior
// (config / state) spelling is kept when it denotes the same bits, so
// "644" does not flip to "0644" in state.
func permString(perm *uint16, prior types.String) types.String {
	if perm == nil {
		return types.StringNull()
	}
	if p := permToInt(prior); p != nil && *p == int64(*perm) {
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
	state := permToInt(req.StateValue)
	config := permToInt(req.ConfigValue)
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
