package provider

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// A key as a buyer pastes it: three base64url parts. The fake Core
// verifies nothing, so any text does.
const testSupporterKey = "qGF2AWFr.B569urTv.NUVlvQ9t"

// supporterStored is what Core says once a key naming "Acme Corp" (an
// organization, as mogh_supporter's fixture has it) is stored: id is
// the key's own id, from its payload.
func supporterStored(id string) client.SupporterKeyInfo {
	return client.SupporterKeyInfo{Source: "Stored", Supporter: &client.SupporterKeyPayload{
		Version: 1, RootKeyId: "fe812c12f3ab4ce6", Id: id, App: "cicada", Name: "Acme Corp", Tier: "organization",
		Since: "2025-01-15", Covers: "2027-09-30",
	}}
}

// supporterKeyPlanned is the plan of a create: the key configured,
// everything Core fills unknown.
func supporterKeyPlanned() supporterKeyModel {
	return supporterKeyModel{
		Id: types.StringUnknown(), Key: types.StringValue(testSupporterKey),
		KeyWo: types.StringNull(), KeyWoVersion: types.Int64Null(),
		supporterKeyInfoModel: supporterKeyInfoModel{
			Name: types.StringUnknown(), Tier: types.StringUnknown(), Since: types.StringUnknown(),
			Covers: types.StringUnknown(), KeyId: types.StringUnknown(), RootKeyId: types.StringUnknown(),
			Problem: types.StringUnknown(),
		},
	}
}

// TestSupporterKeyLifecycle checks the key resource against Core's
// supporter api: a create sends the key alone and records the supporter
// Core names; a refresh keeps the resource while the stored key is the
// one it set (warning about a key which stopped verifying), reports it
// gone when the key was removed or replaced on the Supporter settings tab, and
// adopts whatever is stored after an import; a destroy removes the key.
func TestSupporterKeyLifecycle(t *testing.T) {
	ctx := context.Background()
	info := supporterStored("0190a3c2-7b6a-7cc2-b1f0-4a5d9e3c8f21")
	fake, c := newFakeCore(t, map[string]fakeHandler{
		// Both answer with what is stored now (info changes below).
		"/supporter/write/SetSupporterKey":    func(map[string]any) (int, any) { return http.StatusOK, info },
		"/supporter/read/GetSupporterKeyInfo": func(map[string]any) (int, any) { return http.StatusOK, info },
		"/supporter/write/DeleteSupporterKey": respond(client.SupporterKeyInfo{Source: "None"}),
	})
	r := &supporterKeyResource{baseResource{client: c}}

	out, stored, diags := runCreate(t, r, supporterKeyPlanned())
	if diags.HasError() || !stored {
		t.Fatalf("create: %v", diags)
	}
	if paths := strings.Join(fake.paths(), ","); paths != "/supporter/write/SetSupporterKey" {
		t.Errorf("create requests: %s", paths)
	}
	if sent := fake.sent("/supporter/write/SetSupporterKey"); keysOf(sent) != "key" || sent["key"] != testSupporterKey {
		t.Errorf("create sent %v", sent)
	}
	if out.Id.ValueString() != supporterKeyId || out.Key.ValueString() != testSupporterKey || !out.KeyWo.IsNull() ||
		out.Name.ValueString() != "Acme Corp" || out.Tier.ValueString() != "organization" ||
		out.Since.ValueString() != "2025-01-15" || out.Covers.ValueString() != "2027-09-30" ||
		out.KeyId.ValueString() != info.Supporter.Id || out.RootKeyId.ValueString() != "fe812c12f3ab4ce6" ||
		!out.Problem.IsNull() {
		t.Errorf("create state %+v", out)
	}

	// The same key stored: kept, and the key in state untouched.
	fake.reset()
	read, kept, diags := runRead(t, r, out)
	if diags.HasError() || !kept || len(diags.Warnings()) != 0 {
		t.Fatalf("read: kept=%v %v", kept, diags)
	}
	if read.Key.ValueString() != testSupporterKey || read.KeyId.ValueString() != info.Supporter.Id {
		t.Errorf("read state %+v", read)
	}
	if paths := strings.Join(fake.paths(), ","); paths != "/supporter/read/GetSupporterKeyInfo" {
		t.Errorf("read requests: %s", paths)
	}

	// The key stopped verifying under this release: kept, reported,
	// and the refresh warns.
	problem := "The root key fe812c12f3ab4ce6 is not trusted"
	info.Problem = &problem
	read, kept, diags = runRead(t, r, out)
	if diags.HasError() || !kept || len(diags.Warnings()) != 1 || !strings.Contains(diags.Warnings()[0].Detail(), problem) {
		t.Fatalf("read with a problem: kept=%v %v", kept, diags)
	}
	if read.Problem.ValueString() != problem || read.Name.ValueString() != "Acme Corp" {
		t.Errorf("read state with a problem %+v", read)
	}
	info.Problem = nil

	// The stored key's payload no longer decodes on this Core: kept,
	// with what the key names (its id included) as recorded, so a
	// replacement is still told apart later.
	info = client.SupporterKeyInfo{Source: "Stored", Problem: &problem}
	read, kept, diags = runRead(t, r, out)
	if diags.HasError() || !kept || len(diags.Warnings()) != 1 {
		t.Fatalf("read with an undecodable payload: kept=%v %v", kept, diags)
	}
	if read.KeyId.ValueString() != out.KeyId.ValueString() || read.Name.ValueString() != "Acme Corp" ||
		read.Problem.ValueString() != problem {
		t.Errorf("read state with an undecodable payload %+v", read)
	}

	// Another key set on the Supporter settings tab: gone (the next apply sets
	// the configured key again), and a destroy leaves that key alone.
	info = supporterStored("0190a3c2-0000-7cc2-b1f0-4a5d9e3c8f21")
	if _, kept, diags = runRead(t, r, out); diags.HasError() || kept {
		t.Errorf("read with another key stored: kept=%v %v", kept, diags)
	}
	s := resourceSchemaOf(t, r)
	fake.reset()
	var del resource.DeleteResponse
	r.Delete(ctx, resource.DeleteRequest{State: stateOf(t, s, out)}, &del)
	if del.Diagnostics.HasError() {
		t.Fatal(del.Diagnostics)
	}
	if paths := strings.Join(fake.paths(), ","); paths != "/supporter/read/GetSupporterKeyInfo" {
		t.Errorf("delete requests with another key stored: %s", paths)
	}

	// Removed there: gone, and nothing to destroy.
	info = client.SupporterKeyInfo{Source: "None"}
	if _, kept, diags = runRead(t, r, out); diags.HasError() || kept {
		t.Errorf("read without a key: kept=%v %v", kept, diags)
	}
	fake.reset()
	del = resource.DeleteResponse{}
	r.Delete(ctx, resource.DeleteRequest{State: stateOf(t, s, out)}, &del)
	if del.Diagnostics.HasError() {
		t.Fatal(del.Diagnostics)
	}
	if paths := strings.Join(fake.paths(), ","); paths != "/supporter/read/GetSupporterKeyInfo" {
		t.Errorf("delete requests without a key: %s", paths)
	}

	// A changed key: set in place, and what it names recorded.
	info = supporterStored("0190a3c2-1111-7cc2-b1f0-4a5d9e3c8f21")
	planned := out
	planned.Key = types.StringValue("another.key.pasted")
	planned.supporterKeyInfoModel = supporterKeyPlanned().supporterKeyInfoModel
	fake.reset()
	updated, diags := runUpdate(t, r, out, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if sent := fake.sent("/supporter/write/SetSupporterKey"); keysOf(sent) != "key" || sent["key"] != "another.key.pasted" {
		t.Errorf("update sent %v", sent)
	}
	if updated.Key.ValueString() != "another.key.pasted" || updated.KeyId.ValueString() != info.Supporter.Id {
		t.Errorf("update state %+v", updated)
	}

	// Imported (no key id in state): whatever is stored is adopted,
	// and the key itself stays unknown to Terraform.
	info = supporterStored("0190a3c2-0000-7cc2-b1f0-4a5d9e3c8f21")
	imported := supporterKeyModel{Id: types.StringValue(supporterKeyId)}
	read, kept, diags = runRead(t, r, imported)
	if diags.HasError() || !kept {
		t.Fatalf("read after import: kept=%v %v", kept, diags)
	}
	if read.KeyId.ValueString() != info.Supporter.Id || !read.Key.IsNull() || read.Name.ValueString() != "Acme Corp" {
		t.Errorf("read state after import %+v", read)
	}

	// The key set is the one stored: a destroy removes it.
	info = supporterStored(updated.KeyId.ValueString())
	fake.reset()
	del = resource.DeleteResponse{}
	r.Delete(ctx, resource.DeleteRequest{State: stateOf(t, s, updated)}, &del)
	if del.Diagnostics.HasError() {
		t.Fatal(del.Diagnostics)
	}
	if paths := strings.Join(fake.paths(), ","); paths != "/supporter/read/GetSupporterKeyInfo,/supporter/write/DeleteSupporterKey" {
		t.Errorf("delete requests: %s", paths)
	}
}

// TestSupporterKeyWriteOnly checks the twin: the key travels from the
// configuration and never lands in state, on a create and on an update
// with a new version.
func TestSupporterKeyWriteOnly(t *testing.T) {
	info := supporterStored("0190a3c2-7b6a-7cc2-b1f0-4a5d9e3c8f21")
	fake, c := newFakeCore(t, map[string]fakeHandler{"/supporter/write/SetSupporterKey": respond(info)})
	r := &supporterKeyResource{baseResource{client: c}}

	planned := supporterKeyPlanned()
	planned.Key = types.StringNull()
	planned.KeyWo, planned.KeyWoVersion = types.StringValue("first"), types.Int64Value(1)
	out, stored, diags := runCreate(t, r, planned)
	if diags.HasError() || !stored {
		t.Fatalf("create: %v", diags)
	}
	if sent := fake.sent("/supporter/write/SetSupporterKey"); sent["key"] != "first" {
		t.Errorf("create sent %v", sent)
	}
	if !out.Key.IsNull() || !out.KeyWo.IsNull() || out.KeyWoVersion.ValueInt64() != 1 || out.Name.ValueString() != "Acme Corp" {
		t.Errorf("create state %+v", out)
	}

	planned = out
	planned.KeyWo, planned.KeyWoVersion = types.StringValue("second"), types.Int64Value(2)
	fake.reset()
	out, diags = runUpdate(t, r, out, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if sent := fake.sent("/supporter/write/SetSupporterKey"); sent["key"] != "second" {
		t.Errorf("update sent %v", sent)
	}
	if !out.KeyWo.IsNull() || out.KeyWoVersion.ValueInt64() != 2 {
		t.Errorf("update state %+v", out)
	}
}

// TestSupporterKeyRefused checks Core's refusals reach the user with
// what to do: a 403 names the admin key the api takes, a 400 (a
// key which does not verify) passes Core's reason on. Nothing is
// recorded either way: Core changed nothing.
func TestSupporterKeyRefused(t *testing.T) {
	for _, c := range []struct {
		status  int
		message string
		hint    string
	}{
		{http.StatusForbidden, "Only admins can manage the supporter key", "an admin's api key or signing key"},
		{http.StatusBadRequest, "Invalid supporter key | The root signature does not verify", "The root signature does not verify"},
	} {
		_, cl := newFakeCore(t, map[string]fakeHandler{"/supporter/write/SetSupporterKey": apiError(c.status, c.message)})
		r := &supporterKeyResource{baseResource{client: cl}}
		_, stored, diags := runCreate(t, r, supporterKeyPlanned())
		if stored || !diags.HasError() || !errorsContain(diags, c.hint) {
			t.Errorf("%d: stored=%v %v", c.status, stored, diags)
		}
	}
}

// TestSupporterKeyPlanChecks checks the key is given in exactly one
// form, and not blank.
func TestSupporterKeyPlanChecks(t *testing.T) {
	cases := []struct {
		name string
		set  map[string]tftypes.Value
		ok   bool
	}{
		{"key", map[string]tftypes.Value{"key": tfString(testSupporterKey)}, true},
		{"twin", map[string]tftypes.Value{"key_wo": tfString(testSupporterKey), "key_wo_version": tftypes.NewValue(tftypes.Number, 1)}, true},
		{"neither", map[string]tftypes.Value{}, false},
		{"both", map[string]tftypes.Value{"key": tfString(testSupporterKey), "key_wo": tfString(testSupporterKey), "key_wo_version": tftypes.NewValue(tftypes.Number, 1)}, false},
		{"twin without a version", map[string]tftypes.Value{"key_wo": tfString(testSupporterKey)}, false},
		{"blank key", map[string]tftypes.Value{"key": tfString(" \n")}, false},
		{"empty key", map[string]tftypes.Value{"key": tfString("")}, false},
		{"blank twin", map[string]tftypes.Value{"key_wo": tfString(" "), "key_wo_version": tftypes.NewValue(tftypes.Number, 1)}, false},
	}
	for _, c := range cases {
		errs := validateConfig(t, "cicada_supporter_key", &supporterKeyResource{}, c.set)
		if c.ok && len(errs) > 0 {
			t.Errorf("%s: %v", c.name, errs)
		}
		if !c.ok && len(errs) == 0 {
			t.Errorf("%s: accepted, Core refuses it", c.name)
		}
	}
}

// echoBranding answers SetSupporterBranding with the branding sent, as
// Core does with the branding it keeps.
func echoBranding(params map[string]any) (int, any) { return http.StatusOK, params["branding"] }

// TestSupporterBrandingLifecycle checks the branding resource sends
// exactly what is set (the unset left out, the flags always), records
// the branding Core keeps, refreshes it, and clears it on destroy.
func TestSupporterBrandingLifecycle(t *testing.T) {
	ctx := context.Background()
	stored := client.SupporterBranding{Icon: ptr("/logo.svg"), IconHeight: ptr[int64](32), UppercaseName: true}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/supporter/write/SetSupporterBranding": echoBranding,
		"/supporter/read/GetSupporterBranding":  respond(stored),
	})
	r := &supporterBrandingResource{baseResource{client: c}}

	planned := supporterBrandingModel{
		Id: types.StringUnknown(), Icon: types.StringValue("https://acme.example/logo.png"),
		IconWidth: types.Int64Value(120), IconHeight: types.Int64Value(24), Link: types.StringValue("https://acme.example"),
		ReplaceHome: types.BoolValue(true), HideName: types.BoolValue(true), UppercaseName: types.BoolValue(false),
	}
	out, set, diags := runCreate(t, r, planned)
	if diags.HasError() || !set {
		t.Fatalf("create: %v", diags)
	}
	sent := fake.sent("/supporter/write/SetSupporterBranding")
	if keysOf(sent) != "branding" {
		t.Fatalf("create sent %v", sent)
	}
	branding := sent["branding"].(map[string]any)
	if keysOf(branding) != "hide_name,icon,icon_height,icon_width,link,replace_home,uppercase_name" ||
		branding["icon"] != "https://acme.example/logo.png" || branding["icon_width"] != 120.0 ||
		branding["icon_height"] != 24.0 || branding["link"] != "https://acme.example" ||
		branding["replace_home"] != true || branding["hide_name"] != true || branding["uppercase_name"] != false {
		t.Errorf("create sent branding %v", branding)
	}
	if out.Id.ValueString() != supporterBrandingId || out.Icon.ValueString() != "https://acme.example/logo.png" ||
		out.IconWidth.ValueInt64() != 120 || out.IconHeight.ValueInt64() != 24 ||
		out.Link.ValueString() != "https://acme.example" || !out.ReplaceHome.ValueBool() || !out.HideName.ValueBool() ||
		out.UppercaseName.ValueBool() {
		t.Errorf("create state %+v", out)
	}

	// Nothing set: the default, with the unset left out.
	fake.reset()
	empty := supporterBrandingModel{
		Id: types.StringUnknown(), Icon: types.StringNull(), IconWidth: types.Int64Null(), IconHeight: types.Int64Null(),
		Link: types.StringNull(), ReplaceHome: types.BoolValue(false), HideName: types.BoolValue(false),
		UppercaseName: types.BoolValue(false),
	}
	out, set, diags = runCreate(t, r, empty)
	if diags.HasError() || !set {
		t.Fatalf("create default: %v", diags)
	}
	branding = fake.sent("/supporter/write/SetSupporterBranding")["branding"].(map[string]any)
	if keysOf(branding) != "hide_name,replace_home,uppercase_name" {
		t.Errorf("create default sent %v", branding)
	}
	if !out.Icon.IsNull() || !out.IconWidth.IsNull() || !out.IconHeight.IsNull() || !out.Link.IsNull() ||
		out.ReplaceHome.ValueBool() || out.HideName.ValueBool() || out.UppercaseName.ValueBool() {
		t.Errorf("create default state %+v", out)
	}

	// An update sends the planned branding whole, and records it.
	planned = out
	planned.Icon, planned.IconWidth, planned.UppercaseName = types.StringValue("/logo.svg"), types.Int64Value(64), types.BoolValue(true)
	fake.reset()
	out, diags = runUpdate(t, r, out, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	branding = fake.sent("/supporter/write/SetSupporterBranding")["branding"].(map[string]any)
	if keysOf(branding) != "hide_name,icon,icon_width,replace_home,uppercase_name" || branding["icon"] != "/logo.svg" ||
		branding["icon_width"] != 64.0 || branding["uppercase_name"] != true {
		t.Errorf("update sent %v", branding)
	}
	if out.Icon.ValueString() != "/logo.svg" || out.IconWidth.ValueInt64() != 64 || !out.IconHeight.IsNull() || !out.UppercaseName.ValueBool() {
		t.Errorf("update state %+v", out)
	}

	// A refresh takes what Core keeps, whatever state held.
	fake.reset()
	read, kept, diags := runRead(t, r, out)
	if diags.HasError() || !kept {
		t.Fatalf("read: kept=%v %v", kept, diags)
	}
	if paths := strings.Join(fake.paths(), ","); paths != "/supporter/read/GetSupporterBranding" {
		t.Errorf("read requests: %s", paths)
	}
	if read.Id.ValueString() != supporterBrandingId || read.Icon.ValueString() != "/logo.svg" || !read.IconWidth.IsNull() ||
		read.IconHeight.ValueInt64() != 32 || !read.Link.IsNull() || read.ReplaceHome.ValueBool() ||
		read.HideName.ValueBool() || !read.UppercaseName.ValueBool() {
		t.Errorf("read state %+v", read)
	}

	// A destroy clears it: the default goes out.
	fake.reset()
	s := resourceSchemaOf(t, r)
	var del resource.DeleteResponse
	r.Delete(ctx, resource.DeleteRequest{State: stateOf(t, s, read)}, &del)
	if del.Diagnostics.HasError() {
		t.Fatal(del.Diagnostics)
	}
	branding = fake.sent("/supporter/write/SetSupporterBranding")["branding"].(map[string]any)
	if keysOf(branding) != "hide_name,replace_home,uppercase_name" || branding["replace_home"] != false ||
		branding["hide_name"] != false || branding["uppercase_name"] != false {
		t.Errorf("delete sent %v", branding)
	}
}

// TestSupporterBrandingRefused checks Core's 400 for a branding set
// while no organization's or sponsor's key is in use tells the user to
// set the key first, and the 403 names the admin key.
func TestSupporterBrandingRefused(t *testing.T) {
	for _, c := range []struct {
		status  int
		message string
		hint    string
	}{
		{http.StatusBadRequest, "Branding is for the supporter keys of organizations and sponsors: no such key is in use and verifies", "depends_on"},
		{http.StatusForbidden, "Only admins can manage the supporter key", "an admin's api key or signing key"},
	} {
		_, cl := newFakeCore(t, map[string]fakeHandler{"/supporter/write/SetSupporterBranding": apiError(c.status, c.message)})
		r := &supporterBrandingResource{baseResource{client: cl}}
		planned := supporterBrandingModel{
			Id: types.StringUnknown(), Icon: types.StringValue("/logo.svg"), IconWidth: types.Int64Null(),
			IconHeight: types.Int64Null(), Link: types.StringNull(), ReplaceHome: types.BoolValue(true),
			HideName: types.BoolValue(false), UppercaseName: types.BoolValue(false),
		}
		_, set, diags := runCreate(t, r, planned)
		if set || !diags.HasError() || !errorsContain(diags, c.hint) || !errorsContain(diags, c.message) {
			t.Errorf("%d: set=%v %v", c.status, set, diags)
		}
	}
}

// TestSupporterBrandingPlanChecks checks the icon, link and size rules
// of mogh_supporter's branding.rs (what Core refuses with 400, or
// trims) fail at plan time, and the accepted forms pass.
func TestSupporterBrandingPlanChecks(t *testing.T) {
	icon := func(v string) map[string]tftypes.Value { return map[string]tftypes.Value{"icon": tfString(v)} }
	link := func(v string) map[string]tftypes.Value { return map[string]tftypes.Value{"link": tfString(v)} }
	size := func(name string, v int64) map[string]tftypes.Value {
		return map[string]tftypes.Value{name: tftypes.NewValue(tftypes.Number, v)}
	}
	uploaded := func(mediaType string, n int) string {
		return "data:" + mediaType + ";base64," + base64.StdEncoding.EncodeToString(make([]byte, n))
	}
	cases := []struct {
		name string
		set  map[string]tftypes.Value
		ok   bool
	}{
		{"nothing", map[string]tftypes.Value{}, true},
		{"https icon", icon("https://acme.example/logo.png"), true},
		{"http icon", icon("http://acme.example/logo.png"), true},
		{"icon with query", icon("https://acme.example/logo?v=2#x"), true},
		{"path icon", icon("/logo.svg"), true},
		{"other origin path", icon("//evil.example/logo.svg"), false},
		{"backslash origin path", icon(`/\evil.example/logo.svg`), false},
		{"url without a host", icon("https://"), false},
		{"url without a host, a path", icon("https:///logo.png"), false},
		{"other scheme", icon("ftp://acme.example/logo.png"), false},
		{"uppercase scheme", icon("HTTPS://acme.example/logo.png"), false},
		{"relative path", icon("logo.svg"), false},
		{"padded icon", icon(" https://acme.example/logo.png"), false},
		{"empty icon", icon(""), false},
		{"icon with a space", icon("https://acme.example/my logo.png"), false},
		{"icon with a newline", icon("https://acme.example/logo.png\n"), false},
		{"longest url", icon("https://" + strings.Repeat("a", maxIconUrlLength-len("https://"))), true},
		{"url too long", icon("https://" + strings.Repeat("a", maxIconUrlLength-len("https://")+1)), false},
		{"uploaded png", icon(uploaded("image/png", 100)), true},
		{"uploaded svg", icon(uploaded("image/svg+xml", 100)), true},
		{"uploaded html", icon(uploaded("text/html", 100)), false},
		{"uploaded without base64", icon("data:image/png,abc"), false},
		{"uploaded bad base64", icon("data:image/png;base64,***"), false},
		{"uploaded unpadded base64", icon("data:image/png;base64,iVBORw0KGgo"), false},
		{"uploaded empty", icon("data:image/png;base64,"), false},
		{"uploaded largest", icon(uploaded("image/png", maxIconBytes)), true},
		{"uploaded too large", icon(uploaded("image/png", maxIconBytes+1)), false},
		{"smallest width", size("icon_width", 8), true},
		{"width too small", size("icon_width", 7), false},
		{"largest width", size("icon_width", 240), true},
		{"width too large", size("icon_width", 241), false},
		{"largest height", size("icon_height", 56), true},
		{"height too large", size("icon_height", 57), false},
		{"height too small", size("icon_height", 0), false},
		{"https link", link("https://acme.example"), true},
		{"http link", link("http://acme.example/about?x=1"), true},
		{"javascript link", link("javascript:alert(1)"), false},
		{"data link", link("data:text/html;base64,PGI+"), false},
		{"path link", link("/about"), false},
		{"link without a host", link("https://"), false},
		{"padded link", link("https://acme.example "), false},
		{"empty link", link(""), false},
		{"link too long", link("https://" + strings.Repeat("a", maxLinkLength-len("https://")+1)), false},
		{"hidden name with an icon", merge(icon("/logo.svg"), map[string]tftypes.Value{"hide_name": tfBool(true)}), true},
		{"hidden name without an icon", map[string]tftypes.Value{"hide_name": tfBool(true)}, false},
		{"shown name without an icon", map[string]tftypes.Value{"hide_name": tfBool(false)}, true},
		{"hidden name, icon not known yet", map[string]tftypes.Value{"hide_name": tfBool(true), "icon": tfUnknownString()}, true},
	}
	for _, c := range cases {
		errs := validateConfig(t, "cicada_supporter_branding", &supporterBrandingResource{}, c.set)
		if c.ok && len(errs) > 0 {
			t.Errorf("%s: %v", c.name, errs)
		}
		if !c.ok && len(errs) == 0 {
			t.Errorf("%s: accepted, Core refuses or changes it", c.name)
		}
	}
}

// TestSupporterDataSources checks both data sources read Core's
// answers through, the key's without a key included.
func TestSupporterDataSources(t *testing.T) {
	info := supporterStored("0190a3c2-7b6a-7cc2-b1f0-4a5d9e3c8f21")
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/supporter/read/GetSupporterKeyInfo": respond(info),
		"/supporter/read/GetSupporterBranding": respond(client.SupporterBranding{
			Icon: ptr("https://acme.example/logo.png"), IconWidth: ptr[int64](120), Link: ptr("https://acme.example"),
			ReplaceHome: true,
		}),
	})

	state, diags := runDataSource(t, &supporterKeyDataSource{baseDataSource{client: c}}, nil)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if stringAt(t, state, "id").ValueString() != supporterKeyId || stringAt(t, state, "source").ValueString() != "Stored" ||
		stringAt(t, state, "name").ValueString() != "Acme Corp" || stringAt(t, state, "tier").ValueString() != "organization" ||
		stringAt(t, state, "key_id").ValueString() != info.Supporter.Id || !stringAt(t, state, "problem").IsNull() {
		t.Errorf("supporter key data source: %v", state.Raw)
	}

	_, c = newFakeCore(t, map[string]fakeHandler{
		"/supporter/read/GetSupporterKeyInfo": respond(client.SupporterKeyInfo{Source: "None"}),
	})
	state, diags = runDataSource(t, &supporterKeyDataSource{baseDataSource{client: c}}, nil)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if stringAt(t, state, "source").ValueString() != "None" || !stringAt(t, state, "name").IsNull() || !stringAt(t, state, "key_id").IsNull() {
		t.Errorf("supporter key data source without a key: %v", state.Raw)
	}

	_, c = newFakeCore(t, map[string]fakeHandler{
		"/supporter/read/GetSupporterBranding": respond(client.SupporterBranding{
			Icon: ptr("https://acme.example/logo.png"), IconWidth: ptr[int64](120), Link: ptr("https://acme.example"),
			ReplaceHome: true,
		}),
	})
	state, diags = runDataSource(t, &supporterBrandingDataSource{baseDataSource{client: c}}, nil)
	if diags.HasError() {
		t.Fatal(diags)
	}
	var width, height types.Int64
	attributeAt(t, state, "icon_width", &width)
	attributeAt(t, state, "icon_height", &height)
	var replaceHome, hideName types.Bool
	attributeAt(t, state, "replace_home", &replaceHome)
	attributeAt(t, state, "hide_name", &hideName)
	if stringAt(t, state, "id").ValueString() != supporterBrandingId ||
		stringAt(t, state, "icon").ValueString() != "https://acme.example/logo.png" || width.ValueInt64() != 120 ||
		!height.IsNull() || stringAt(t, state, "link").ValueString() != "https://acme.example" ||
		!replaceHome.ValueBool() || hideName.ValueBool() {
		t.Errorf("supporter branding data source: %v", state.Raw)
	}
}
