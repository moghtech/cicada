package provider

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// TestCapabilityCatalog checks the embedded catalog (capabilities.json,
// which the Rust code writes) parses, names each capability once as
// `area:verb`, and holds the capabilities the policy docs name, with
// the scope kinds the plan time check maps to policy scopes. A scope
// kind the check does not know fails here, so a new kind gets mapped
// (capabilityScopes) or knowingly left to Core.
func TestCapabilityCatalog(t *testing.T) {
	catalog, err := parseCapabilityCatalog(capabilityCatalogJson)
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog.byName) != len(catalog.entries) {
		t.Errorf("%d names for %d entries", len(catalog.byName), len(catalog.entries))
	}
	seen := map[string]bool{}
	for _, entry := range catalog.entries {
		if seen[entry.Capability] {
			t.Errorf("%s listed twice", entry.Capability)
		}
		seen[entry.Capability] = true
		if !capabilityName.MatchString(entry.Capability) {
			t.Errorf("%q is not `area:verb`", entry.Capability)
		}
		if entry.Description == "" {
			t.Errorf("%s has no description", entry.Capability)
		}
	}
	// The capabilities of the whole Core: no policy scope holds them.
	const unscoped = "global"
	for _, entry := range catalog.entries {
		if _, scoped := capabilityScopes[entry.ScopeKind]; !scoped && entry.ScopeKind != unscoped {
			t.Errorf("%s: scope kind %q is neither mapped to policy scopes nor %q", entry.Capability, entry.ScopeKind, unscoped)
		}
	}
	for name, scope := range map[string]string{
		"secret:read": "environment", "secret:purge": "environment", "file:move": "filesystem",
		"checkpoint:update": "container", "encryption_key:wrap": "encryption_key", "policy:read": "managed_group",
		"encryption_key:custody": "encryption_key", "environment:create": "global", "provider:create": "global",
		"provider:attach": "provider", "device:credential": "managed_group", "user:create": "managed_group",
	} {
		entry, ok := catalog.byName[name]
		if !ok {
			t.Errorf("%s missing", name)
			continue
		}
		if entry.ScopeKind != scope {
			t.Errorf("%s: scope kind %q, want %q", name, entry.ScopeKind, scope)
		}
	}
	if policyCapabilities.byName["secret:read"].Area != "secret" {
		t.Errorf("embedded catalog: secret:read %+v", policyCapabilities.byName["secret:read"])
	}
}

// TestCapabilityCatalogRefusesBrokenFiles checks parseCapabilityCatalog
// refuses what TestCapabilityCatalog relies on it refusing.
func TestCapabilityCatalogRefusesBrokenFiles(t *testing.T) {
	entry := func(name, area string) string {
		return `{"capability": "` + name + `", "area": "` + area + `", "scope_kind": "global", "control_plane": true, "description": "x"}`
	}
	for name, data := range map[string]string{
		"not json":       `{`,
		"empty":          `[]`,
		"no verb":        `[` + entry("secret", "secret") + `]`,
		"another area":   `[` + entry("secret:read", "file") + `]`,
		"capitals":       `[` + entry("Secret:Read", "Secret") + `]`,
		"listed twice":   `[` + entry("secret:read", "secret") + `, ` + entry("secret:read", "secret") + `]`,
		"padded":         `[` + entry(" secret:read", "secret") + `]`,
		"two separators": `[` + entry("secret:read:all", "secret") + `]`,
	} {
		if _, err := parseCapabilityCatalog([]byte(data)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := parseCapabilityCatalog([]byte(`[` + entry("secret:read", "secret") + `]`)); err != nil {
		t.Errorf("one capability: %v", err)
	}
}

// tfSetOf is a set of string values (eg. holding unknown ones).
func tfSetOf(values ...tftypes.Value) tftypes.Value {
	return tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, values)
}

// tfUnknownSet is a string set unknown as a whole (a reference not
// applied yet).
func tfUnknownSet() tftypes.Value {
	return tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, tftypes.UnknownValue)
}

// TestPolicyPlanTimeChecks runs the framework's config validation of
// cicada_policy: capabilities known to the catalog, each explicit one
// with a scope of its kind (a role's never checked, nor whether a role
// exists: a built-in one by name, a custom one by id, which Core
// resolves; only a spelling Core would trim), and scopes of ids or
// `"*"` alone, `environments` taking subtree entries too.
func TestPolicyPlanTimeChecks(t *testing.T) {
	base := map[string]tftypes.Value{"name": tfString("p")}
	with := func(set map[string]tftypes.Value) map[string]tftypes.Value { return merge(base, set) }
	caps := tfStringSet
	cases := []struct {
		name string
		set  map[string]tftypes.Value
		// want is "" for an accepted config, else a text the errors
		// must hold.
		want string
	}{
		{"nothing granted", base, ""},
		{"roles alone", with(map[string]tftypes.Value{"roles": tfStringSet("writer", "key-manager")}), ""},
		{"unknown role (Core checks)", with(map[string]tftypes.Value{"roles": tfStringSet("no-such-role")}), ""},
		{"custom role by id", with(map[string]tftypes.Value{"roles": tfStringSet("writer", "role_01j9zq3v6sk2m8f4d0c7b5a3e1")}), ""},
		{"custom role not known yet", with(map[string]tftypes.Value{"roles": tfSetOf(tfString("writer"), tfUnknownString())}), ""},
		{"built-in role by id (Core checks)", with(map[string]tftypes.Value{"roles": tfStringSet("role_of_writer")}), ""},
		{"padded role", with(map[string]tftypes.Value{"roles": tfStringSet("writer ")}), "whitespace"},
		{"empty role", with(map[string]tftypes.Value{"roles": tfStringSet("")}), "whitespace"},
		{"secret capability", with(map[string]tftypes.Value{"capabilities": caps("secret:read", "secret:purge"), "environments": tfStringSet("env_1")}), ""},
		{"secret capability over every environment", with(map[string]tftypes.Value{"capabilities": caps("secret:purge"), "environments": tfStringSet("*")}), ""},
		{"secret capability, environments not known yet", with(map[string]tftypes.Value{"capabilities": caps("secret:purge"), "environments": tfUnknownSet()}), ""},
		{"secret capability, environment id not known yet", with(map[string]tftypes.Value{"capabilities": caps("secret:purge"), "environments": tfSetOf(tfUnknownString())}), ""},
		{"secret capability without environments", with(map[string]tftypes.Value{"capabilities": caps("secret:purge")}), "`environments`"},
		{"secret capability with empty environments", with(map[string]tftypes.Value{"capabilities": caps("secret:purge"), "environments": tfStringSet()}), "`environments`"},
		{"secret capability over filesystems", with(map[string]tftypes.Value{"capabilities": caps("secret:read"), "filesystems": tfStringSet("fs_1")}), "`environments`"},
		{"file capability", with(map[string]tftypes.Value{"capabilities": caps("file:move"), "filesystems": tfStringSet("fs_1")}), ""},
		{"file capability over environments", with(map[string]tftypes.Value{"capabilities": caps("file:move"), "environments": tfStringSet("env_1")}), "`filesystems`"},
		{"checkpoint capability over environments", with(map[string]tftypes.Value{"capabilities": caps("checkpoint:update"), "environments": tfStringSet("env_1")}), ""},
		{"checkpoint capability over filesystems", with(map[string]tftypes.Value{"capabilities": caps("checkpoint:update"), "filesystems": tfStringSet("*")}), ""},
		{"checkpoint capability without a container", with(map[string]tftypes.Value{"capabilities": caps("checkpoint:update"), "encryption_keys": tfStringSet("*")}), "`environments` or `filesystems`"},
		{"wrap", with(map[string]tftypes.Value{"capabilities": caps("encryption_key:wrap"), "encryption_keys": tfStringSet("enckey_1")}), ""},
		{"wrap without keys", with(map[string]tftypes.Value{"capabilities": caps("encryption_key:wrap"), "environments": tfStringSet("*")}), "`encryption_keys`"},
		{"global capability", with(map[string]tftypes.Value{"capabilities": caps("role:read", "environment:create")}), ""},
		{"policy read", with(map[string]tftypes.Value{"capabilities": caps("policy:read"), "managed_groups": tfStringSet("ops")}), ""},
		{"policy read without managed groups", with(map[string]tftypes.Value{"capabilities": caps("policy:read")}), "`managed_groups`"},
		{"provider capability", with(map[string]tftypes.Value{"capabilities": caps("provider:attach"), "providers": tfStringSet("prov_1")}), ""},
		{"provider capability over every provider", with(map[string]tftypes.Value{"capabilities": caps("provider:attach"), "providers": tfStringSet("*")}), ""},
		{"provider capability without providers", with(map[string]tftypes.Value{"capabilities": caps("provider:attach"), "environments": tfStringSet("*")}), "`providers`"},
		{"key custody without keys", with(map[string]tftypes.Value{"capabilities": caps("encryption_key:custody"), "providers": tfStringSet("*")}), "`encryption_keys`"},
		{"identity capability", with(map[string]tftypes.Value{"capabilities": caps("device:credential", "user:create"), "managed_groups": tfStringSet("app-servers")}), ""},
		{"identity capability without managed groups", with(map[string]tftypes.Value{"capabilities": caps("user:create"), "groups": tfStringSet("*")}), "`managed_groups`"},
		{"roles and a capability", with(map[string]tftypes.Value{"roles": tfStringSet("writer"), "capabilities": caps("secret:purge"), "environments": tfStringSet("env_1")}), ""},
		{"capabilities not known yet", with(map[string]tftypes.Value{"capabilities": tfUnknownSet()}), ""},
		{"capability not known yet", with(map[string]tftypes.Value{"capabilities": tfSetOf(tfUnknownString())}), ""},
		{"unknown capability", with(map[string]tftypes.Value{"capabilities": caps("secret:write"), "environments": tfStringSet("*")}), "`secret:update`"},
		{"unknown area", with(map[string]tftypes.Value{"capabilities": caps("secrets:read"), "environments": tfStringSet("*")}), "the areas being"},
		{"no verb", with(map[string]tftypes.Value{"capabilities": caps("secret")}), "Unknown capability"},
		{"padded capability", with(map[string]tftypes.Value{"capabilities": caps(" secret:read"), "environments": tfStringSet("*")}), "Unknown capability"},
		{"role name as a capability", with(map[string]tftypes.Value{"capabilities": caps("writer")}), "Unknown capability"},
		{"every environment", with(map[string]tftypes.Value{"environments": tfStringSet("*")}), ""},
		{"environment ids", with(map[string]tftypes.Value{"environments": tfStringSet("env_1", "env_2")}), ""},
		{"every environment and an id", with(map[string]tftypes.Value{"environments": tfStringSet("*", "env_1")}), "every environment"},
		{"every environment and an id not known yet", with(map[string]tftypes.Value{"environments": tfSetOf(tfString("*"), tfUnknownString())}), "every environment"},
		{"environment path", with(map[string]tftypes.Value{"environments": tfStringSet("app/prod")}), "environment id"},
		{"environment subtree", with(map[string]tftypes.Value{"environments": tfStringSet("env_1/*")}), ""},
		{"environment and its subtree", with(map[string]tftypes.Value{"environments": tfStringSet("env_1", "env_1/*")}), ""},
		{"secret capability over a subtree", with(map[string]tftypes.Value{"capabilities": caps("secret:purge"), "environments": tfStringSet("env_1/*")}), ""},
		{"every environment and a subtree", with(map[string]tftypes.Value{"environments": tfStringSet("*", "env_1/*")}), "every environment"},
		{"subtree by path", with(map[string]tftypes.Value{"environments": tfStringSet("app/*")}), "Invalid subtree entry"},
		{"subtree of every environment", with(map[string]tftypes.Value{"environments": tfStringSet("*/*")}), "Invalid subtree entry"},
		{"subtree of a subtree", with(map[string]tftypes.Value{"environments": tfStringSet("env_1/*/*")}), "Invalid subtree entry"},
		{"filesystem subtree", with(map[string]tftypes.Value{"filesystems": tfStringSet("fs_1/*")}), "whole filesystem"},
		{"encryption key subtree", with(map[string]tftypes.Value{"encryption_keys": tfStringSet("enckey_1/*")}), "only a policy's `environments`"},
		{"provider subtree", with(map[string]tftypes.Value{"providers": tfStringSet("prov_1/*")}), "only a policy's `environments`"},
		{"every filesystem", with(map[string]tftypes.Value{"filesystems": tfStringSet("*")}), ""},
		{"every filesystem and an id", with(map[string]tftypes.Value{"filesystems": tfStringSet("*", "fs_1")}), "every filesystem"},
		{"filesystem name", with(map[string]tftypes.Value{"filesystems": tfStringSet("app")}), "filesystem id"},
		{"folder entry", with(map[string]tftypes.Value{"filesystems": tfStringSet("fs_1/certs/*")}), ""},
		{"file entry", with(map[string]tftypes.Value{"filesystems": tfStringSet("fs_1/certs/ca.pem")}), ""},
		{"folder and its contents", with(map[string]tftypes.Value{"filesystems": tfStringSet("fs_1/certs", "fs_1/certs/*")}), ""},
		{"filesystem and a path entry of another", with(map[string]tftypes.Value{"filesystems": tfStringSet("fs_1", "fs_2/certs/*")}), ""},
		{"file capability over a path entry", with(map[string]tftypes.Value{"capabilities": caps("file:read"), "filesystems": tfStringSet("fs_1/certs/*")}), ""},
		{"path entry not known yet", with(map[string]tftypes.Value{"filesystems": tfSetOf(tfUnknownString())}), ""},
		{"every filesystem and a path entry", with(map[string]tftypes.Value{"filesystems": tfStringSet("*", "fs_1/certs/*")}), "every filesystem"},
		{"path entry by name", with(map[string]tftypes.Value{"filesystems": tfStringSet("app/certs/*")}), "Invalid path entry"},
		{"path entry with a trailing slash", with(map[string]tftypes.Value{"filesystems": tfStringSet("fs_1/certs/")}), "Invalid path entry"},
		{"path entry with a star component", with(map[string]tftypes.Value{"filesystems": tfStringSet("fs_1/*/ca.pem")}), "Invalid path entry"},
		{"path entry of nothing", with(map[string]tftypes.Value{"filesystems": tfStringSet("fs_1/")}), "Invalid path entry"},
		{"environment path entry", with(map[string]tftypes.Value{"environments": tfStringSet("env_1/certs/*")}), "Invalid subtree entry"},
		{"encryption key path entry", with(map[string]tftypes.Value{"encryption_keys": tfStringSet("enckey_1/certs/*")}), "only a policy's `filesystems`"},
		{"provider path entry", with(map[string]tftypes.Value{"providers": tfStringSet("prov_1/certs")}), "only a policy's `filesystems`"},
		{"every key", with(map[string]tftypes.Value{"encryption_keys": tfStringSet("*")}), ""},
		{"every key and an id", with(map[string]tftypes.Value{"encryption_keys": tfStringSet("*", "enckey_1")}), "every encryption key"},
		{"every provider", with(map[string]tftypes.Value{"providers": tfStringSet("*")}), ""},
		{"provider ids", with(map[string]tftypes.Value{"providers": tfStringSet("prov_1", "prov_2")}), ""},
		{"every provider and an id", with(map[string]tftypes.Value{"providers": tfStringSet("*", "prov_1")}), "every provider"},
		{"provider name", with(map[string]tftypes.Value{"providers": tfStringSet("vault")}), "provider id"},
		{"everyone", with(map[string]tftypes.Value{"groups": tfStringSet("*")}), ""},
		{"everyone and a group", with(map[string]tftypes.Value{"groups": tfStringSet("*", "ops")}), "everyone"},
		{"every group managed", with(map[string]tftypes.Value{"managed_groups": tfStringSet("*")}), ""},
		{"managed groups", with(map[string]tftypes.Value{"managed_groups": tfStringSet("app-servers", "app/prod")}), ""},
		{"every group managed and a group", with(map[string]tftypes.Value{"managed_groups": tfStringSet("*", "ops")}), "every group"},
		{"padded managed group", with(map[string]tftypes.Value{"managed_groups": tfStringSet(" ops")}), "whitespace"},
		{"padded star", with(map[string]tftypes.Value{"environments": tfStringSet(" *")}), "environment id"},
	}
	for _, c := range cases {
		errs := validateConfig(t, "cicada_policy", &policyResource{}, c.set)
		switch {
		case c.want == "" && len(errs) > 0:
			t.Errorf("%s: %v", c.name, errs)
		case c.want != "" && len(errs) == 0:
			t.Errorf("%s: accepted, Core refuses it", c.name)
		case c.want != "" && !strings.Contains(strings.Join(errs, "\n"), c.want):
			t.Errorf("%s: errors %v, want one holding %q", c.name, errs, c.want)
		}
	}
}

// TestPolicyScopeEntries runs the scope entry validator on its own, as
// Core parses the entries: `environments` takes `"*"`, ids and subtree
// entries (an id followed by `/*`), `filesystems` `"*"`, ids and path
// entries (an id, `/` and a path of node names, `/*` after a folder's
// path for everything below it), the other scopes `"*"` and ids
// alone. A refused entry fails at plan time instead of mid-apply
// (400), and an entry Core would read back otherwise (capitals) fails
// too.
func TestPolicyScopeEntries(t *testing.T) {
	ctx := context.Background()
	env := scopeEntry{id: environmentId, subtrees: true}
	fs := scopeEntry{id: filesystemId, paths: true}
	const id = "env_01j9zq3v6sk2m8f4d0c7b5a3e1"
	cases := []struct {
		name  string
		entry scopeEntry
		value string
		ok    bool
	}{
		{"every environment", env, "*", true},
		{"environment id", env, id, true},
		{"subtree entry", env, id + "/*", true},
		{"subtree entry of a short id", env, "env_1/*", true},
		{"subtree by path", env, "app/*", false},
		{"subtree by nested path", env, "app/prod/*", false},
		{"subtree of every environment", env, "*/*", false},
		{"suffix alone", env, "/*", false},
		{"subtree of a subtree", env, id + "/*/*", false},
		{"trailing slash", env, id + "/", false},
		{"two stars", env, id + "/**", false},
		{"star without the slash", env, id + "*", false},
		{"padded anchor", env, id + " /*", false},
		{"padded entry", env, " " + id + "/*", false},
		{"trailing space", env, id + "/* ", false},
		{"capitals", env, "env_01J9ZQ3V6SK2M8F4D0C7B5A3E1/*", false},
		{"filesystem id as anchor", env, "fs_1/*", false},
		{"path", env, "app/prod", false},
		{"empty", env, "", false},
		{"every filesystem", fs, "*", true},
		{"filesystem id", fs, "fs_1", true},
		{"filesystem name", fs, "app", false},
		{"filesystem id in capitals", fs, "FS_1", false},
		// `<id>/*` is the whole filesystem: the id alone.
		{"filesystem subtree", fs, "fs_1/*", false},
		{"folder entry", fs, "fs_1/certs/*", true},
		{"nested folder entry", fs, "fs_1/a/b/certs/*", true},
		{"file entry", fs, "fs_1/certs/ca.pem", true},
		{"folder itself", fs, "fs_1/certs", true},
		{"nested node", fs, "fs_1/a/b/c", true},
		{"name with a space inside", fs, "fs_1/my certs/*", true},
		// `*` is only the trailing "everything below": `a*` is a name.
		{"name holding a star", fs, "fs_1/a*/b", true},
		{"name of two stars", fs, "fs_1/certs/**", true},
		{"star component", fs, "fs_1/*/b", false},
		{"folder entry of a folder entry", fs, "fs_1/certs/*/*", false},
		{"trailing slash", fs, "fs_1/certs/", false},
		{"trailing slash on a folder entry", fs, "fs_1/certs/*/", false},
		{"no path", fs, "fs_1/", false},
		{"slash star only", fs, "fs_1//*", false},
		{"empty component", fs, "fs_1/certs//ca.pem", false},
		{"dot component", fs, "fs_1/./certs", false},
		{"dot dot component", fs, "fs_1/../certs", false},
		{"padded component", fs, "fs_1/certs /*", false},
		{"padded file", fs, "fs_1/ ca.pem", false},
		{"padded entry", fs, " fs_1/certs", false},
		{"trailing space", fs, "fs_1/certs/* ", false},
		{"path on a name", fs, "app/certs/*", false},
		{"path on an id in capitals", fs, "FS_1/certs/*", false},
		{"path on an environment id", fs, "env_1/certs/*", false},
		{"path on every filesystem", fs, "*/certs/*", false},
		{"slash alone", fs, "/", false},
		{"suffix alone", fs, "/*", false},
		{"empty", fs, "", false},
		{"encryption key subtree", scopeEntry{id: encryptionKeyId}, "enckey_1/*", false},
		{"encryption key path entry", scopeEntry{id: encryptionKeyId}, "enckey_1/certs/*", false},
		{"provider subtree", scopeEntry{id: cicadaProviderId}, "prov_1/*", false},
		{"provider path entry", scopeEntry{id: cicadaProviderId}, "prov_1/certs", false},
		{"environment path entry", env, id + "/certs/*", false},
	}
	for _, c := range cases {
		var res validator.StringResponse
		c.entry.ValidateString(ctx, validator.StringRequest{
			Path: path.Root("environments"), ConfigValue: types.StringValue(c.value),
		}, &res)
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%s (%q): diagnostics = %v, want ok = %v", c.name, c.value, res.Diagnostics, c.ok)
		}
	}
	// A reference not applied yet (`"${cicada_environment.app.id}/*"`,
	// `"${cicada_filesystem.tls.id}/certs/*"`) is checked once known.
	for name, entry := range map[string]scopeEntry{"environments": env, "filesystems": fs} {
		var res validator.StringResponse
		entry.ValidateString(ctx, validator.StringRequest{Path: path.Root(name), ConfigValue: types.StringUnknown()}, &res)
		if res.Diagnostics.HasError() {
			t.Errorf("%s: unknown entry refused: %v", name, res.Diagnostics)
		}
	}
	// The refusals name what is wrong, so the fix is in the message.
	for _, c := range []struct{ value, want string }{
		{"fs_1/*", "whole filesystem"},
		{"fs_1/certs/", "empty component"},
		{"fs_1/*/b", "`*` component"},
		{"fs_1/certs /*", "surrounding whitespace"},
		{"app/certs/*", "no filesystem id"},
		{"fs_1/", "names no path"},
	} {
		var res validator.StringResponse
		fs.ValidateString(ctx, validator.StringRequest{Path: path.Root("filesystems"), ConfigValue: types.StringValue(c.value)}, &res)
		if text := fmt.Sprint(res.Diagnostics); !strings.Contains(text, c.want) {
			t.Errorf("%q: diagnostics %s, want one holding %q", c.value, text, c.want)
		}
	}
}

// TestPolicyDerivedPlan checks the derived `role_names` /
// `effective_capabilities` keep their state value in a no-op plan and
// are unknown in an update's (Core recomputes them, from role
// definitions Terraform does not hold), and a policy read back as
// configured plans no change: the scopes' `"*"` included.
func TestPolicyDerivedPlan(t *testing.T) {
	str := types.StringValue
	prior := policyModel{
		Id: str("policy_1"), Name: str("release"), Enabled: types.BoolValue(true), Groups: mustSet(t, "release-managers"),
		Roles: mustSet(t, "writer"), RoleNames: mustSet(t, "writer"), Capabilities: mustSet(t, "secret:purge"),
		EffectiveCapabilities: mustSet(t, "secret:read", "secret:purge", "file:read"),
		Environments:          mustSet(t, "env_1"), Filesystems: mustSet(t, "*"), EncryptionKeys: mustSet(t),
		Providers: mustSet(t, "prov_1"), ManagedGroups: mustSet(t, "*"), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	same := map[string]tftypes.Value{
		"name": tfString("release"), "groups": tfStringSet("release-managers"), "roles": tfStringSet("writer"),
		"capabilities": tfStringSet("secret:purge"), "environments": tfStringSet("env_1"), "filesystems": tfStringSet("*"),
		"providers": tfStringSet("prov_1"), "managed_groups": tfStringSet("*"),
	}
	out := planResourceChange(t, "cicada_policy", &policyResource{}, &prior, same)
	failOn(t, out.errors())
	if changed := changedAttributes(prior, out.model); changed != "" {
		t.Errorf("no-op plan changes %s", changed)
	}
	out = planResourceChange(t, "cicada_policy", &policyResource{}, &prior, merge(same, map[string]tftypes.Value{
		"roles": tfStringSet("editor"),
	}))
	failOn(t, out.errors())
	if !out.model.RoleNames.IsUnknown() || !out.model.EffectiveCapabilities.IsUnknown() {
		t.Errorf("update: role_names %v, effective_capabilities %v, want unknown", out.model.RoleNames, out.model.EffectiveCapabilities)
	}
}
