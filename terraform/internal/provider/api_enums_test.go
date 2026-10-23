package provider

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

// The validators' enum lists are hand-kept copies of the API's Rust
// enums. Checked against their typeshare export, the TypeScript
// client's types.ts, so a kind added to (or removed from) the API fails
// here rather than at a user's plan.
func TestEnumsMatchTheApiTypes(t *testing.T) {
	path := filepath.Join("..", "..", "..", "client", "ts", "src", "types.ts")
	source, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		t.Skipf("%s not found: not inside the cicada repository", path)
	}
	if err != nil {
		t.Fatal(err)
	}
	enums := tsEnums(string(source))
	withoutInherit := func(values []string) []string {
		return slices.DeleteFunc(slices.Clone(values), func(value string) bool { return value == "Inherit" })
	}
	for _, check := range []struct {
		name   string
		values []string
		enum   string
		except func([]string) []string
	}{
		{"providerKinds", providerKinds, "ProviderKind", nil},
		{"encryptionKeyKinds", encryptionKeyKinds, "EncryptionKeyKind", nil},
		{"encryptionKeyCiphers", encryptionKeyCiphers, "EncryptionKeyCipher", nil},
		{"nodeKinds", nodeKinds, "NodeKind", nil},
		{"secretMappingModes", secretMappingModes, "SecretMappingMode", nil},
		{"checkpointingModes", checkpointingModes, "CheckpointingMode", nil},
		{"interpolationModes", interpolationModes, "InterpolationMode", nil},
		{"explicitCheckpointingModes", explicitCheckpointingModes, "CheckpointingMode", withoutInherit},
		{"explicitInterpolationModes", explicitInterpolationModes, "InterpolationMode", withoutInherit},
		{"loginProviderKinds", loginProviderKinds, "ExternalLoginKind", nil},
	} {
		want, ok := enums[check.enum]
		if !ok {
			t.Errorf("%s: types.ts has no enum %s", check.name, check.enum)
			continue
		}
		if check.except != nil {
			want = check.except(want)
		}
		got := slices.Sorted(slices.Values(check.values))
		if !slices.Equal(got, slices.Sorted(slices.Values(want))) {
			t.Errorf("%s = %q, but types.ts' %s gives %q", check.name, check.values, check.enum, want)
		}
	}
}

// TestCapabilityCatalogMatchesTheApiTypes checks the embedded
// capability catalog (capabilities.json) against the Capability and
// ScopeKind enums of types.ts: both are written from the Rust code, so
// a mismatch means one of them is stale.
func TestCapabilityCatalogMatchesTheApiTypes(t *testing.T) {
	path := filepath.Join("..", "..", "..", "client", "ts", "src", "types.ts")
	source, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		t.Skipf("%s not found: not inside the cicada repository", path)
	}
	if err != nil {
		t.Fatal(err)
	}
	enums := tsEnums(string(source))
	var names, kinds []string
	for _, entry := range policyCapabilities.entries {
		names = append(names, entry.Capability)
		if !slices.Contains(kinds, entry.ScopeKind) {
			kinds = append(kinds, entry.ScopeKind)
		}
	}
	if want := enums["Capability"]; !slices.Equal(names, want) {
		t.Errorf("capabilities.json lists %q, but types.ts' Capability gives %q (rerun the catalog test with CICADA_WRITE_CATALOG=1)", names, want)
	}
	for _, kind := range kinds {
		if !slices.Contains(enums["ScopeKind"], kind) {
			t.Errorf("capabilities.json scope kind %q is not in types.ts' ScopeKind %q", kind, enums["ScopeKind"])
		}
	}
	for kind := range capabilityScopes {
		if !slices.Contains(enums["ScopeKind"], kind) {
			t.Errorf("capabilityScopes maps %q, not in types.ts' ScopeKind %q", kind, enums["ScopeKind"])
		}
	}
}

var (
	tsEnumPattern       = regexp.MustCompile(`(?ms)^export enum (\w+) \{\n(.*?)^\}`)
	tsEnumMemberPattern = regexp.MustCompile(`(?m)^\s*\w+ = "([^"]*)",?$`)
)

// The string values of each `export enum` in a typeshare types.ts.
func tsEnums(source string) map[string][]string {
	enums := map[string][]string{}
	for _, enum := range tsEnumPattern.FindAllStringSubmatch(source, -1) {
		var values []string
		for _, member := range tsEnumMemberPattern.FindAllStringSubmatch(enum[2], -1) {
			values = append(values, member[1])
		}
		enums[enum[1]] = values
	}
	return enums
}
