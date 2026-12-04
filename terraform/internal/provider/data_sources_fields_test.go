package provider

import (
	"context"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// attributeAt reads the attribute name of a data source's state into
// target, failing the test when it cannot.
func attributeAt(t *testing.T, state tfsdk.State, name string, target any) {
	t.Helper()
	if diags := state.GetAttribute(context.Background(), path.Root(name), target); diags.HasError() {
		t.Fatal(diags)
	}
}

// TestDataSourcesExposeRecordFields checks the data sources expose the
// non-secret record fields the API returns (spelled as the API spells
// them in the fixtures): a device's mounts and per-key times, an
// encryption key's `self_loading` and a Split key's `parts` with their
// `part_names` (in order), a user's 2FA / password flags, external
// logins and workload, a filesystem's sync status and checkpoint
// retention, and a trusted issuer's rules.
func TestDataSourcesExposeRecordFields(t *testing.T) {
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetDevice": respond(map[string]any{
			"id": "dev_1", "name": "app", "enabled": true, "groups": []string{}, "cidr_whitelist": []string{},
			"key_max_age_secs": 3600, "connected": true, "created_at": testTime, "updated_at": testTime,
			"public_keys": []map[string]any{
				{"public_key": "key", "post_quantum": "fp", "created_at": testTime, "expires_at": "2026-01-01T01:00:00Z"},
				{"public_key": "other", "post_quantum": nil, "created_at": testTime, "expires_at": nil},
			},
			"mounts": []map[string]any{
				{"filesystem": "fs_1", "environments": []string{"app/prod"}, "kind": "Tmpfs", "mountpoint": "/mnt/app", "rw": true},
				{"filesystem": nil, "environments": []string{"app"}, "kind": "EnvFile", "mountpoint": "/run/app.env", "rw": false},
			},
		}),
		// A Split key with a Memory part, which keeps it from loading
		// by itself.
		"/read/GetEncryptionKey": respond(map[string]any{
			"id": "enckey_1", "name": "main", "kind": "Split", "cipher": "XChaCha20Poly1305", "self_loading": false,
			"parts": []string{"enckey_b", "enckey_a"}, "part_names": []string{"vault", "memory"},
			"created_at": testTime, "updated_at": testTime,
		}),
		"/read/GetUser": respond(map[string]any{
			"id": "user_1", "username": "ci", "avatar": "", "enabled": true, "password": true, "passkey": false,
			"totp": true, "external_skip_2fa": true, "groups": []string{}, "admin": true,
			"cidr_whitelist": []string{}, "created_at": testTime, "updated_at": testTime,
			"external_logins": []map[string]any{{
				"id": "login_1", "user": "user_1", "provider_id": "oidc", "kind": "Oidc", "external_id": "sub-1",
				"groups": []string{"ops"}, "created_at": testTime, "updated_at": testTime,
			}},
			"workload": map[string]any{"issuer_id": "aaaa", "rule_id": "rule_1", "last_subject": "repo:org/app:ref:refs/heads/main"},
		}),
		"/read/GetFilesystem": respond(map[string]any{
			"id": "fs_1", "name": "mirror", "checkpointing": "Enabled", "interpolation": "Disabled", "subpath": "",
			"capabilities":        []string{"file:read", "file:write"},
			"source_environments": []string{}, "synced_commit": "abc123", "last_sync": testTime, "last_error": "clone failed",
			"checkpoint_retention": 0, "created_at": testTime, "updated_at": testTime,
		}),
		"/read/ListTrustedIssuers": respond([]map[string]any{{
			"id": "issuer_1", "issuer_id": "aaaa", "created_at": testTime, "updated_at": testTime,
			"issuer": map[string]any{
				"id": "aaaa", "name": "ci", "enabled": true, "issuer": "https://token.actions.githubusercontent.com",
				"keys": map[string]any{"source": "Discovery", "params": map[string]any{}}, "audiences": []string{"cicada"},
				// The auth api's rule still spells `admin`, false: Cicada
				// refuses it set, and the data source has no such field.
				"rules": []map[string]any{{
					"id": "rule_1", "name": "deploy", "enabled": false, "groups": []string{"deployers"}, "admin": false,
					"token_ttl_secs": 900, "claims": []map[string]any{{"claim": "repository", "pattern": "org/app"}},
				}},
			},
		}}),
	})
	ctx := context.Background()

	state, diags := runDataSource(t, &deviceDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("dev_1")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	var mounts []deviceMountModel
	attributeAt(t, state, "mounts", &mounts)
	if len(mounts) != 2 || mounts[0].Filesystem.ValueString() != "fs_1" || mounts[0].Kind.ValueString() != "Tmpfs" ||
		mounts[0].Mountpoint.ValueString() != "/mnt/app" || !mounts[0].Rw.ValueBool() || !mounts[1].Filesystem.IsNull() {
		t.Errorf("mounts %+v", mounts)
	}
	var environments []string
	if diags := mounts[1].Environments.ElementsAs(ctx, &environments, false); diags.HasError() || len(environments) != 1 || environments[0] != "app" {
		t.Errorf("mount environments %v", environments)
	}
	var keys []devicePublicKeyModel
	attributeAt(t, state, "public_key_details", &keys)
	if len(keys) != 2 || keys[0].PublicKey.ValueString() != "key" || keys[0].CreatedAt.ValueString() != testTime ||
		keys[0].ExpiresAt.ValueString() != "2026-01-01T01:00:00Z" || keys[0].PostQuantum.ValueString() != "fp" ||
		keys[1].PublicKey.ValueString() != "other" || !keys[1].PostQuantum.IsNull() || !keys[1].ExpiresAt.IsNull() {
		t.Errorf("public_key_details %+v", keys)
	}

	state, diags = runDataSource(t, &encryptionKeyDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("enckey_1")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	var selfLoading types.Bool
	attributeAt(t, state, "self_loading", &selfLoading)
	if selfLoading.IsNull() || selfLoading.ValueBool() {
		t.Errorf("self_loading %v", selfLoading)
	}
	var parts, partNames []string
	attributeAt(t, state, "parts", &parts)
	attributeAt(t, state, "part_names", &partNames)
	if !slices.Equal(parts, []string{"enckey_b", "enckey_a"}) || !slices.Equal(partNames, []string{"vault", "memory"}) {
		t.Errorf("parts %v, part_names %v", parts, partNames)
	}

	state, diags = runDataSource(t, &userDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("user_1")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	var passwordSet, totp, passkey, skip2fa types.Bool
	attributeAt(t, state, "password_set", &passwordSet)
	attributeAt(t, state, "totp", &totp)
	attributeAt(t, state, "passkey", &passkey)
	attributeAt(t, state, "external_skip_2fa", &skip2fa)
	if !passwordSet.ValueBool() || !totp.ValueBool() || passkey.ValueBool() || passkey.IsNull() || !skip2fa.ValueBool() {
		t.Errorf("password_set=%v totp=%v passkey=%v external_skip_2fa=%v", passwordSet, totp, passkey, skip2fa)
	}
	var admin types.Bool
	attributeAt(t, state, "admin", &admin)
	if !admin.ValueBool() {
		t.Errorf("admin %v", admin)
	}
	var logins []externalLoginModel
	attributeAt(t, state, "external_logins", &logins)
	if len(logins) != 1 || logins[0].ProviderId.ValueString() != "oidc" || logins[0].Kind.ValueString() != "Oidc" ||
		logins[0].ExternalId.ValueString() != "sub-1" || len(logins[0].Groups.Elements()) != 1 {
		t.Errorf("external_logins %+v", logins)
	}
	var workload *userWorkloadModel
	attributeAt(t, state, "workload", &workload)
	if workload == nil || workload.IssuerId.ValueString() != "aaaa" || workload.RuleId.ValueString() != "rule_1" ||
		workload.LastSubject.ValueString() != "repo:org/app:ref:refs/heads/main" {
		t.Errorf("workload %+v", workload)
	}

	state, diags = runDataSource(t, &filesystemDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("fs_1")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if stringAt(t, state, "synced_commit").ValueString() != "abc123" || stringAt(t, state, "last_sync").ValueString() != testTime ||
		stringAt(t, state, "last_error").ValueString() != "clone failed" {
		t.Errorf("sync status %v %v %v", stringAt(t, state, "synced_commit"), stringAt(t, state, "last_sync"), stringAt(t, state, "last_error"))
	}
	var capabilities types.List
	attributeAt(t, state, "capabilities", &capabilities)
	var capabilityNames []string
	if diags := capabilities.ElementsAs(ctx, &capabilityNames, false); diags.HasError() ||
		len(capabilityNames) != 2 || capabilityNames[1] != "file:write" {
		t.Errorf("capabilities %v", capabilities)
	}
	// 0 keeps every checkpoint: a value, never read as null (inherit).
	var retention types.Int64
	attributeAt(t, state, "checkpoint_retention", &retention)
	if !retention.Equal(types.Int64Value(0)) {
		t.Errorf("checkpoint_retention %v", retention)
	}

	state, diags = runDataSource(t, &trustedIssuerDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("aaaa")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	var rules []trustedIssuerRuleDataModel
	attributeAt(t, state, "rules", &rules)
	if len(rules) != 1 || rules[0].Id.ValueString() != "rule_1" || rules[0].Name.ValueString() != "deploy" || rules[0].Enabled.ValueBool() ||
		len(rules[0].Groups.Elements()) != 1 || rules[0].TokenTtlSecs.ValueInt64() != 900 || len(rules[0].Claims) != 1 ||
		rules[0].Claims[0].Claim.ValueString() != "repository" || rules[0].Claims[0].Pattern.ValueString() != "org/app" {
		t.Errorf("rules %+v", rules)
	}
}
