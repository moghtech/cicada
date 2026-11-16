package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

func loginProviderValue(ctx context.Context, t *testing.T, kind string) loginProviderModel {
	t.Helper()
	var diags diag.Diagnostics
	m := loginProviderModel{
		Kind:                         types.StringValue(kind),
		Name:                         types.StringValue("SSO"),
		Slug:                         types.StringNull(),
		Enabled:                      types.BoolValue(true),
		RegistrationDisabled:         types.BoolValue(false),
		ClientId:                     types.StringValue("client"),
		ClientSecret:                 types.StringValue("secret"),
		ProviderUrl:                  types.StringValue("https://sso.example.com"),
		RedirectHost:                 types.StringValue(""),
		UseFullEmail:                 types.BoolValue(false),
		AutoRedirect:                 types.BoolValue(false),
		AdditionalAudiences:          stringSetValue(ctx, nil, &diags),
		AdditionalScopes:             stringSetValue(ctx, nil, &diags),
		GroupsClaim:                  types.StringValue("groups"),
		AllowedGroups:                stringSetValue(ctx, []string{"cicada"}, &diags),
		TokenExchangeEnabled:         types.BoolValue(true),
		TokenExchangeAudiences:       stringSetValue(ctx, []string{"cli"}, &diags),
		TokenExchangeMaxTokenAgeSecs: types.Int64Value(300),
	}
	if diags.HasError() {
		t.Fatal(diags)
	}
	return m
}

// TestLoginProviderBody checks the kind tagged request: OIDC carries
// its parameters, the OAuth kinds only the shared ones (the API
// would ignore the rest, and the plan-time validation refuses them).
// The OIDC `admin_groups` always goes out empty (`[]`, never null,
// which the auth api would refuse): Cicada assigns no admin from a
// login.
func TestLoginProviderBody(t *testing.T) {
	ctx := context.Background()
	var diags diag.Diagnostics

	oidc := loginProviderValue(ctx, t, "Oidc")
	body := providerBody(ctx, &oidc, "secret", &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	config := body["config"].(map[string]any)
	params := config["params"].(map[string]any)
	if config["kind"] != "Oidc" || params["provider"] != "https://sso.example.com" || params["client_secret"] != "secret" {
		t.Fatalf("oidc body: %v", body)
	}
	if body["slug"] != "" {
		t.Fatalf("unset slug must be sent empty (derived server side): %v", body["slug"])
	}
	exchange := body["token_exchange"].(map[string]any)
	if exchange["enabled"] != true || exchange["max_token_age_secs"] != int64(300) {
		t.Fatalf("token exchange: %v", exchange)
	}
	if groups, ok := params["admin_groups"].([]string); !ok || groups == nil || len(groups) != 0 {
		t.Fatalf("oidc admin_groups must be sent empty: %#v", params["admin_groups"])
	}

	github := loginProviderValue(ctx, t, "Github")
	github.ProviderUrl = types.StringValue("")
	github.GroupsClaim = types.StringValue("")
	github.AllowedGroups = stringSetValue(ctx, nil, &diags)
	github.TokenExchangeEnabled = types.BoolValue(false)
	body = providerBody(ctx, &github, "", &diags)
	params = body["config"].(map[string]any)["params"].(map[string]any)
	if keys := keysOf(params); keys != "client_id,client_secret,enabled" {
		t.Fatalf("github params must not carry OIDC fields: %v", params)
	}
	if params["client_secret"] != "" {
		t.Fatalf("an empty secret keeps the stored one: %v", params)
	}

	// OIDC-only config on an OAuth kind, and an enabled OAuth kind
	// without a secret, are refused before any request.
	bad := loginProviderValue(ctx, t, "Google")
	var refused diag.Diagnostics
	validateLoginProvider(&bad, &refused)
	if !refused.HasError() {
		t.Fatal("OIDC config on a Google provider must be refused")
	}
	noSecret := loginProviderValue(ctx, t, "Github")
	noSecret.ProviderUrl = types.StringValue("")
	noSecret.GroupsClaim = types.StringValue("")
	noSecret.AllowedGroups = stringSetValue(ctx, nil, &diags)
	noSecret.TokenExchangeEnabled = types.BoolValue(false)
	noSecret.ClientSecret = types.StringNull()
	refused = nil
	validateLoginProvider(&noSecret, &refused)
	if !refused.HasError() {
		t.Fatal("an enabled Github provider without a secret must be refused")
	}
	noSecret.Enabled = types.BoolValue(false)
	refused = nil
	validateLoginProvider(&noSecret, &refused)
	if refused.HasError() {
		t.Fatal(refused)
	}

	plain := func(v types.String) secretInput { return secretInput{name: "client_secret", value: v} }
	// A twin as a state holds it: its version alone.
	twin := secretInput{name: "client_secret", version: types.Int64Value(1)}
	if !clearClientSecret(plain(types.StringNull()), plain(types.StringValue("old"))) ||
		clearClientSecret(plain(types.StringNull()), plain(types.StringNull())) ||
		clearClientSecret(plain(types.StringValue("new")), plain(types.StringValue("old"))) ||
		!clearClientSecret(plain(types.StringNull()), twin) || clearClientSecret(twin, plain(types.StringValue("old"))) {
		t.Fatal("clear_client_secret is only sent when a stored secret is dropped from the config")
	}
}

// TestLoginProviderSecretKeyFollowsAppKey checks the client secret's
// `encryption_key` is the server's pick (the app key), never chosen
// or moved by the provider: computed only, a create / update sends
// the auth api's request and reads the record back, nothing else,
// and the key in state is the record's.
func TestLoginProviderSecretKeyFollowsAppKey(t *testing.T) {
	ctx := context.Background()
	attr := resourceSchemaOf(t, &loginProviderResource{}).Attributes["encryption_key"].(rschema.StringAttribute)
	if !attr.Computed || attr.Optional || attr.Required {
		t.Fatal("encryption_key must be computed only")
	}

	item := client.ExternalLoginProviderListItem{Provider: client.ExternalLoginProvider{Id: "aaaa", Slug: "sso"}}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/auth/manage/CreateExternalLoginProvider": respond(item),
		"/auth/manage/UpdateExternalLoginProvider": respond(item),
		"/read/ListLoginProviders": respond([]client.LoginProvider{{
			Id: "loginprov_1", ProviderId: "aaaa", Name: "SSO", Slug: "sso", Enabled: true,
			Config: &client.ProviderConfig{Kind: "Oidc", Params: client.ProviderParams{
				Enabled: true, ClientId: "client", Provider: "https://sso.example.com",
				GroupsClaim: "groups", AllowedGroups: []string{"cicada"},
			}},
			TokenExchange: client.TokenExchangeConfig{Enabled: true, Audiences: []string{"cli"}, MaxTokenAgeSecs: 300},
			SecretSet:     true, EncryptionKey: ptr("enckey_app"), CreatedAt: testTime, UpdatedAt: testTime,
		}}),
	})
	r := &loginProviderResource{baseResource{client: c}}
	planned := loginProviderValue(ctx, t, "Oidc")
	planned.Id, planned.RecordId, planned.Slug = types.StringUnknown(), types.StringUnknown(), types.StringUnknown()
	planned.EncryptionKey, planned.RedirectUri = types.StringUnknown(), types.StringUnknown()
	planned.CreatedAt, planned.UpdatedAt = types.StringUnknown(), types.StringUnknown()

	out, stored, diags := runCreate(t, r, planned)
	if diags.HasError() || !stored {
		t.Fatalf("create: %v", diags)
	}
	if out.EncryptionKey.ValueString() != "enckey_app" {
		t.Errorf("create state: encryption_key=%v", out.EncryptionKey)
	}
	if paths := strings.Join(fake.paths(), ","); paths != "/auth/manage/CreateExternalLoginProvider,/read/ListLoginProviders" {
		t.Errorf("create requests: %s", paths)
	}

	// The secret rested under another key: the update leaves the
	// key to the server.
	prior := out
	prior.EncryptionKey = types.StringValue("enckey_old")
	planned = prior
	planned.ClientSecret = types.StringValue("rotated")
	planned.EncryptionKey, planned.UpdatedAt = types.StringUnknown(), types.StringUnknown()
	fake.reset()
	out, diags = runUpdate(t, r, prior, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if out.EncryptionKey.ValueString() != "enckey_app" {
		t.Errorf("update state: encryption_key=%v", out.EncryptionKey)
	}
	if paths := strings.Join(fake.paths(), ","); paths != "/auth/manage/UpdateExternalLoginProvider,/read/ListLoginProviders" {
		t.Errorf("update requests: %s", paths)
	}
}

// TestLoginProviderSecretKeyPlan checks `encryption_key` plans as null
// when no client secret is left stored (none is, or the config dropped
// the one state held, which the update clears), and is otherwise left
// to the server, a secret Terraform never held (an import's) included.
func TestLoginProviderSecretKeyPlan(t *testing.T) {
	ctx := context.Background()
	s := resourceSchemaOf(t, &loginProviderResource{})
	managed := loginProviderValue(ctx, t, "Oidc")
	managed.EncryptionKey = types.StringValue("enckey_app")
	imported := managed
	imported.ClientSecret = types.StringNull()
	unset := imported
	unset.EncryptionKey = types.StringNull()
	plan := func(prior loginProviderModel, secret types.String) types.String {
		t.Helper()
		planned := prior
		planned.ClientSecret = secret
		planned.EncryptionKey = types.StringUnknown()
		res := planmodifier.StringResponse{PlanValue: types.StringUnknown()}
		clientSecretKeyModifier{}.PlanModifyString(ctx, planmodifier.StringRequest{
			Plan: planOf(t, s, planned), State: stateOf(t, s, prior), ConfigValue: types.StringNull(),
			PlanValue: types.StringUnknown(), StateValue: prior.EncryptionKey,
		}, &res)
		if res.Diagnostics.HasError() {
			t.Fatal(res.Diagnostics)
		}
		return res.PlanValue
	}
	if key := plan(managed, types.StringNull()); !key.IsNull() {
		t.Errorf("secret dropped: planned %v", key)
	}
	if key := plan(managed, types.StringValue("rotated")); !key.IsUnknown() {
		t.Errorf("secret changed: planned %v", key)
	}
	if key := plan(imported, types.StringNull()); !key.IsUnknown() {
		t.Errorf("imported secret kept: planned %v", key)
	}
	if key := plan(unset, types.StringNull()); !key.IsNull() {
		t.Errorf("no secret stored: planned %v", key)
	}
}

// TestLoginProviderSecretLeftOutOfTheConfig checks what a config
// without `client_secret` does to a stored secret: it clears it only
// when state held one (the config dropped it), and keeps one Terraform
// never held (an imported provider's, or one entered on the provider's
// page), planning `encryption_key` from state. So an imported provider
// plans no change (it used to plan `encryption_key` null on every
// plan, with nothing clearing the secret: every apply failed as an
// inconsistent result), an update of it keeps the secret and conforms
// to its plan, and a managed provider dropping its secret plans
// `encryption_key` null, which the apply's clear makes true.
func TestLoginProviderSecretLeftOutOfTheConfig(t *testing.T) {
	record := client.LoginProvider{
		Id: "loginprov_1", ProviderId: "aaaa", Name: "SSO", Slug: "sso", Kind: "Oidc", Enabled: true,
		Config: &client.ProviderConfig{Kind: "Oidc", Params: client.ProviderParams{
			Enabled: true, ClientId: "client", Provider: "https://sso.example.com",
		}},
		SecretSet: true, EncryptionKey: ptr("enckey_app"), RedirectUri: "https://cicada/auth/external/sso/callback",
		CreatedAt: testTime, UpdatedAt: testTime,
	}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/auth/manage/UpdateExternalLoginProvider": func(params map[string]any) (int, any) {
			record.Name, record.UpdatedAt = params["name"].(string), "2026-01-02T00:00:00Z"
			if params["clear_client_secret"] == true {
				record.SecretSet, record.EncryptionKey = false, nil
			}
			return http.StatusOK, client.ExternalLoginProviderListItem{Provider: client.ExternalLoginProvider{Id: "aaaa", Slug: "sso"}}
		},
		"/read/ListLoginProviders": func(map[string]any) (int, any) {
			return http.StatusOK, []client.LoginProvider{record}
		},
	})
	r := &loginProviderResource{baseResource{client: c}}
	config := map[string]tftypes.Value{
		"name": tfString("SSO"), "kind": tfString("Oidc"), "client_id": tfString("client"),
		"provider_url": tfString("https://sso.example.com"),
	}
	renamed := merge(config, map[string]tftypes.Value{"name": tfString("Company SSO")})
	sentSecret := func() (any, any) {
		sent := fake.sent("/auth/manage/UpdateExternalLoginProvider")
		return sent["config"].(map[string]any)["params"].(map[string]any)["client_secret"], sent["clear_client_secret"]
	}

	// The import: Terraform reads the provider by its id alone.
	imported, kept, diags := runRead(t, r, withNullCollections(loginProviderModel{
		loginProviderRecordModel: loginProviderRecordModel{Id: types.StringValue("aaaa")},
	}))
	if !kept || diags.HasError() || !imported.ClientSecret.IsNull() || imported.EncryptionKey.ValueString() != "enckey_app" {
		t.Fatalf("import: kept=%v %v: secret %v, key %v", kept, diags, imported.ClientSecret, imported.EncryptionKey)
	}

	// The next plan changes nothing: the stored secret is kept.
	clean := planResourceChange(t, "cicada_login_provider", &loginProviderResource{}, &imported, config)
	failOn(t, clean.errors())
	if changed := changedAttributes(imported, clean.model); changed != "" {
		t.Errorf("plan after the import changes %s", changed)
	}

	// An unrelated update keeps it too: no secret sent, none cleared.
	update := planResourceChange(t, "cicada_login_provider", &loginProviderResource{}, &imported, renamed)
	failOn(t, update.errors())
	out, diags := runUpdate(t, r, imported, update.model)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if secret, clear := sentSecret(); secret != "" || clear != false {
		t.Errorf("update after the import sent client_secret %q, clear_client_secret %v", secret, clear)
	}
	conformsToPlan(t, "update after the import", update.model, out)
	if out.EncryptionKey.ValueString() != "enckey_app" || !out.ClientSecret.IsNull() {
		t.Errorf("state after the update: secret %v, key %v", out.ClientSecret, out.EncryptionKey)
	}

	// A provider whose config set the secret, then drops it: the plan
	// nulls `encryption_key`, the apply clears the secret.
	managed := out
	managed.ClientSecret = types.StringValue("secret")
	dropped := planResourceChange(t, "cicada_login_provider", &loginProviderResource{}, &managed, renamed)
	failOn(t, dropped.errors())
	if !dropped.model.EncryptionKey.IsNull() || !dropped.model.UpdatedAt.IsUnknown() {
		t.Fatalf("secret dropped: planned encryption_key %v, updated_at %v", dropped.model.EncryptionKey, dropped.model.UpdatedAt)
	}
	fake.reset()
	out, diags = runUpdate(t, r, managed, dropped.model)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if secret, clear := sentSecret(); secret != "" || clear != true {
		t.Errorf("secret dropped: sent client_secret %q, clear_client_secret %v", secret, clear)
	}
	conformsToPlan(t, "secret dropped", dropped.model, out)

	// With no secret stored and none configured, the plan is clean.
	after := planResourceChange(t, "cicada_login_provider", &loginProviderResource{}, &out, renamed)
	failOn(t, after.errors())
	if changed := changedAttributes(out, after.model); changed != "" {
		t.Errorf("plan after the clear changes %s", changed)
	}
}

func rule(id, name string) workloadRuleModel {
	return workloadRuleModel{Id: types.StringValue(id), Name: types.StringValue(name)}
}

// TestRuleIds checks that rules keep their id (and with it their
// user) by name across an update: a reordered or inserted rule is
// paired with the state's rule of the same name, a new one gets no
// id (the API assigns one), an id is never used twice, and the
// plan's own ids — unknown, or the prior list's by index — never
// decide.
func TestRuleIds(t *testing.T) {
	prior := []workloadRuleModel{rule("aaa", "deploy"), rule("bbb", "plan")}
	planned := []workloadRuleModel{
		{Id: types.StringUnknown(), Name: types.StringValue("review")},
		{Id: types.StringUnknown(), Name: types.StringValue("plan")},
		rule("aaa", "deploy"),
	}
	ids := ruleIds(planned, prior)
	if ids[0] != "" || ids[1] != "bbb" || ids[2] != "aaa" {
		t.Fatalf("ids: %v", ids)
	}
	// Index-merged ids (what a plan without unknowns would carry)
	// must not pair `review` with deploy's user.
	merged := []workloadRuleModel{rule("aaa", "review"), rule("bbb", "plan"), {Id: types.StringUnknown(), Name: types.StringValue("deploy")}}
	ids = ruleIds(merged, prior)
	if ids[0] != "" || ids[1] != "bbb" || ids[2] != "aaa" {
		t.Fatalf("ids: %v", ids)
	}
	// Two planned rules of one name share nothing: the second is new.
	twice := []workloadRuleModel{
		{Id: types.StringUnknown(), Name: types.StringValue("plan")},
		{Id: types.StringUnknown(), Name: types.StringValue("plan")},
	}
	ids = ruleIds(twice, prior)
	if ids[0] != "bbb" || ids[1] != "" {
		t.Fatalf("ids: %v", ids)
	}
}

// TestTrustedIssuerKeys checks the key source rules and the
// Discovery mapping: no keys with Discovery, keys with the others,
// and a Discovery record reads back with a null `keys`.
func TestTrustedIssuerKeys(t *testing.T) {
	var diags diag.Diagnostics
	validateTrustedIssuer(&trustedIssuerModel{KeysSource: types.StringValue("Discovery"), Keys: types.StringValue("x")}, &diags)
	if !diags.HasError() {
		t.Fatal("keys with Discovery must be refused")
	}
	diags = nil
	validateTrustedIssuer(&trustedIssuerModel{KeysSource: types.StringValue("JwksUri"), Keys: types.StringNull()}, &diags)
	if !diags.HasError() {
		t.Fatal("JwksUri without keys must be refused")
	}
	diags = nil
	var m trustedIssuerModel
	m.fromApi(context.Background(), &client.TrustedIssuerRecord{
		Id: "issuer_1", IssuerId: "abc",
		Issuer: client.TrustedIssuer{Id: "abc", Name: "CI", Keys: client.NewTrustedIssuerKeys("Discovery", ""), Audiences: []string{"a"}},
	}, &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if !m.Keys.IsNull() || m.KeysSource.ValueString() != "Discovery" || m.Rules != nil {
		t.Fatalf("discovery record: keys=%v source=%v rules=%v", m.Keys, m.KeysSource, m.Rules)
	}
	m.fromApi(context.Background(), &client.TrustedIssuerRecord{
		Issuer: client.TrustedIssuer{Keys: client.NewTrustedIssuerKeys("JwksUri", "https://x/jwks")},
	}, &diags)
	if m.Keys.ValueString() != "https://x/jwks" {
		t.Fatalf("jwks record: %v", m.Keys)
	}
}

// claimsValue is a rule's `claims` list, pairs of claim and pattern
// (an unknown string for "?").
func claimsValue(t *testing.T, pairs ...[2]string) types.List {
	t.Helper()
	attrTypes := map[string]attr.Type{"claim": types.StringType, "pattern": types.StringType}
	str := func(s string) types.String {
		if s == "?" {
			return types.StringUnknown()
		}
		return types.StringValue(s)
	}
	elements := make([]attr.Value, 0, len(pairs))
	for _, pair := range pairs {
		object, diags := types.ObjectValue(attrTypes, map[string]attr.Value{"claim": str(pair[0]), "pattern": str(pair[1])})
		if diags.HasError() {
			t.Fatal(diags)
		}
		elements = append(elements, object)
	}
	list, diags := types.ListValue(types.ObjectType{AttrTypes: attrTypes}, elements)
	if diags.HasError() {
		t.Fatal(diags)
	}
	return list
}

// TestWorkloadClaimsValidator checks the rule claims the auth api
// refuses are refused at plan time: a rule of only the claims every
// accepted token has (mogh_auth_server 5), which would accept every
// token of the issuer, and claims which restrict nothing. The
// verified claims next to one identifying the workload are fine, and
// unknown values are left to the API.
func TestWorkloadClaimsValidator(t *testing.T) {
	ctx := context.Background()
	at := path.Root("rules").AtListIndex(0).AtName("claims")
	cases := []struct {
		name   string
		claims types.List
		ok     bool
	}{
		{"workload claims", claimsValue(t, [2]string{"repository", "org/app"}, [2]string{"ref", "refs/heads/*"}), true},
		{"audience next to the subject", claimsValue(t, [2]string{"aud", "https://cicada.example.com"}, [2]string{"sub", "repo:org/app:*"}), true},
		{"audience only", claimsValue(t, [2]string{"aud", "https://cicada.example.com"}), false},
		{"issuer and audience, spaced", claimsValue(t, [2]string{" iss ", "https://token.actions.githubusercontent.com"}, [2]string{"aud", "x"}), false},
		{"times only", claimsValue(t, [2]string{"exp", "1*"}, [2]string{"iat", "1*"}, [2]string{"nbf", "1*"}, [2]string{"jti", "a*"}), false},
		{"verified claim names are case sensitive", claimsValue(t, [2]string{"AUD", "x"}), true},
		{"pattern of only *", claimsValue(t, [2]string{"sub", "**"}), false},
		{"empty pattern", claimsValue(t, [2]string{"sub", ""}), false},
		{"blank claim", claimsValue(t, [2]string{" ", "x"}), false},
		{"unknown claim next to aud", claimsValue(t, [2]string{"aud", "x"}, [2]string{"?", "x"}), true},
		{"unknown pattern", claimsValue(t, [2]string{"sub", "?"}), true},
		{"unknown list", types.ListUnknown(types.ObjectType{AttrTypes: map[string]attr.Type{"claim": types.StringType, "pattern": types.StringType}}), true},
	}
	for _, c := range cases {
		var res validator.ListResponse
		workloadClaimsValidator{}.ValidateList(ctx, validator.ListRequest{Path: at, ConfigValue: c.claims}, &res)
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%s: diagnostics = %v, want ok = %v", c.name, res.Diagnostics, c.ok)
		}
	}

	// Wired to the schema's rule claims.
	rules := resourceSchemaOf(t, &trustedIssuerResource{}).Attributes["rules"].(rschema.ListNestedAttribute)
	claims := rules.NestedObject.Attributes["claims"].(rschema.ListNestedAttribute)
	wired := false
	for _, v := range claims.Validators {
		if _, ok := v.(workloadClaimsValidator); ok {
			wired = true
		}
	}
	if !wired {
		t.Fatal("the rules' claims must be checked by workloadClaimsValidator")
	}
}

// issuerRule is a stored rule of the tests' trusted issuer.
func issuerRule(id, name string) client.WorkloadRule {
	return client.WorkloadRule{
		Id: id, Name: name, Enabled: true,
		Claims: []client.WorkloadClaim{{Claim: "repository", Pattern: "org/" + name}},
		Groups: []string{},
	}
}

// issuerRecord is the tests' stored trusted issuer with rules.
func issuerRecord(rules ...client.WorkloadRule) client.TrustedIssuerRecord {
	return client.TrustedIssuerRecord{
		Id: "issuer_1", IssuerId: "abc",
		Issuer: client.TrustedIssuer{
			Id: "abc", Name: "CI", Enabled: true, Issuer: "https://token.actions.githubusercontent.com",
			Keys: client.NewTrustedIssuerKeys("Discovery", ""), Audiences: []string{"cicada"}, Rules: rules,
		},
		CreatedAt: testTime, UpdatedAt: testTime,
	}
}

// TestTrustedIssuerFailedUpdateRecordsStored checks a failed update
// records what is stored: the auth api stores an update before it
// syncs the users of the rules, and fails the request when the sync
// fails, so the update (with the ids of the rules it added) can be in
// effect. The next apply then keeps those ids, and the rules' users.
// When the issuer can't be read, the prior state stays.
func TestTrustedIssuerFailedUpdateRecordsStored(t *testing.T) {
	ctx := context.Background()
	stored := []client.TrustedIssuerRecord{issuerRecord(issuerRule("rule_deploy", "deploy"))}
	unreadable := false
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/auth/manage/UpdateTrustedIssuer": apiError(500, "Failed to sync the users of the issuer's rules"),
		"/read/ListTrustedIssuers": func(map[string]any) (int, any) {
			if unreadable {
				return 500, map[string]any{"error": "database unavailable"}
			}
			return 200, stored
		},
	})
	r := &trustedIssuerResource{baseResource{client: c}}

	var diags diag.Diagnostics
	var prior trustedIssuerModel
	prior.fromApi(ctx, &stored[0], &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	// Add a rule in front of deploy.
	planned := prior
	review := prior.Rules[0]
	review.Id, review.Name = types.StringUnknown(), types.StringValue("review")
	deploy := prior.Rules[0]
	deploy.Id = types.StringUnknown()
	planned.Rules = []workloadRuleModel{review, deploy}
	planned.UpdatedAt = types.StringUnknown()

	// The update was stored: the new rule got its id.
	stored = []client.TrustedIssuerRecord{issuerRecord(issuerRule("rule_review", "review"), issuerRule("rule_deploy", "deploy"))}
	out, diags := runUpdate(t, r, prior, planned)
	if !errorsContain(diags, "Failed to update trusted issuer") {
		t.Fatalf("the failure must be reported: %v", diags)
	}
	sent := fake.sent("/auth/manage/UpdateTrustedIssuer")["rules"].([]any)
	if sent[0].(map[string]any)["id"] != "" || sent[1].(map[string]any)["id"] != "rule_deploy" {
		t.Fatalf("rule ids sent: %v", sent)
	}
	if len(out.Rules) != 2 || out.Rules[0].Id.ValueString() != "rule_review" || out.Rules[1].Id.ValueString() != "rule_deploy" {
		t.Fatalf("state after the failed update: %+v", out.Rules)
	}
	if ids := ruleIds(planned.Rules, out.Rules); ids[0] != "rule_review" || ids[1] != "rule_deploy" {
		t.Fatalf("the next apply must keep the stored ids: %v", ids)
	}

	// Unreadable: the framework keeps the prior state.
	unreadable = true
	out, diags = runUpdate(t, r, prior, planned)
	if !errorsContain(diags, "Failed to update trusted issuer") || !out.Id.IsNull() {
		t.Fatalf("an unreadable issuer must leave the state alone: %v %v", diags, out.Id)
	}
}

// TestLoginProviderSecretSentOnlyWhenChanged checks an update sends
// the configured `client_secret` only when it differs from state (a
// new secret, or the first update after an import, which state holds
// none of) or with a new `provider_url` (which the auth api accepts
// only with the secret entered again), and otherwise sends "", which
// keeps the stored secret: one rotated outside Terraform (the
// provider's page) is not reverted by an unrelated update. A secret
// dropped from the config is cleared. When Core cannot decrypt the
// stored secret, it refuses an update keeping it (409), and the error
// says how to get past that with Terraform.
func TestLoginProviderSecretSentOnlyWhenChanged(t *testing.T) {
	ctx := context.Background()
	item := client.ExternalLoginProviderListItem{Provider: client.ExternalLoginProvider{Id: "aaaa", Slug: "sso"}}
	record := client.LoginProvider{
		Id: "loginprov_1", ProviderId: "aaaa", Name: "SSO", Slug: "sso", Enabled: true,
		Config: &client.ProviderConfig{Kind: "Oidc", Params: client.ProviderParams{
			Enabled: true, ClientId: "client", Provider: "https://sso.example.com",
			GroupsClaim: "groups", AllowedGroups: []string{"cicada"},
		}},
		TokenExchange: client.TokenExchangeConfig{Enabled: true, Audiences: []string{"cli"}, MaxTokenAgeSecs: 300},
		SecretSet:     true, EncryptionKey: ptr("enckey_app"), CreatedAt: testTime, UpdatedAt: testTime,
	}
	updateStatus, updateBody := http.StatusOK, any(item)
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/auth/manage/UpdateExternalLoginProvider": func(params map[string]any) (int, any) {
			return updateStatus, updateBody
		},
		"/read/ListLoginProviders": func(map[string]any) (int, any) {
			return http.StatusOK, []client.LoginProvider{record}
		},
	})
	r := &loginProviderResource{baseResource{client: c}}

	prior := loginProviderValue(ctx, t, "Oidc")
	prior.Id, prior.RecordId, prior.Slug = types.StringValue("aaaa"), types.StringValue("loginprov_1"), types.StringValue("sso")
	prior.EncryptionKey, prior.RedirectUri = types.StringValue("enckey_app"), types.StringValue("https://cicada/auth/external/sso/callback")
	prior.CreatedAt, prior.UpdatedAt = types.StringValue(testTime), types.StringValue(testTime)
	imported := prior
	imported.ClientSecret = types.StringNull()
	with := func(m loginProviderModel, change func(*loginProviderModel)) loginProviderModel {
		change(&m)
		m.EncryptionKey, m.UpdatedAt = types.StringUnknown(), types.StringUnknown()
		return m
	}
	for _, c := range []struct {
		name           string
		prior, planned loginProviderModel
		secret         string
		clear          bool
	}{
		{"rename", prior, with(prior, func(m *loginProviderModel) { m.Name = types.StringValue("Company SSO") }), "", false},
		{"allowed groups", prior, with(prior, func(m *loginProviderModel) { m.AllowedGroups = mustSet(t, "ops") }), "", false},
		{"new secret", prior, with(prior, func(m *loginProviderModel) { m.ClientSecret = types.StringValue("rotated") }), "rotated", false},
		{"new provider url", prior, with(prior, func(m *loginProviderModel) {
			m.ProviderUrl = types.StringValue("https://login.example.com")
		}), "secret", false},
		{"first update after an import", imported, with(imported, func(m *loginProviderModel) {
			m.ClientSecret = types.StringValue("secret")
		}), "secret", false},
		{"secret dropped", prior, with(prior, func(m *loginProviderModel) { m.ClientSecret = types.StringNull() }), "", true},
	} {
		fake.reset()
		if _, diags := runUpdate(t, r, c.prior, c.planned); diags.HasError() {
			t.Errorf("%s: %v", c.name, diags)
			continue
		}
		sent := fake.sent("/auth/manage/UpdateExternalLoginProvider")
		params := sent["config"].(map[string]any)["params"].(map[string]any)
		if params["client_secret"] != c.secret || sent["clear_client_secret"] != c.clear {
			t.Errorf("%s: sent client_secret %q, clear_client_secret %v; want %q, %v", c.name,
				params["client_secret"], sent["clear_client_secret"], c.secret, c.clear)
		}
	}

	// Core refuses to keep a secret it cannot decrypt.
	updateStatus, updateBody = http.StatusConflict, map[string]any{"error": "The client secret of 'SSO' cannot be " +
		"decrypted right now (its encryption key is unavailable), so the provider shows as disabled. Enter the " +
		"client secret again to store it under the app key, or make its encryption key available"}
	fake.reset()
	_, diags := runUpdate(t, r, prior, with(prior, func(m *loginProviderModel) { m.Name = types.StringValue("Company SSO") }))
	if !errorsContain(diags, "cannot be decrypted right now") || !errorsContain(diags, "only sends `client_secret` when it changes") {
		t.Errorf("undecryptable secret: %v", diags)
	}
}

// sentAdminGroups is the `admin_groups` of the provider config the
// last request to path sent, failing the test unless it is a list
// (`[]`, not null).
func sentAdminGroups(t *testing.T, fake *fakeCore, path string) []any {
	t.Helper()
	params := fake.sent(path)["config"].(map[string]any)["params"].(map[string]any)
	groups, ok := params["admin_groups"].([]any)
	if !ok {
		t.Fatalf("%s: admin_groups %#v, want a list", path, params["admin_groups"])
	}
	return groups
}

// TestLoginProviderSendsNoAdminGroups checks a login provider never
// goes out with admin groups: Cicada assigns no admin from a login and
// refuses a provider setting them (400), so the resource has no
// `admin_groups` and every `Oidc` create and update sends them empty.
func TestLoginProviderSendsNoAdminGroups(t *testing.T) {
	ctx := context.Background()
	item := client.ExternalLoginProviderListItem{Provider: client.ExternalLoginProvider{Id: "aaaa", Slug: "sso"}}
	// As Core lists the provider.
	stored := []map[string]any{{
		"id": "loginprov_1", "provider_id": "aaaa", "name": "SSO", "slug": "sso", "kind": "Oidc", "enabled": true,
		"registration_disabled": false, "secret_set": false, "encryption_key": nil,
		"redirect_uri":   "https://cicada/auth/external/sso/callback",
		"token_exchange": map[string]any{"enabled": false, "audiences": []string{}, "max_token_age_secs": 0},
		"config": map[string]any{"kind": "Oidc", "params": map[string]any{
			"enabled": true, "client_id": "client", "client_secret": "", "provider": "https://sso.example.com",
			"groups_claim": "groups", "allowed_groups": []string{"cicada"}, "admin_groups": []string{},
		}},
		"created_at": testTime, "updated_at": testTime,
	}}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/auth/manage/CreateExternalLoginProvider": respond(item),
		"/auth/manage/UpdateExternalLoginProvider": respond(item),
		"/read/ListLoginProviders":                 respond(stored),
	})
	r := &loginProviderResource{baseResource{client: c}}

	planned := loginProviderValue(ctx, t, "Oidc")
	planned.Id, planned.RecordId, planned.Slug = types.StringUnknown(), types.StringUnknown(), types.StringUnknown()
	planned.EncryptionKey, planned.RedirectUri = types.StringUnknown(), types.StringUnknown()
	planned.CreatedAt, planned.UpdatedAt = types.StringUnknown(), types.StringUnknown()
	created, ok, diags := runCreate(t, r, planned)
	if diags.HasError() || !ok {
		t.Fatalf("create: %v", diags)
	}
	if groups := sentAdminGroups(t, fake, "/auth/manage/CreateExternalLoginProvider"); len(groups) != 0 {
		t.Errorf("create sent admin_groups %v", groups)
	}

	renamed := created
	renamed.Name, renamed.UpdatedAt = types.StringValue("Company SSO"), types.StringUnknown()
	fake.reset()
	if _, diags := runUpdate(t, r, created, renamed); diags.HasError() {
		t.Fatal(diags)
	}
	if groups := sentAdminGroups(t, fake, "/auth/manage/UpdateExternalLoginProvider"); len(groups) != 0 {
		t.Errorf("update sent admin_groups %v", groups)
	}
}

// TestTrustedIssuerRulesAreNeverAdmin checks no rule goes out as an
// admin: a workload user is never one (Cicada refuses a rule setting
// it, 400), so the rules have no `admin` and every create and update
// sends each rule's `admin` false, the update keeping the rule's id.
func TestTrustedIssuerRulesAreNeverAdmin(t *testing.T) {
	ctx := context.Background()
	item := client.TrustedIssuerListItem{Issuer: client.TrustedIssuer{Id: "abc"}}
	// As Core lists the issuer.
	stored := []map[string]any{{
		"id": "issuer_1", "issuer_id": "abc", "created_at": testTime, "updated_at": testTime,
		"issuer": map[string]any{
			"id": "abc", "name": "CI", "enabled": true, "issuer": "https://token.actions.githubusercontent.com",
			"keys": map[string]any{"source": "Discovery", "params": map[string]any{}}, "audiences": []string{"cicada"},
			"max_token_age_secs": 0,
			"rules": []map[string]any{{
				"id": "rule_deploy", "name": "deploy", "enabled": true, "groups": []string{"deployers"}, "admin": false,
				"token_ttl_secs": 0, "claims": []map[string]any{{"claim": "repository", "pattern": "org/deploy"}},
			}},
		},
	}}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/auth/manage/CreateTrustedIssuer": respond(item),
		"/auth/manage/UpdateTrustedIssuer": respond(item),
		"/read/ListTrustedIssuers":         respond(stored),
	})
	r := &trustedIssuerResource{baseResource{client: c}}
	sentRules := func(path string) []any {
		t.Helper()
		return fake.sent(path)["rules"].([]any)
	}

	var diags diag.Diagnostics
	var model trustedIssuerModel
	record := issuerRecord(issuerRule("rule_review", "review"), issuerRule("rule_deploy", "deploy"))
	model.fromApi(ctx, &record, &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	planned := model
	planned.Id, planned.RecordId = types.StringUnknown(), types.StringUnknown()
	planned.CreatedAt, planned.UpdatedAt = types.StringUnknown(), types.StringUnknown()
	planned.Rules = slices.Clone(model.Rules)
	for i := range planned.Rules {
		planned.Rules[i].Id = types.StringUnknown()
	}
	out, created, diags := runCreate(t, r, planned)
	if diags.HasError() || !created {
		t.Fatalf("create: %v", diags)
	}
	for _, rule := range sentRules("/auth/manage/CreateTrustedIssuer") {
		if admin, ok := rule.(map[string]any)["admin"]; !ok || admin != false {
			t.Errorf("create sent rule %v", rule)
		}
	}
	// The stored rule reads back.
	if len(out.Rules) != 1 || out.Rules[0].Id.ValueString() != "rule_deploy" || len(out.Rules[0].Groups.Elements()) != 1 {
		t.Fatalf("state after the create: %+v", out.Rules)
	}

	renamed := out
	renamed.Name, renamed.UpdatedAt = types.StringValue("CI 2"), types.StringUnknown()
	renamed.Rules = slices.Clone(out.Rules)
	renamed.Rules[0].Id = types.StringUnknown()
	fake.reset()
	if _, diags := runUpdate(t, r, out, renamed); diags.HasError() {
		t.Fatal(diags)
	}
	rules := sentRules("/auth/manage/UpdateTrustedIssuer")
	if len(rules) != 1 || rules[0].(map[string]any)["id"] != "rule_deploy" || rules[0].(map[string]any)["admin"] != false {
		t.Errorf("update sent rules %v", rules)
	}
}

// reviewIssuerRecord is the tests' stored TokenReview trusted issuer:
// the reviewer token blanked (reads never carry it), where a stored
// one is told by secret_set and the app key.
func reviewIssuerRecord(config client.TokenReviewConfig, secretSet bool) client.TrustedIssuerRecord {
	config.Token = ""
	record := client.TrustedIssuerRecord{
		Id: "issuer_1", IssuerId: "abc",
		Issuer: client.TrustedIssuer{
			Id: "abc", Name: "Cluster", Enabled: true, Issuer: "https://kubernetes.default.svc",
			Keys: client.NewTokenReviewKeys(config), Audiences: []string{"cicada"},
		},
		SecretSet: secretSet, CreatedAt: testTime, UpdatedAt: testTime,
	}
	if secretSet {
		record.EncryptionKey = ptr("enckey_app")
	}
	return record
}

// TestTrustedIssuerReviewRoundTrip checks the TokenReview branch of
// fromApi: each review target reads back into its attribute
// (review_url with review_ca, review_device, review_in_cluster),
// `keys` stays null, and the reviewer token is never read back — it
// stays the config's (and the twin's version stays), so a stored
// record diffs no plan.
func TestTrustedIssuerReviewRoundTrip(t *testing.T) {
	ctx := context.Background()
	var diags diag.Diagnostics

	var m trustedIssuerModel
	m.ReviewToken = types.StringValue("reviewer")
	m.ReviewTokenWoVersion = types.Int64Value(3)
	direct := reviewIssuerRecord(client.TokenReviewConfig{Url: "https://10.0.0.1:6443", Ca: "PEM", Token: "never-listed"}, true)
	m.fromApi(ctx, &direct, &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if m.KeysSource.ValueString() != "TokenReview" || !m.Keys.IsNull() {
		t.Fatalf("url record: source=%v keys=%v", m.KeysSource, m.Keys)
	}
	if m.ReviewUrl.ValueString() != "https://10.0.0.1:6443" || m.ReviewCa.ValueString() != "PEM" ||
		!m.ReviewDevice.IsNull() || m.ReviewInCluster.ValueBool() {
		t.Fatalf("url record: url=%v ca=%v device=%v in_cluster=%v", m.ReviewUrl, m.ReviewCa, m.ReviewDevice, m.ReviewInCluster)
	}
	if m.ReviewToken.ValueString() != "reviewer" || m.ReviewTokenWoVersion.ValueInt64() != 3 {
		t.Fatalf("the token must stay the config's: %v, version %v", m.ReviewToken, m.ReviewTokenWoVersion)
	}

	m = trustedIssuerModel{}
	device := reviewIssuerRecord(client.TokenReviewConfig{Device: "dev_reviewer"}, false)
	m.fromApi(ctx, &device, &diags)
	if m.ReviewDevice.ValueString() != "dev_reviewer" || !m.ReviewUrl.IsNull() || !m.ReviewCa.IsNull() ||
		m.ReviewInCluster.ValueBool() || !m.Keys.IsNull() {
		t.Fatalf("device record: url=%v ca=%v device=%v in_cluster=%v keys=%v",
			m.ReviewUrl, m.ReviewCa, m.ReviewDevice, m.ReviewInCluster, m.Keys)
	}

	m = trustedIssuerModel{}
	inCluster := reviewIssuerRecord(client.TokenReviewConfig{InCluster: true}, false)
	m.fromApi(ctx, &inCluster, &diags)
	if !m.ReviewInCluster.ValueBool() || !m.ReviewUrl.IsNull() || !m.ReviewDevice.IsNull() || !m.ReviewToken.IsNull() {
		t.Fatalf("in_cluster record: url=%v device=%v in_cluster=%v token=%v",
			m.ReviewUrl, m.ReviewDevice, m.ReviewInCluster, m.ReviewToken)
	}
	if diags.HasError() {
		t.Fatal(diags)
	}
}

// TestTrustedIssuerReviewTokenSentOnlyWhenChanged checks the reviewer
// token of a TokenReview issuer travels like a login provider's
// client secret: a create sends the configured form (the write-only
// twin included, which only the configuration holds), an update sends
// it only when it differs from state (a new token, a new twin
// version, a switch between the forms) or with a new `review_url`
// (which the auth api accepts only with the token entered again), and
// otherwise sends "", which keeps the stored credential: one rotated
// outside Terraform is not reverted by an unrelated update.
func TestTrustedIssuerReviewTokenSentOnlyWhenChanged(t *testing.T) {
	ctx := context.Background()
	item := client.TrustedIssuerListItem{Issuer: client.TrustedIssuer{Id: "abc"}}
	record := reviewIssuerRecord(client.TokenReviewConfig{Url: "https://10.0.0.1:6443"}, true)
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/auth/manage/CreateTrustedIssuer": respond(item),
		"/auth/manage/UpdateTrustedIssuer": respond(item),
		"/read/ListTrustedIssuers":         respond([]client.TrustedIssuerRecord{record}),
	})
	r := &trustedIssuerResource{baseResource{client: c}}
	sentToken := func(path string) any {
		t.Helper()
		keys := fake.sent(path)["keys"].(map[string]any)
		return keys["params"].(map[string]any)["token"]
	}

	var diags diag.Diagnostics
	var stored trustedIssuerModel
	stored.fromApi(ctx, &record, &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}

	// The create sends the twin, and the state keeps its version only.
	planned := stored
	planned.Id, planned.RecordId = types.StringUnknown(), types.StringUnknown()
	planned.CreatedAt, planned.UpdatedAt = types.StringUnknown(), types.StringUnknown()
	planned.ReviewTokenWo = types.StringValue("wo-reviewer")
	planned.ReviewTokenWoVersion = types.Int64Value(1)
	out, created, diags := runCreate(t, r, planned)
	if diags.HasError() || !created {
		t.Fatalf("create: %v", diags)
	}
	if token := sentToken("/auth/manage/CreateTrustedIssuer"); token != "wo-reviewer" {
		t.Errorf("create sent review token %v", token)
	}
	if !out.ReviewTokenWo.IsNull() || out.ReviewTokenWoVersion.ValueInt64() != 1 {
		t.Errorf("state after the create: wo %v, version %v", out.ReviewTokenWo, out.ReviewTokenWoVersion)
	}

	twinState := out
	plainState := out
	plainState.ReviewToken = types.StringValue("reviewer")
	plainState.ReviewTokenWoVersion = types.Int64Null()
	with := func(m trustedIssuerModel, change func(*trustedIssuerModel)) trustedIssuerModel {
		change(&m)
		m.UpdatedAt = types.StringUnknown()
		return m
	}
	for _, c := range []struct {
		name           string
		prior, planned trustedIssuerModel
		token          string
	}{
		{"rename keeps the twin", twinState, with(twinState, func(m *trustedIssuerModel) {
			m.Name = types.StringValue("Cluster 2")
			m.ReviewTokenWo = types.StringValue("wo-reviewer")
		}), ""},
		{"a twin version bump sends it", twinState, with(twinState, func(m *trustedIssuerModel) {
			m.ReviewTokenWo = types.StringValue("wo-rotated")
			m.ReviewTokenWoVersion = types.Int64Value(2)
		}), "wo-rotated"},
		{"rename keeps the plain token", plainState, with(plainState, func(m *trustedIssuerModel) {
			m.Name = types.StringValue("Cluster 2")
		}), ""},
		{"a new plain token sends it", plainState, with(plainState, func(m *trustedIssuerModel) {
			m.ReviewToken = types.StringValue("rotated")
		}), "rotated"},
		{"a new review_url sends the unchanged token", plainState, with(plainState, func(m *trustedIssuerModel) {
			m.ReviewUrl = types.StringValue("https://10.0.0.2:6443")
		}), "reviewer"},
		{"a switch between the forms sends it", plainState, with(plainState, func(m *trustedIssuerModel) {
			m.ReviewToken = types.StringNull()
			m.ReviewTokenWo = types.StringValue("reviewer")
			m.ReviewTokenWoVersion = types.Int64Value(1)
		}), "reviewer"},
	} {
		fake.reset()
		if _, diags := runUpdate(t, r, c.prior, c.planned); diags.HasError() {
			t.Errorf("%s: %v", c.name, diags)
			continue
		}
		if token := sentToken("/auth/manage/UpdateTrustedIssuer"); token != c.token {
			t.Errorf("%s: sent review token %v, want %q", c.name, token, c.token)
		}
	}
}

// trustedIssuerCore is a fake Core holding one trusted issuer as the
// auth api stores it: the TokenReview fields trimmed
// (normalize_token_review), the reviewer token never listed, and the
// review device named by its row's canonical id (lowercase, as Cicada
// stores it). stored is the issuer as listed.
func trustedIssuerCore(t *testing.T) (map[string]fakeHandler, func() *client.TrustedIssuerRecord) {
	var stored *client.TrustedIssuerRecord
	save := func(params map[string]any) (int, any) {
		var issuer client.TrustedIssuer
		decodeParams(t, params, &issuer)
		if review, ok := issuer.Keys.TokenReview(); ok {
			review.Url = strings.TrimSpace(review.Url)
			review.Ca = strings.TrimSpace(review.Ca)
			review.Device = strings.ToLower(strings.TrimSpace(review.Device))
			review.Token = ""
			issuer.Keys = client.NewTokenReviewKeys(review)
		}
		if issuer.Id == "" {
			issuer.Id = "abc"
		}
		stored = &client.TrustedIssuerRecord{
			Id: "issuer_1", IssuerId: issuer.Id, Issuer: issuer, CreatedAt: testTime, UpdatedAt: testTime,
		}
		return http.StatusOK, client.TrustedIssuerListItem{Issuer: issuer}
	}
	return map[string]fakeHandler{
		"/auth/manage/CreateTrustedIssuer": save,
		"/auth/manage/UpdateTrustedIssuer": save,
		"/read/ListTrustedIssuers": func(map[string]any) (int, any) {
			if stored == nil {
				return http.StatusOK, []client.TrustedIssuerRecord{}
			}
			return http.StatusOK, []client.TrustedIssuerRecord{*stored}
		},
	}, func() *client.TrustedIssuerRecord { return stored }
}

// decodeParams decodes a request's params (or a part of them) into
// out, as Core decodes the body.
func decodeParams(t *testing.T, params any, out any) {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatal(err)
	}
}

// TestTrustedIssuerReviewFieldsKeepTheirSpelling applies a direct
// TokenReview issuer whose CA is read with `file()` (a PEM file ends
// in a line break) through Terraform's apply check: the auth api
// stores the CA (and the url) trimmed, and the state keeps the
// configured spelling, so the create, an update to another CA and url,
// and the plans after each apply all go through.
func TestTrustedIssuerReviewFieldsKeepTheirSpelling(t *testing.T) {
	handlers, stored := trustedIssuerCore(t)
	const ca = "-----BEGIN CERTIFICATE-----\nMIIBCA==\n-----END CERTIFICATE-----\n"
	config := map[string]tftypes.Value{
		"name":         tfString("Cluster"),
		"issuer_url":   tfString("https://kubernetes.default.svc"),
		"keys_source":  tfString("TokenReview"),
		"review_url":   tfString("https://10.0.0.1:6443"),
		"review_ca":    tfString(ca),
		"review_token": tfString("reviewer"),
		"audiences":    tfStringSet("cicada"),
	}
	r := &trustedIssuerResource{}
	created := applyThroughServer[trustedIssuerModel](t, "cicada_trusted_issuer", r, nil, config, handlers)
	if created.ReviewCa.ValueString() != ca {
		t.Errorf("state after the create: review_ca %q", created.ReviewCa.ValueString())
	}
	if review, _ := stored().Issuer.Keys.TokenReview(); review.Ca != strings.TrimSpace(ca) {
		t.Fatalf("the fake Core must store the CA trimmed: %q", review.Ca)
	}

	const rotated = "-----BEGIN CERTIFICATE-----\nMIIBCB==\n-----END CERTIFICATE-----\n\n"
	config["review_ca"] = tfString(rotated)
	config["review_url"] = tfString(" https://10.0.0.2:6443\n")
	updated := applyThroughServer(t, "cicada_trusted_issuer", r, &created, config, handlers)
	if updated.ReviewCa.ValueString() != rotated || updated.ReviewUrl.ValueString() != " https://10.0.0.2:6443\n" {
		t.Errorf("state after the update: review_url %q, review_ca %q",
			updated.ReviewUrl.ValueString(), updated.ReviewCa.ValueString())
	}

	// An imported issuer (state from Core alone) diffs a spelling
	// with whitespace once; the update then keeps it.
	var diags diag.Diagnostics
	var imported trustedIssuerModel
	imported.fromApi(context.Background(), stored(), &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if imported.ReviewCa.ValueString() != strings.TrimSpace(rotated) {
		t.Errorf("imported review_ca %q", imported.ReviewCa.ValueString())
	}
}

// TestIdsInCapitalsRefusedAtPlan checks the attributes holding an id
// Core reads in any letter case, and reports back in lowercase, refuse
// one in capitals at plan time (typedId): the apply would otherwise
// fail as an inconsistent result, and a `cicada_node` would be
// replaced on every plan. A trusted issuer's review device, which Core
// stores by its row's id, then applies in lowercase through the apply
// check.
func TestIdsInCapitalsRefusedAtPlan(t *testing.T) {
	const suffix = "01j9zq3v6sk2m8f4d0c7b5a3e1"
	upper := strings.ToUpper(suffix)
	review := map[string]tftypes.Value{
		"name": tfString("Cluster"), "issuer_url": tfString("https://kubernetes.default.svc"),
		"keys_source": tfString("TokenReview"), "audiences": tfStringSet("cicada"),
	}
	with := func(base map[string]tftypes.Value, name string, value tftypes.Value) map[string]tftypes.Value {
		set := map[string]tftypes.Value{name: value}
		for k, v := range base {
			set[k] = v
		}
		return set
	}
	for _, c := range []struct {
		typeName  string
		r         resource.Resource
		attribute string
		value     tftypes.Value
		base      map[string]tftypes.Value
	}{
		{"cicada_trusted_issuer", &trustedIssuerResource{}, "review_device", tfString("dev_" + upper), review},
		{"cicada_node", &nodeResource{}, "filesystem", tfString("fs_" + upper), map[string]tftypes.Value{
			"name": tfString("app.env"), "kind": tfString("File"),
		}},
		{"cicada_secret_mapping", &secretMappingResource{}, "provider_id", tfString("prov_" + upper),
			map[string]tftypes.Value{"name": tfString("vault"), "environment": tfString("env_" + suffix)}},
		{"cicada_encryption_key", &encryptionKeyResource{}, "provider_id", tfString("prov_" + upper),
			map[string]tftypes.Value{"name": tfString("kms"), "key_id": tfString("transit-key")}},
		{"cicada_filesystem", &filesystemResource{}, "encryption_key", tfString("enckey_" + upper),
			map[string]tftypes.Value{"name": tfString("app")}},
		{"cicada_filesystem", &filesystemResource{}, "provider_id", tfString("prov_" + upper),
			map[string]tftypes.Value{"name": tfString("app"), "repo": tfString("org/configs")}},
		{"cicada_environment", &environmentResource{}, "encryption_key", tfString("enckey_" + upper),
			map[string]tftypes.Value{"name": tfString("prod")}},
		{"cicada_policy", &policyResource{}, "roles", tfStringSet("writer", "role_"+upper),
			map[string]tftypes.Value{"name": tfString("release")}},
	} {
		errs := validateConfig(t, c.typeName, c.r, with(c.base, c.attribute, c.value))
		refused := false
		for _, e := range errs {
			refused = refused || strings.Contains(e, "Id not in lowercase") && strings.Contains(e, suffix)
		}
		if !refused {
			t.Errorf("%s.%s in capitals: %v", c.typeName, c.attribute, errs)
		}
	}

	handlers, stored := trustedIssuerCore(t)
	applied := applyThroughServer[trustedIssuerModel](t, "cicada_trusted_issuer", &trustedIssuerResource{}, nil,
		with(review, "review_device", tfString("dev_"+suffix)), handlers)
	if config, _ := stored().Issuer.Keys.TokenReview(); config.Device != "dev_"+suffix ||
		applied.ReviewDevice.ValueString() != "dev_"+suffix {
		t.Errorf("review_device stored %q, state %q", config.Device, applied.ReviewDevice.ValueString())
	}
}
