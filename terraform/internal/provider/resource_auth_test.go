package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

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
		AdminGroups:                  stringSetValue(ctx, nil, &diags),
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

	github := loginProviderValue(ctx, t, "Github")
	github.ProviderUrl = types.StringValue("")
	github.GroupsClaim = types.StringValue("")
	github.AllowedGroups = stringSetValue(ctx, nil, &diags)
	github.TokenExchangeEnabled = types.BoolValue(false)
	body = providerBody(ctx, &github, "", &diags)
	params = body["config"].(map[string]any)["params"].(map[string]any)
	if _, has := params["provider"]; has {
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

	if !clearClientSecret(types.StringNull(), types.StringValue("old")) ||
		clearClientSecret(types.StringNull(), types.StringNull()) ||
		clearClientSecret(types.StringValue("new"), types.StringValue("old")) {
		t.Fatal("clear_client_secret is only sent when a stored secret is dropped from the config")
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
