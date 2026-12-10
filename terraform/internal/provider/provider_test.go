package provider

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// TestSchemas checks every schema against the framework's implementation rules.
func TestSchemas(t *testing.T) {
	ctx := context.Background()
	p := New("test")()

	var pres provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &pres)
	if pres.Diagnostics.HasError() {
		t.Fatal(pres.Diagnostics)
	}
	if diags := pres.Schema.ValidateImplementation(ctx); diags.HasError() {
		t.Fatal(diags)
	}

	for _, newRes := range p.Resources(ctx) {
		r := newRes()
		var mres resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "cicada"}, &mres)
		var sres resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sres)
		if sres.Diagnostics.HasError() {
			t.Fatal(mres.TypeName, sres.Diagnostics)
		}
		if diags := sres.Schema.ValidateImplementation(ctx); diags.HasError() {
			t.Error(mres.TypeName, diags)
		}
		if _, ok := r.(resource.ResourceWithImportState); !ok {
			t.Errorf("%s does not support import", mres.TypeName)
		}
	}

	for _, newDs := range p.DataSources(ctx) {
		d := newDs()
		var mres datasource.MetadataResponse
		d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "cicada"}, &mres)
		var sres datasource.SchemaResponse
		d.Schema(ctx, datasource.SchemaRequest{}, &sres)
		if sres.Diagnostics.HasError() {
			t.Fatal(mres.TypeName, sres.Diagnostics)
		}
		if diags := sres.Schema.ValidateImplementation(ctx); diags.HasError() {
			t.Error(mres.TypeName, diags)
		}
	}
}

// TestOneAdminFlag checks the provider has the one user flag Cicada
// has, `admin` on `cicada_user` (the resource and the data source), and
// none of the fields Cicada dropped or refuses: no `super_admin`, no
// login provider `admin_groups`, no `admin` on a trusted issuer rule or
// on a user's external login (Cicada makes no one an admin through a
// login or a workload). No description sends anyone to a super admin
// either.
func TestOneAdminFlag(t *testing.T) {
	ctx := context.Background()
	server := providerserver.NewProtocol6(New("test")())()
	schemas, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	superAdmin := regexp.MustCompile(`(?i)super[-_ ]?admin|plain[-_ ]admin`)
	described := func(at, description string) {
		if superAdmin.MatchString(description) {
			t.Errorf("%s: the description names a super admin: %s", at, description)
		}
	}
	var admins []string
	seen := map[string]bool{}
	var walk func(at string, attributes []*tfprotov6.SchemaAttribute)
	walk = func(at string, attributes []*tfprotov6.SchemaAttribute) {
		for _, a := range attributes {
			name := at + "." + a.Name
			seen[name] = true
			switch a.Name {
			case "admin":
				admins = append(admins, name)
			case "super_admin", "admin_groups":
				t.Errorf("%s: Cicada has no such field", name)
			}
			described(name, a.Description)
			if a.NestedType != nil {
				walk(name, a.NestedType.Attributes)
			}
		}
	}
	schemaOf := func(at string, s *tfprotov6.Schema) {
		described(at, s.Block.Description)
		walk(at, s.Block.Attributes)
	}
	schemaOf("provider", schemas.Provider)
	for name, s := range schemas.ResourceSchemas {
		schemaOf("resource "+name, s)
	}
	for name, s := range schemas.DataSourceSchemas {
		schemaOf("data "+name, s)
	}
	// The walk reaches the nested attributes, where the dropped `admin`
	// fields lived.
	for _, nested := range []string{
		"resource cicada_trusted_issuer.rules.groups", "data cicada_trusted_issuer.rules.groups",
		"data cicada_user.external_logins.groups",
	} {
		if !seen[nested] {
			t.Errorf("the walk missed %s", nested)
		}
	}
	sort.Strings(admins)
	if got := strings.Join(admins, ", "); got != "data cicada_user.admin, resource cicada_user.admin" {
		t.Errorf("admin attributes: %s", got)
	}
}

// TestCidrWhitelistElements checks the `cidr_whitelist` element
// validators against what the API's parser accepts: a value it would
// trim or reject has to fail at plan time.
func TestCidrWhitelistElements(t *testing.T) {
	ctx := context.Background()
	elements := []validator.String{noSurroundingSpace, cidrOrIp{}}
	cases := []struct {
		entry string
		ok    bool
	}{
		{"10.0.0.0/8", true},
		{"10.0.0.1", true},
		{"::1", true},
		{"fd00::/8", true},
		{"::ffff:1.2.3.4/128", true},
		{" 10.0.0.0/8", false},
		{"10.0.0.1 ", false},
		{"", false},
		{"10.0.0.0/33", false},
		{"10.0.0.256", false},
		{"not-an-ip", false},
		{"fe80::1%eth0", false},
	}
	for _, c := range cases {
		var res validator.StringResponse
		req := validator.StringRequest{
			Path:        path.Root("cidr_whitelist"),
			ConfigValue: types.StringValue(c.entry),
		}
		for _, v := range elements {
			v.ValidateString(ctx, req, &res)
		}
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%q: diagnostics = %v, want ok = %v", c.entry, res.Diagnostics, c.ok)
		}
	}
}

// TestKeyMaxAge checks the `key_max_age_secs` /
// `device_key_max_age_secs` validator against the range Core accepts:
// 0 (never expires) or an hour up to 100 years.
func TestKeyMaxAge(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		secs int64
		ok   bool
	}{
		{0, true},
		{3600, true},
		{90 * 24 * 60 * 60, true},
		{3153600000, true},
		{1, false},
		{3599, false},
		{3153600001, false},
		{-1, false},
		{-3600, false},
	}
	for _, c := range cases {
		var res validator.Int64Response
		req := validator.Int64Request{
			Path:        path.Root("key_max_age_secs"),
			ConfigValue: types.Int64Value(c.secs),
		}
		keyMaxAge{}.ValidateInt64(ctx, req, &res)
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%d: diagnostics = %v, want ok = %v", c.secs, res.Diagnostics, c.ok)
		}
	}
	for _, v := range []types.Int64{types.Int64Null(), types.Int64Unknown()} {
		var res validator.Int64Response
		keyMaxAge{}.ValidateInt64(ctx, validator.Int64Request{Path: path.Root("key_max_age_secs"), ConfigValue: v}, &res)
		if res.Diagnostics.HasError() {
			t.Errorf("%v: diagnostics = %v, want none", v, res.Diagnostics)
		}
	}
}

// TestDeleteAfterDisconnect checks the `delete_after_disconnect_secs` /
// `device_delete_after_disconnect_secs` validator against the range
// Core accepts: 0 (the device is kept) or ten minutes up to 100 years.
func TestDeleteAfterDisconnect(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		secs int64
		ok   bool
	}{
		{0, true},
		{600, true},
		{15 * 60, true},
		{3153600000, true},
		{1, false},
		{299, false},
		{599, false},
		{3153600001, false},
		{-1, false},
	}
	for _, c := range cases {
		var res validator.Int64Response
		req := validator.Int64Request{
			Path:        path.Root("delete_after_disconnect_secs"),
			ConfigValue: types.Int64Value(c.secs),
		}
		deleteAfterDisconnect{}.ValidateInt64(ctx, req, &res)
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%d: diagnostics = %v, want ok = %v", c.secs, res.Diagnostics, c.ok)
		}
	}
	for _, v := range []types.Int64{types.Int64Null(), types.Int64Unknown()} {
		var res validator.Int64Response
		deleteAfterDisconnect{}.ValidateInt64(ctx, validator.Int64Request{Path: path.Root("delete_after_disconnect_secs"), ConfigValue: v}, &res)
		if res.Diagnostics.HasError() {
			t.Errorf("%v: diagnostics = %v, want none", v, res.Diagnostics)
		}
	}
}

// TestCredentialKindChanges checks when an onboarding key's `issuer_id`
// / `rule_id` plan replaces the key: a key pair becoming bound or a
// bound key becoming a pair (an id set where none was, or cleared),
// never a bound key moving to another rule, a new key, or an unknown
// id (an issuer created in the same apply) on a key already bound.
func TestCredentialKindChanges(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name    string
		state   types.String
		plan    types.String
		config  types.String
		replace bool
	}{
		{"pair bound", types.StringValue(""), types.StringValue("k8s"), types.StringValue("k8s"), true},
		{"bound cleared", types.StringValue("k8s"), types.StringValue(""), types.StringNull(), true},
		{"bound moved", types.StringValue("k8s"), types.StringValue("other"), types.StringValue("other"), false},
		{"pair kept", types.StringValue(""), types.StringValue(""), types.StringNull(), false},
		{"new key", types.StringNull(), types.StringValue("k8s"), types.StringValue("k8s"), false},
		{"pair bound to an issuer of the same apply", types.StringValue(""), types.StringUnknown(), types.StringUnknown(), true},
		{"bound key, issuer of the same apply", types.StringValue("k8s"), types.StringUnknown(), types.StringUnknown(), false},
	}
	for _, c := range cases {
		var res stringplanmodifier.RequiresReplaceIfFuncResponse
		credentialKindChanges(ctx, planmodifier.StringRequest{Path: path.Root("issuer_id"), StateValue: c.state, PlanValue: c.plan, ConfigValue: c.config}, &res)
		if res.RequiresReplace != c.replace {
			t.Errorf("%s: replace = %v, want %v", c.name, res.RequiresReplace, c.replace)
		}
	}
}

// TestResolveCredentials checks the credential is picked as a unit: the
// kind set in the provider block wins over the environment's other
// kind (a CICADA_JWT exported for another tool must not replace a
// configured key, which the client would send the JWT in place of), a
// half of a configured pair may come from the environment, and a key
// pair and a JWT from the same place are refused. An empty attribute
// counts as unset.
func TestResolveCredentials(t *testing.T) {
	env := func(vars map[string]string) func(string) string {
		return func(name string) string { return vars[name] }
	}
	allEnv := map[string]string{
		"CICADA_ADDRESS": "https://cicada.example.com", "CICADA_API_KEY": "env-key",
		"CICADA_API_SECRET": "env-secret", "CICADA_JWT": "env-jwt",
	}
	block := func(key, secret, jwt *string) providerModel {
		return providerModel{
			Address:   types.StringNull(),
			ApiKey:    types.StringPointerValue(key),
			ApiSecret: types.StringPointerValue(secret),
			Jwt:       types.StringPointerValue(jwt),
			// Null unless a case sets it.
			SigningKey: types.StringNull(),
		}
	}
	signing := func(key *string) providerModel {
		cfg := block(nil, nil, nil)
		cfg.SigningKey = types.StringPointerValue(key)
		return cfg
	}
	signingEnv := map[string]string{
		"CICADA_ADDRESS": "https://cicada.example.com", "CICADA_SIGNING_KEY": "env-signing",
	}
	mergeEnv := func(a, b map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range a {
			out[k] = v
		}
		for k, v := range b {
			out[k] = v
		}
		return out
	}
	s := func(v string) *string { return &v }
	cases := []struct {
		name    string
		cfg     providerModel
		env     map[string]string
		want    credentials
		refused bool
	}{
		{"key in block beats CICADA_JWT", block(s("k"), s("s"), nil), allEnv,
			credentials{address: "https://cicada.example.com", apiKey: "k", apiSecret: "s"}, false},
		{"jwt in block beats CICADA_API_KEY", block(nil, nil, s("j")), allEnv,
			credentials{address: "https://cicada.example.com", jwt: "j"}, false},
		{"secret from the environment", block(s("k"), nil, nil), allEnv,
			credentials{address: "https://cicada.example.com", apiKey: "k", apiSecret: "env-secret"}, false},
		{"key pair from the environment", block(nil, nil, nil), map[string]string{"CICADA_API_KEY": "ek", "CICADA_API_SECRET": "es"},
			credentials{apiKey: "ek", apiSecret: "es"}, false},
		{"jwt from the environment", block(nil, nil, nil), map[string]string{"CICADA_JWT": "ej"},
			credentials{jwt: "ej"}, false},
		{"both in the block", block(s("k"), s("s"), s("j")), nil, credentials{}, true},
		{"both in the environment", block(nil, nil, nil), allEnv, credentials{}, true},
		// An empty attribute (a module variable defaulting to "") is
		// unset: it neither picks the kind nor hides the environment.
		{"empty key pair, jwt in block", block(s(""), s(""), s("j")), allEnv,
			credentials{address: "https://cicada.example.com", jwt: "j"}, false},
		{"empty jwt, key pair in block", block(s("k"), s("s"), s("")), allEnv,
			credentials{address: "https://cicada.example.com", apiKey: "k", apiSecret: "s"}, false},
		{"empty key, CICADA_JWT", block(s(""), nil, nil), map[string]string{"CICADA_JWT": "ej"},
			credentials{jwt: "ej"}, false},
		{"empty secret from the environment", block(s("k"), s(""), s("")), allEnv,
			credentials{address: "https://cicada.example.com", apiKey: "k", apiSecret: "env-secret"}, false},
		{"all empty, key pair from the environment", block(s(""), s(""), s("")), map[string]string{"CICADA_API_KEY": "ek", "CICADA_API_SECRET": "es"},
			credentials{apiKey: "ek", apiSecret: "es"}, false},
		// Signing keys: a third kind, under the same rules.
		{"signing key in block beats the environment's others", signing(s("sk")), mergeEnv(allEnv, signingEnv),
			credentials{address: "https://cicada.example.com", signingKey: "sk"}, false},
		{"signing key in block beats CICADA_SIGNING_KEY", signing(s("sk")), signingEnv,
			credentials{address: "https://cicada.example.com", signingKey: "sk"}, false},
		{"signing key from the environment", block(nil, nil, nil), signingEnv,
			credentials{address: "https://cicada.example.com", signingKey: "env-signing"}, false},
		{"signing key in block, nothing in the environment", signing(s("sk")), nil,
			credentials{signingKey: "sk"}, false},
		{"key in block beats CICADA_SIGNING_KEY", block(s("k"), s("s"), nil), signingEnv,
			credentials{address: "https://cicada.example.com", apiKey: "k", apiSecret: "s"}, false},
		{"jwt in block beats CICADA_SIGNING_KEY", block(nil, nil, s("j")), signingEnv,
			credentials{address: "https://cicada.example.com", jwt: "j"}, false},
		{"empty signing key, jwt in block", func() providerModel { c := block(nil, nil, s("j")); c.SigningKey = types.StringValue(""); return c }(), signingEnv,
			credentials{address: "https://cicada.example.com", jwt: "j"}, false},
		{"signing key and key pair in block", func() providerModel {
			c := block(s("k"), s("s"), nil)
			c.SigningKey = types.StringValue("sk")
			return c
		}(), nil, credentials{}, true},
		{"signing key and jwt in block", func() providerModel { c := block(nil, nil, s("j")); c.SigningKey = types.StringValue("sk"); return c }(), nil, credentials{}, true},
		{"signing key and jwt in the environment", block(nil, nil, nil), map[string]string{"CICADA_SIGNING_KEY": "es", "CICADA_JWT": "ej"}, credentials{}, true},
		{"signing key and key pair in the environment", block(nil, nil, nil), map[string]string{"CICADA_SIGNING_KEY": "es", "CICADA_API_KEY": "ek", "CICADA_API_SECRET": "es"}, credentials{}, true},
	}
	for _, c := range cases {
		var diags diag.Diagnostics
		got := resolveCredentials(c.cfg, env(c.env), &diags)
		if diags.HasError() != c.refused {
			t.Errorf("%s: diagnostics = %v, want refused = %v", c.name, diags, c.refused)
			continue
		}
		if !c.refused && got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}

	// An unknown value (eg. from a resource not yet created) is refused.
	var diags diag.Diagnostics
	resolveCredentials(providerModel{Address: types.StringNull(), ApiKey: types.StringUnknown(), ApiSecret: types.StringValue("s"), Jwt: types.StringNull(), SigningKey: types.StringNull()}, env(nil), &diags)
	if !diags.HasError() {
		t.Error("an unknown api_key must be refused")
	}
	unknown := signing(nil)
	unknown.SigningKey = types.StringUnknown()
	diags = nil
	resolveCredentials(unknown, env(signingEnv), &diags)
	if !diags.HasError() {
		t.Error("an unknown signing_key must be refused")
	}
}

// signedCore answers signed requests as Cicada Core does
// (mogh_auth_server's checks, in their order): the time it was signed
// at, then the signature (coreSignatures: each header once, the host it
// is signed for, never where it arrived, and both halves of a hybrid
// signature, of a signing key it knows, over the message it builds
// itself), keeping the key's enrollment. Its refusals are Core's. A
// signed CreateApiToken gets a token, any other request the version.
type signedCore struct {
	mu sync.Mutex
	// host is the one this Core is configured with, and refuseTime how
	// many of the next requests it answers as signed at another time: as
	// Core does when its clock is 4000ms off, or, with late, as it does
	// a request which reached it that late (it answers after late, with
	// the time since the timestamp, tolerating half of late).
	host       string
	refuseTime int
	late       time.Duration
	// disabled answers every request as the one of a disabled user.
	disabled bool
	received []string
	sigs     coreSignatures
}

func (f *signedCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.received = append(f.received, r.Method+" "+r.URL.Path)
	host, disabled, late := f.host, f.disabled, f.late
	refuseTime := f.refuseTime > 0
	if refuseTime {
		f.refuseTime--
	}
	f.mu.Unlock()
	refuse := func(message string) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": message})
	}
	if disabled {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "User is disabled"})
		return
	}
	if refuseTime {
		off, tolerance := int64(4000), int64(1000)
		if late > 0 {
			time.Sleep(late)
			signedAt, _ := strconv.ParseInt(r.Header.Get("X-Api-Timestamp"), 10, 64)
			off, tolerance = time.Now().UnixMilli()-signedAt, late.Milliseconds()/2
		}
		refuse(fmt.Sprintf("Signed at a time too far from the clock of this server: "+
			"X-API-TIMESTAMP is %dms from it, %dms are tolerated", off, tolerance))
		return
	}
	if refusal := f.sigs.verify(r, body, host, isTestSigningKey); refusal != "" {
		refuse(refusal)
		return
	}
	if r.URL.Path == "/write/CreateApiToken" {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "T_" + strings.Repeat("t", 40) + "_T"})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"version": "test"})
}

// requests lists what Core received so far, and forgets it.
func (f *signedCore) requests() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	got := strings.Join(f.received, ", ")
	f.received = nil
	return got
}

// TestConfigureSigningKey configures the provider with a signing key
// against a Core answering as Cicada Core does. The credentials check
// is the only request: GetVersion, or with the token login, the
// request that makes the api token.
// The provider is configured with nothing of Core's but its address,
// and fetches nothing first. A refusal says what has to change: the
// key, Core's hosts or the clocks, as Core tells them apart.
func TestConfigureSigningKey(t *testing.T) {
	ctx := context.Background()
	p := New("test")()
	var sres provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &sres)
	if _, ok := sres.Schema.Attributes["core_public_key"]; ok {
		t.Error("the provider takes a core_public_key")
	}

	core := &signedCore{}
	srv := httptest.NewUnstartedServer(core)
	listen := srv.Listener.Addr().String()
	core.host = listen
	srv.Start()
	defer srv.Close()
	set := func(host string, refuseTime int, late time.Duration) {
		core.mu.Lock()
		core.host, core.refuseTime, core.late = host, refuseTime, late
		core.mu.Unlock()
	}

	configure := func(config map[string]tftypes.Value) provider.ConfigureResponse {
		raw := rawObject(t, sres.Schema.Type().TerraformType(ctx), config)
		var res provider.ConfigureResponse
		p.Configure(ctx, provider.ConfigureRequest{Config: tfsdk.Config{Schema: sres.Schema, Raw: raw}}, &res)
		return res
	}
	// says checks a refused configuration says each text, and none of
	// the others.
	says := func(name string, res provider.ConfigureResponse, texts []string, not ...string) {
		t.Helper()
		if res.ResourceData != nil || !res.Diagnostics.HasError() {
			t.Fatalf("%s: configured: %v", name, res.Diagnostics)
		}
		for _, text := range texts {
			if !errorsContain(res.Diagnostics, text) {
				t.Errorf("%s: the refusal does not say %q: %v", name, text, res.Diagnostics)
			}
		}
		for _, text := range not {
			if errorsContain(res.Diagnostics, text) {
				t.Errorf("%s: the refusal says %q: %v", name, text, res.Diagnostics)
			}
		}
	}
	const check = "POST /read/GetVersion"
	signing := map[string]tftypes.Value{"address": tfString(srv.URL + "/"), "signing_key": tfString(testSigningKeyPem)}

	res := configure(signing)
	if res.Diagnostics.HasError() || res.ResourceData == nil || res.DataSourceData == nil {
		t.Fatalf("configure: %v", res.Diagnostics)
	}
	if got := core.requests(); got != check {
		t.Errorf("requests %q, want the credentials check alone", got)
	}

	// Signed with both keys, which enrolls the key.
	if hybrid, classical := core.sigs.taken(); hybrid != 1 || classical != 0 {
		t.Errorf("taken %d signed with both keys and %d with the Ed25519 key alone, want 1 and 0", hybrid, classical)
	}
	if got := core.sigs.enrolledAs(testPublicKey); got != testPostQuantum {
		t.Errorf("enrolled as %q, want %q", got, testPostQuantum)
	}
	// With the token login, the check is the request that makes the
	// api token.
	withTokens := map[string]tftypes.Value{
		"address": tfString(srv.URL), "signing_key": tfString(testSigningKey), "token_login": tfBool(true),
	}
	if res := configure(withTokens); res.Diagnostics.HasError() || res.ResourceData == nil {
		t.Fatalf("configure with the token login: %v", res.Diagnostics)
	}
	if got := core.requests(); got != "POST /write/CreateApiToken" {
		t.Errorf("with the token login: requests %q, want CreateApiToken alone", got)
	}

	// A signing key Core does not know: its 401 says no more, so the
	// refusal names the public key that signed.
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	strangerDer, _ := x509.MarshalPKCS8PrivateKey(stranger)
	strangerPublicDer, _ := x509.MarshalPKIXPublicKey(stranger.Public())
	strangerKey := base64.StdEncoding.EncodeToString(strangerDer)
	res = configure(map[string]tftypes.Value{"address": tfString(srv.URL), "signing_key": tfString(strangerKey)})
	says("an unknown signing key", res, []string{
		"status 401", "Invalid client credentials", "whose public key is `" + base64.StdEncoding.EncodeToString(strangerPublicDer) + "`",
		"for the host `" + listen + "`", "profile page",
	}, strangerKey, "CICADA_EXTRA_HOSTS", "NTP")
	if got := core.requests(); got != check {
		t.Errorf("an unknown signing key: requests %q, want one", got)
	}

	// Core is configured with another host than the address has, and
	// says so: its hosts (or the address) have to change, not the key.
	set("cicada.example.com", 0, 0)
	res = configure(signing)
	says("signed for another host", res, []string{
		"status 401", "Signed for a host this server is not configured as: '" + listen + "'",
		"signed for `" + listen + "`", "`extra_hosts`", "CICADA_EXTRA_HOSTS", "No other signing key",
	}, testSigningKey, "profile page", "NTP")
	if got := core.requests(); got != check {
		t.Errorf("signed for another host: requests %q, want one", got)
	}

	// Core refuses the time the request was signed at, which setting
	// the connection up, or a slow network, may have taken: it is signed
	// anew, and the provider is configured.
	const late = 60 * time.Millisecond
	set(listen, 1, late)
	if res = configure(signing); res.Diagnostics.HasError() || res.ResourceData == nil {
		t.Fatalf("refused once for its time: %v", res.Diagnostics)
	}
	if got := core.requests(); got != check+", "+check {
		t.Errorf("refused once for its time: requests %q, want two", got)
	}
	// Refused at every attempt (4, the client's timeAttempts), each of
	// which took as long as Core says: requests are slow to reach Core,
	// and the hint is about the network and the tolerance, not NTP.
	attempts := strings.TrimSuffix(strings.Repeat(check+", ", 4), ", ")
	set(listen, 4, late)
	res = configure(signing)
	says("slow to reach Core", res, []string{
		"status 401", "Signed at a time too far from the clock of this server", "sent 4 times, signed anew each time",
		"a slow or lossy network", "where the network to Core is faster", "`signed_request_timestamp_tolerance_ms`",
		"No other signing key",
	}, testSigningKey, "profile page", "CICADA_EXTRA_HOSTS", "NTP")
	if got := core.requests(); got != attempts {
		t.Errorf("slow to reach Core: requests %q, want four", got)
	}
	// Core says the timestamp was further off than its tolerance and
	// the time the request took together: the clocks differ, no second
	// request is sent, and the hint is NTP.
	set(listen, 4, 0)
	res = configure(signing)
	says("signed at another time", res, []string{
		"status 401", "Signed at a time too far from the clock of this server", "refused for the time it was signed at",
		"the clock of this machine", "differ by at least", "signed_request_timestamp_tolerance_ms", "NTP",
		"No other signing key",
	}, testSigningKey, "profile page", "CICADA_EXTRA_HOSTS", "signed anew", "slow or lossy")
	if got := core.requests(); got != check {
		t.Errorf("signed at another time: requests %q, want one", got)
	}
	set(listen, 0, 0)

	// Another credential's 401 is not about a signature, and neither is
	// another answer than 401 to a signed request.
	res = configure(map[string]tftypes.Value{"address": tfString(srv.URL), "api_key": tfString("k"), "api_secret": tfString("s")})
	says("an api key", res, []string{"status 401"}, "signed", "signing key")
	core.mu.Lock()
	core.disabled = true
	core.mu.Unlock()
	res = configure(signing)
	says("a disabled user", res, []string{"status 403", "User is disabled"}, "signed", "signing key", "NTP", "CICADA_EXTRA_HOSTS")
	core.mu.Lock()
	core.disabled = false
	core.mu.Unlock()
	core.requests()

	// A `user:password@` in the address, for a proxy in front of Core
	// asking for basic auth, goes along with the signature (Core passes
	// the Basic scheme over), which is made for the host without it.
	withUserinfo := strings.Replace(srv.URL, "http://", "http://admin:hunter2@", 1)
	res = configure(map[string]tftypes.Value{"address": tfString(withUserinfo), "signing_key": tfString(testSigningKey)})
	if res.Diagnostics.HasError() || res.ResourceData == nil {
		t.Fatalf("a signing key and userinfo: %v", res.Diagnostics)
	}
	if got := core.requests(); got != check {
		t.Errorf("a signing key and userinfo: requests %q, want the credentials check alone", got)
	}

	// What can not be signed, or requested, is refused before any
	// request, without repeating the key or the userinfo of the address.
	for name, c := range map[string]struct {
		config map[string]tftypes.Value
		says   string
	}{
		"an X25519 signing key": {
			map[string]tftypes.Value{"address": tfString(srv.URL), "signing_key": tfString(testX25519SigningKey)},
			"it is an X25519 key: a signing key is an Ed25519 key",
		},
		"a public key as the signing key": {
			map[string]tftypes.Value{"address": tfString(srv.URL), "signing_key": tfString(testPublicKey)},
			"it is a public key",
		},
		"a jwt and userinfo": {
			map[string]tftypes.Value{"address": tfString(withUserinfo), "jwt": tfString("j")},
			"must not carry userinfo",
		},
		"a signing key and a name outside of ASCII": {
			map[string]tftypes.Value{"address": tfString("https://cİcada.example"), "signing_key": tfString(testSigningKey)},
			"characters outside of ASCII",
		},
		"an address with a query": {
			map[string]tftypes.Value{"address": tfString(withUserinfo + "/?x=1"), "api_key": tfString("k"), "api_secret": tfString("s")},
			"must not carry a query or a fragment",
		},
		"an address without a scheme": {
			map[string]tftypes.Value{"address": tfString("admin:hunter2@" + listen), "jwt": tfString("j")},
			"must be an http:// or https:// url",
		},
	} {
		res = configure(c.config)
		says(name, res, []string{"Invalid provider configuration", c.says}, testX25519SigningKey, testSigningKey, "hunter2", "admin")
		if got := core.requests(); got != "" {
			t.Errorf("%s: requests %q, want none", name, got)
		}
	}
}

// TestConfigurePostQuantum configures the provider with a signing key
// against a Core under each of its
// `signed_request_post_quantum_signatures` policies: the provider signs
// with both keys, which enrolls the key, and each refusal of the way
// the key is registered, or of a request whose X-Api-Pq-Public-Key
// header got lost on the way, says what to change. Core's answers to a
// request signed with the Ed25519 key alone, which the provider never
// makes, are checked with one made by hand (sendEd25519Alone).
func TestConfigurePostQuantum(t *testing.T) {
	ctx := context.Background()
	p := New("test")()
	var sres provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &sres)

	core := &signedCore{}
	srv := httptest.NewUnstartedServer(core)
	listen := srv.Listener.Addr().String()
	core.host = listen
	srv.Start()
	defer srv.Close()
	// reset makes it a Core which has seen nothing of the key.
	reset := func(policy string) {
		core.mu.Lock()
		core.sigs = coreSignatures{policy: policy}
		core.mu.Unlock()
	}
	configure := func(address string) provider.ConfigureResponse {
		config := map[string]tftypes.Value{"address": tfString(address), "signing_key": tfString(testSigningKey)}
		raw := rawObject(t, sres.Schema.Type().TerraformType(ctx), config)
		var res provider.ConfigureResponse
		p.Configure(ctx, provider.ConfigureRequest{Config: tfsdk.Config{Schema: sres.Schema, Raw: raw}}, &res)
		return res
	}
	// taken checks how many requests Core took so far, by how they were
	// signed.
	taken := func(name string, hybrid, classical int) {
		t.Helper()
		if h, c := core.sigs.taken(); h != hybrid || c != classical {
			t.Errorf("%s: taken %d signed with both keys and %d with the Ed25519 key alone, want %d and %d",
				name, h, c, hybrid, classical)
		}
	}
	configured := func(name string, res provider.ConfigureResponse) {
		t.Helper()
		if res.Diagnostics.HasError() || res.ResourceData == nil {
			t.Fatalf("%s: %v", name, res.Diagnostics)
		}
	}
	says := func(name string, res provider.ConfigureResponse, texts []string, not ...string) {
		t.Helper()
		if res.ResourceData != nil || !res.Diagnostics.HasError() {
			t.Fatalf("%s: configured: %v", name, res.Diagnostics)
		}
		for _, text := range texts {
			if !errorsContain(res.Diagnostics, text) {
				t.Errorf("%s: the refusal does not say %q: %v", name, text, res.Diagnostics)
			}
		}
		for _, text := range not {
			if errorsContain(res.Diagnostics, text) {
				t.Errorf("%s: the refusal says %q: %v", name, text, res.Diagnostics)
			}
		}
	}
	// answers checks Core's answer to a request signed with the Ed25519
	// key alone.
	answers := func(name, want string) {
		t.Helper()
		if answer := sendEd25519Alone(t, srv.URL); !strings.HasPrefix(answer, want) {
			t.Errorf("%s: Core answered %s, want %s", name, answer, want)
		}
	}

	// Core's default policy (`enrolled`): a key which is not enrolled is
	// taken signed with the Ed25519 key alone, and stays so until it
	// signs with both, as the provider does.
	reset("")
	answers("Ed25519 alone, not enrolled", "200 ")
	taken("Ed25519 alone, not enrolled", 0, 1)
	if got := core.sigs.enrolledAs(testPublicKey); got != "" {
		t.Errorf("enrolled by an Ed25519 signature as %q", got)
	}
	configured("not enrolled", configure(srv.URL))
	taken("not enrolled", 1, 1)
	if got := core.sigs.enrolledAs(testPublicKey); got != testPostQuantum {
		t.Errorf("enrolled as %q, want %q", got, testPostQuantum)
	}
	// Enrolled, the key is taken as before, and its Ed25519 signature
	// alone no more.
	configured("enrolled", configure(srv.URL))
	taken("enrolled", 2, 1)
	answers("Ed25519 alone, enrolled", "401 "+`{"error":"`+corePQRequired)
	// Under `optional`, an enrolled key's Ed25519 signature is taken.
	core.sigs.set("optional")
	answers("Ed25519 alone, enrolled, optional", "200 ")
	configured("enrolled, optional", configure(srv.URL))
	taken("optional", 3, 2)

	// Under `required`, a key registered without its fingerprint is
	// refused however it signs: it is registered again, as its
	// registration string, which the refusal gives.
	reset("required")
	says("not enrolled, required", configure(srv.URL), []string{
		"status 401", "This key is registered without its post-quantum key", "registration string `" +
			testRegistration + "`", "`signed_request_post_quantum_signatures = \"required\"`", "profile page",
	}, "Core answers a signed request with 401 when", testSigningKey)
	answers("Ed25519 alone, not enrolled, required", "401 "+`{"error":"`+corePQRequiredOfAll)
	taken("required", 0, 0)
	// Registered with its fingerprint, it is taken.
	core.sigs.enrolled = map[string]string{testPublicKey: testPostQuantum}
	configured("enrolled, required", configure(srv.URL))
	taken("enrolled, required", 1, 0)

	// A key registered with the fingerprint of another ML-DSA-65 key is
	// refused, under any policy: the refusal gives the registration
	// string of this private key.
	for _, policy := range []string{"", "optional", "required"} {
		reset(policy)
		core.sigs.enrolled = map[string]string{testPublicKey: strings.Repeat("A", 43) + "="}
		core.sigs.seen = map[string]bool{}
		says("another post-quantum key, policy "+policy, configure(srv.URL), []string{
			"status 401", "Signed with another post-quantum key", "registration string is `" + testRegistration + "`",
			"profile page",
		}, "Core answers a signed request with 401 when", testSigningKey)
	}

	// A proxy in front of Core drops the X-Api-Pq-Public-Key header:
	// Core says which header the signature comes with, and the refusal
	// says to let it through, not to look at the key.
	reset("")
	dropping := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Api-Pq-Public-Key")
		core.ServeHTTP(w, r)
	}))
	defer dropping.Close()
	core.mu.Lock()
	core.host = dropping.Listener.Addr().String()
	core.mu.Unlock()
	says("the post-quantum public key dropped", configure(dropping.URL), []string{
		"status 401", "X-API-SIGNATURE is not a signature (64 bytes, base64)", "which comes with X-API-PQ-PUBLIC-KEY",
		"X-Api-Pq-Public-Key header did not reach Cicada Core", "Let the header through",
	}, "profile page", "registration string", testSigningKey)
	taken("the post-quantum public key dropped", 0, 0)
	if got := core.sigs.enrolledAs(testPublicKey); got != "" {
		t.Errorf("enrolled by a refused request as %q", got)
	}
}

// TestNameLengthCaps checks the name attributes refuse at plan time
// what Core refuses (400) mid-apply: more than 255 bytes (1024 for
// secrets), counted in bytes, not characters.
func TestNameLengthCaps(t *testing.T) {
	ctx := context.Background()
	p := New("test")()
	caps := map[string]int{
		"cicada_filesystem": 255, "cicada_node": 255, "cicada_environment": 255, "cicada_secret": 1024,
		"cicada_role": 255,
	}
	found := 0
	for _, newRes := range p.Resources(ctx) {
		r := newRes()
		var mres resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "cicada"}, &mres)
		limit, ok := caps[mres.TypeName]
		if !ok {
			continue
		}
		found++
		var sres resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sres)
		name, ok := sres.Schema.Attributes["name"].(interface{ StringValidators() []validator.String })
		if !ok {
			t.Fatalf("%s: no string name attribute", mres.TypeName)
		}
		for _, c := range []struct {
			name string
			ok   bool
		}{
			{strings.Repeat("a", limit), true},
			{strings.Repeat("a", limit+1), false},
			// 2 bytes each: half the characters, over the cap in bytes.
			{strings.Repeat("é", limit/2+1), false},
			{strings.Repeat("é", limit/2), true},
		} {
			var res validator.StringResponse
			req := validator.StringRequest{Path: path.Root("name"), ConfigValue: types.StringValue(c.name)}
			for _, v := range name.StringValidators() {
				v.ValidateString(ctx, req, &res)
			}
			if res.Diagnostics.HasError() == c.ok {
				t.Errorf("%s: %d bytes: diagnostics = %v, want ok = %v", mres.TypeName, len(c.name), res.Diagnostics, c.ok)
			}
		}
	}
	if found != len(caps) {
		t.Errorf("found %d of the %d resources", found, len(caps))
	}
}

// TestRequestTimeoutSetting checks `request_timeout_secs` resolves
// like the other provider settings: the provider block, else
// CICADA_REQUEST_TIMEOUT_SECS, else 60 seconds; 0 counts as unset,
// and a value which is no whole number of seconds is refused.
func TestRequestTimeoutSetting(t *testing.T) {
	for _, c := range []struct {
		name   string
		config types.Int64
		env    string
		want   time.Duration // 0: refused
	}{
		{"default", types.Int64Null(), "", 60 * time.Second},
		{"configured", types.Int64Value(600), "", 600 * time.Second},
		{"configured over the environment", types.Int64Value(600), "30", 600 * time.Second},
		{"environment", types.Int64Null(), "900", 900 * time.Second},
		{"environment, padded", types.Int64Null(), " 900 ", 900 * time.Second},
		{"0 configured is unset", types.Int64Value(0), "120", 120 * time.Second},
		{"0 in the environment is unset", types.Int64Null(), "0", 60 * time.Second},
		{"not a number", types.Int64Null(), "10m", 0},
		{"negative", types.Int64Null(), "-5", 0},
		{"unknown", types.Int64Unknown(), "", 0},
	} {
		var diags diag.Diagnostics
		got := resolveRequestTimeout(c.config, func(name string) string {
			if name == "CICADA_REQUEST_TIMEOUT_SECS" {
				return c.env
			}
			return ""
		}, &diags)
		if c.want == 0 {
			if !diags.HasError() {
				t.Errorf("%s: resolved %v, want an error", c.name, got)
			}
			continue
		}
		if diags.HasError() || got != c.want {
			t.Errorf("%s: resolved %v (%v), want %v", c.name, got, diags, c.want)
		}
	}
}

// TestTokenLoginSetting resolves `token_login`: the provider block,
// else CICADA_TOKEN_LOGIN (an empty value counts as unset), else false.
// A value that is not a boolean is refused, and so is an unknown value.
func TestTokenLoginSetting(t *testing.T) {
	for _, c := range []struct {
		name    string
		config  types.Bool
		env     string
		want    bool
		refused bool
	}{
		{"default", types.BoolNull(), "", false, false},
		{"configured on", types.BoolValue(true), "", true, false},
		{"configured off", types.BoolValue(false), "", false, false},
		{"configured on over the environment", types.BoolValue(true), "false", true, false},
		{"configured off over the environment", types.BoolValue(false), "true", false, false},
		{"environment off", types.BoolNull(), "false", false, false},
		{"environment off, padded", types.BoolNull(), " 0 ", false, false},
		{"environment on", types.BoolNull(), "TRUE", true, false},
		{"empty environment is unset", types.BoolNull(), "  ", false, false},
		{"not a boolean", types.BoolNull(), "no", false, true},
		{"unknown", types.BoolUnknown(), "", false, true},
	} {
		var diags diag.Diagnostics
		got := resolveTokenLogin(c.config, func(name string) string {
			if name == "CICADA_TOKEN_LOGIN" {
				return c.env
			}
			return ""
		}, &diags)
		if c.refused {
			if !diags.HasError() {
				t.Errorf("%s: resolved %v, want an error", c.name, got)
			}
			continue
		}
		if diags.HasError() || got != c.want {
			t.Errorf("%s: resolved %v (%v), want %v", c.name, got, diags, c.want)
		}
	}
}
