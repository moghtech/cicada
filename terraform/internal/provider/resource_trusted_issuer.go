package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                   = &trustedIssuerResource{}
	_ resource.ResourceWithConfigure      = &trustedIssuerResource{}
	_ resource.ResourceWithImportState    = &trustedIssuerResource{}
	_ resource.ResourceWithValidateConfig = &trustedIssuerResource{}
)

var trustedIssuerKeySources = []string{"Discovery", "JwksUri", "Static"}

func newTrustedIssuerResource() resource.Resource { return &trustedIssuerResource{} }

type trustedIssuerResource struct{ baseResource }

type workloadClaimModel struct {
	Claim   types.String `tfsdk:"claim"`
	Pattern types.String `tfsdk:"pattern"`
}

type workloadRuleModel struct {
	Id           types.String         `tfsdk:"id"`
	Name         types.String         `tfsdk:"name"`
	Enabled      types.Bool           `tfsdk:"enabled"`
	Claims       []workloadClaimModel `tfsdk:"claims"`
	Groups       types.Set            `tfsdk:"groups"`
	Admin        types.Bool           `tfsdk:"admin"`
	TokenTtlSecs types.Int64          `tfsdk:"token_ttl_secs"`
}

type trustedIssuerModel struct {
	Id              types.String        `tfsdk:"id"`
	RecordId        types.String        `tfsdk:"record_id"`
	Name            types.String        `tfsdk:"name"`
	Enabled         types.Bool          `tfsdk:"enabled"`
	IssuerUrl       types.String        `tfsdk:"issuer_url"`
	KeysSource      types.String        `tfsdk:"keys_source"`
	Keys            types.String        `tfsdk:"keys"`
	Audiences       types.Set           `tfsdk:"audiences"`
	MaxTokenAgeSecs types.Int64         `tfsdk:"max_token_age_secs"`
	Rules           []workloadRuleModel `tfsdk:"rules"`
	CreatedAt       types.String        `tfsdk:"created_at"`
	UpdatedAt       types.String        `tfsdk:"updated_at"`
}

func (m *trustedIssuerModel) fromApi(ctx context.Context, r *client.TrustedIssuerRecord, diags *diag.Diagnostics) {
	issuer := r.Issuer
	m.Id = types.StringValue(issuer.Id)
	m.RecordId = types.StringValue(r.Id)
	m.Name = types.StringValue(issuer.Name)
	m.Enabled = types.BoolValue(issuer.Enabled)
	m.IssuerUrl = types.StringValue(issuer.Issuer)
	m.KeysSource = types.StringValue(issuer.Keys.Source)
	if issuer.Keys.Source == "Discovery" {
		m.Keys = types.StringNull()
	} else {
		m.Keys = types.StringValue(issuer.Keys.Value())
	}
	m.Audiences = stringSetValue(ctx, issuer.Audiences, diags)
	m.MaxTokenAgeSecs = types.Int64Value(issuer.MaxTokenAgeSecs)
	rules := make([]workloadRuleModel, 0, len(issuer.Rules))
	for _, rule := range issuer.Rules {
		claims := make([]workloadClaimModel, 0, len(rule.Claims))
		for _, claim := range rule.Claims {
			claims = append(claims, workloadClaimModel{
				Claim:   types.StringValue(claim.Claim),
				Pattern: types.StringValue(claim.Pattern),
			})
		}
		rules = append(rules, workloadRuleModel{
			Id:           types.StringValue(rule.Id),
			Name:         types.StringValue(rule.Name),
			Enabled:      types.BoolValue(rule.Enabled),
			Claims:       claims,
			Groups:       stringSetValue(ctx, rule.Groups, diags),
			Admin:        types.BoolValue(rule.Admin),
			TokenTtlSecs: types.Int64Value(rule.TokenTtlSecs),
		})
	}
	// A config without rules is null, not empty: keep the two apart.
	if len(rules) == 0 && m.Rules == nil {
		m.Rules = nil
	} else {
		m.Rules = rules
	}
	m.CreatedAt = types.StringValue(r.CreatedAt)
	m.UpdatedAt = types.StringValue(r.UpdatedAt)
}

func (r *trustedIssuerResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_trusted_issuer"
}

func (r *trustedIssuerResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A token issuer trusted for workload identity: CI jobs, Kubernetes service " +
			"accounts and the like exchange the token their platform issues them for a short lived " +
			"Cicada token at `POST /auth/token` (RFC 8693), instead of holding an API key. The first " +
			"enabled rule whose claims all match decides; every token matching a rule acts as the " +
			"rule's own user, with the rule's groups and admin flag. Stored on the Cicada database " +
			"next to the issuers from the Core config (read only, no resource).\n\n" +
			"Managing, and since the listing carries the issuers' configuration also refreshing, trusted " +
			"issuers needs a **super-admin** api key or signing key (403 otherwise; the auth api's own " +
			"requests, which take a key for these alone). Saving the issuer syncs the users of " +
			"its rules, so rule changes reach the tokens already issued: removing a rule deletes its " +
			"user, a rule's `groups` and `admin` apply to its user at once, and disabling a rule or the " +
			"issuer disables its users (their tokens are refused; enabled again, the same users work " +
			"again). A workload user's groups, admin flag and enabled state are its rule's, and cannot " +
			"be edited on the user: disable the rule to switch its user off. Narrowing a rule's " +
			"`claims` only stops new exchanges: tokens already issued to workloads it no longer " +
			"matches keep acting as its user until they expire, so disable or remove the rule to cut " +
			"them off. Rules keep their identity (and their user) by `name` across updates; renaming " +
			"a rule replaces its user.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The issuer id on the auth api (16 characters), the one stored on the " +
					"users of its rules.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"record_id": schema.StringAttribute{
				MarkdownDescription: "The Cicada record id (`issuer_...`), which the audit log names the " +
					"issuer by.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The display name.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the issuer's workloads can exchange tokens. Disabled, the users " +
					"of its rules are disabled too, and the tokens they hold refused. Defaults to `true`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"issuer_url": schema.StringAttribute{
				MarkdownDescription: "The issuer url, as the `iss` claim of its tokens spells it, eg. " +
					"`https://token.actions.githubusercontent.com`.",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"keys_source": schema.StringAttribute{
				MarkdownDescription: "Where the issuer's signing keys come from: `Discovery` (the default; " +
					"`{issuer_url}/.well-known/openid-configuration` points to the key set, which GitHub " +
					"Actions, GitLab and public clusters support), `JwksUri` (`keys` is the JWKS url) or " +
					"`Static` (`keys` is the JWKS json, for issuers the Cicada Core server cannot reach).",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("Discovery"),
				Validators: []validator.String{stringvalidator.OneOf(trustedIssuerKeySources...)},
			},
			"keys": schema.StringAttribute{
				MarkdownDescription: "The JWKS url (`JwksUri`) or the JWKS json (`Static`). Not set for " +
					"`Discovery`.",
				Optional: true,
			},
			"audiences": schema.SetAttribute{
				MarkdownDescription: "The audiences (`aud`) the tokens must carry, at least one: use one " +
					"specific to this Cicada instance, eg. its url.",
				ElementType: types.StringType,
				Required:    true,
				Validators: []validator.Set{
					setvalidator.SizeBetween(1, 16),
					setvalidator.ValueStringsAre(noSurroundingSpace),
				},
			},
			"max_token_age_secs": schema.Int64Attribute{
				MarkdownDescription: "Only accept tokens issued at most this many seconds ago. `0` (the " +
					"default) accepts them until they expire.",
				Optional:   true,
				Computed:   true,
				Default:    int64default.StaticInt64(0),
				Validators: []validator.Int64{int64validator.AtLeast(0)},
			},
			"rules": schema.ListNestedAttribute{
				MarkdownDescription: "The rules, tried in order (at most 64). A token acts as the user of " +
					"the first enabled rule whose claims all match.",
				Optional:   true,
				Validators: []validator.List{listvalidator.SizeAtMost(64)},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id": schema.StringAttribute{
							MarkdownDescription: "The rule id on the auth api, assigned at creation.",
							Computed:            true,
						},
						"name": schema.StringAttribute{
							MarkdownDescription: "The rule name, which its user is named after " +
								"(`workload-{name}`). Unique within the issuer.",
							Required:   true,
							Validators: []validator.String{noSurroundingSpace},
						},
						"enabled": schema.BoolAttribute{
							MarkdownDescription: "Whether the rule matches. Disabled, its user is disabled " +
								"(the tokens it holds are refused) and keeps no groups or admin flag; enabled " +
								"again, the same user works again. Defaults to `true`.",
							Optional: true,
							Computed: true,
							Default:  booldefault.StaticBool(true),
						},
						"claims": schema.ListNestedAttribute{
							MarkdownDescription: "The claims a token must carry (at least one), every one " +
								"matching its pattern (`*` wildcards; a pattern of only `*` is refused). At " +
								"least one claim must identify the workload (eg. `sub`, `repository` or " +
								"`repository_id`): claims every accepted token has (`iss`, `aud`, `exp`, " +
								"`iat`, `nbf`, `jti`) can narrow a rule down, but a rule of only these " +
								"would accept every token of the issuer and is refused. Narrowing the claims " +
								"only stops new exchanges: tokens already issued keep acting as the rule's " +
								"user until they expire.",
							Required:   true,
							Validators: []validator.List{listvalidator.SizeAtLeast(1), workloadClaimsValidator{}},
							NestedObject: schema.NestedAttributeObject{
								Attributes: map[string]schema.Attribute{
									"claim": schema.StringAttribute{
										MarkdownDescription: "The claim name; nested claims use a dotted path.",
										Required:            true,
									},
									"pattern": schema.StringAttribute{
										MarkdownDescription: "The value to match, `*` matching any run of characters.",
										Required:            true,
									},
								},
							},
						},
						"groups": schema.SetAttribute{
							MarkdownDescription: "The groups the rule's user has, and with them its policies.",
							ElementType:         types.StringType,
							Optional:            true,
							Computed:            true,
							Default:             setdefault.StaticValue(emptyStringSet()),
							Validators:          []validator.Set{setvalidator.ValueStringsAre(noSurroundingSpace)},
						},
						"admin": schema.BoolAttribute{
							MarkdownDescription: "Whether the rule's user is an admin. Defaults to `false`.",
							Optional:            true,
							Computed:            true,
							Default:             booldefault.StaticBool(false),
						},
						"token_ttl_secs": schema.Int64Attribute{
							MarkdownDescription: "The lifetime of the Cicada tokens issued to the rule's " +
								"workloads, capped at the instance jwt lifetime. `0` (the default) uses it.",
							Optional:   true,
							Computed:   true,
							Default:    int64default.StaticInt64(0),
							Validators: []validator.Int64{int64validator.AtLeast(0)},
						},
					},
				},
			},
			"created_at": createdAtAttr(),
			"updated_at": updatedAtAttr(),
		},
	}
}

// validateTrustedIssuer rejects the key source combinations the API
// would refuse, at plan time (ValidateConfig) and again before a
// request is sent.
func validateTrustedIssuer(m *trustedIssuerModel, diags *diag.Diagnostics) {
	if m.KeysSource.IsUnknown() || m.Keys.IsUnknown() {
		return
	}
	// `keys_source` defaults to Discovery, and the raw config
	// ValidateConfig sees holds an omitted attribute as null, not the
	// default.
	source := "Discovery"
	if !m.KeysSource.IsNull() {
		source = m.KeysSource.ValueString()
	}
	if source == "Discovery" {
		if !m.Keys.IsNull() {
			diags.AddAttributeError(path.Root("keys"), "Keys are discovered",
				"`keys` only applies to the `JwksUri` and `Static` sources.")
		}
	} else if m.Keys.IsNull() || m.Keys.ValueString() == "" {
		diags.AddAttributeError(path.Root("keys"), "Missing keys",
			"The `"+source+"` source requires `keys`.")
	}
}

// verifiedClaims are the claims token verification fixes for every
// token it accepts: the issuer, one of the accepted audiences, and
// times. A rule matching only these identifies no workload, it accepts
// every token of the issuer, which on a public platform (GitHub
// Actions, gitlab.com) anyone can get, for any audience. The auth api
// refuses such rules (400) as of mogh_auth_server 5.
var verifiedClaims = map[string]bool{"iss": true, "aud": true, "exp": true, "iat": true, "nbf": true, "jti": true}

// workloadClaimsValidator refuses at plan time the rule claims the
// auth api would refuse: a claim name empty once trimmed, an empty
// pattern or one of only `*` (matching anything), and a rule whose
// claims are all verifiedClaims. Unknown claims are left to the API.
type workloadClaimsValidator struct{}

func (workloadClaimsValidator) Description(context.Context) string {
	return "Every claim is named and restricts its value, and at least one identifies the workload " +
		"(not only iss, aud, exp, iat, nbf, jti)."
}

func (v workloadClaimsValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (workloadClaimsValidator) ValidateList(_ context.Context, req validator.ListRequest, res *validator.ListResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	elements := req.ConfigValue.Elements()
	onlyVerified := len(elements) > 0
	for i, element := range elements {
		object, ok := element.(types.Object)
		if !ok || object.IsNull() || object.IsUnknown() {
			onlyVerified = false
			continue
		}
		at := req.Path.AtListIndex(i)
		attributes := object.Attributes()
		claim, _ := attributes["claim"].(types.String)
		pattern, _ := attributes["pattern"].(types.String)
		if claim.IsNull() || claim.IsUnknown() {
			onlyVerified = false
		} else {
			name := strings.TrimSpace(claim.ValueString())
			if name == "" {
				res.Diagnostics.AddAttributeError(at.AtName("claim"), "Empty claim name",
					"A rule's claims need a name.")
			}
			if !verifiedClaims[name] {
				onlyVerified = false
			}
		}
		if !pattern.IsNull() && !pattern.IsUnknown() {
			if pattern.ValueString() == "" {
				res.Diagnostics.AddAttributeError(at.AtName("pattern"), "Empty claim pattern",
					"A rule's claims need a value to match.")
			} else if strings.Trim(pattern.ValueString(), "*") == "" {
				res.Diagnostics.AddAttributeError(at.AtName("pattern"), "Claim pattern matches anything",
					"A pattern of only `*` matches any value, which doesn't restrict anything.")
			}
		}
	}
	if onlyVerified {
		res.Diagnostics.AddAttributeError(req.Path, "Rule does not identify a workload",
			"The rule only matches claims every accepted token has (issuer, audience, times: `iss`, `aud`, "+
				"`exp`, `iat`, `nbf`, `jti`), so it would accept every token of the issuer. Add a claim "+
				"identifying the workload, eg. `sub`, `repository` or `repository_id`.")
	}
}

func (r *trustedIssuerResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	// Only the two attributes the check needs: the rules may still
	// be unknown at plan time, which the model's slices can't hold.
	var config trustedIssuerModel
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("keys_source"), &config.KeysSource)...)
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("keys"), &config.Keys)...)
	if res.Diagnostics.HasError() {
		return
	}
	validateTrustedIssuer(&config, &res.Diagnostics)
}

// ruleIds pairs the planned rules with the ids of the prior state's
// rules by name, and by name only: the API keeps a rule (and its
// user) when the id sent is one it knows, and assigns a new one
// otherwise. The plan's own ids are ignored — the framework plans
// them unknown whenever the resource changes, and a known one would
// be the prior list's at the same index, wrong after a reorder.
func ruleIds(planned, prior []workloadRuleModel) []string {
	ids := make([]string, len(planned))
	used := map[string]bool{}
	for i, rule := range planned {
		for _, old := range prior {
			id := old.Id.ValueString()
			if id != "" && !used[id] && old.Name.Equal(rule.Name) {
				ids[i] = id
				used[id] = true
				break
			}
		}
	}
	return ids
}

// issuerBody is the auth api's `issuer` (create and update share
// it), `prior` the state's rules for an update.
func issuerBody(ctx context.Context, m *trustedIssuerModel, id string, prior []workloadRuleModel, diags *diag.Diagnostics) map[string]any {
	keys := ""
	if !m.Keys.IsNull() {
		keys = m.Keys.ValueString()
	}
	ids := ruleIds(m.Rules, prior)
	rules := make([]map[string]any, 0, len(m.Rules))
	for i, rule := range m.Rules {
		claims := make([]map[string]any, 0, len(rule.Claims))
		for _, claim := range rule.Claims {
			claims = append(claims, map[string]any{
				"claim":   claim.Claim.ValueString(),
				"pattern": claim.Pattern.ValueString(),
			})
		}
		rules = append(rules, map[string]any{
			"id":             ids[i],
			"name":           rule.Name.ValueString(),
			"enabled":        rule.Enabled.ValueBool(),
			"claims":         claims,
			"groups":         stringSetToSlice(ctx, rule.Groups, diags),
			"admin":          rule.Admin.ValueBool(),
			"token_ttl_secs": rule.TokenTtlSecs.ValueInt64(),
		})
	}
	return map[string]any{
		"id":                 id,
		"name":               m.Name.ValueString(),
		"enabled":            m.Enabled.ValueBool(),
		"issuer":             m.IssuerUrl.ValueString(),
		"keys":               client.NewTrustedIssuerKeys(m.KeysSource.ValueString(), keys),
		"audiences":          stringSetToSlice(ctx, m.Audiences, diags),
		"max_token_age_secs": m.MaxTokenAgeSecs.ValueInt64(),
		"rules":              rules,
	}
}

// findTrustedIssuers lists the stored issuers match accepts.
func findTrustedIssuers(ctx context.Context, c *client.Client, match func(*client.TrustedIssuerRecord) bool) ([]client.TrustedIssuerRecord, error) {
	var records []client.TrustedIssuerRecord
	if err := c.Read(ctx, "ListTrustedIssuers", map[string]any{}, &records); err != nil {
		return nil, err
	}
	var found []client.TrustedIssuerRecord
	for i := range records {
		if match(&records[i]) {
			found = append(found, records[i])
		}
	}
	return found, nil
}

// trustedIssuerIdMatch matches an issuer by its auth id or its record
// id, either of which identifies it.
func trustedIssuerIdMatch(id string) func(*client.TrustedIssuerRecord) bool {
	return func(r *client.TrustedIssuerRecord) bool { return r.IssuerId == id || r.Id == id }
}

// findTrustedIssuer looks the stored issuer up by its auth id or its
// record id. nil when there is none.
func findTrustedIssuer(ctx context.Context, c *client.Client, id string) (*client.TrustedIssuerRecord, error) {
	found, err := findTrustedIssuers(ctx, c, trustedIssuerIdMatch(id))
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

func (r *trustedIssuerResource) settle(ctx context.Context, plan *trustedIssuerModel, issuerId string, diags *diag.Diagnostics) {
	record, err := findTrustedIssuer(ctx, r.client, issuerId)
	if err != nil {
		diags.AddError("Failed to read trusted issuer", err.Error())
		return
	}
	if record == nil {
		diags.AddError("Trusted issuer missing after write", "The issuer "+issuerId+" was written but is not stored.")
		return
	}
	plan.fromApi(ctx, record, diags)
}

func (r *trustedIssuerResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan trustedIssuerModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	validateTrustedIssuer(&plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{"issuer": issuerBody(ctx, &plan, "", nil, &res.Diagnostics)}
	if res.Diagnostics.HasError() {
		return
	}
	var item client.TrustedIssuerListItem
	if err := r.client.Manage(ctx, "CreateTrustedIssuer", body, &item); err != nil {
		res.Diagnostics.AddError("Failed to create trusted issuer", err.Error())
		return
	}
	r.settle(ctx, &plan, item.Issuer.Id, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		// The issuer exists: track it (tainted) rather than leave an
		// orphan the next apply collides with.
		plan.fromItem(ctx, &item, &res.Diagnostics)
		res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// fromItem fills the model from a create / update response alone,
// with placeholders for what only the record knows: enough state to
// keep tracking the issuer when the record can't be read.
func (m *trustedIssuerModel) fromItem(ctx context.Context, item *client.TrustedIssuerListItem, diags *diag.Diagnostics) {
	m.fromApi(ctx, &client.TrustedIssuerRecord{Issuer: item.Issuer}, diags)
	m.RecordId = types.StringValue("")
	m.CreatedAt = types.StringValue("")
	m.UpdatedAt = types.StringValue("")
}

func (r *trustedIssuerResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state trustedIssuerModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	record, err := findTrustedIssuer(ctx, r.client, state.Id.ValueString())
	if err != nil {
		res.Diagnostics.AddError("Failed to read trusted issuer", err.Error())
		return
	}
	if record == nil {
		res.State.RemoveResource(ctx)
		return
	}
	state.fromApi(ctx, record, &res.Diagnostics)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *trustedIssuerResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state trustedIssuerModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	validateTrustedIssuer(&plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	body := map[string]any{"issuer": issuerBody(ctx, &plan, state.Id.ValueString(), state.Rules, &res.Diagnostics)}
	if res.Diagnostics.HasError() {
		return
	}
	var item client.TrustedIssuerListItem
	if err := r.client.Manage(ctx, "UpdateTrustedIssuer", body, &item); err != nil {
		res.Diagnostics.AddError("Failed to update trusted issuer", err.Error())
		r.recordStored(ctx, &state, &res.State, &res.Diagnostics)
		return
	}
	r.settle(ctx, &plan, item.Issuer.Id, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// recordStored puts the stored issuer in state after a failed update.
// The auth api stores an update before it syncs the users of the
// issuer's rules, and fails the request when that sync fails (or the
// response may simply be lost): the update can be in effect, with new
// ids for the rules it added. Recording it keeps those ids, and with
// them the rules' users, for the next apply, refreshed or not. When
// the issuer can't be read, the prior state stays.
func (r *trustedIssuerResource) recordStored(ctx context.Context, state *trustedIssuerModel, out *tfsdk.State, diags *diag.Diagnostics) {
	record, err := findTrustedIssuer(ctx, r.client, state.Id.ValueString())
	if err != nil || record == nil {
		return
	}
	var readDiags diag.Diagnostics
	state.fromApi(ctx, record, &readDiags)
	if readDiags.HasError() {
		return
	}
	diags.Append(out.Set(ctx, state)...)
}

func (r *trustedIssuerResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var id types.String
	res.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("id"), &id)...)
	if res.Diagnostics.HasError() {
		return
	}
	deleteManaged(ctx, r.client, "DeleteTrustedIssuer", id.ValueString(), "trusted issuer", &res.Diagnostics)
}
