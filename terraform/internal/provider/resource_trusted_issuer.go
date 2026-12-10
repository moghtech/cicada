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

// The `source` tags of mogh_auth_client's `TrustedIssuerKeys`, kept by
// hand: client/ts/src/types.ts aliases the auth types to the
// mogh_auth_client package, so TestEnumsMatchTheApiTypes can't see them.
var trustedIssuerKeySources = []string{"Discovery", "JwksUri", "Static", "TokenReview"}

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
	TokenTtlSecs types.Int64          `tfsdk:"token_ttl_secs"`
}

type trustedIssuerModel struct {
	Id          types.String `tfsdk:"id"`
	RecordId    types.String `tfsdk:"record_id"`
	Name        types.String `tfsdk:"name"`
	Enabled     types.Bool   `tfsdk:"enabled"`
	IssuerUrl   types.String `tfsdk:"issuer_url"`
	KeysSource  types.String `tfsdk:"keys_source"`
	Keys        types.String `tfsdk:"keys"`
	ReviewUrl   types.String `tfsdk:"review_url"`
	ReviewCa    types.String `tfsdk:"review_ca"`
	ReviewToken types.String `tfsdk:"review_token"`
	// The write-only twin of `review_token` (see secretInput).
	ReviewTokenWo        types.String        `tfsdk:"review_token_wo"`
	ReviewTokenWoVersion types.Int64         `tfsdk:"review_token_wo_version"`
	ReviewDevice         types.String        `tfsdk:"review_device"`
	ReviewInCluster      types.Bool          `tfsdk:"review_in_cluster"`
	Audiences            types.Set           `tfsdk:"audiences"`
	MaxTokenAgeSecs      types.Int64         `tfsdk:"max_token_age_secs"`
	Rules                []workloadRuleModel `tfsdk:"rules"`
	CreatedAt            types.String        `tfsdk:"created_at"`
	UpdatedAt            types.String        `tfsdk:"updated_at"`
}

// reviewTokenInput is the reviewer token, in either form.
func (m *trustedIssuerModel) reviewTokenInput() secretInput {
	return secretInput{"review_token", m.ReviewToken, m.ReviewTokenWo, m.ReviewTokenWoVersion}
}

func (m *trustedIssuerModel) writeOnly() map[string]*types.String {
	return map[string]*types.String{"review_token_wo": &m.ReviewTokenWo}
}

// The write-only twin of the reviewer token (see writeOnlyTwin).
var trustedIssuerReviewTokenWo, trustedIssuerReviewTokenWoVersion = writeOnlyTwin("review_token")

// reviewTokenToSend is the reviewer token an update sends: the
// configured one when it differs from state (a new token, a new twin
// version, a switch between the forms, or the first update after an
// import) or when `review_url` changes, which the auth api accepts
// only with the token entered again (so a stored credential never
// reaches another cluster); otherwise "", which keeps the stored one.
// Core never returns the token, so one rotated outside Terraform
// shows no drift.
func reviewTokenToSend(plan, state *trustedIssuerModel) string {
	token := plan.reviewTokenInput()
	if !token.set() || token.equal(state.reviewTokenInput()) && plan.ReviewUrl.Equal(state.ReviewUrl) {
		return ""
	}
	return token.configuredString()
}

// trimmedSpelling is a TokenReview field as the auth api stores it
// (trimmed by normalize_token_review, empty for none), kept in the
// spelling of prior (the configuration or the state) when that trims
// to the stored value. A CA read with `file()` ends in a line break,
// which the store drops, and the applied state must keep the planned
// value (as permString keeps a permission's spelling): otherwise the
// create fails ("inconsistent result after apply"), and the tainted
// issuer is recreated on every later apply, with new users for its
// rules. Without a prior spelling (an import) the stored value is the
// state.
func trimmedSpelling(stored string, prior types.String) types.String {
	if !prior.IsNull() && !prior.IsUnknown() && strings.TrimSpace(prior.ValueString()) == stored {
		return prior
	}
	if stored == "" {
		return types.StringNull()
	}
	return types.StringValue(stored)
}

func (m *trustedIssuerModel) fromApi(ctx context.Context, r *client.TrustedIssuerRecord, diags *diag.Diagnostics) {
	issuer := r.Issuer
	m.Id = types.StringValue(issuer.Id)
	m.RecordId = types.StringValue(r.Id)
	m.Name = types.StringValue(issuer.Name)
	m.Enabled = types.BoolValue(issuer.Enabled)
	m.IssuerUrl = types.StringValue(issuer.Issuer)
	m.KeysSource = types.StringValue(issuer.Keys.Source)
	if review, ok := issuer.Keys.TokenReview(); ok {
		// The reviewer token is never returned (reads carry it
		// blanked or redacted): it stays from config / state.
		m.Keys = types.StringNull()
		m.ReviewUrl = trimmedSpelling(review.Url, m.ReviewUrl)
		m.ReviewCa = trimmedSpelling(review.Ca, m.ReviewCa)
		m.ReviewDevice = trimmedSpelling(review.Device, m.ReviewDevice)
		m.ReviewInCluster = types.BoolValue(review.InCluster)
	} else {
		m.ReviewUrl = types.StringNull()
		m.ReviewCa = types.StringNull()
		m.ReviewDevice = types.StringNull()
		m.ReviewInCluster = types.BoolValue(false)
		if issuer.Keys.Source == "Discovery" {
			m.Keys = types.StringNull()
		} else {
			m.Keys = types.StringValue(issuer.Keys.Value())
		}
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
		MarkdownDescription: "A trusted issuer of workload tokens, for example a CI system or a Kubernetes " +
			"cluster. A workload sends its token to Cicada and gets a short-lived Cicada token. The first active " +
			"rule that agrees with the claims of the token gives the user and its groups. Only admins can use this " +
			"resource. Destroy deletes the issuer and the users of its rules. Refer to [Trusted " +
			"issuers](https://docs.mogh.tech/cicada/docs/setup/authentication#trusted-issuers) and [Login " +
			"providers and trusted " +
			"issuers](https://docs.mogh.tech/cicada/docs/integrations/terraform#login-providers-and-trusted-issuers).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The id of the issuer in the auth API.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"record_id": schema.StringAttribute{
				MarkdownDescription: "The id of the Cicada record (`issuer_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the issuer.",
				Required:            true,
				Validators:          []validator.String{noSurroundingSpace},
			},
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "If `true`, the workloads of the issuer can get Cicada tokens. The default is " +
					"`true`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"issuer_url": schema.StringAttribute{
				MarkdownDescription: "The URL of the issuer, as the `iss` claim of its tokens shows it. For " +
					"example `https://token.actions.githubusercontent.com`.",
				Required:   true,
				Validators: []validator.String{noSurroundingSpace},
			},
			"keys_source": schema.StringAttribute{
				MarkdownDescription: "The source of the issuer keys: `Discovery` (the default), `JwksUri`, " +
					"`Static`, or `TokenReview`. Refer to [Issuer " +
					"keys](https://docs.mogh.tech/cicada/docs/setup/authentication#issuer-keys).",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("Discovery"),
				Validators: []validator.String{stringvalidator.OneOf(trustedIssuerKeySources...)},
			},
			"keys": schema.StringAttribute{
				MarkdownDescription: "The JWKS URL for `JwksUri`, or the JWKS JSON for `Static`.",
				Optional:            true,
			},
			"review_url": schema.StringAttribute{
				MarkdownDescription: "For `TokenReview`, the URL of the Kubernetes API server, for example " +
					"`https://10.0.0.1:6443`. Set one of `review_url`, `review_device`, or `review_in_cluster`. " +
					"Refer to [Token review](https://docs.mogh.tech/cicada/docs/setup/authentication#token-review).",
				Optional: true,
			},
			"review_ca": schema.StringAttribute{
				MarkdownDescription: "For `review_url`, the CA certificates (PEM) of the API server. The default " +
					"is the CA certificates of the system.",
				Optional: true,
			},
			"review_token": schema.StringAttribute{
				MarkdownDescription: "For `review_url`, the token of a service account with the " +
					"`system:auth-delegator` cluster role. Cicada keeps it encrypted with the app key. The state " +
					"contains the token, but `review_token_wo` keeps it out of the state.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.ConflictsWith(path.MatchRoot("review_token_wo")),
				},
			},
			"review_token_wo":         trustedIssuerReviewTokenWo,
			"review_token_wo_version": trustedIssuerReviewTokenWoVersion,
			"review_device": schema.StringAttribute{
				MarkdownDescription: "For `TokenReview`, the id of a device (`dev_...`) in the cluster. The " +
					"service account of this device reviews the tokens. It must have the `system:auth-delegator` " +
					"cluster role.",
				Optional:   true,
				Validators: []validator.String{deviceId},
			},
			"review_in_cluster": schema.BoolAttribute{
				MarkdownDescription: "For `TokenReview`, if `true`, the service account of Cicada reviews the " +
					"tokens in the cluster of Cicada. It must have the `system:auth-delegator` cluster role. Refer " +
					"to [In cluster](https://docs.mogh.tech/cicada/docs/delivery/kubernetes#in-cluster).",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"audiences": schema.SetAttribute{
				MarkdownDescription: "The audiences (`aud`) that the tokens must have. Use an audience that " +
					"identifies this Cicada, for example its URL.",
				ElementType: types.StringType,
				Required:    true,
				Validators: []validator.Set{
					setvalidator.SizeBetween(1, 16),
					setvalidator.ValueStringsAre(noSurroundingSpace),
				},
			},
			"max_token_age_secs": schema.Int64Attribute{
				MarkdownDescription: "The maximum time in seconds after the issuer made the token. `0` (the " +
					"default) sets no limit.",
				Optional:   true,
				Computed:   true,
				Default:    int64default.StaticInt64(0),
				Validators: []validator.Int64{int64validator.AtLeast(0)},
			},
			"rules": schema.ListNestedAttribute{
				MarkdownDescription: "The rules, in sequence (maximum 64). A token gets the user of the first " +
					"active rule that agrees with its claims. Refer to [Rule " +
					"matching](https://docs.mogh.tech/cicada/docs/setup/authentication#rule-matching).",
				Optional:   true,
				Validators: []validator.List{listvalidator.SizeAtMost(64)},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id": schema.StringAttribute{
							MarkdownDescription: "The id of the rule in the auth API.",
							Computed:            true,
						},
						"name": schema.StringAttribute{
							MarkdownDescription: "The name of the rule. The name of its user is `workload-{name}`. " +
								"Two rules of the issuer cannot have the same name.",
							Required:   true,
							Validators: []validator.String{noSurroundingSpace},
						},
						"enabled": schema.BoolAttribute{
							MarkdownDescription: "If `true`, Cicada uses the rule. The default is `true`.",
							Optional:            true,
							Computed:            true,
							Default:             booldefault.StaticBool(true),
						},
						"claims": schema.ListNestedAttribute{
							MarkdownDescription: "The claims that a token must have, each with a pattern. One or " +
								"more claims must identify the workload, for example `sub` or `repository`.",
							Required:   true,
							Validators: []validator.List{listvalidator.SizeAtLeast(1), workloadClaimsValidator{}},
							NestedObject: schema.NestedAttributeObject{
								Attributes: map[string]schema.Attribute{
									"claim": schema.StringAttribute{
										MarkdownDescription: "The name of the claim. A nested claim uses a path " +
											"with dots.",
										Required: true,
										// The auth api trims it.
										Validators: []validator.String{noSurroundingSpace},
									},
									"pattern": schema.StringAttribute{
										MarkdownDescription: "The pattern for the value of the claim. In the " +
											"pattern, `*` is a wildcard.",
										Required: true,
									},
								},
							},
						},
						"groups": schema.SetAttribute{
							MarkdownDescription: "The groups of the user of the rule. The user gets the access of " +
								"the policies of these groups.",
							ElementType: types.StringType,
							Optional:    true,
							Computed:    true,
							Default:     setdefault.StaticValue(emptyStringSet()),
							Validators:  principalGroupsValidators(),
						},
						"token_ttl_secs": schema.Int64Attribute{
							MarkdownDescription: "The time in seconds that a Cicada token of the rule can " +
								"authenticate. `0` (the default) uses the JWT time limit of Cicada.",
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
	switch source {
	case "Discovery":
		if !m.Keys.IsNull() {
			diags.AddAttributeError(path.Root("keys"), "Keys are discovered",
				"`keys` only applies to the `JwksUri` and `Static` sources.")
		}
	case "TokenReview":
		if !m.Keys.IsNull() {
			diags.AddAttributeError(path.Root("keys"), "Keys are not used",
				"A `TokenReview` issuer has no keys: the cluster verifies its own tokens. "+
					"Use the `review_*` attributes.")
		}
		url := !m.ReviewUrl.IsUnknown() && !m.ReviewUrl.IsNull() && m.ReviewUrl.ValueString() != ""
		device := !m.ReviewDevice.IsUnknown() && !m.ReviewDevice.IsNull() && m.ReviewDevice.ValueString() != ""
		inCluster := !m.ReviewInCluster.IsUnknown() && !m.ReviewInCluster.IsNull() && m.ReviewInCluster.ValueBool()
		targets := 0
		for _, set := range []bool{url, device, inCluster} {
			if set {
				targets++
			}
		}
		if targets != 1 {
			diags.AddAttributeError(path.Root("review_url"), "One review target",
				"A `TokenReview` source takes exactly one of `review_url` (Cicada posts the reviews "+
					"itself), `review_device` (the periphery in the cluster posts them) and "+
					"`review_in_cluster` (Cicada's own cluster, with its own service account).")
		}
		if device || inCluster {
			with := "`review_device`"
			if inCluster {
				with = "`review_in_cluster`"
			}
			if m.reviewTokenInput().set() {
				diags.AddAttributeError(path.Root("review_token"), "No credential to store",
					"A "+with+" review presents its own service account: `review_token` has no "+
						"place beside it.")
			}
			if !m.ReviewCa.IsUnknown() && !m.ReviewCa.IsNull() {
				diags.AddAttributeError(path.Root("review_ca"), "No CA to store",
					"A "+with+" review uses its own cluster CA: `review_ca` has no place "+
						"beside it.")
			}
		}
	default:
		if m.Keys.IsNull() || m.Keys.ValueString() == "" {
			diags.AddAttributeError(path.Root("keys"), "Missing keys",
				"The `"+source+"` source requires `keys`.")
		}
	}
	if source != "TokenReview" {
		for name, value := range map[string]types.String{
			"review_url":    m.ReviewUrl,
			"review_ca":     m.ReviewCa,
			"review_device": m.ReviewDevice,
		} {
			if !value.IsUnknown() && !value.IsNull() {
				diags.AddAttributeError(path.Root(name), "Not a TokenReview issuer",
					"`"+name+"` only applies to the `TokenReview` source.")
			}
		}
		// The attribute defaults to false, which every plan carries:
		// only true is a configuration mistake here.
		if !m.ReviewInCluster.IsUnknown() && m.ReviewInCluster.ValueBool() {
			diags.AddAttributeError(path.Root("review_in_cluster"), "Not a TokenReview issuer",
				"`review_in_cluster` only applies to the `TokenReview` source.")
		}
		if m.reviewTokenInput().set() {
			diags.AddAttributeError(path.Root("review_token"), "Not a TokenReview issuer",
				"`review_token` only applies to the `TokenReview` source.")
		}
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
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("review_url"), &config.ReviewUrl)...)
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("review_ca"), &config.ReviewCa)...)
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("review_token"), &config.ReviewToken)...)
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("review_token_wo"), &config.ReviewTokenWo)...)
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("review_token_wo_version"), &config.ReviewTokenWoVersion)...)
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("review_device"), &config.ReviewDevice)...)
	res.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("review_in_cluster"), &config.ReviewInCluster)...)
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

// issuerBody is the body of the auth api's `CreateTrustedIssuer` and
// `UpdateTrustedIssuer`: the issuer's fields, for an update with the
// `id` of the issuer it replaces and `prior`, the state's rules. A
// create sends no id (the auth server generates it). Each rule's
// `admin` goes out false: the request replaces the whole issuer, and
// a workload user is never an admin (Cicada refuses a rule setting
// it, 400).
func issuerBody(ctx context.Context, m *trustedIssuerModel, id string, prior []workloadRuleModel, reviewToken string, diags *diag.Diagnostics) map[string]any {
	var issuerKeys client.TrustedIssuerKeys
	if m.KeysSource.ValueString() == "TokenReview" {
		issuerKeys = client.NewTokenReviewKeys(client.TokenReviewConfig{
			Url:       m.ReviewUrl.ValueString(),
			Ca:        m.ReviewCa.ValueString(),
			Token:     reviewToken,
			Device:    m.ReviewDevice.ValueString(),
			InCluster: m.ReviewInCluster.ValueBool(),
		})
	} else {
		keys := ""
		if !m.Keys.IsNull() {
			keys = m.Keys.ValueString()
		}
		issuerKeys = client.NewTrustedIssuerKeys(m.KeysSource.ValueString(), keys)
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
			"admin":          false,
			"token_ttl_secs": rule.TokenTtlSecs.ValueInt64(),
		})
	}
	body := map[string]any{
		"name":               m.Name.ValueString(),
		"enabled":            m.Enabled.ValueBool(),
		"issuer":             m.IssuerUrl.ValueString(),
		"keys":               issuerKeys,
		"audiences":          stringSetToSlice(ctx, m.Audiences, diags),
		"max_token_age_secs": m.MaxTokenAgeSecs.ValueInt64(),
		"rules":              rules,
	}
	if id != "" {
		body["id"] = id
	}
	return body
}

// trustedIssuerIdMatch matches an issuer by its auth id or its record
// id, either of which identifies it.
func trustedIssuerIdMatch(id string) func(*client.TrustedIssuerRecord) bool {
	return func(r *client.TrustedIssuerRecord) bool { return r.IssuerId == id || r.Id == id }
}

func (r *trustedIssuerResource) settle(ctx context.Context, plan *trustedIssuerModel, issuerId string, diags *diag.Diagnostics) {
	if record := storedAfterWrite(ctx, r.client, "ListTrustedIssuers", "trusted issuer", issuerId, trustedIssuerIdMatch(issuerId), diags); record != nil {
		plan.fromApi(ctx, record, diags)
	}
}

func (r *trustedIssuerResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan trustedIssuerModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	configuredWriteOnly(ctx, req.Config, plan.writeOnly(), &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	validateTrustedIssuer(&plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	body := issuerBody(ctx, &plan, "", nil, plan.reviewTokenInput().configuredString(), &res.Diagnostics)
	forgetWriteOnly(plan.writeOnly())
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
	record, err := findStoredOne(ctx, r.client, "ListTrustedIssuers", trustedIssuerIdMatch(state.Id.ValueString()))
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
	configuredWriteOnly(ctx, req.Config, plan.writeOnly(), &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	validateTrustedIssuer(&plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	// The reviewer token travels only when it (or its twin's version)
	// changes, or with a new review_url (reviewTokenToSend); an empty
	// one keeps the stored credential.
	body := issuerBody(ctx, &plan, state.Id.ValueString(), state.Rules, reviewTokenToSend(&plan, &state), &res.Diagnostics)
	forgetWriteOnly(plan.writeOnly())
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
	record, err := findStoredOne(ctx, r.client, "ListTrustedIssuers", trustedIssuerIdMatch(state.Id.ValueString()))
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
