package provider

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// The supporter api (mogh_supporter, served by Core at `/supporter`)
// holds one supporter key and one branding per Core, so each resource
// here is a singleton with a fixed id, and an import takes any id.
const (
	supporterKeyId      = "supporter_key"
	supporterBrandingId = "supporter_branding"
)

// The source of the key in use (SupporterKeyInfo.Source) when it was
// set over the api, as the resource sets it.
const supporterKeyStored = "Stored"

// singletonIdAttr is the fixed `id` of a singleton resource.
func singletonIdAttr(id string) schema.StringAttribute {
	return schema.StringAttribute{
		MarkdownDescription: "Always `" + id + "`: Cicada holds one per Core. An import takes any id.",
		Computed:            true,
		PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
	}
}

// singletonImport sets the fixed id of a singleton resource, whatever
// id the import names: the Read which follows fills the rest.
func singletonImport(ctx context.Context, id string, res *resource.ImportStateResponse) {
	res.Diagnostics.Append(res.State.SetAttribute(ctx, path.Root("id"), types.StringValue(id))...)
}

// supporterAdminHint is what to add to Core's 403 on the supporter
// api's writes and GetSupporterKeyInfo, which only an admin's
// credential gets through (a workload's never: a workload user is
// never an admin). Empty for any other error.
func supporterAdminHint(err error) string {
	var apiErr *client.Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden {
		return ""
	}
	return "\n\nThe supporter key and its branding are managed with an admin's api key or signing key: the " +
		"credential of a user without admin (whatever its policies grant), a workload's (from a trusted issuer's " +
		"rule) or a device's is refused."
}

// ---------------------------------------------------------------------------
// cicada_supporter_key

var (
	_ resource.Resource                = &supporterKeyResource{}
	_ resource.ResourceWithConfigure   = &supporterKeyResource{}
	_ resource.ResourceWithImportState = &supporterKeyResource{}
)

func newSupporterKeyResource() resource.Resource { return &supporterKeyResource{} }

type supporterKeyResource struct{ baseResource }

// supporterKeyInfoModel holds the attributes the resource and the data
// source both map from what Core says is configured (fromInfo): the
// supporter the key in use names, never the key.
type supporterKeyInfoModel struct {
	Name      types.String `tfsdk:"name"`
	Tier      types.String `tfsdk:"tier"`
	Since     types.String `tfsdk:"since"`
	Covers    types.String `tfsdk:"covers"`
	KeyId     types.String `tfsdk:"key_id"`
	RootKeyId types.String `tfsdk:"root_key_id"`
	Problem   types.String `tfsdk:"problem"`
}

// fromInfo maps the supporter the key in use names. Core decodes it
// from the key's payload: nil without a key, or for a payload it
// cannot read (`problem` says so), and the attributes are null then.
func (m *supporterKeyInfoModel) fromInfo(info *client.SupporterKeyInfo) {
	*m = supporterKeyInfoModel{Problem: types.StringPointerValue(info.Problem)}
	s := info.Supporter
	if s == nil {
		return
	}
	m.Name = types.StringValue(s.Name)
	m.Tier = types.StringValue(s.Tier)
	m.Since = types.StringValue(s.Since)
	m.Covers = types.StringValue(s.Covers)
	m.KeyId = types.StringValue(s.Id)
	m.RootKeyId = types.StringValue(s.RootKeyId)
}

type supporterKeyModel struct {
	Id  types.String `tfsdk:"id"`
	Key types.String `tfsdk:"key"`
	// The write-only twin of `key` (see secretInput).
	KeyWo        types.String `tfsdk:"key_wo"`
	KeyWoVersion types.Int64  `tfsdk:"key_wo_version"`
	supporterKeyInfoModel
}

// keyInput is the key, in either form.
func (m *supporterKeyModel) keyInput() secretInput {
	return secretInput{"key", m.Key, m.KeyWo, m.KeyWoVersion}
}

func (m *supporterKeyModel) writeOnly() map[string]*types.String {
	return map[string]*types.String{"key_wo": &m.KeyWo}
}

// holdsKey reports whether the key the resource set is the one Core
// stores: one is stored (set over the api), and its id is the one in
// state. Core tells keys apart by the id of their payload, so a key set
// on the Supporter settings tab since is another one. An imported resource
// knows no id yet and adopts whatever is stored, and a stored key whose
// payload this Core cannot decode (nothing to compare) counts as the
// one set.
func (m *supporterKeyModel) holdsKey(info *client.SupporterKeyInfo) bool {
	if info.Source != supporterKeyStored {
		return false
	}
	known := !m.KeyId.IsNull() && m.KeyId.ValueString() != ""
	return !known || info.Supporter == nil || info.Supporter.Id == m.KeyId.ValueString()
}

// supporterKeyBlank refuses a blank key at plan time: Core ignores the
// whitespace in a key, so a blank one is no key (400).
var supporterKeyBlank = notBlank{"paste the key Mogh handed out"}

// The write-only twin of the key (see writeOnlyTwin).
var supporterKeyWo, supporterKeyWoVersion = writeOnlyTwin("key",
	"Core stores it as it stores `key`, and the key goes out when the version changes (or on a switch between "+
		"`key` and `key_wo`), never otherwise", supporterKeyBlank)

func (r *supporterKeyResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_supporter_key"
}

func (r *supporterKeyResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "The [Mogh supporter key](https://mogh.tech/supporter) of this Cicada Core, which shows " +
			"the supporter badge in the UI: one per Core, set over Core's `/supporter` api as the Supporter settings tab in " +
			"the UI sets it. Needs an **admin** api key or signing key (403 otherwise).\n\n" +
			"The key is an [app secret](https://docs.mogh.tech/cicada/docs/encryption#app-secrets): stored encrypted " +
			"under the app key, and never read back. `key` is kept in the state (sensitive) to tell when it changes; " +
			"`key_wo` keeps it out. What Core reads back is the supporter the stored key names (`name`, `tier`, " +
			"`key_id`, ...), so a key replaced on the Supporter settings tab shows as a resource to create again (the " +
			"next apply sets the configured key again), and one removed there too; a key whose configured value " +
			"changes is set in place. Destroying removes the stored key when it is still the one set here: the UI " +
			"shows *Become a supporter* again. " +
			"Set `cicada_supporter_branding` for the badge of an organization's or sponsor's key.",
		Attributes: map[string]schema.Attribute{
			"id": singletonIdAttr(supporterKeyId),
			"key": schema.StringAttribute{
				MarkdownDescription: "The supporter key as Mogh handed it out (whitespace in it is ignored). Core " +
					"refuses with 400, changing nothing, a key which does not parse, is not signed by one of Mogh's " +
					"root keys for Cicada, or is for another app or format version. Kept in the state (sensitive, in " +
					"plain text in the state file): `key_wo` keeps it out. Exactly one of `key` / `key_wo`.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.ExactlyOneOf(path.MatchRoot("key_wo")),
					supporterKeyBlank,
				},
			},
			"key_wo":         supporterKeyWo,
			"key_wo_version": supporterKeyWoVersion,
			"name": schema.StringAttribute{
				MarkdownDescription: "The supporter's name, from the key: what the badge shows.",
				Computed:            true,
			},
			"tier": schema.StringAttribute{
				MarkdownDescription: "`individual`, `organization` or `sponsor`. Branding (`cicada_supporter_branding`) " +
					"is for the keys of organizations and sponsors.",
				Computed: true,
			},
			"since": schema.StringAttribute{
				MarkdownDescription: "Supporter since, `YYYY-MM-DD`.",
				Computed:            true,
			},
			"covers": schema.StringAttribute{
				MarkdownDescription: "The last release date the key covers, `YYYY-MM-DD`: the UI shows the badge on " +
					"a Core release published up to it. The browser checks this, Core does not, so a key whose " +
					"coverage ended still verifies here (`problem` stays null).",
				Computed: true,
			},
			"key_id": schema.StringAttribute{
				MarkdownDescription: "The id of the key (a UUID), from its payload: what tells the configured key " +
					"from one set on the Supporter settings tab since, which a refresh reports as the resource gone.",
				Computed: true,
			},
			"root_key_id": schema.StringAttribute{
				MarkdownDescription: "The id of the Mogh root key which signed the key (hex).",
				Computed:            true,
			},
			"problem": schema.StringAttribute{
				MarkdownDescription: "Why the stored key does not verify on Core any more, which then shows no badge " +
					"for it: eg. it was signed by a root key a later Core release stopped trusting. Null while it " +
					"verifies, as every key Core accepted did when it was set; a refresh warns while it is set.",
				Computed: true,
			},
		},
	}
}

// getSupporterKeyInfo reads what Core says is configured.
func getSupporterKeyInfo(ctx context.Context, c *client.Client) (*client.SupporterKeyInfo, error) {
	var info client.SupporterKeyInfo
	if err := c.SupporterRead(ctx, "GetSupporterKeyInfo", nil, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// set sends the configured key (SetSupporterKey: Core verifies it and
// keeps it, or refuses it and changes nothing) and fills the model with
// what Core says is configured then: the supporter the key names.
func (r *supporterKeyResource) set(ctx context.Context, plan *supporterKeyModel, diags *diag.Diagnostics) {
	key := plan.keyInput().configuredString()
	forgetWriteOnly(plan.writeOnly())
	var info client.SupporterKeyInfo
	if err := r.client.SupporterWrite(ctx, "SetSupporterKey", map[string]any{"key": key}, &info); err != nil {
		diags.AddError("Failed to set the supporter key", err.Error()+supporterAdminHint(err))
		return
	}
	plan.Id = types.StringValue(supporterKeyId)
	plan.fromInfo(&info)
}

func (r *supporterKeyResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan supporterKeyModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	configuredWriteOnly(ctx, req.Config, plan.writeOnly(), &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	r.set(ctx, &plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *supporterKeyResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state supporterKeyModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	info, err := getSupporterKeyInfo(ctx, r.client)
	if err != nil {
		res.Diagnostics.AddError("Failed to read the supporter key", err.Error()+supporterAdminHint(err))
		return
	}
	// Gone when no key is stored any more (removed on the Supporter
	// page), or another one is (set there): the next apply sets the
	// configured key again. An imported resource adopts the stored key,
	// whichever it is (its first apply sets the configured one).
	if !state.holdsKey(info) {
		res.State.RemoveResource(ctx)
		return
	}
	state.Id = types.StringValue(supporterKeyId)
	if info.Supporter != nil {
		state.fromInfo(info)
	} else {
		// A stored key whose payload this Core cannot decode: what the
		// key names stays as recorded (its id included, which tells a
		// replacement apart later), and the problem is reported.
		state.Problem = types.StringPointerValue(info.Problem)
	}
	if info.Problem != nil {
		res.Diagnostics.AddWarning("The supporter key does not verify",
			"Core keeps the stored supporter key but shows no badge for it: "+*info.Problem+". Set a key Mogh "+
				"signed with a root key this Core release trusts.")
	}
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

// Update sets the configured key: the key is the resource's only
// configurable attribute, so every update is a changed key (a new
// value, a new twin version, a switch between the forms), or the first
// apply after an import, which holds none in state.
func (r *supporterKeyResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan supporterKeyModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	configuredWriteOnly(ctx, req.Config, plan.writeOnly(), &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	r.set(ctx, &plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// Delete removes the stored key when it is the one the resource set:
// another one, set on the Supporter settings tab since the last refresh, is
// left (Terraform never managed it, and a refresh reports the resource
// gone for it), and so is none at all.
func (r *supporterKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state supporterKeyModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	info, err := getSupporterKeyInfo(ctx, r.client)
	if err != nil {
		res.Diagnostics.AddError("Failed to read the supporter key before removing it", err.Error()+supporterAdminHint(err))
		return
	}
	if !state.holdsKey(info) {
		return
	}
	if err := r.client.SupporterWrite(ctx, "DeleteSupporterKey", nil, nil); err != nil {
		res.Diagnostics.AddError("Failed to remove the supporter key", err.Error()+supporterAdminHint(err))
	}
}

func (r *supporterKeyResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, res *resource.ImportStateResponse) {
	singletonImport(ctx, supporterKeyId, res)
}

// ---------------------------------------------------------------------------
// cicada_supporter_branding

var (
	_ resource.Resource                   = &supporterBrandingResource{}
	_ resource.ResourceWithConfigure      = &supporterBrandingResource{}
	_ resource.ResourceWithImportState    = &supporterBrandingResource{}
	_ resource.ResourceWithValidateConfig = &supporterBrandingResource{}
)

func newSupporterBrandingResource() resource.Resource { return &supporterBrandingResource{} }

type supporterBrandingResource struct{ baseResource }

// supporterBrandingModel is the branding as Core keeps it, which the
// resource and the data source both map (fromApi).
type supporterBrandingModel struct {
	Id            types.String `tfsdk:"id"`
	Icon          types.String `tfsdk:"icon"`
	IconWidth     types.Int64  `tfsdk:"icon_width"`
	IconHeight    types.Int64  `tfsdk:"icon_height"`
	Link          types.String `tfsdk:"link"`
	ReplaceHome   types.Bool   `tfsdk:"replace_home"`
	HideName      types.Bool   `tfsdk:"hide_name"`
	UppercaseName types.Bool   `tfsdk:"uppercase_name"`
}

// toApi is the branding to send: what is unset left out.
func (m *supporterBrandingModel) toApi() client.SupporterBranding {
	return client.SupporterBranding{
		Icon:          optString(m.Icon),
		IconWidth:     optInt64(m.IconWidth),
		IconHeight:    optInt64(m.IconHeight),
		Link:          optString(m.Link),
		ReplaceHome:   m.ReplaceHome.ValueBool(),
		HideName:      m.HideName.ValueBool(),
		UppercaseName: m.UppercaseName.ValueBool(),
	}
}

func (m *supporterBrandingModel) fromApi(b *client.SupporterBranding) {
	m.Id = types.StringValue(supporterBrandingId)
	m.Icon = types.StringPointerValue(b.Icon)
	m.IconWidth = types.Int64PointerValue(b.IconWidth)
	m.IconHeight = types.Int64PointerValue(b.IconHeight)
	m.Link = types.StringPointerValue(b.Link)
	m.ReplaceHome = types.BoolValue(b.ReplaceHome)
	m.HideName = types.BoolValue(b.HideName)
	m.UppercaseName = types.BoolValue(b.UppercaseName)
}

// The branding limits Core applies (mogh_supporter's branding.rs,
// which the UI's checks mirror as well): the icon as a url or path,
// as an uploaded image, and its size in pixels; the link.
const (
	maxIconUrlLength = 2048
	maxLinkLength    = 2048
	maxIconBytes     = 256 * 1024
	minIconSize      = 8
	maxIconWidth     = 240
	// What fits the topbar the icon is shown in.
	maxIconHeight = 56
)

// The image types an uploaded icon (a `data:` url) can have.
var iconMediaTypes = []string{"image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml"}

// What Core says of an icon or a link in no accepted form.
const (
	iconFormProblem = "is not an image url (https:// or http://), a path on the app (/...), or an uploaded image " +
		"(data:<type>;base64,<image>)"
	linkFormProblem = "is not a web address (https:// or http://) naming a host"
)

// webAddressHost reports, for a web address (`https://` or `http://`,
// lowercase), whether it names a host; web is false for anything else.
func webAddressHost(url string) (hasHost, web bool) {
	for _, scheme := range []string{"https://", "http://"} {
		if rest, ok := strings.CutPrefix(url, scheme); ok {
			host, _, _ := strings.Cut(rest, "/")
			host, _, _ = strings.Cut(host, "?")
			host, _, _ = strings.Cut(host, "#")
			return host != "", true
		}
	}
	return false, false
}

// hasWhitespaceOrControl reports whether s holds a whitespace or
// control character anywhere (Core refuses both in an icon and a
// link; it trims the ends first, which the provider refuses instead,
// since the kept value would differ from the configured one).
func hasWhitespaceOrControl(s string) bool {
	return strings.IndexFunc(s, func(c rune) bool { return unicode.IsSpace(c) || unicode.IsControl(c) }) >= 0
}

// supporterIconProblem is why Core refuses (400) the icon, or how it
// would change it, as "The icon ...": empty when it is kept as given.
// The forms Core accepts (mogh_supporter's check_icon): an image url
// (`https://` / `http://` with a host) or a path on the app (one
// leading `/`) of at most maxIconUrlLength bytes, or an uploaded image
// as `data:<type>;base64,<image>` with a type of iconMediaTypes and 1
// to maxIconBytes bytes of image in padded base64.
func supporterIconProblem(icon string) string {
	if strings.TrimSpace(icon) != icon {
		return "has surrounding whitespace, which Core trims: the applied value would not match the configured one"
	}
	if icon == "" {
		return "is empty: leave `icon` out for the heart"
	}
	if hasWhitespaceOrControl(icon) {
		return iconFormProblem + ": it holds whitespace or a control character"
	}
	if rest, ok := strings.CutPrefix(icon, "data:"); ok {
		mediaType, data, ok := strings.Cut(rest, ";base64,")
		if !ok {
			return iconFormProblem
		}
		if !slices.Contains(iconMediaTypes, mediaType) {
			return "is not an uploaded png, jpeg, gif, webp or svg image (" + strings.Join(iconMediaTypes, ", ") + ")"
		}
		// By its length first: nothing far too large is decoded.
		if most := (maxIconBytes + 2) / 3 * 4; len(data) > most {
			return fmt.Sprintf("is an uploaded image of about %d bytes, the most is %d", len(data)/4*3, maxIconBytes)
		}
		image, err := base64.StdEncoding.Strict().DecodeString(data)
		if err != nil {
			return "is not an uploaded image in valid (padded, standard) base64: use `filebase64()`"
		}
		if len(image) == 0 {
			return "is an empty uploaded image"
		}
		if len(image) > maxIconBytes {
			return fmt.Sprintf("is an uploaded image of %d bytes, the most is %d", len(image), maxIconBytes)
		}
		return ""
	}
	if len(icon) > maxIconUrlLength {
		return fmt.Sprintf("is a url or path of %d bytes, the most is %d", len(icon), maxIconUrlLength)
	}
	if hasHost, web := webAddressHost(icon); web {
		if hasHost {
			return ""
		}
		return iconFormProblem + ": the url names no host"
	}
	// `//host` and `/\host` name another origin.
	if strings.HasPrefix(icon, "/") && !strings.HasPrefix(icon, "//") && !strings.HasPrefix(icon, "/\\") {
		return ""
	}
	return iconFormProblem
}

// supporterLinkProblem is why Core refuses (400) the link, or how it
// would change it, as "The link ...": empty when it is kept as given.
// Core accepts a web address (`https://` / `http://` with a host) of
// at most maxLinkLength bytes (mogh_supporter's check_link): nothing
// else can be opened by a click on the badge, no path on the app and
// no other scheme (`javascript:`, `data:`).
func supporterLinkProblem(link string) string {
	if strings.TrimSpace(link) != link {
		return "has surrounding whitespace, which Core trims: the applied value would not match the configured one"
	}
	if link == "" {
		return "is empty: leave `link` out for the supporter page of mogh.tech"
	}
	if hasWhitespaceOrControl(link) {
		return linkFormProblem + ": it holds whitespace or a control character"
	}
	if len(link) > maxLinkLength {
		return fmt.Sprintf("is %d bytes long, the most is %d", len(link), maxLinkLength)
	}
	if hasHost, web := webAddressHost(link); !web || !hasHost {
		return linkFormProblem
	}
	return ""
}

// brandingValue checks a branding string attribute (`icon`, `link`)
// with problem (supporterIconProblem, supporterLinkProblem) at plan
// time, so what Core refuses or trims fails the plan instead of the
// apply.
type brandingValue struct {
	what    string
	problem func(string) string
}

func (v brandingValue) Description(context.Context) string {
	return "must be a " + v.what + " Core accepts and keeps as given"
}

func (v brandingValue) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v brandingValue) ValidateString(_ context.Context, req validator.StringRequest, res *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if problem := v.problem(req.ConfigValue.ValueString()); problem != "" {
		// Like Core's refusal, without repeating the value (an uploaded
		// icon is the whole image).
		res.Diagnostics.AddAttributeError(req.Path, "Invalid supporter branding", "The "+v.what+" "+problem+".")
	}
}

var (
	supporterIcon = brandingValue{"icon", supporterIconProblem}
	supporterLink = brandingValue{"link", supporterLinkProblem}
)

func (r *supporterBrandingResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_supporter_branding"
}

func (r *supporterBrandingResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "How the UI shows the badge of this Core's supporter key (`cicada_supporter_key`) when " +
			"the key is an organization's or a sponsor's: its icon, the icon's size, where a click leads, and " +
			"whether icon and name take the place of the home button. One per Core, kept next to the key " +
			"(unencrypted: every user's browser reads it) and applied by the browser only for a key it verified as " +
			"an organization's or sponsor's. Needs an **admin** api key or signing key (403 otherwise).\n\n" +
			"Core takes a branding other than the default (every attribute unset or `false`) only while such a key " +
			"is in use and verifies (400 otherwise), so set the key first and give this resource a `depends_on` on " +
			"it; the default is taken for any key, and clears the branding. Core returns the branding as kept, and " +
			"values it would trim or refuse are refused at plan time, so the state matches the configuration; " +
			"a branding changed on the Supporter settings tab in the UI shows as drift and is set again. Destroying " +
			"clears the branding: the heart, as a badge.",
		Attributes: map[string]schema.Attribute{
			"id": singletonIdAttr(supporterBrandingId),
			"icon": schema.StringAttribute{
				MarkdownDescription: "The organization's icon, shown in place of the heart: an image url (`https://` " +
					"or `http://`, naming a host), a path on this Core's UI (`/...`, never `//host`), or the image " +
					"itself as a `data:<type>;base64,<image>` url, eg. " +
					"`\"data:image/png;base64,${filebase64(\"logo.png\")}\"` (`image/png`, `image/jpeg`, " +
					"`image/gif`, `image/webp` or `image/svg+xml`; at most 256 KiB of image). A url or path is at most " +
					"2048 bytes; whitespace and control characters are refused everywhere. Unset: the heart.",
				Optional:   true,
				Validators: []validator.String{supporterIcon},
			},
			"icon_width": schema.Int64Attribute{
				MarkdownDescription: "The width the icon is shown at, in pixels: 8 to 240. Unset: as wide as the image " +
					"is at the height it is shown at (its proportions are kept either way).",
				Optional:   true,
				Validators: []validator.Int64{int64validator.Between(minIconSize, maxIconWidth)},
			},
			"icon_height": schema.Int64Attribute{
				MarkdownDescription: "The height the icon is shown at, in pixels: 8 to 56, what fits the topbar. " +
					"Unset: 20.",
				Optional:   true,
				Validators: []validator.Int64{int64validator.Between(minIconSize, maxIconHeight)},
			},
			"link": schema.StringAttribute{
				MarkdownDescription: "Where a click on the badge leads, opened in a new tab: a web address " +
					"(`https://` or `http://`, naming a host) of at most 2048 bytes, eg. the organization's own site. " +
					"No other scheme and no path on the app. Unset: the supporter page of mogh.tech. Not used while " +
					"`replace_home` is set, since the home button leads home.",
				Optional:   true,
				Validators: []validator.String{supporterLink},
			},
			"replace_home": schema.BoolAttribute{
				MarkdownDescription: "Show the icon and the supporter's name in place of the UI's home button (which " +
					"still leads to `/`), instead of as a badge. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"hide_name": schema.BoolAttribute{
				MarkdownDescription: "Leave the supporter's name out where the brand shows (the badge, the home " +
					"button): for an icon which includes the name. Only with an `icon`, which then stands for the " +
					"name (refused at plan time otherwise: without one the name always shows). Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"uppercase_name": schema.BoolAttribute{
				MarkdownDescription: "Show the supporter's name in capital letters where the brand shows, like the " +
					"Mogh apps write their own names. The name itself stays as the key has it. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
		},
	}
}

// validateSupporterBranding refuses what Core would change: the name
// hidden without an icon, which Core keeps as not hidden (there is
// nothing to stand for the name). At plan time and again before a
// request is sent.
func validateSupporterBranding(m *supporterBrandingModel, diags *diag.Diagnostics) {
	if m.HideName.IsUnknown() || !m.HideName.ValueBool() || m.Icon.IsUnknown() || !m.Icon.IsNull() {
		return
	}
	diags.AddAttributeError(path.Root("hide_name"), "Invalid supporter branding",
		"`hide_name` needs an `icon` to stand for the name: without one the name always shows, and Core keeps the "+
			"branding with the name shown.")
}

func (r *supporterBrandingResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, res *resource.ValidateConfigResponse) {
	var config supporterBrandingModel
	res.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if res.Diagnostics.HasError() {
		return
	}
	validateSupporterBranding(&config, &res.Diagnostics)
}

// Core's 400 for a branding other than the default while the key in
// use is no organization's or sponsor's (or none is).
const brandingNeedsOrganizationKey = "organizations and sponsors"

// set sends the planned branding (SetSupporterBranding) and fills the
// model with the branding as Core keeps it.
func (r *supporterBrandingResource) set(ctx context.Context, plan *supporterBrandingModel, diags *diag.Diagnostics) {
	validateSupporterBranding(plan, diags)
	if diags.HasError() {
		return
	}
	var kept client.SupporterBranding
	if err := r.client.SupporterWrite(ctx, "SetSupporterBranding", map[string]any{"branding": plan.toApi()}, &kept); err != nil {
		detail := err.Error() + supporterAdminHint(err)
		if strings.Contains(detail, brandingNeedsOrganizationKey) {
			detail += "\n\nBranding is applied to the supporter key of an organization or a sponsor, so Core only takes " +
				"one while such a key is in use and verifies: set the key first (`cicada_supporter_key`, which this " +
				"resource should `depends_on`), and check its `tier`. The default branding (no attribute set) is " +
				"taken for any key."
		}
		diags.AddError("Failed to set the supporter branding", detail)
		return
	}
	plan.fromApi(&kept)
}

func (r *supporterBrandingResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan supporterBrandingModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	r.set(ctx, &plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// Read refreshes the branding as Core keeps it. There is always one
// (the default while nothing is set), so the resource is never gone: a
// branding cleared or changed on the Supporter settings tab shows as drift.
func (r *supporterBrandingResource) Read(ctx context.Context, _ resource.ReadRequest, res *resource.ReadResponse) {
	var kept client.SupporterBranding
	if err := r.client.SupporterRead(ctx, "GetSupporterBranding", nil, &kept); err != nil {
		res.Diagnostics.AddError("Failed to read the supporter branding", err.Error())
		return
	}
	var state supporterBrandingModel
	state.fromApi(&kept)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *supporterBrandingResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan supporterBrandingModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	r.set(ctx, &plan, &res.Diagnostics)
	if res.Diagnostics.HasError() {
		return
	}
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

// Delete clears the branding: the default, which Core takes for any
// key.
func (r *supporterBrandingResource) Delete(ctx context.Context, _ resource.DeleteRequest, res *resource.DeleteResponse) {
	body := map[string]any{"branding": client.SupporterBranding{}}
	if err := r.client.SupporterWrite(ctx, "SetSupporterBranding", body, nil); err != nil {
		res.Diagnostics.AddError("Failed to clear the supporter branding", err.Error()+supporterAdminHint(err))
	}
}

func (r *supporterBrandingResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, res *resource.ImportStateResponse) {
	singletonImport(ctx, supporterBrandingId, res)
}
