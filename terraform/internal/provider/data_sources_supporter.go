package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// ---------------------------------------------------------------------------
// cicada_supporter_key

type supporterKeyDataSource struct{ baseDataSource }

func newSupporterKeyDataSource() datasource.DataSource { return &supporterKeyDataSource{} }

// supporterKeyDataSourceModel is the resource's read-back attributes,
// with `source` in place of the write-only `key`.
type supporterKeyDataSourceModel struct {
	Id     types.String `tfsdk:"id"`
	Source types.String `tfsdk:"source"`
	supporterKeyInfoModel
}

func (d *supporterKeyDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_supporter_key"
}

func (d *supporterKeyDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "What Core says of its supporter key: whether one is stored, and the supporter it " +
			"names (never the key itself). Takes no arguments, Cicada holds one key per Core. Admin only " +
			"(the key's own request, `GetSupporterKeyInfo`; 403 otherwise).",
		Attributes: map[string]schema.Attribute{
			"id":     computedString("Always `" + supporterKeyId + "`."),
			"source": computedString("Where the key in use comes from: `Stored` (set on the Supporter settings tab in the UI, or with `cicada_supporter_key`) or `None` (no key: the UI shows *Become a supporter*). Cicada has no config setting for the key, so never `Config`."),
			"name":   computedString("The supporter's name, from the key. Null without a key."),
			"tier":   computedString("`individual`, `organization` or `sponsor`. Null without a key."),
			"since":  computedString("Supporter since, `YYYY-MM-DD`. Null without a key."),
			"covers": computedString("The last release date the key covers, `YYYY-MM-DD`. Null without a key."),
			"key_id": computedString("The id of the key (a UUID), from its payload. Null without a key."),
			"root_key_id": computedString("The id of the Mogh root key which signed the key (hex). Null without a " +
				"key."),
			"problem": computedString("Why the key in use does not verify on Core, which then shows no badge for " +
				"it. Null while it verifies, and without a key."),
		},
	}
}

func (d *supporterKeyDataSource) Read(ctx context.Context, _ datasource.ReadRequest, res *datasource.ReadResponse) {
	info, err := getSupporterKeyInfo(ctx, d.client)
	if err != nil {
		res.Diagnostics.AddError("Failed to read the supporter key", err.Error()+supporterAdminHint(err))
		return
	}
	var m supporterKeyDataSourceModel
	m.Id = types.StringValue(supporterKeyId)
	m.Source = types.StringValue(info.Source)
	m.fromInfo(info)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// cicada_supporter_branding

type supporterBrandingDataSource struct{ baseDataSource }

func newSupporterBrandingDataSource() datasource.DataSource { return &supporterBrandingDataSource{} }

func (d *supporterBrandingDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, res *datasource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_supporter_branding"
}

func (d *supporterBrandingDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, res *datasource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "How the UI shows the badge of an organization's or sponsor's supporter key, as Core " +
			"keeps it (the default while nothing is set). Takes no arguments, Cicada holds one branding per Core. " +
			"Every user may read it: nothing in it is secret.",
		Attributes: map[string]schema.Attribute{
			"id":             computedString("Always `" + supporterBrandingId + "`."),
			"icon":           computedString("The icon shown in place of the heart: an image url, a path on the app, or a `data:` url holding the image. Null for the heart."),
			"icon_width":     computedInt64("The width the icon is shown at, in pixels. Null: as wide as the image is at its height."),
			"icon_height":    computedInt64("The height the icon is shown at, in pixels. Null: 20."),
			"link":           computedString("Where a click on the badge leads. Null: the supporter page of mogh.tech."),
			"replace_home":   computedBool("Whether icon and name take the place of the UI's home button."),
			"hide_name":      computedBool("Whether the supporter's name is left out where the brand shows."),
			"uppercase_name": computedBool("Whether the supporter's name is shown in capital letters."),
		},
	}
}

func (d *supporterBrandingDataSource) Read(ctx context.Context, _ datasource.ReadRequest, res *datasource.ReadResponse) {
	var kept client.SupporterBranding
	if err := d.client.SupporterRead(ctx, "GetSupporterBranding", nil, &kept); err != nil {
		res.Diagnostics.AddError("Failed to read the supporter branding", err.Error())
		return
	}
	var m supporterBrandingModel
	m.fromApi(&kept)
	res.Diagnostics.Append(res.State.Set(ctx, &m)...)
}
