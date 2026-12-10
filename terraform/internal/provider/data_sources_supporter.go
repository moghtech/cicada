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
		MarkdownDescription: "Reads the supporter key of Cicada: the supporter of the key, but not the key. This " +
			"data source has no arguments. Refer to [Supporter " +
			"badge](https://docs.mogh.tech/cicada/docs/integrations/terraform#supporter-badge).",
		Attributes: map[string]schema.Attribute{
			"id":     computedString("Always `" + supporterKeyId + "`."),
			"source": computedString("The source of the key: `Stored` (Cicada has a key) or `None` (no key)."),
			"name":   computedString("The name of the supporter, or null without a key."),
			"tier": computedString("The tier of the key: `individual`, `organization`, or `sponsor`. It is null " +
				"without a key."),
			"since":       computedString("The first date of the supporter (`YYYY-MM-DD`), or null."),
			"covers":      computedString("The last release date that the key includes (`YYYY-MM-DD`), or null."),
			"key_id":      computedString("The id of the key (UUID), or null."),
			"root_key_id": computedString("The id of the Mogh root key that signed the key (hex), or null."),
			"problem": computedString("The problem with the key, if the key is not correct. It is null for a " +
				"correct key and without a key."),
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
		MarkdownDescription: "Reads the branding of the supporter badge. This data source has no arguments. Refer " +
			"to [Supporter badge](https://docs.mogh.tech/cicada/docs/integrations/terraform#supporter-badge).",
		Attributes: map[string]schema.Attribute{
			"id":             computedString("Always `" + supporterBrandingId + "`."),
			"icon":           computedString("The icon that replaces the heart, or null for the heart."),
			"icon_width":     computedInt64("The width of the icon, in pixels, or null."),
			"icon_height":    computedInt64("The height of the icon, in pixels, or null for `20`."),
			"link":           computedString("The web address of the badge, or null for the supporter page of mogh.tech."),
			"replace_home":   computedBool("If `true`, the icon and the name replace the home button."),
			"hide_name":      computedBool("If `true`, the badge does not show the name of the supporter."),
			"uppercase_name": computedBool("If `true`, the badge shows the name in capital letters."),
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
