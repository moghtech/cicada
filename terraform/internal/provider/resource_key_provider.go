package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

var (
	_ resource.Resource                = &keyProviderResource{}
	_ resource.ResourceWithConfigure   = &keyProviderResource{}
	_ resource.ResourceWithImportState = &keyProviderResource{}
)

func newKeyProviderResource() resource.Resource { return &keyProviderResource{} }

type keyProviderResource struct {
	client *client.Client
}

type keyProviderModel struct {
	Id                 types.String `tfsdk:"id"`
	Name               types.String `tfsdk:"name"`
	Kind               types.String `tfsdk:"kind"`
	Endpoint           types.String `tfsdk:"endpoint"`
	AuthEndpoint       types.String `tfsdk:"auth_endpoint"`
	KmsId              types.String `tfsdk:"kms_id"`
	CredentialId       types.String `tfsdk:"credential_id"`
	Credential         types.String `tfsdk:"credential"`
	Certificate        types.String `tfsdk:"certificate"`
	CertificateKey     types.String `tfsdk:"certificate_key"`
	EncryptionKey      types.String `tfsdk:"encryption_key"`
	TokenPath          types.String `tfsdk:"token_path"`
	CertificatePath    types.String `tfsdk:"certificate_path"`
	CertificateKeyPath types.String `tfsdk:"certificate_key_path"`
	CreatedAt          types.String `tfsdk:"created_at"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
}

// fromApi maps the record. The inline credential parts are never
// returned by the API, so they are kept from config / state.
func (m *keyProviderModel) fromApi(p *client.KeyProvider) {
	m.Id = types.StringValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Kind = types.StringValue(p.Kind)
	m.Endpoint = types.StringValue(p.Endpoint)
	m.AuthEndpoint = types.StringPointerValue(p.AuthEndpoint)
	m.KmsId = types.StringPointerValue(p.KmsId)
	m.CredentialId = types.StringPointerValue(p.CredentialId)
	m.EncryptionKey = types.StringPointerValue(p.EncryptionKey)
	m.TokenPath = types.StringPointerValue(p.TokenPath)
	m.CertificatePath = types.StringPointerValue(p.CertificatePath)
	m.CertificateKeyPath = types.StringPointerValue(p.CertificateKeyPath)
	m.CreatedAt = types.StringValue(p.CreatedAt)
	m.UpdatedAt = types.StringValue(p.UpdatedAt)
}

func (r *keyProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, res *resource.MetadataResponse) {
	res.TypeName = req.ProviderTypeName + "_key_provider"
}

func (r *keyProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, res *resource.SchemaResponse) {
	res.Schema = schema.Schema{
		MarkdownDescription: "A Cicada key provider: the connection to an external KMS / secret manager — the " +
			"endpoint and one credential — that remote `cicada_encryption_key`s (`OvhKms` / `Barbican` / " +
			"`Vault` kinds) are reached through. One credential serves any number of keys on the same KMS.\n\n" +
			"- `OvhKms` providers connect to an OVHcloud KMS domain (`endpoint` + `kms_id`), authenticated " +
			"with a bearer token or an mTLS access certificate.\n" +
			"- `Barbican` providers connect to an OpenStack Key Manager, authenticated against Keystone " +
			"(`auth_endpoint`) with an application credential (`credential_id` + secret).\n" +
			"- `Vault` providers connect to a HashiCorp Vault or OpenBao, authenticated with a token, or via " +
			"AppRole login when `credential_id` (the role id) is set.\n\n" +
			"The credential is supplied exactly one of two ways: `credential` (plus `certificate` / " +
			"`certificate_key` for `OvhKms` mTLS), stored on the Cicada database envelope encrypted under " +
			"a local `encryption_key` bootstrap key (`Disk` or `Memory` kind — never a remote key, keeping " +
			"the trust hierarchy two levels deep); or the `token_path` / `certificate_path` / " +
			"`certificate_key_path` files on the Cicada Core host, read on use so they can be rotated " +
			"externally.\n\n" +
			"Creating a `Vault` / `Barbican` provider verifies the credential against the KMS, so it must be " +
			"reachable from Cicada Core at apply time (`OvhKms` is exercised when its first key is created). " +
			"Only `kind` and `kms_id` force a replacement; everything else " +
			"updates in place (keys already loaded stay cached until Core restarts or they are " +
			"uninitialized). A destroy archives the provider, and is refused while an active encryption key " +
			"lives on it (destroy the keys first — their archived records keep pinning the provider until " +
			"both are permanently deleted from the Archive page).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The key provider id (`keyprov_...`).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the key provider. Must be unique.",
				Required:            true,
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "`OvhKms`, `Barbican` or `Vault` (also OpenBao).",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf("OvhKms", "Barbican", "Vault")},
			},
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind: the regional KMS REST endpoint, eg. `https://eu-west-rbx.okms.ovh.net`. " +
					"`Barbican` kind: the Key Manager endpoint, eg. `https://keymanager.example.com:9311`. " +
					"`Vault` kind: the server address, eg. `https://vault.example.com:8200`.",
				Required: true,
			},
			"auth_endpoint": schema.StringAttribute{
				MarkdownDescription: "`Barbican` kind only (required): the Keystone identity endpoint " +
					"used to authenticate, eg. `https://keystone.example.com:5000`.",
				Optional: true,
			},
			"kms_id": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind only (required): the KMS (okms) domain id (UUID). " +
					"Changing it replaces the provider (the wrapped keys are bound to the domain).",
				Optional:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"credential_id": schema.StringAttribute{
				MarkdownDescription: "`Barbican` kind (required): the Keystone application credential id (UUID). " +
					"`Vault` kind (optional): the AppRole role id; the provider then logs in through " +
					"`auth/approle/login` and the credential holds the secret id.",
				Optional: true,
			},
			"credential": schema.StringAttribute{
				MarkdownDescription: "The KMS credential, stored on the Cicada database encrypted under " +
					"`encryption_key`. `OvhKms` kind: the bearer token. `Barbican` kind: the application " +
					"credential secret. `Vault` kind: the token, or the AppRole secret id when `credential_id` " +
					"is set. Write-only: never read back from the API. Cannot be combined with the " +
					"credential file path fields.",
				Optional:  true,
				Sensitive: true,
			},
			"certificate": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind only: the mTLS access certificate PEM, stored on the " +
					"Cicada database encrypted under `encryption_key`. May also hold the private key " +
					"(combined PEM) when `certificate_key` is not set. Write-only.",
				Optional:  true,
				Sensitive: true,
			},
			"certificate_key": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind only: the private key PEM for `certificate`, when it is " +
					"not combined into it. Write-only.",
				Optional:  true,
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.AlsoRequires(path.MatchRoot("certificate")),
				},
			},
			"encryption_key": schema.StringAttribute{
				MarkdownDescription: "The local bootstrap key (`Disk` or `Memory` kind, `enckey_...`) the " +
					"inline credential is encrypted under. Required alongside `credential` / `certificate`; " +
					"null when credential files are used.",
				Optional: true,
			},
			"token_path": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind (one of `token_path` / `certificate_path` required): " +
					"path to a file on the Cicada Core host containing a bearer token (Personal Access Token " +
					"or service account access token). `Barbican` kind (required): path to a file on the " +
					"Cicada Core host containing the application credential secret. `Vault` kind (required): " +
					"path to a file on the Cicada Core host containing the Vault token, or the AppRole " +
					"secret id when `credential_id` is set. Alternatively store the credential inline with " +
					"`credential`.",
				Optional: true,
			},
			"certificate_path": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind only (one of `token_path` / `certificate_path` required): " +
					"path to a PEM file on the Cicada Core host containing the mTLS access certificate. " +
					"May also hold the private key (combined PEM) when `certificate_key_path` is not set.",
				Optional: true,
			},
			"certificate_key_path": schema.StringAttribute{
				MarkdownDescription: "`OvhKms` kind only (optional): path to a PEM file on the Cicada Core " +
					"host containing the private key for the mTLS access certificate, when it is not " +
					"combined into `certificate_path`.",
				Optional: true,
			},
			"created_at": schema.StringAttribute{
				MarkdownDescription: "Creation time (ISO 8601).",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"updated_at": schema.StringAttribute{
				MarkdownDescription: "Last update time (ISO 8601).",
				Computed:            true,
			},
		},
	}
}

func (r *keyProviderResource) Configure(_ context.Context, req resource.ConfigureRequest, res *resource.ConfigureResponse) {
	r.client = configureResource(req, &res.Diagnostics)
}

// validateKeyProvider rejects config combinations the API would
// refuse before the create request is sent.
func validateKeyProvider(plan *keyProviderModel, res *resource.CreateResponse) bool {
	inline := !plan.Credential.IsNull() || !plan.Certificate.IsNull()
	files := !plan.TokenPath.IsNull() || !plan.CertificatePath.IsNull() || !plan.CertificateKeyPath.IsNull()
	if inline && files {
		res.Diagnostics.AddAttributeError(path.Root("credential"), "Inline credential cannot be combined with credential file paths",
			"Use `credential` / `certificate` (stored encrypted on the Cicada database), or the `*_path` fields (files on the Core host), not both.")
		return false
	}
	if !inline && !files {
		res.Diagnostics.AddAttributeError(path.Root("credential"), "Missing credential",
			"Key providers require a credential: `credential` (stored encrypted on the Cicada database under `encryption_key`) or `token_path` / `certificate_path` (files on the Core host).")
		return false
	}
	if inline && plan.EncryptionKey.IsNull() {
		res.Diagnostics.AddAttributeError(path.Root("encryption_key"), "Inline credentials require a bootstrap key",
			"Set `encryption_key` to a local `Disk` or `Memory` kind key to encrypt the credential under.")
		return false
	}
	if !inline && !plan.EncryptionKey.IsNull() {
		res.Diagnostics.AddAttributeError(path.Root("encryption_key"), "Bootstrap key only applies to inline credentials",
			"`encryption_key` requires `credential` / `certificate`.")
		return false
	}
	switch plan.Kind.ValueString() {
	case "OvhKms":
		if plan.KmsId.IsNull() {
			res.Diagnostics.AddAttributeError(path.Root("kms_id"), "Missing OvhKms connection config",
				"`OvhKms` providers require `kms_id`.")
			return false
		}
		if !plan.AuthEndpoint.IsNull() || !plan.CredentialId.IsNull() {
			res.Diagnostics.AddAttributeError(path.Root("kind"), "Config is not valid for OvhKms key providers",
				"`auth_endpoint` and `credential_id` do not apply to `OvhKms` providers.")
			return false
		}
	case "Barbican":
		if plan.AuthEndpoint.IsNull() || plan.CredentialId.IsNull() {
			res.Diagnostics.AddAttributeError(path.Root("kind"), "Missing Barbican connection config",
				"`Barbican` providers require `auth_endpoint` and `credential_id`.")
			return false
		}
		fallthrough
	case "Vault":
		if !plan.KmsId.IsNull() || !plan.Certificate.IsNull() || !plan.CertificatePath.IsNull() || !plan.CertificateKeyPath.IsNull() {
			res.Diagnostics.AddAttributeError(path.Root("kind"), "Config is only valid for OvhKms key providers",
				"`kms_id`, `certificate`, `certificate_path` and `certificate_key_path` only apply to `OvhKms` providers.")
			return false
		}
		if plan.Kind.ValueString() == "Vault" && !plan.AuthEndpoint.IsNull() {
			res.Diagnostics.AddAttributeError(path.Root("auth_endpoint"), "Config is only valid for Barbican key providers",
				"`auth_endpoint` only applies to `Barbican` providers.")
			return false
		}
	}
	return true
}

func (r *keyProviderResource) Create(ctx context.Context, req resource.CreateRequest, res *resource.CreateResponse) {
	var plan keyProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if res.Diagnostics.HasError() {
		return
	}
	if !validateKeyProvider(&plan, res) {
		return
	}
	body := map[string]any{
		"name":                 plan.Name.ValueString(),
		"kind":                 plan.Kind.ValueString(),
		"endpoint":             plan.Endpoint.ValueString(),
		"auth_endpoint":        optString(plan.AuthEndpoint),
		"kms_id":               optString(plan.KmsId),
		"credential_id":        optString(plan.CredentialId),
		"credential":           optString(plan.Credential),
		"certificate":          optString(plan.Certificate),
		"certificate_key":      optString(plan.CertificateKey),
		"encryption_key":       optString(plan.EncryptionKey),
		"token_path":           optString(plan.TokenPath),
		"certificate_path":     optString(plan.CertificatePath),
		"certificate_key_path": optString(plan.CertificateKeyPath),
	}
	var provider client.KeyProvider
	if err := r.client.Write(ctx, "CreateKeyProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to create key provider", err.Error())
		return
	}
	plan.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *keyProviderResource) Read(ctx context.Context, req resource.ReadRequest, res *resource.ReadResponse) {
	var state keyProviderModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	var provider client.KeyProvider
	if err := r.client.Read(ctx, "GetKeyProvider", map[string]any{"id": state.Id.ValueString()}, &provider); err != nil {
		if client.IsNotFound(err) {
			res.State.RemoveResource(ctx)
			return
		}
		res.Diagnostics.AddError("Failed to read key provider", err.Error())
		return
	}
	// Archived (soft-deleted, eg. in the UI) reads as gone, like a
	// 404: the next plan recreates the provider.
	if provider.Archived != nil {
		res.State.RemoveResource(ctx)
		return
	}
	state.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &state)...)
}

func (r *keyProviderResource) Update(ctx context.Context, req resource.UpdateRequest, res *resource.UpdateResponse) {
	var plan, state keyProviderModel
	res.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	kind := plan.Kind.ValueString()
	body := map[string]any{
		"id":       state.Id.ValueString(),
		"name":     plan.Name.ValueString(),
		"endpoint": plan.Endpoint.ValueString(),
	}
	// The credential source in the plan wins: the API treats each
	// as a switch to that source, so re-sending the planned one
	// keeps the stored credential in sync and applies source /
	// bootstrap key changes.
	if !plan.Credential.IsNull() || !plan.Certificate.IsNull() {
		body["credential"] = optString(plan.Credential)
		body["certificate"] = optString(plan.Certificate)
		body["certificate_key"] = optString(plan.CertificateKey)
		body["encryption_key"] = optString(plan.EncryptionKey)
	} else {
		// Sending the file paths also clears any stored inline
		// credential server side, covering the switch back from
		// `credential` to files.
		body["token_path"] = optString(plan.TokenPath)
		if kind == "OvhKms" {
			body["certificate_path"] = optString(plan.CertificatePath)
			body["certificate_key_path"] = optString(plan.CertificateKeyPath)
		}
	}
	// Kind specific fields can only be sent for their kind.
	if kind == "Barbican" {
		body["auth_endpoint"] = optString(plan.AuthEndpoint)
	}
	// Only send credential_id when it changed. An absent field
	// means unchanged; an empty string (a removed credential_id)
	// clears it server side (Vault only — Barbican requires one).
	if kind != "OvhKms" && !plan.CredentialId.Equal(state.CredentialId) {
		body["credential_id"] = plan.CredentialId.ValueString()
	}
	var provider client.KeyProvider
	if err := r.client.Write(ctx, "UpdateKeyProvider", body, &provider); err != nil {
		res.Diagnostics.AddError("Failed to update key provider", err.Error())
		return
	}
	plan.fromApi(&provider)
	res.Diagnostics.Append(res.State.Set(ctx, &plan)...)
}

func (r *keyProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, res *resource.DeleteResponse) {
	var state keyProviderModel
	res.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if res.Diagnostics.HasError() {
		return
	}
	if err := r.client.Write(ctx, "DeleteKeyProvider", map[string]any{"id": state.Id.ValueString()}, nil); err != nil {
		if client.IsNotFound(err) {
			return
		}
		res.Diagnostics.AddError("Failed to delete key provider", err.Error())
	}
}

func (r *keyProviderResource) ImportState(ctx context.Context, req resource.ImportStateRequest, res *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, res)
}
