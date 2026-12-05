package client

import "encoding/json"

// Entity types mirroring `cicada_client::entities`.

type Filesystem struct {
	Id            string  `json:"id"`
	Name          string  `json:"name"`
	Checkpointing string  `json:"checkpointing"`
	Interpolation string  `json:"interpolation"`
	EncryptionKey *string `json:"encryption_key"`
	// The filesystem's own checkpoint retention: how many unnamed
	// checkpoints each file keeps when it and its folders set none.
	// Nil inherits Core's `default_checkpoint_retention`; 0 keeps
	// every checkpoint.
	CheckpointRetention *int64 `json:"checkpoint_retention"`
	// Nodes still encrypted under a key other than EncryptionKey:
	// nonzero marks an unfinished / failed key rotation.
	UnrotatedNodes int64 `json:"unrotated_nodes"`
	// The capabilities the caller holds on the filesystem (its
	// grants, or admin), in catalog order, eg. `file:write`.
	// Derived per caller: exposed on the data source only.
	Capabilities []string `json:"capabilities"`
	// The source: `Provider` (a `Git` or `Cicada` kind provider) +
	// `Repo` are set together; nil `Provider` means a local
	// (hand-managed) filesystem. Repo is the git repository path, or
	// the remote filesystem (id or name) of a Cicada provider.
	Provider *string `json:"provider"`
	Repo     *string `json:"repo"`
	// The provider endpoint joined with Repo (git), or the remote
	// filesystem's page on the remote Core (Cicada). Derived,
	// read-only; nil for local filesystems.
	Link    *string `json:"link"`
	GitRef  *string `json:"git_ref"`
	Subpath string  `json:"subpath"`
	// Cicada sources only: the remote environments the remote Core
	// renders the files with, in order. Empty: raw files.
	SourceEnvironments []string `json:"source_environments"`
	// Sync status, read-only and excluded from the Terraform
	// models (it changes outside Terraform's control).
	SyncedCommit *string `json:"synced_commit"`
	LastSync     *string `json:"last_sync"`
	LastError    *string `json:"last_error"`
	// Archive timestamp: non-nil marks a soft-deleted record. Only
	// seen on write read-backs: GetFilesystem 404s archived records.
	Archived  *string `json:"archived"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type Node struct {
	Id            string  `json:"id"`
	Filesystem    string  `json:"filesystem"`
	Inode         uint64  `json:"inode"`
	Parent        uint64  `json:"parent"`
	Name          string  `json:"name"`
	Perm          *uint16 `json:"perm"`
	Kind          string  `json:"kind"`
	Checkpointing string  `json:"checkpointing"`
	Interpolation string  `json:"interpolation"`
	EncryptionKey *string `json:"encryption_key"`
	Data          *string `json:"data"`
	// The node's own checkpoint retention (a folder's: the files
	// below it that set none). Nil inherits the nearest folder's
	// above, else the filesystem's, else Core's default.
	CheckpointRetention *int64 `json:"checkpoint_retention"`
	// The git blob the node's data was synced from, when the
	// filesystem is sourced from a provider.
	SyncedOid *string `json:"synced_oid"`
	// Archive timestamp: non-nil marks a soft-deleted record
	// (Cicada archives before delete).
	Archived  *string `json:"archived"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type Secret struct {
	Id          string `json:"id"`
	Name        string `json:"name"`
	Environment string `json:"environment"`
	// The environment's name. Derived, read-only; queries that
	// skip the lookup yield an empty string.
	EnvironmentName string  `json:"environment_name"`
	Description     string  `json:"description"`
	EncryptionKey   *string `json:"encryption_key"`
	Data            *string `json:"data"`
	// The secret's own checkpoint retention. Nil inherits its
	// environment's, else Core's default.
	CheckpointRetention *int64 `json:"checkpoint_retention"`
	// ListSecrets rows only: a name one of the environment's secret
	// mappings serves rather than a stored secret. Such a row has an
	// EMPTY Id (nothing to read, write or delete by id), and Mapping /
	// MappingName name the mapping serving it.
	Mapped      bool    `json:"mapped"`
	Mapping     *string `json:"mapping"`
	MappingName *string `json:"mapping_name"`
	// Archive timestamp: non-nil marks a soft-deleted record
	// (Cicada archives before delete).
	Archived  *string `json:"archived"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type Policy struct {
	Id      string   `json:"id"`
	Name    string   `json:"name"`
	Enabled bool     `json:"enabled"`
	Groups  []string `json:"groups"`
	// The roles granted, as written (a built-in role by its name, a
	// custom role by its id), and their names, index aligned with
	// them.
	Roles     []string `json:"roles"`
	RoleNames []string `json:"role_names"`
	// The capabilities (`area:verb`) granted besides the roles', as
	// written.
	Capabilities []string `json:"capabilities"`
	// The roles' capabilities and the explicit ones, deduped, minus
	// those the policy has no scope for. Derived, ignored on write.
	EffectiveCapabilities []string `json:"effective_capabilities"`
	// The scopes: ids, or `["*"]` alone for everything of the kind.
	// Each `*Names` holds the current names of its scope, index
	// aligned with it (`["*"]` for everything). Resolved when read
	// (so they follow renames) and ignored on write; exposed on the
	// data sources only.
	Environments       []string `json:"environments"`
	EnvironmentNames   []string `json:"environment_names"`
	Filesystems        []string `json:"filesystems"`
	FilesystemNames    []string `json:"filesystem_names"`
	EncryptionKeys     []string `json:"encryption_keys"`
	EncryptionKeyNames []string `json:"encryption_key_names"`
	Providers          []string `json:"providers"`
	ProviderNames      []string `json:"provider_names"`
	// The groups the device, onboarding key and user capabilities
	// apply within, or `["*"]` alone for every group.
	ManagedGroups []string `json:"managed_groups"`
	CreatedAt     string   `json:"created_at"`
	UpdatedAt     string   `json:"updated_at"`
}

// Role is a named set of capabilities policies grant on their scopes
// (`RoleEntity`): a built-in role by its name, a custom role by its
// id. GetRole takes either, ListRoles lists them all.
type Role struct {
	Id string `json:"id"`
	// Unique among roles. A built-in role's is reserved: no custom
	// role takes it, and a built-in role keeps it.
	Name        string `json:"name"`
	Description string `json:"description"`
	// Whether the role is built into Cicada.
	Builtin bool `json:"builtin"`
	// For a built-in role: whether Core keeps it at its built-in
	// definition, resetting it at startup. Any UpdateRole of it turns
	// this off, ResetRole on again. Always false on a custom role.
	AutoUpdate bool `json:"auto_update"`
	// For a built-in role kept at its definition: the built-in roles
	// whose capabilities it holds as well. Empty otherwise.
	Includes []string `json:"includes"`
	// Every capability the role holds (`area:verb`), its includes'
	// included, in catalog order.
	Capabilities []string `json:"capabilities"`
	// The ids of the policies granting the role. Derived, read-only.
	Policies  []string `json:"policies"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

// One of a device's public keys, any of which authenticates it.
type DevicePublicKey struct {
	PublicKey string `json:"public_key"`
	CreatedAt string `json:"created_at"`
	// When the key stops authenticating (CreatedAt plus the device's
	// KeyMaxAgeSecs), or nil when the device's keys never expire.
	ExpiresAt *string `json:"expires_at"`
	// The fingerprint of the key's ML-DSA-65 key once the key is
	// enrolled for post-quantum signatures (registered as
	// `<public key>.<fingerprint>`, or by its first request signed with
	// both keys), nil until then.
	PostQuantum *string `json:"post_quantum"`
}

type Device struct {
	Id            string            `json:"id"`
	Name          string            `json:"name"`
	PublicKeys    []DevicePublicKey `json:"public_keys"`
	Enabled       bool              `json:"enabled"`
	Groups        []string          `json:"groups"`
	CidrWhitelist []string          `json:"cidr_whitelist"`
	// Seconds each public key authenticates after it was added; 0:
	// never expires.
	KeyMaxAgeSecs int64 `json:"key_max_age_secs"`
	// Seconds the device may be gone before Core deletes it; 0:
	// kept.
	DeleteAfterDisconnectSecs int64 `json:"delete_after_disconnect_secs"`
	// Liveness of the device's websocket to Core. Live state, not
	// persisted; excluded from the Terraform resource model.
	Connected        bool    `json:"connected"`
	PeripheryVersion *string `json:"periphery_version"`
	// Which agent holds the connection: nil is Periphery,
	// "cicada_loader" an application loading its configuration
	// in-process.
	Agent *string `json:"agent"`
	// The mounts the connected device declared. Live state, not
	// persisted: empty while disconnected.
	Mounts     []DeviceMount `json:"mounts"`
	LastSeenAt *string       `json:"last_seen_at"`
	CreatedAt  string        `json:"created_at"`
	UpdatedAt  string        `json:"updated_at"`
}

// DeviceMount is one mount a connected device declared.
type DeviceMount struct {
	// The mounted filesystem (id or name), nil for an environment
	// mount.
	Filesystem *string `json:"filesystem"`
	// The environments (id or path, in application order) the mount
	// interpolates with, or serves as an env file / secret directory.
	Environments []string `json:"environments"`
	// `Tmpfs`, `Fuse`, `EnvFile`, `SecretDir`, `KubernetesSecret`, `KubernetesConfigMap` or `Loader`.
	Kind string `json:"kind"`
	// The mountpoint on the device (a cicada path, or `.env`, for a
	// `Loader`).
	Mountpoint string `json:"mountpoint"`
	// Whether the mount pushes local changes back to Core.
	Rw bool `json:"rw"`
}

type EncryptionKey struct {
	Id     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Cipher string `json:"cipher"`
	// The master key (base64url): only the CreateEncryptionKey
	// response carries it, once, and never for a Split key; reads
	// never return it.
	Key  *string `json:"key"`
	Path *string `json:"path"`
	// External kind: the provider holding the KMS connection.
	Provider *string `json:"provider"`
	// Split kind: the parts, in position order, each holding one
	// share of the master key, encrypted under it. Empty for every
	// other kind.
	Parts []string `json:"parts"`
	// The names of Parts, in the same order (derived when read, so
	// they follow renames).
	PartNames   []string `json:"part_names"`
	KeyId       *string  `json:"key_id"`
	Initialized *bool    `json:"initialized"`
	Default     bool     `json:"default"`
	// The app key: users' TOTP secrets and login providers' client
	// secrets rest under it.
	App bool `json:"app"`
	// On the app key: app secrets still resting under another key,
	// nonzero marks an unfinished / failed move onto it. 0 on every
	// other key.
	UnrotatedAppSecrets int64 `json:"unrotated_app_secrets"`
	// While a change of the key's cipher is unfinished: the items
	// under the key still encrypted with another cipher. Nonzero
	// marks a re-encryption which failed part way; sending the
	// cipher again re-encrypts the remainder.
	UnconvertedItems int64 `json:"unconverted_items"`
	// Whether the key serves the WrapKey / UnwrapKey api: other
	// Cicada Cores wrap their master keys under it. Survives the
	// archive.
	Kms bool `json:"kms"`
	// Whether the key loads by itself after a Core restart: false for
	// a Memory key, and for an External key whose provider chain ends
	// at a Memory key (or runs through an archived one).
	SelfLoading bool `json:"self_loading"`
	// Archive timestamp: non-nil marks a soft-deleted record
	// (Cicada archives before delete).
	Archived  *string `json:"archived"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

// Provider is the connection to an external system (another Cicada
// Core, a Vault / OpenBao, an OpenStack Key Manager, an OVHcloud KMS
// domain or a git host): the endpoint and one credential. Its kind
// decides what it serves (Serves): the resource types that may be
// linked to it (External encryption keys, secret mappings,
// filesystems).
type Provider struct {
	Id   string `json:"id"`
	Name string `json:"name"`
	// `OvhKms`, `Barbican`, `Vault`, `Cicada` or `Git`.
	Kind string `json:"kind"`
	// The resource types the kind serves: `EncryptionKeys`, `Secrets`
	// and / or `Filesystems`. Derived, never written.
	Serves   []string `json:"serves"`
	Endpoint string   `json:"endpoint"`
	// `Barbican` kind: the Keystone identity endpoint. `OvhKms` kind:
	// the OAuth2 token endpoint of a service account login, nil for
	// the default.
	AuthEndpoint *string `json:"auth_endpoint"`
	// `OvhKms` kind: the KMS domain id.
	KmsId *string `json:"kms_id"`
	// `Barbican` kind: the application credential id. `Vault` kind:
	// the AppRole role id. `OvhKms` kind: a service account's client
	// id. `Cicada` kind: the remote api key (api key auth), nil for
	// signing key auth or a workload identity. Always nil for `Git`.
	CredentialId *string `json:"credential_id"`
	// The inline credential is write-only: the API only reports
	// whether one is stored, and the bootstrap key wrapping it. Both
	// are false / nil on a provider reading credential files, on a
	// workload identity (`jwt_path`), or on a git host holding none.
	CredentialSet      bool    `json:"credential_set"`
	EncryptionKey      *string `json:"encryption_key"`
	TokenPath          *string `json:"token_path"`
	CertificatePath    *string `json:"certificate_path"`
	CertificateKeyPath *string `json:"certificate_key_path"`
	// `Vault` kind only: the namespace (X-Vault-Namespace), and the KV
	// v2 and auth method (AppRole or JWT login) mount paths; nil for
	// the defaults.
	Namespace *string `json:"namespace"`
	KvMount   *string `json:"kv_mount"`
	AuthMount *string `json:"auth_mount"`
	// `Vault` kind, with `jwt_path`: the role of the JWT login.
	Role *string `json:"role"`
	// `Barbican` kind, with `jwt_path`: Keystone's federated login (the
	// identity provider, the protocol, nil for `openid`, and the project
	// the token is scoped to).
	FederationIdp      *string `json:"federation_idp"`
	FederationProtocol *string `json:"federation_protocol"`
	ProjectId          *string `json:"project_id"`
	// The workload identity token file on the Core host, nil when the
	// provider holds a credential instead.
	JwtPath *string `json:"jwt_path"`
	// Secrets served through the provider: how long fetched values are
	// cached, in seconds. Unused by kinds serving no secrets.
	CacheTtlSecs int64 `json:"cache_ttl_secs"`
	// Filesystems synced from the provider: seconds between automatic
	// syncs, 0 for manual refreshes only. Unused by kinds serving no
	// filesystems.
	PollIntervalSecs int64 `json:"poll_interval_secs"`
	// When the provider's sourced filesystems last synced. Live
	// state, excluded from the Terraform resource model.
	LastSync *string `json:"last_sync"`
	// Archive timestamp: non-nil marks a soft-deleted record
	// (Cicada archives before delete).
	Archived  *string `json:"archived"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type SecretMapping struct {
	Id              string  `json:"id"`
	Name            string  `json:"name"`
	Environment     string  `json:"environment"`
	EnvironmentName string  `json:"environment_name"`
	Provider        string  `json:"provider"`
	Position        int64   `json:"position"`
	Mode            string  `json:"mode"`
	Path            string  `json:"path"`
	Field           *string `json:"field"`
	CreatedAt       string  `json:"created_at"`
	UpdatedAt       string  `json:"updated_at"`
}

type OnboardingKey struct {
	Id        string `json:"id"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	// The fingerprint of the ML-DSA-65 key of the public key once it is
	// enrolled for post-quantum signatures, nil until then (and for a
	// key bound to a trusted issuer rule).
	PostQuantum *string `json:"post_quantum"`
	// For a key bound to a trusted issuer rule, presented with a
	// platform token: the issuer's and the rule's ids; empty for a
	// key pair (which has the public key instead).
	IssuerId            string   `json:"issuer_id"`
	RuleId              string   `json:"rule_id"`
	Enabled             bool     `json:"enabled"`
	Groups              []string `json:"groups"`
	DeviceKeyMaxAgeSecs int64    `json:"device_key_max_age_secs"`
	// The delete_after_disconnect_secs of the devices it onboards;
	// 0: they are kept.
	DeviceDeleteAfterDisconnectSecs int64    `json:"device_delete_after_disconnect_secs"`
	ExpiresAt                       *string  `json:"expires_at"`
	CidrWhitelist                   []string `json:"cidr_whitelist"`
	CreatedAt                       string   `json:"created_at"`
	UpdatedAt                       string   `json:"updated_at"`
}

type CreateOnboardingKeyResponse struct {
	PrivateKey string        `json:"private_key"`
	Created    OnboardingKey `json:"created"`
}

// RecoveryKey is a single-use recovery key of a device: the device's
// Periphery, started with it, registers a new key pair as the device's
// only key.
type RecoveryKey struct {
	Id        string `json:"id"`
	Device    string `json:"device"`
	PublicKey string `json:"public_key"`
	// The fingerprint of the ML-DSA-65 key of the public key: Core
	// generates each recovery key and stores it with this fingerprint.
	PostQuantum string `json:"post_quantum"`
	// Nil: no expiry.
	ExpiresAt *string `json:"expires_at"`
	// When the key recovered its device, nil while it is unused.
	ConsumedAt *string `json:"consumed_at"`
	CreatedAt  string  `json:"created_at"`
	UpdatedAt  string  `json:"updated_at"`
}

// CreateRecoveryKeyResponse carries the private key, which Core
// returns once.
type CreateRecoveryKeyResponse struct {
	PrivateKey string      `json:"private_key"`
	Created    RecoveryKey `json:"created"`
}

type User struct {
	Id       string `json:"id"`
	Username string `json:"username"`
	Avatar   string `json:"avatar"`
	Enabled  bool   `json:"enabled"`
	// Whether the user has a password set (never the password).
	Password bool `json:"password"`
	// The external logins linked to the user.
	ExternalLogins []ExternalLogin `json:"external_logins"`
	// Whether the user is enrolled in passkey / TOTP 2FA.
	Passkey bool `json:"passkey"`
	Totp    bool `json:"totp"`
	// Whether the user's external logins skip 2FA.
	ExternalSkip2fa bool     `json:"external_skip_2fa"`
	Groups          []string `json:"groups"`
	// The one user flag: an admin is root, holding every capability
	// on everything and the powers no capability grants.
	Admin         bool     `json:"admin"`
	CidrWhitelist []string `json:"cidr_whitelist"`
	// Set on the user of a workload identity rule, nil on every
	// other user.
	Workload  *UserWorkload `json:"workload"`
	CreatedAt string        `json:"created_at"`
	UpdatedAt string        `json:"updated_at"`
}

// UserWorkload marks the user of a workload identity rule. Such a
// user is created by the rule's first token exchange and deleted with
// the rule; its groups and enabled state are the rule's (and its
// issuer's), synced whenever the issuer is saved, and Core refuses
// edits of them (and of its admin flag) on the user (400). It is
// never an admin.
type UserWorkload struct {
	// The auth id of the trusted issuer the rule belongs to.
	IssuerId string `json:"issuer_id"`
	// The id of the rule within the issuer.
	RuleId string `json:"rule_id"`
	// The subject (`sub`) of the latest token exchanged for the user.
	LastSubject string `json:"last_subject"`
}

// ExternalLogin is a login provider link of a user.
type ExternalLogin struct {
	Id string `json:"id"`
	// The auth id of the login provider: a stored provider's, or the
	// reserved id (`oidc` / `github` / `google`) of a Core config one.
	ProviderId string `json:"provider_id"`
	// `Oidc`, `Github` or `Google`.
	Kind string `json:"kind"`
	// The user's id at the provider.
	ExternalId string `json:"external_id"`
	// The groups the login mapped onto the user (OIDC group mapping).
	Groups    []string `json:"groups"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

type Environment struct {
	Id string `json:"id"`
	// The leaf name, unique among the environments sharing a parent.
	Name string `json:"name"`
	// The parent environment id, nil for a root. A child inherits
	// its ancestors' secrets beneath its own.
	Parent *string `json:"parent"`
	// The ancestors' names and its own joined by `/`, root first
	// (`app/prod`); a root's path is its name. Derived: renaming or
	// reparenting rewrites the whole subtree's paths. Environments
	// are addressed by id or path everywhere.
	Path          string  `json:"path"`
	Description   string  `json:"description"`
	EncryptionKey *string `json:"encryption_key"`
	// The environment's own checkpoint retention: how many unnamed
	// checkpoints each of its secrets keeps when the secret sets
	// none. Nil inherits Core's default (never the parent's).
	CheckpointRetention *int64 `json:"checkpoint_retention"`
	// Secrets still encrypted under a key other than EncryptionKey:
	// nonzero marks an unfinished / failed key rotation.
	UnrotatedSecrets int64 `json:"unrotated_secrets"`
	// The capabilities the caller holds on the environment (its
	// grants, or admin), in catalog order, eg. `secret:read`.
	// Derived per caller: exposed on the data sources only.
	Capabilities []string `json:"capabilities"`
	// Archive timestamp: non-nil marks a soft-deleted record. Only
	// seen on write read-backs: GetEnvironment 404s archived records.
	Archived  *string `json:"archived"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

// LoginProvider is Cicada's record of a stored external login
// provider (ListLoginProviders): the auth id its urls and the auth
// api use, next to the record id the audit log names it by, its
// configuration as the auth api holds it (client secret blanked),
// and the encryption key the secret rests under.
type LoginProvider struct {
	Id                   string              `json:"id"`
	ProviderId           string              `json:"provider_id"`
	Name                 string              `json:"name"`
	Slug                 string              `json:"slug"`
	Kind                 string              `json:"kind"`
	Enabled              bool                `json:"enabled"`
	RegistrationDisabled bool                `json:"registration_disabled"`
	TokenExchange        TokenExchangeConfig `json:"token_exchange"`
	// The configuration is only handed to admins (nil otherwise),
	// which managing a provider needs anyway.
	Config *ProviderConfig `json:"config"`
	// The client secret is write-only: the API only reports
	// whether one is stored, and the key it is encrypted under.
	SecretSet     bool    `json:"secret_set"`
	EncryptionKey *string `json:"encryption_key"`
	RedirectUri   string  `json:"redirect_uri"`
	CreatedAt     string  `json:"created_at"`
	UpdatedAt     string  `json:"updated_at"`
}

type TokenExchangeConfig struct {
	Enabled         bool     `json:"enabled"`
	Audiences       []string `json:"audiences"`
	MaxTokenAgeSecs int64    `json:"max_token_age_secs"`
}

// ProviderConfig is the auth api's kind tagged provider
// configuration: `Oidc`, `Github` or `Google`, with the kind's
// parameters.
type ProviderConfig struct {
	Kind   string         `json:"kind"`
	Params ProviderParams `json:"params"`
}

// ProviderParams holds the parameters of every kind, as decoded
// from a record: `Github` and `Google` use enabled + client id +
// client secret, `Oidc` all of them (the rest stay zero for the
// OAuth kinds). Requests are built per kind by the resource. The auth
// api's OIDC `admin_groups` is left out: Cicada assigns no admin
// from a login and refuses a provider setting them (400), so the
// requests send them empty.
type ProviderParams struct {
	Enabled             bool     `json:"enabled"`
	ClientId            string   `json:"client_id"`
	ClientSecret        string   `json:"client_secret"`
	Provider            string   `json:"provider"`
	RedirectHost        string   `json:"redirect_host"`
	UseFullEmail        bool     `json:"use_full_email"`
	AdditionalAudiences []string `json:"additional_audiences"`
	AutoRedirect        bool     `json:"auto_redirect"`
	AdditionalScopes    []string `json:"additional_scopes"`
	GroupsClaim         string   `json:"groups_claim"`
	AllowedGroups       []string `json:"allowed_groups"`
}

// ExternalLoginProvider is a provider as the auth api holds it,
// what its Create / Update requests answer with.
type ExternalLoginProvider struct {
	Id                   string              `json:"id"`
	Name                 string              `json:"name"`
	Slug                 string              `json:"slug"`
	RegistrationDisabled bool                `json:"registration_disabled"`
	TokenExchange        TokenExchangeConfig `json:"token_exchange"`
	Config               ProviderConfig      `json:"config"`
}

type ExternalLoginProviderListItem struct {
	Provider    ExternalLoginProvider `json:"provider"`
	ReadOnly    bool                  `json:"read_only"`
	RedirectUri string                `json:"redirect_uri"`
}

// TrustedIssuerRecord is Cicada's record of a stored trusted issuer
// (ListTrustedIssuers): the record id the audit log names it by,
// the auth id, and the issuer as the auth api holds it.
type TrustedIssuerRecord struct {
	Id       string        `json:"id"`
	IssuerId string        `json:"issuer_id"`
	Issuer   TrustedIssuer `json:"issuer"`
	// Whether a reviewer credential (a TokenReview issuer's token)
	// is stored, sealed under EncryptionKey. The token itself is
	// write-only.
	SecretSet     bool    `json:"secret_set"`
	EncryptionKey *string `json:"encryption_key"`
	CreatedAt     string  `json:"created_at"`
	UpdatedAt     string  `json:"updated_at"`
}

type TrustedIssuer struct {
	Id              string            `json:"id"`
	Name            string            `json:"name"`
	Enabled         bool              `json:"enabled"`
	Issuer          string            `json:"issuer"`
	Keys            TrustedIssuerKeys `json:"keys"`
	Audiences       []string          `json:"audiences"`
	MaxTokenAgeSecs int64             `json:"max_token_age_secs"`
	Rules           []WorkloadRule    `json:"rules"`
}

// TrustedIssuerKeys is the source tagged key set config: `Discovery`
// carries no params (`{}`), `JwksUri` and `Static` a string (the url,
// the JWKS json).
type TrustedIssuerKeys struct {
	Source string          `json:"source"`
	Params json.RawMessage `json:"params"`
}

// NewTrustedIssuerKeys builds the config for a source and its value
// (ignored for `Discovery`).
func NewTrustedIssuerKeys(source, value string) TrustedIssuerKeys {
	var params json.RawMessage = []byte("{}")
	if source != "Discovery" {
		params, _ = json.Marshal(value)
	}
	return TrustedIssuerKeys{Source: source, Params: params}
}

// Value is the string param of a `JwksUri` / `Static` source, empty
// for `Discovery` and `TokenReview`.
func (k TrustedIssuerKeys) Value() string {
	var value string
	if len(k.Params) > 0 && json.Unmarshal(k.Params, &value) == nil {
		return value
	}
	return ""
}

// TokenReviewConfig is the `TokenReview` source's params: the cluster
// which issues the tokens verifies them itself, through its
// TokenReview API. The reviewer token is write-only: reads carry it
// redacted (the auth api) or blanked (the records).
type TokenReviewConfig struct {
	Url       string `json:"url"`
	Ca        string `json:"ca"`
	Token     string `json:"token"`
	Device    string `json:"device"`
	InCluster bool   `json:"in_cluster"`
}

// NewTokenReviewKeys builds the `TokenReview` keys source.
func NewTokenReviewKeys(config TokenReviewConfig) TrustedIssuerKeys {
	params, _ := json.Marshal(config)
	return TrustedIssuerKeys{Source: "TokenReview", Params: params}
}

// TokenReview decodes a `TokenReview` source's params; false for any
// other source.
func (k TrustedIssuerKeys) TokenReview() (TokenReviewConfig, bool) {
	if k.Source != "TokenReview" {
		return TokenReviewConfig{}, false
	}
	var config TokenReviewConfig
	if err := json.Unmarshal(k.Params, &config); err != nil {
		return TokenReviewConfig{}, false
	}
	return config, true
}

// WorkloadRule is a rule as decoded from a record. The auth api's
// rule `admin` is left out: workload users are never admins (Cicada
// refuses a rule setting it, 400), so the requests send it false.
type WorkloadRule struct {
	Id           string          `json:"id"`
	Name         string          `json:"name"`
	Enabled      bool            `json:"enabled"`
	Claims       []WorkloadClaim `json:"claims"`
	Groups       []string        `json:"groups"`
	TokenTtlSecs int64           `json:"token_ttl_secs"`
}

type WorkloadClaim struct {
	Claim   string `json:"claim"`
	Pattern string `json:"pattern"`
}

type TrustedIssuerListItem struct {
	Issuer   TrustedIssuer `json:"issuer"`
	ReadOnly bool          `json:"read_only"`
}

type Version struct {
	Version string `json:"version"`
}

// EnvFile is the response of GetEnvironmentEnvFile: an environment's
// local secrets rendered in .env syntax.
type EnvFile struct {
	EnvFile string `json:"env_file"`
}

// ListSecretsResponse is the response of ListSecrets: the page of
// stored secrets and, unless the request is `local_only`, the names
// the environments' secret mappings serve (Secret.Mapped, no id), in
// one order; and the mappings Core could not read, whose names are
// missing from the page.
type ListSecretsResponse struct {
	Secrets        []Secret              `json:"secrets"`
	UnreadMappings []UnreadSecretMapping `json:"unread_mappings"`
}

// UnreadSecretMapping is a secret mapping ListSecrets could not read,
// and why (Status is the one the Vault API's LIST answers with).
type UnreadSecretMapping struct {
	Mapping         string `json:"mapping"`
	MappingName     string `json:"mapping_name"`
	Environment     string `json:"environment"`
	EnvironmentName string `json:"environment_name"`
	Status          int    `json:"status"`
	Error           string `json:"error"`
}

// EnvFileChanges is the response of UpdateEnvironmentEnvFile: the
// secret names each part of the bulk edit touched.
type EnvFileChanges struct {
	Created   []string `json:"created"`
	Updated   []string `json:"updated"`
	Deleted   []string `json:"deleted"`
	Unchanged []string `json:"unchanged"`
}

// FilesystemFileEntry is one file of a GetFilesystemFiles response:
// a file under the requested folder, path relative to it, with its
// raw (un-interpolated) contents.
type FilesystemFileEntry struct {
	Path          string  `json:"path"`
	Data          string  `json:"data"`
	Perm          *uint16 `json:"perm"`
	Interpolation string  `json:"interpolation"`
}

// SyncFilesystemFile is one declared file of a SyncFilesystemFiles
// request.
type SyncFilesystemFile struct {
	Path          string  `json:"path"`
	Data          string  `json:"data"`
	Perm          *uint16 `json:"perm,omitempty"`
	Interpolation *string `json:"interpolation,omitempty"`
}

// SyncFilesystemFilesChanges is the response of SyncFilesystemFiles:
// the declared paths each part of the folder sync touched, plus the
// topmost archived paths.
type SyncFilesystemFilesChanges struct {
	Created   []string `json:"created"`
	Updated   []string `json:"updated"`
	Deleted   []string `json:"deleted"`
	Unchanged []string `json:"unchanged"`
}

// IsArchived reports whether the record is soft-deleted (archived
// before delete). Every archivable entity implements it so the
// provider's Read helper treats archived records as gone.
func (e Filesystem) IsArchived() bool    { return e.Archived != nil }
func (e Node) IsArchived() bool          { return e.Archived != nil }
func (e Secret) IsArchived() bool        { return e.Archived != nil }
func (e EncryptionKey) IsArchived() bool { return e.Archived != nil }
func (e Provider) IsArchived() bool      { return e.Archived != nil }
func (e Environment) IsArchived() bool   { return e.Archived != nil }

// GetId / GetName expose the id and name of the entities the data
// sources look up by name, so one lookup serves them all.
func (e EncryptionKey) GetId() string   { return e.Id }
func (e EncryptionKey) GetName() string { return e.Name }
func (e Provider) GetId() string        { return e.Id }
func (e Provider) GetName() string      { return e.Name }
func (e SecretMapping) GetId() string   { return e.Id }
func (e SecretMapping) GetName() string { return e.Name }

// PublicKeyStrings returns the device's public keys as plain strings,
// for the Terraform set attribute.
func (d *Device) PublicKeyStrings() []string {
	keys := make([]string, 0, len(d.PublicKeys))
	for _, key := range d.PublicKeys {
		keys = append(keys, key.PublicKey)
	}
	return keys
}

// PostQuantumFingerprints maps each of the device's public keys enrolled
// for post-quantum signatures to the fingerprint of its ML-DSA-65 key.
// A key which is not enrolled has no entry.
func (d *Device) PostQuantumFingerprints() map[string]string {
	fingerprints := make(map[string]string, len(d.PublicKeys))
	for _, key := range d.PublicKeys {
		if key.PostQuantum != nil && *key.PostQuantum != "" {
			fingerprints[key.PublicKey] = *key.PostQuantum
		}
	}
	return fingerprints
}

// SupporterKeyInfo is what the supporter api (mogh_supporter, served
// at `/supporter`) says is configured: the answer of
// GetSupporterKeyInfo, SetSupporterKey and DeleteSupporterKey. Never
// the key itself, which holds the instance private key.
type SupporterKeyInfo struct {
	// Where the key in use comes from: `None` (no key), `Config` (the
	// app's config, which Cicada has no setting for) or `Stored` (set
	// over the api: the Supporter settings tab in the UI, or Terraform).
	Source string `json:"source"`
	// Whether the app's config sets a key: never on Cicada.
	ConfigKey bool `json:"config_key"`
	// The supporter the key in use names, decoded from its payload:
	// what the badge shows. Nil without a key, or for a payload Core
	// cannot decode (Problem says so).
	Supporter *SupporterKeyPayload `json:"supporter"`
	// Why the key in use does not verify on Core, which then shows no
	// badge for it. Nil while it verifies, as every key SetSupporterKey
	// accepted did when it was set.
	Problem *string `json:"problem"`
}

// SupporterKeyPayload is the payload of a supporter key, as
// SupporterKeyInfo shows it.
type SupporterKeyPayload struct {
	// The format version.
	Version int64 `json:"version"`
	// The id of the Mogh root key which signed the key, lowercase hex.
	RootKeyId string `json:"root_key_id"`
	// The id of the key, a lowercase hyphenated UUID.
	Id string `json:"id"`
	// The app the key is for: `cicada`.
	App string `json:"app"`
	// The name on the badge.
	Name string `json:"name"`
	// `individual`, `organization` or `sponsor`.
	Tier string `json:"tier"`
	// Supporter since, `YYYY-MM-DD`.
	Since string `json:"since"`
	// The last release date the key covers, `YYYY-MM-DD`.
	Covers string `json:"covers"`
}

// SupporterBranding is how the UI shows the badge of an organization's
// or sponsor's supporter key: the answer of GetSupporterBranding and
// SetSupporterBranding, and the latter's `branding` param. Nothing in
// it is secret, every user's browser reads it. The zero value is the
// default (the heart, as a badge), which SetSupporterBranding takes
// for any key: it clears the branding.
type SupporterBranding struct {
	Icon          *string `json:"icon,omitempty"`
	IconWidth     *int64  `json:"icon_width,omitempty"`
	IconHeight    *int64  `json:"icon_height,omitempty"`
	Link          *string `json:"link,omitempty"`
	ReplaceHome   bool    `json:"replace_home"`
	HideName      bool    `json:"hide_name"`
	UppercaseName bool    `json:"uppercase_name"`
}
